use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_assets::{
    MAX_ACTIVE_MODS, ModDependencyLockPatch, ModDependencyLockPatchError,
    ModDependencyLockPatchOptions, ModDependencyLockPreflightReport, ModDependencyLockRollbackPlan,
    ModDependencyLockSnapshot, ModId, ModLockPatchDiagnosticCode, ModLockPatchDiagnosticSeverity,
    ModLockfileModInput, ModSemVer, apply_mod_dependency_lock_patch_cloned,
    apply_mod_dependency_lock_rollback_cloned, plan_mod_dependency_lock_patch,
    preflight_mod_dependency_lock_patch_with_options,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex, hex_to_hash};
use unbound_engine_persist::{
    ModDependencyLockEntry, ModDependencyLockPatchFaultInjection,
    ModDependencyLockPatchRecoveryReport, ModDependencyLockPatchSnapshot,
    ModDependencyLockPatchStore, ModDependencyLockPatchStoreError, ModDependencyRiskLevel,
    ModDependencyUpgradeVerdict,
};

pub const MOD_DEPENDENCY_LOCK_BRIDGE_SCHEMA_VERSION: u32 = 1;
pub const MOD_DEPENDENCY_LOCK_BRIDGE_PARTICIPANT_NAME: &str = "mod_dependency_lock_runtime_bridge";
pub const MOD_DEPENDENCY_LOCK_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-dependency-lock-runtime-state:v1\0";
pub const MOD_DEPENDENCY_LOCK_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-dependency-lock-runtime-snapshot:v1\0";
pub const MOD_DEPENDENCY_LOCK_BRIDGE_TX_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-dependency-lock-runtime-tx:v1\0";

pub const DEFAULT_MAX_MOD_DEPENDENCY_LOCK_HISTORY_LEN: usize = 64;
pub const DEFAULT_MAX_MOD_DEPENDENCY_LOCK_DIAGNOSTICS_LEN: usize = 128;
pub const DEFAULT_MAX_MOD_DEPENDENCY_LOCK_EVENTS_LEN: usize = 128;
pub const DEFAULT_MAX_MOD_DEPENDENCY_LOCK_ROLLBACK_STACK_LEN: usize = 32;

const MAX_SERIALIZED_BYTES: usize = 8 * 1024 * 1024;
const MAX_PARSE_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModDependencyLockUpgradeGatePolicy {
    StrictApproveOnly,
    #[default]
    AllowWarnings,
    AllowManualReview,
    AllowAllValidated,
}

impl ModDependencyLockUpgradeGatePolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictApproveOnly => "strict_approve_only",
            Self::AllowWarnings => "allow_warnings",
            Self::AllowManualReview => "allow_manual_review",
            Self::AllowAllValidated => "allow_all_validated",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, ModDependencyLockRuntimeBridgeError> {
        match raw {
            "strict_approve_only" => Ok(Self::StrictApproveOnly),
            "allow_warnings" => Ok(Self::AllowWarnings),
            "allow_manual_review" => Ok(Self::AllowManualReview),
            "allow_all_validated" => Ok(Self::AllowAllValidated),
            other => Err(parse_err(
                "enum",
                format!("unknown ModDependencyLockUpgradeGatePolicy `{other}`"),
            )),
        }
    }

    #[must_use]
    pub const fn allows_verdict(self, verdict: ModDependencyUpgradeVerdict) -> bool {
        match self {
            Self::StrictApproveOnly => matches!(verdict, ModDependencyUpgradeVerdict::Approve),
            Self::AllowWarnings => matches!(
                verdict,
                ModDependencyUpgradeVerdict::Approve
                    | ModDependencyUpgradeVerdict::ApproveWithWarnings
            ),
            Self::AllowManualReview => matches!(
                verdict,
                ModDependencyUpgradeVerdict::Approve
                    | ModDependencyUpgradeVerdict::ApproveWithWarnings
                    | ModDependencyUpgradeVerdict::RequireManualReview
            ),
            Self::AllowAllValidated => true,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::StrictApproveOnly => 0,
            Self::AllowWarnings => 1,
            Self::AllowManualReview => 2,
            Self::AllowAllValidated => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModDependencyLockStoreLoadMode {
    Strict,
    #[default]
    SafeRecover,
}

impl ModDependencyLockStoreLoadMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::SafeRecover => "safe_recover",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, ModDependencyLockRuntimeBridgeError> {
        match raw {
            "strict" => Ok(Self::Strict),
            "safe_recover" => Ok(Self::SafeRecover),
            other => Err(parse_err(
                "enum",
                format!("unknown ModDependencyLockStoreLoadMode `{other}`"),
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
pub struct ModDependencyLockRuntimePolicy {
    pub allow_downgrade: bool,
    pub max_active_mods: usize,
    pub upgrade_gate_policy: ModDependencyLockUpgradeGatePolicy,
    pub reject_blocked_risk_operations: bool,
    pub reject_store_writes_during_pie: bool,
    pub store_load_mode: ModDependencyLockStoreLoadMode,
    pub max_history_len: usize,
    pub max_diagnostics_len: usize,
    pub max_events_len: usize,
    pub max_rollback_stack_len: usize,
}

impl Default for ModDependencyLockRuntimePolicy {
    fn default() -> Self {
        Self {
            allow_downgrade: false,
            max_active_mods: MAX_ACTIVE_MODS,
            upgrade_gate_policy: ModDependencyLockUpgradeGatePolicy::AllowWarnings,
            reject_blocked_risk_operations: true,
            reject_store_writes_during_pie: true,
            store_load_mode: ModDependencyLockStoreLoadMode::SafeRecover,
            max_history_len: DEFAULT_MAX_MOD_DEPENDENCY_LOCK_HISTORY_LEN,
            max_diagnostics_len: DEFAULT_MAX_MOD_DEPENDENCY_LOCK_DIAGNOSTICS_LEN,
            max_events_len: DEFAULT_MAX_MOD_DEPENDENCY_LOCK_EVENTS_LEN,
            max_rollback_stack_len: DEFAULT_MAX_MOD_DEPENDENCY_LOCK_ROLLBACK_STACK_LEN,
        }
    }
}

impl ModDependencyLockRuntimePolicy {
    #[must_use]
    pub const fn with_allow_downgrade(mut self, allow: bool) -> Self {
        self.allow_downgrade = allow;
        self
    }

    #[must_use]
    pub const fn with_max_active_mods(mut self, max_active_mods: usize) -> Self {
        self.max_active_mods = max_active_mods;
        self
    }

    #[must_use]
    pub const fn with_upgrade_gate_policy(
        mut self,
        policy: ModDependencyLockUpgradeGatePolicy,
    ) -> Self {
        self.upgrade_gate_policy = policy;
        self
    }

    #[must_use]
    pub const fn with_reject_blocked_risk_operations(mut self, reject: bool) -> Self {
        self.reject_blocked_risk_operations = reject;
        self
    }

    #[must_use]
    pub const fn with_reject_store_writes_during_pie(mut self, reject: bool) -> Self {
        self.reject_store_writes_during_pie = reject;
        self
    }

    #[must_use]
    pub const fn with_store_load_mode(mut self, mode: ModDependencyLockStoreLoadMode) -> Self {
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
    pub const fn to_patch_options(&self) -> ModDependencyLockPatchOptions {
        ModDependencyLockPatchOptions {
            allow_downgrade: self.allow_downgrade,
            max_active_mods: self.max_active_mods,
        }
    }

    pub fn validate(&self) -> Result<(), ModDependencyLockRuntimeBridgeError> {
        if self.max_active_mods == 0 || self.max_active_mods > MAX_ACTIVE_MODS {
            return Err(ModDependencyLockRuntimeBridgeError::InvalidPolicy {
                reason: format!("max_active_mods must be in 1..={MAX_ACTIVE_MODS}"),
            });
        }
        if self.max_history_len == 0 {
            return Err(ModDependencyLockRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_history_len must be greater than 0"),
            });
        }
        if self.max_diagnostics_len == 0 {
            return Err(ModDependencyLockRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_diagnostics_len must be greater than 0"),
            });
        }
        if self.max_events_len == 0 {
            return Err(ModDependencyLockRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_events_len must be greater than 0"),
            });
        }
        if self.max_rollback_stack_len == 0 {
            return Err(ModDependencyLockRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_rollback_stack_len must be greater than 0"),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModDependencyLockHotSwapFault {
    #[default]
    None,
    FailBeforeCommit,
    FailDuringStorePersist(ModDependencyLockPatchFaultInjection),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModDependencyLockTxKind {
    Bootstrap,
    LoadFromStore,
    HotSwapPatch,
    HotSwapTargetSnapshot,
    HotSwapStorePatch,
    RollbackLastTx,
    RollbackToStoreSequence,
    RollbackToStorePatchId,
    PolicyUpdate,
    PieEnter,
    PieReset,
    PieExit,
}

impl ModDependencyLockTxKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap",
            Self::LoadFromStore => "load_from_store",
            Self::HotSwapPatch => "hot_swap_patch",
            Self::HotSwapTargetSnapshot => "hot_swap_target_snapshot",
            Self::HotSwapStorePatch => "hot_swap_store_patch",
            Self::RollbackLastTx => "rollback_last_tx",
            Self::RollbackToStoreSequence => "rollback_to_store_sequence",
            Self::RollbackToStorePatchId => "rollback_to_store_patch_id",
            Self::PolicyUpdate => "policy_update",
            Self::PieEnter => "pie_enter",
            Self::PieReset => "pie_reset",
            Self::PieExit => "pie_exit",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, ModDependencyLockRuntimeBridgeError> {
        match raw {
            "bootstrap" => Ok(Self::Bootstrap),
            "load_from_store" => Ok(Self::LoadFromStore),
            "hot_swap_patch" => Ok(Self::HotSwapPatch),
            "hot_swap_target_snapshot" => Ok(Self::HotSwapTargetSnapshot),
            "hot_swap_store_patch" => Ok(Self::HotSwapStorePatch),
            "rollback_last_tx" => Ok(Self::RollbackLastTx),
            "rollback_to_store_sequence" => Ok(Self::RollbackToStoreSequence),
            "rollback_to_store_patch_id" => Ok(Self::RollbackToStorePatchId),
            "policy_update" => Ok(Self::PolicyUpdate),
            "pie_enter" => Ok(Self::PieEnter),
            "pie_reset" => Ok(Self::PieReset),
            "pie_exit" => Ok(Self::PieExit),
            other => Err(parse_err(
                "enum",
                format!("unknown ModDependencyLockTxKind `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Bootstrap => 0,
            Self::LoadFromStore => 1,
            Self::HotSwapPatch => 2,
            Self::HotSwapTargetSnapshot => 3,
            Self::HotSwapStorePatch => 4,
            Self::RollbackLastTx => 5,
            Self::RollbackToStoreSequence => 6,
            Self::RollbackToStorePatchId => 7,
            Self::PolicyUpdate => 8,
            Self::PieEnter => 9,
            Self::PieReset => 10,
            Self::PieExit => 11,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModDependencyLockTxStatus {
    Committed,
    NoOp,
    Rejected,
    RolledBack,
}

impl ModDependencyLockTxStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::NoOp => "no_op",
            Self::Rejected => "rejected",
            Self::RolledBack => "rolled_back",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, ModDependencyLockRuntimeBridgeError> {
        match raw {
            "committed" => Ok(Self::Committed),
            "no_op" => Ok(Self::NoOp),
            "rejected" => Ok(Self::Rejected),
            "rolled_back" => Ok(Self::RolledBack),
            other => Err(parse_err(
                "enum",
                format!("unknown ModDependencyLockTxStatus `{other}`"),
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
pub enum ModDependencyLockEventKind {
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

impl ModDependencyLockEventKind {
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

    pub fn parse_str(raw: &str) -> Result<Self, ModDependencyLockRuntimeBridgeError> {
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
                format!("unknown ModDependencyLockEventKind `{other}`"),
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
pub enum ModDependencyLockDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl ModDependencyLockDiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, ModDependencyLockRuntimeBridgeError> {
        match raw {
            "info" => Ok(Self::Info),
            "warning" => Ok(Self::Warning),
            "error" => Ok(Self::Error),
            other => Err(parse_err(
                "enum",
                format!("unknown ModDependencyLockDiagnosticSeverity `{other}`"),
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
pub enum ModDependencyLockDiagnosticCode {
    StoreLoadFailed,
    StoreRecovered,
    TamperDetected,
    AuditVerdictRejected,
    BlockedRiskRejected,
    VersionViolation,
    DependencyConflict,
    DependencyCycle,
    MissingDependency,
    DowngradeRejected,
    MaxActiveModsExceeded,
    PreconditionDrift,
    FaultInjectedRollback,
    PieStoreWriteBlocked,
    RollbackUnavailable,
    InvalidPolicy,
    InvalidPayload,
}

impl ModDependencyLockDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreLoadFailed => "store_load_failed",
            Self::StoreRecovered => "store_recovered",
            Self::TamperDetected => "tamper_detected",
            Self::AuditVerdictRejected => "audit_verdict_rejected",
            Self::BlockedRiskRejected => "blocked_risk_rejected",
            Self::VersionViolation => "version_violation",
            Self::DependencyConflict => "dependency_conflict",
            Self::DependencyCycle => "dependency_cycle",
            Self::MissingDependency => "missing_dependency",
            Self::DowngradeRejected => "downgrade_rejected",
            Self::MaxActiveModsExceeded => "max_active_mods_exceeded",
            Self::PreconditionDrift => "precondition_drift",
            Self::FaultInjectedRollback => "fault_injected_rollback",
            Self::PieStoreWriteBlocked => "pie_store_write_blocked",
            Self::RollbackUnavailable => "rollback_unavailable",
            Self::InvalidPolicy => "invalid_policy",
            Self::InvalidPayload => "invalid_payload",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, ModDependencyLockRuntimeBridgeError> {
        match raw {
            "store_load_failed" => Ok(Self::StoreLoadFailed),
            "store_recovered" => Ok(Self::StoreRecovered),
            "tamper_detected" => Ok(Self::TamperDetected),
            "audit_verdict_rejected" => Ok(Self::AuditVerdictRejected),
            "blocked_risk_rejected" => Ok(Self::BlockedRiskRejected),
            "version_violation" => Ok(Self::VersionViolation),
            "dependency_conflict" => Ok(Self::DependencyConflict),
            "dependency_cycle" => Ok(Self::DependencyCycle),
            "missing_dependency" => Ok(Self::MissingDependency),
            "downgrade_rejected" => Ok(Self::DowngradeRejected),
            "max_active_mods_exceeded" => Ok(Self::MaxActiveModsExceeded),
            "precondition_drift" => Ok(Self::PreconditionDrift),
            "fault_injected_rollback" => Ok(Self::FaultInjectedRollback),
            "pie_store_write_blocked" => Ok(Self::PieStoreWriteBlocked),
            "rollback_unavailable" => Ok(Self::RollbackUnavailable),
            "invalid_policy" => Ok(Self::InvalidPolicy),
            "invalid_payload" => Ok(Self::InvalidPayload),
            other => Err(parse_err(
                "enum",
                format!("unknown ModDependencyLockDiagnosticCode `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::StoreLoadFailed => 0,
            Self::StoreRecovered => 1,
            Self::TamperDetected => 2,
            Self::AuditVerdictRejected => 3,
            Self::BlockedRiskRejected => 4,
            Self::VersionViolation => 5,
            Self::DependencyConflict => 6,
            Self::DependencyCycle => 7,
            Self::MissingDependency => 8,
            Self::DowngradeRejected => 9,
            Self::MaxActiveModsExceeded => 10,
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
pub struct ModDependencyLockRuntimeEvent {
    pub event_seq: u64,
    pub runtime_generation: u64,
    pub tx_seq: u64,
    pub kind: ModDependencyLockEventKind,
    pub patch_id: Option<String>,
    pub from_snapshot_digest_hex: String,
    pub to_snapshot_digest_hex: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockRuntimeDiagnostic {
    pub diag_seq: u64,
    pub runtime_generation: u64,
    pub tx_seq: u64,
    pub severity: ModDependencyLockDiagnosticSeverity,
    pub code: ModDependencyLockDiagnosticCode,
    pub mod_id: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockTxHistoryEntry {
    pub tx_seq: u64,
    pub runtime_generation: u64,
    pub kind: ModDependencyLockTxKind,
    pub status: ModDependencyLockTxStatus,
    pub patch_id: Option<String>,
    pub store_snapshot_seq: Option<u64>,
    pub from_snapshot_digest_hex: String,
    pub to_snapshot_digest_hex: String,
    pub active_mod_count: usize,
    pub diagnostic_count: usize,
    pub tx_digest_blake3: [u8; 32],
}

impl ModDependencyLockTxHistoryEntry {
    #[must_use]
    pub fn tx_digest_hex(&self) -> String {
        hash_to_hex(&self.tx_digest_blake3)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockTxOutcome {
    pub tx_seq: u64,
    pub runtime_generation: u64,
    pub kind: ModDependencyLockTxKind,
    pub status: ModDependencyLockTxStatus,
    pub patch_id: Option<String>,
    pub store_snapshot_seq: Option<u64>,
    pub previous_snapshot_digest_hex: String,
    pub current_snapshot_digest_hex: String,
    pub simulated_load_order: Vec<String>,
    pub active_mod_count: usize,
    pub rollback_available: bool,
    pub preflight_report: Option<ModDependencyLockPreflightReport>,
    pub recovery_report: Option<ModDependencyLockPatchRecoveryReport>,
    pub tx_digest_blake3: [u8; 32],
}

impl ModDependencyLockTxOutcome {
    #[must_use]
    pub fn tx_digest_hex(&self) -> String {
        hash_to_hex(&self.tx_digest_blake3)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ModDependencyLockRuntimeStats {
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
pub struct ModDependencyLockActiveModSummary {
    pub mod_id: String,
    pub version: String,
    pub manifest_digest_hex: String,
    pub pinned: bool,
    pub required_by: BTreeSet<String>,
    pub dependencies: BTreeMap<String, String>,
    pub conflicts: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockRuntimeSnapshot {
    pub schema_version: u32,
    pub runtime_generation: u64,
    pub tx_sequence: u64,
    pub event_sequence: u64,
    pub diagnostic_sequence: u64,
    pub pie_session_active: bool,
    pub active_lock_snapshot_digest_hex: String,
    pub active_lockfile_digest_hex: String,
    pub active_store_snapshot_seq: Option<u64>,
    pub active_store_patch_id: Option<String>,
    pub active_store_content_digest_hex: Option<String>,
    pub active_mods: BTreeMap<String, ModDependencyLockActiveModSummary>,
    pub rollback_stack_depth: usize,
    pub policy: ModDependencyLockRuntimePolicy,
    pub stats: ModDependencyLockRuntimeStats,
    pub history: Vec<ModDependencyLockTxHistoryEntry>,
    pub events: Vec<ModDependencyLockRuntimeEvent>,
    pub diagnostics: Vec<ModDependencyLockRuntimeDiagnostic>,
    pub state_digest_blake3: [u8; 32],
    pub snapshot_digest_blake3: [u8; 32],
}

impl ModDependencyLockRuntimeSnapshot {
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

    pub fn from_ron_str(raw: &str) -> Result<Self, ModDependencyLockRuntimeBridgeError> {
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

    pub fn from_json_str(raw: &str) -> Result<Self, ModDependencyLockRuntimeBridgeError> {
        check_size_limit(raw.len())?;
        let value = parse_json_value(raw)?;
        let snapshot = decode_snapshot_value(&value, "JSON")?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }

    fn compute_digest_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_DEPENDENCY_LOCK_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
        hasher.write_u32(self.schema_version);
        hasher.write_u64(self.runtime_generation);
        hasher.write_u64(self.tx_sequence);
        hasher.write_u64(self.event_sequence);
        hasher.write_u64(self.diagnostic_sequence);
        hasher.write_bool(self.pie_session_active);
        hasher.write_str(&self.active_lock_snapshot_digest_hex);
        hasher.write_str(&self.active_lockfile_digest_hex);
        hash_opt_u64(&mut hasher, self.active_store_snapshot_seq);
        hash_opt_str(&mut hasher, self.active_store_patch_id.as_deref());
        hash_opt_str(&mut hasher, self.active_store_content_digest_hex.as_deref());
        hasher.write_u64(self.active_mods.len() as u64);
        for (mod_id, summary) in &self.active_mods {
            hasher.write_str(mod_id);
            hash_active_mod_summary(&mut hasher, summary);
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

    fn validate_integrity(&self) -> Result<(), ModDependencyLockRuntimeBridgeError> {
        if self.schema_version != MOD_DEPENDENCY_LOCK_BRIDGE_SCHEMA_VERSION {
            return Err(
                ModDependencyLockRuntimeBridgeError::UnsupportedSchemaVersion {
                    expected: MOD_DEPENDENCY_LOCK_BRIDGE_SCHEMA_VERSION,
                    actual: self.schema_version,
                },
            );
        }
        self.policy.validate()?;
        let computed = self.compute_digest_blake3();
        if computed != self.snapshot_digest_blake3 {
            return Err(ModDependencyLockRuntimeBridgeError::SelfDigestMismatch {
                expected_hex: hash_to_hex(&self.snapshot_digest_blake3),
                actual_hex: hash_to_hex(&computed),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModDependencyLockRuntimeBridgeError {
    InvalidPolicy {
        reason: String,
    },
    LockPatch(ModDependencyLockPatchError),
    Store(ModDependencyLockPatchStoreError),
    TamperedSnapshot {
        context: String,
        expected_hex: String,
        actual_hex: String,
    },
    AuditVerdictRejected {
        patch_id: String,
        verdict: ModDependencyUpgradeVerdict,
        policy: ModDependencyLockUpgradeGatePolicy,
    },
    BlockedRiskOperationRejected {
        patch_id: String,
        mod_id: String,
        rationale: String,
    },
    HotSwapPreflightRejected {
        code: ModLockPatchDiagnosticCode,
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

impl ModDependencyLockRuntimeBridgeError {
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidPolicy { .. } => "E_MOD_LOCK_BRIDGE_INVALID_POLICY",
            Self::LockPatch(_) => "E_MOD_LOCK_BRIDGE_PATCH",
            Self::Store(_) => "E_MOD_LOCK_BRIDGE_STORE",
            Self::TamperedSnapshot { .. } => "E_MOD_LOCK_BRIDGE_TAMPERED_SNAPSHOT",
            Self::AuditVerdictRejected { .. } => "E_MOD_LOCK_BRIDGE_AUDIT_REJECTED",
            Self::BlockedRiskOperationRejected { .. } => "E_MOD_LOCK_BRIDGE_BLOCKED_RISK",
            Self::HotSwapPreflightRejected { .. } => "E_MOD_LOCK_BRIDGE_PREFLIGHT_REJECTED",
            Self::HotSwapRolledBack { .. } => "E_MOD_LOCK_BRIDGE_ROLLED_BACK",
            Self::NoRollbackAvailable => "E_MOD_LOCK_BRIDGE_NO_ROLLBACK",
            Self::StoreSnapshotMissing => "E_MOD_LOCK_BRIDGE_STORE_SNAPSHOT_MISSING",
            Self::StoreWriteBlockedInPie { .. } => "E_MOD_LOCK_BRIDGE_PIE_STORE_WRITE_BLOCKED",
            Self::PieSessionAlreadyActive => "E_MOD_LOCK_BRIDGE_PIE_ALREADY_ACTIVE",
            Self::PieSessionNotActive => "E_MOD_LOCK_BRIDGE_PIE_NOT_ACTIVE",
            Self::UnsupportedSchemaVersion { .. } => "E_MOD_LOCK_BRIDGE_UNSUPPORTED_SCHEMA",
            Self::SizeLimitExceeded { .. } => "E_MOD_LOCK_BRIDGE_SIZE_LIMIT",
            Self::SelfDigestMismatch { .. } => "E_MOD_LOCK_BRIDGE_SELF_DIGEST_MISMATCH",
            Self::Deserialize { .. } => "E_MOD_LOCK_BRIDGE_DESERIALIZE",
        }
    }
}

impl fmt::Display for ModDependencyLockRuntimeBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy { reason } => {
                write!(f, "invalid mod dependency lock runtime policy: {reason}")
            }
            Self::LockPatch(err) => write!(f, "mod dependency lock patch error: {err}"),
            Self::Store(err) => write!(f, "mod dependency lock patch store error: {err}"),
            Self::TamperedSnapshot {
                context,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "tampered mod dependency lock snapshot ({context}): expected {expected_hex}, actual {actual_hex}"
            ),
            Self::AuditVerdictRejected {
                patch_id,
                verdict,
                policy,
            } => write!(
                f,
                "store patch `{patch_id}` verdict `{}` rejected by policy `{}`",
                verdict.as_str(),
                policy.as_str()
            ),
            Self::BlockedRiskOperationRejected {
                patch_id,
                mod_id,
                rationale,
            } => write!(
                f,
                "store patch `{patch_id}` blocked risk operation on mod `{mod_id}`: {rationale}"
            ),
            Self::HotSwapPreflightRejected {
                code,
                error_count,
                first_detail,
            } => write!(
                f,
                "mod dependency lock hot-swap preflight rejected ({error_count} errors, first={code:?}): {first_detail}"
            ),
            Self::HotSwapRolledBack { reason } => {
                write!(f, "mod dependency lock hot-swap rolled back: {reason}")
            }
            Self::NoRollbackAvailable => {
                write!(f, "no mod dependency lock rollback checkpoint available")
            }
            Self::StoreSnapshotMissing => {
                write!(
                    f,
                    "no active snapshot present in mod dependency lock patch store"
                )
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

impl std::error::Error for ModDependencyLockRuntimeBridgeError {}

impl From<ModDependencyLockPatchError> for ModDependencyLockRuntimeBridgeError {
    fn from(value: ModDependencyLockPatchError) -> Self {
        Self::LockPatch(value)
    }
}

impl From<ModDependencyLockPatchStoreError> for ModDependencyLockRuntimeBridgeError {
    fn from(value: ModDependencyLockPatchStoreError) -> Self {
        Self::Store(value)
    }
}

#[derive(Debug, Clone)]
struct ModDependencyLockRollbackRecord {
    plan: ModDependencyLockRollbackPlan,
    previous_store_snapshot: Option<ModDependencyLockPatchSnapshot>,
    previous_store_entries: BTreeMap<String, ModDependencyLockEntry>,
    patch_id: Option<String>,
}

#[derive(Debug, Clone)]
struct ModDependencyLockPieSnapshot {
    runtime_generation: u64,
    tx_sequence: u64,
    event_sequence: u64,
    diagnostic_sequence: u64,
    policy: ModDependencyLockRuntimePolicy,
    active_lock_snapshot: ModDependencyLockSnapshot,
    active_store_snapshot: Option<ModDependencyLockPatchSnapshot>,
    active_store_entries: BTreeMap<String, ModDependencyLockEntry>,
    rollback_stack: Vec<ModDependencyLockRollbackRecord>,
    stats: ModDependencyLockRuntimeStats,
    history: Vec<ModDependencyLockTxHistoryEntry>,
    events: Vec<ModDependencyLockRuntimeEvent>,
    diagnostics: Vec<ModDependencyLockRuntimeDiagnostic>,
    state_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct ModDependencyLockRuntimeBridge {
    runtime_generation: u64,
    tx_sequence: u64,
    event_sequence: u64,
    diagnostic_sequence: u64,
    policy: ModDependencyLockRuntimePolicy,
    active_lock_snapshot: ModDependencyLockSnapshot,
    active_store_snapshot: Option<ModDependencyLockPatchSnapshot>,
    active_store_entries: BTreeMap<String, ModDependencyLockEntry>,
    rollback_stack: Vec<ModDependencyLockRollbackRecord>,
    stats: ModDependencyLockRuntimeStats,
    history: Vec<ModDependencyLockTxHistoryEntry>,
    events: Vec<ModDependencyLockRuntimeEvent>,
    diagnostics: Vec<ModDependencyLockRuntimeDiagnostic>,
    state_digest_blake3: [u8; 32],
    pie_snapshot: Option<ModDependencyLockPieSnapshot>,
}

impl ModDependencyLockRuntimeBridge {
    pub fn new(
        initial_snapshot: ModDependencyLockSnapshot,
        policy: ModDependencyLockRuntimePolicy,
    ) -> Result<Self, ModDependencyLockRuntimeBridgeError> {
        policy.validate()?;
        verify_lock_snapshot_integrity(&initial_snapshot, "bootstrap_lock_snapshot")?;
        if initial_snapshot.lockfile.mods.len() > policy.max_active_mods {
            return Err(
                ModDependencyLockRuntimeBridgeError::HotSwapPreflightRejected {
                    code: ModLockPatchDiagnosticCode::MaxActiveModsExceeded,
                    error_count: 1,
                    first_detail: format!(
                        "initial snapshot has {} active mods, exceeding max_active_mods {}",
                        initial_snapshot.lockfile.mods.len(),
                        policy.max_active_mods
                    ),
                },
            );
        }

        let digest_hex = initial_snapshot.snapshot_digest_hex();
        let active_mod_count = initial_snapshot.lockfile.mods.len();
        let mut bridge = Self {
            runtime_generation: 1,
            tx_sequence: 0,
            event_sequence: 0,
            diagnostic_sequence: 0,
            policy,
            active_lock_snapshot: initial_snapshot,
            active_store_snapshot: None,
            active_store_entries: BTreeMap::new(),
            rollback_stack: Vec::new(),
            stats: ModDependencyLockRuntimeStats::default(),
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
            ModDependencyLockEventKind::Initialized,
            None,
            &digest_hex,
            &digest_hex,
            format!("bootstrapped runtime bridge with {active_mod_count} active mods"),
        );
        bridge.record_history(
            tx_seq,
            ModDependencyLockTxKind::Bootstrap,
            ModDependencyLockTxStatus::Committed,
            None,
            None,
            &digest_hex,
            &digest_hex,
            active_mod_count,
            0,
        );
        bridge.recompute_state_digest();
        Ok(bridge)
    }

    pub fn empty(
        policy: ModDependencyLockRuntimePolicy,
    ) -> Result<Self, ModDependencyLockRuntimeBridgeError> {
        Self::new(ModDependencyLockSnapshot::empty(), policy)
    }

    pub fn from_store(
        store: &ModDependencyLockPatchStore,
        policy: ModDependencyLockRuntimePolicy,
    ) -> Result<(Self, ModDependencyLockTxOutcome), ModDependencyLockRuntimeBridgeError> {
        let mut bridge = Self::empty(policy)?;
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
    pub const fn policy(&self) -> &ModDependencyLockRuntimePolicy {
        &self.policy
    }

    #[must_use]
    pub const fn active_lock_snapshot(&self) -> &ModDependencyLockSnapshot {
        &self.active_lock_snapshot
    }

    #[must_use]
    pub const fn active_store_snapshot(&self) -> Option<&ModDependencyLockPatchSnapshot> {
        self.active_store_snapshot.as_ref()
    }

    #[must_use]
    pub const fn active_store_entries(&self) -> &BTreeMap<String, ModDependencyLockEntry> {
        &self.active_store_entries
    }

    #[must_use]
    pub fn active_mod_ids(&self) -> BTreeSet<String> {
        self.active_lock_snapshot
            .lockfile
            .mods
            .iter()
            .map(|entry| entry.id.as_str().to_owned())
            .collect()
    }

    #[must_use]
    pub fn is_mod_active(&self, mod_id: &str) -> bool {
        self.active_lock_snapshot
            .lockfile
            .mods
            .iter()
            .any(|entry| entry.id.as_str() == mod_id)
    }

    #[must_use]
    pub fn rollback_stack_len(&self) -> usize {
        self.rollback_stack.len()
    }

    #[must_use]
    pub const fn stats(&self) -> ModDependencyLockRuntimeStats {
        self.stats
    }

    #[must_use]
    pub fn history(&self) -> &[ModDependencyLockTxHistoryEntry] {
        &self.history
    }

    #[must_use]
    pub fn events(&self) -> &[ModDependencyLockRuntimeEvent] {
        &self.events
    }

    #[must_use]
    pub fn diagnostics(&self) -> &[ModDependencyLockRuntimeDiagnostic] {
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
    pub fn preflight_lock_patch(
        &self,
        patch: &ModDependencyLockPatch,
    ) -> ModDependencyLockPreflightReport {
        preflight_mod_dependency_lock_patch_with_options(
            &self.active_lock_snapshot,
            patch,
            &self.policy.to_patch_options(),
        )
    }

    pub fn update_policy(
        &mut self,
        policy: ModDependencyLockRuntimePolicy,
    ) -> Result<ModDependencyLockTxOutcome, ModDependencyLockRuntimeBridgeError> {
        if let Err(err) = policy.validate() {
            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            self.record_diagnostic(
                tx_seq,
                ModDependencyLockDiagnosticSeverity::Error,
                ModDependencyLockDiagnosticCode::InvalidPolicy,
                None,
                err.to_string(),
            );
            let digest_hex = self.active_lock_snapshot.snapshot_digest_hex();
            self.record_history(
                tx_seq,
                ModDependencyLockTxKind::PolicyUpdate,
                ModDependencyLockTxStatus::Rejected,
                None,
                self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq),
                &digest_hex,
                &digest_hex,
                self.active_lock_snapshot.lockfile.mods.len(),
                1,
            );
            self.recompute_state_digest();
            return Err(err);
        }

        if self.active_lock_snapshot.lockfile.mods.len() > policy.max_active_mods {
            let detail = format!(
                "current active mod count {} exceeds proposed max_active_mods {}",
                self.active_lock_snapshot.lockfile.mods.len(),
                policy.max_active_mods
            );
            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            self.record_diagnostic(
                tx_seq,
                ModDependencyLockDiagnosticSeverity::Error,
                ModDependencyLockDiagnosticCode::MaxActiveModsExceeded,
                None,
                detail.clone(),
            );
            let digest_hex = self.active_lock_snapshot.snapshot_digest_hex();
            self.record_history(
                tx_seq,
                ModDependencyLockTxKind::PolicyUpdate,
                ModDependencyLockTxStatus::Rejected,
                None,
                self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq),
                &digest_hex,
                &digest_hex,
                self.active_lock_snapshot.lockfile.mods.len(),
                1,
            );
            self.recompute_state_digest();
            return Err(ModDependencyLockRuntimeBridgeError::InvalidPolicy { reason: detail });
        }

        let tx_seq = self.next_tx_seq();
        self.policy = policy;
        self.trim_buffers_to_policy();
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        let digest_hex = self.active_lock_snapshot.snapshot_digest_hex();
        self.record_event(
            tx_seq,
            ModDependencyLockEventKind::PolicyUpdated,
            self.active_store_snapshot
                .as_ref()
                .map(|s| s.patch_id.clone()),
            &digest_hex,
            &digest_hex,
            format!(
                "updated policy (allow_downgrade={}, upgrade_gate={}, load_mode={})",
                self.policy.allow_downgrade,
                self.policy.upgrade_gate_policy.as_str(),
                self.policy.store_load_mode.as_str()
            ),
        );
        let store_seq = self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq);
        let patch_id = self
            .active_store_snapshot
            .as_ref()
            .map(|s| s.patch_id.clone());
        let active_mod_count = self.active_lock_snapshot.lockfile.mods.len();
        let tx_digest_blake3 = self.record_history(
            tx_seq,
            ModDependencyLockTxKind::PolicyUpdate,
            ModDependencyLockTxStatus::Committed,
            patch_id.clone(),
            store_seq,
            &digest_hex,
            &digest_hex,
            active_mod_count,
            0,
        );
        self.recompute_state_digest();
        Ok(ModDependencyLockTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind: ModDependencyLockTxKind::PolicyUpdate,
            status: ModDependencyLockTxStatus::Committed,
            patch_id,
            store_snapshot_seq: store_seq,
            previous_snapshot_digest_hex: digest_hex.clone(),
            current_snapshot_digest_hex: digest_hex,
            simulated_load_order: self.current_load_order(),
            active_mod_count,
            rollback_available: !self.rollback_stack.is_empty(),
            preflight_report: None,
            recovery_report: None,
            tx_digest_blake3,
        })
    }

    pub fn load_from_store(
        &mut self,
        store: &ModDependencyLockPatchStore,
    ) -> Result<ModDependencyLockTxOutcome, ModDependencyLockRuntimeBridgeError> {
        let tx_seq = self.next_tx_seq();
        let prev_digest_hex = self.active_lock_snapshot.snapshot_digest_hex();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);

        let (loaded_snapshot_opt, recovery_report) = match self.policy.store_load_mode {
            ModDependencyLockStoreLoadMode::Strict => match store.load_active() {
                Ok(snapshot) => (snapshot, None),
                Err(err) => {
                    let diag_code = map_store_error_to_diag_code(&err);
                    self.record_diagnostic(
                        tx_seq,
                        ModDependencyLockDiagnosticSeverity::Error,
                        diag_code,
                        None,
                        err.to_string(),
                    );
                    self.record_event(
                        tx_seq,
                        ModDependencyLockEventKind::HotSwapRejected,
                        None,
                        &prev_digest_hex,
                        &prev_digest_hex,
                        format!("strict store load failed: {err}"),
                    );
                    self.record_history(
                        tx_seq,
                        ModDependencyLockTxKind::LoadFromStore,
                        ModDependencyLockTxStatus::Rejected,
                        None,
                        None,
                        &prev_digest_hex,
                        &prev_digest_hex,
                        self.active_lock_snapshot.lockfile.mods.len(),
                        1,
                    );
                    self.recompute_state_digest();
                    return Err(ModDependencyLockRuntimeBridgeError::Store(err));
                }
            },
            ModDependencyLockStoreLoadMode::SafeRecover => match store.load_active_safe() {
                Ok(outcome) => (outcome.snapshot, outcome.recovery_report),
                Err(err) => {
                    let diag_code = map_store_error_to_diag_code(&err);
                    self.record_diagnostic(
                        tx_seq,
                        ModDependencyLockDiagnosticSeverity::Error,
                        diag_code,
                        None,
                        err.to_string(),
                    );
                    self.record_event(
                        tx_seq,
                        ModDependencyLockEventKind::HotSwapRejected,
                        None,
                        &prev_digest_hex,
                        &prev_digest_hex,
                        format!("safe store load failed: {err}"),
                    );
                    self.record_history(
                        tx_seq,
                        ModDependencyLockTxKind::LoadFromStore,
                        ModDependencyLockTxStatus::Rejected,
                        None,
                        None,
                        &prev_digest_hex,
                        &prev_digest_hex,
                        self.active_lock_snapshot.lockfile.mods.len(),
                        1,
                    );
                    self.recompute_state_digest();
                    return Err(ModDependencyLockRuntimeBridgeError::Store(err));
                }
            },
        };

        let Some(store_snapshot) = loaded_snapshot_opt else {
            self.record_diagnostic(
                tx_seq,
                ModDependencyLockDiagnosticSeverity::Error,
                ModDependencyLockDiagnosticCode::StoreLoadFailed,
                None,
                String::from("no active snapshot present in store"),
            );
            self.record_history(
                tx_seq,
                ModDependencyLockTxKind::LoadFromStore,
                ModDependencyLockTxStatus::Rejected,
                None,
                None,
                &prev_digest_hex,
                &prev_digest_hex,
                self.active_lock_snapshot.lockfile.mods.len(),
                1,
            );
            self.recompute_state_digest();
            return Err(ModDependencyLockRuntimeBridgeError::StoreSnapshotMissing);
        };

        let mut diag_count = 0_usize;
        if let Some(ref recovery) = recovery_report {
            self.stats.store_recoveries = self.stats.store_recoveries.saturating_add(1);
            diag_count = diag_count.saturating_add(1);
            self.record_diagnostic(
                tx_seq,
                ModDependencyLockDiagnosticSeverity::Warning,
                ModDependencyLockDiagnosticCode::StoreRecovered,
                None,
                format!(
                    "recovered store active snapshot from {:?} (quarantined={})",
                    recovery.active_recovery_source,
                    recovery.quarantined_files.len()
                ),
            );
            self.record_event(
                tx_seq,
                ModDependencyLockEventKind::StoreRecoveredOnLoad,
                Some(store_snapshot.patch_id.clone()),
                &prev_digest_hex,
                &prev_digest_hex,
                format!(
                    "store recovered via {:?} with {} quarantined files",
                    recovery.active_recovery_source,
                    recovery.quarantined_files.len()
                ),
            );
        }

        let (target_lock_snapshot, resulting_entries) =
            match self.validate_and_project_store_snapshot(&store_snapshot) {
                Ok(projected) => projected,
                Err(err) => {
                    self.record_rejection_for_error(
                        tx_seq,
                        ModDependencyLockTxKind::LoadFromStore,
                        Some(store_snapshot.patch_id.clone()),
                        Some(store_snapshot.snapshot_seq),
                        &prev_digest_hex,
                        &err,
                    );
                    return Err(err);
                }
            };

        let logical_patch_version = store_snapshot.snapshot_seq.max(1);
        let patch = match plan_mod_dependency_lock_patch(
            &self.active_lock_snapshot,
            &target_lock_snapshot,
            logical_patch_version,
        ) {
            Ok(p) => p,
            Err(err) => {
                let wrapped = ModDependencyLockRuntimeBridgeError::LockPatch(err);
                self.record_rejection_for_error(
                    tx_seq,
                    ModDependencyLockTxKind::LoadFromStore,
                    Some(store_snapshot.patch_id.clone()),
                    Some(store_snapshot.snapshot_seq),
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        let (next_lock_snapshot, apply_outcome) = match apply_mod_dependency_lock_patch_cloned(
            &self.active_lock_snapshot,
            &patch,
            &self.policy.to_patch_options(),
        ) {
            Ok(applied) => applied,
            Err(err) => {
                let wrapped = wrap_patch_error(err);
                self.record_rejection_for_error(
                    tx_seq,
                    ModDependencyLockTxKind::LoadFromStore,
                    Some(store_snapshot.patch_id.clone()),
                    Some(store_snapshot.snapshot_seq),
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        let patch_id = store_snapshot.patch_id.clone();
        let store_seq = store_snapshot.snapshot_seq;
        let next_digest_hex = next_lock_snapshot.snapshot_digest_hex();
        let simulated_load_order: Vec<String> = apply_outcome
            .preflight
            .simulated_load_order
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect();

        self.push_rollback_record(ModDependencyLockRollbackRecord {
            plan: apply_outcome.rollback,
            previous_store_snapshot: self.active_store_snapshot.clone(),
            previous_store_entries: self.active_store_entries.clone(),
            patch_id: Some(patch_id.clone()),
        });
        self.active_lock_snapshot = next_lock_snapshot;
        self.active_store_snapshot = Some(store_snapshot);
        self.active_store_entries = resulting_entries;
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.store_loads = self.stats.store_loads.saturating_add(1);

        let active_mod_count = self.active_lock_snapshot.lockfile.mods.len();
        self.record_event(
            tx_seq,
            ModDependencyLockEventKind::StoreSnapshotLoaded,
            Some(patch_id.clone()),
            &prev_digest_hex,
            &next_digest_hex,
            format!(
                "loaded store snapshot seq={store_seq} patch_id=`{patch_id}` ({active_mod_count} mods)"
            ),
        );
        let tx_digest_blake3 = self.record_history(
            tx_seq,
            ModDependencyLockTxKind::LoadFromStore,
            ModDependencyLockTxStatus::Committed,
            Some(patch_id.clone()),
            Some(store_seq),
            &prev_digest_hex,
            &next_digest_hex,
            active_mod_count,
            diag_count,
        );
        self.recompute_state_digest();

        Ok(ModDependencyLockTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind: ModDependencyLockTxKind::LoadFromStore,
            status: ModDependencyLockTxStatus::Committed,
            patch_id: Some(patch_id),
            store_snapshot_seq: Some(store_seq),
            previous_snapshot_digest_hex: prev_digest_hex,
            current_snapshot_digest_hex: next_digest_hex,
            simulated_load_order,
            active_mod_count,
            rollback_available: !self.rollback_stack.is_empty(),
            preflight_report: Some(apply_outcome.preflight),
            recovery_report,
            tx_digest_blake3,
        })
    }

    pub fn apply_lock_patch(
        &mut self,
        patch: &ModDependencyLockPatch,
    ) -> Result<ModDependencyLockTxOutcome, ModDependencyLockRuntimeBridgeError> {
        self.apply_lock_patch_with_fault(patch, ModDependencyLockHotSwapFault::None)
    }

    pub fn apply_lock_patch_with_fault(
        &mut self,
        patch: &ModDependencyLockPatch,
        fault: ModDependencyLockHotSwapFault,
    ) -> Result<ModDependencyLockTxOutcome, ModDependencyLockRuntimeBridgeError> {
        self.execute_lock_patch_tx(
            ModDependencyLockTxKind::HotSwapPatch,
            patch,
            None,
            None,
            None,
            fault,
        )
    }

    pub fn apply_target_snapshot(
        &mut self,
        target: &ModDependencyLockSnapshot,
        logical_patch_version: u64,
    ) -> Result<ModDependencyLockTxOutcome, ModDependencyLockRuntimeBridgeError> {
        self.apply_target_snapshot_with_fault(
            target,
            logical_patch_version,
            ModDependencyLockHotSwapFault::None,
        )
    }

    pub fn apply_target_snapshot_with_fault(
        &mut self,
        target: &ModDependencyLockSnapshot,
        logical_patch_version: u64,
        fault: ModDependencyLockHotSwapFault,
    ) -> Result<ModDependencyLockTxOutcome, ModDependencyLockRuntimeBridgeError> {
        if let Err(err) = verify_lock_snapshot_integrity(target, "hot_swap_target_snapshot") {
            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            let prev_digest_hex = self.active_lock_snapshot.snapshot_digest_hex();
            self.record_rejection_for_error(
                tx_seq,
                ModDependencyLockTxKind::HotSwapTargetSnapshot,
                None,
                None,
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }

        let patch = match plan_mod_dependency_lock_patch(
            &self.active_lock_snapshot,
            target,
            logical_patch_version,
        ) {
            Ok(p) => p,
            Err(err) => {
                let tx_seq = self.next_tx_seq();
                self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
                let prev_digest_hex = self.active_lock_snapshot.snapshot_digest_hex();
                let wrapped = wrap_patch_error(err);
                self.record_rejection_for_error(
                    tx_seq,
                    ModDependencyLockTxKind::HotSwapTargetSnapshot,
                    None,
                    None,
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        self.execute_lock_patch_tx(
            ModDependencyLockTxKind::HotSwapTargetSnapshot,
            &patch,
            None,
            None,
            None,
            fault,
        )
    }

    pub fn apply_store_patch_snapshot(
        &mut self,
        store_snapshot: ModDependencyLockPatchSnapshot,
        fault: ModDependencyLockHotSwapFault,
    ) -> Result<ModDependencyLockTxOutcome, ModDependencyLockRuntimeBridgeError> {
        let patch_id = store_snapshot.patch_id.clone();
        let store_seq = store_snapshot.snapshot_seq;
        let prev_digest_hex = self.active_lock_snapshot.snapshot_digest_hex();

        let (target_lock_snapshot, resulting_entries) =
            match self.validate_and_project_store_snapshot(&store_snapshot) {
                Ok(projected) => projected,
                Err(err) => {
                    let tx_seq = self.next_tx_seq();
                    self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
                    self.record_rejection_for_error(
                        tx_seq,
                        ModDependencyLockTxKind::HotSwapStorePatch,
                        Some(patch_id),
                        Some(store_seq),
                        &prev_digest_hex,
                        &err,
                    );
                    return Err(err);
                }
            };

        let patch = match plan_mod_dependency_lock_patch(
            &self.active_lock_snapshot,
            &target_lock_snapshot,
            store_seq.max(1),
        ) {
            Ok(p) => p,
            Err(err) => {
                let tx_seq = self.next_tx_seq();
                self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
                let wrapped = wrap_patch_error(err);
                self.record_rejection_for_error(
                    tx_seq,
                    ModDependencyLockTxKind::HotSwapStorePatch,
                    Some(patch_id),
                    Some(store_seq),
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        self.execute_lock_patch_tx(
            ModDependencyLockTxKind::HotSwapStorePatch,
            &patch,
            Some(store_snapshot),
            Some(resulting_entries),
            None,
            fault,
        )
    }

    pub fn persist_and_apply_store_patch(
        &mut self,
        store: &ModDependencyLockPatchStore,
        store_snapshot: ModDependencyLockPatchSnapshot,
        fault: ModDependencyLockHotSwapFault,
    ) -> Result<ModDependencyLockTxOutcome, ModDependencyLockRuntimeBridgeError> {
        let patch_id = store_snapshot.patch_id.clone();
        let store_seq = store_snapshot.snapshot_seq;
        let prev_digest_hex = self.active_lock_snapshot.snapshot_digest_hex();

        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            let err = ModDependencyLockRuntimeBridgeError::StoreWriteBlockedInPie {
                operation: "persist_and_apply_store_patch",
            };
            self.record_rejection_for_error(
                tx_seq,
                ModDependencyLockTxKind::HotSwapStorePatch,
                Some(patch_id),
                Some(store_seq),
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }

        let (target_lock_snapshot, resulting_entries) =
            match self.validate_and_project_store_snapshot(&store_snapshot) {
                Ok(projected) => projected,
                Err(err) => {
                    let tx_seq = self.next_tx_seq();
                    self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
                    self.record_rejection_for_error(
                        tx_seq,
                        ModDependencyLockTxKind::HotSwapStorePatch,
                        Some(patch_id),
                        Some(store_seq),
                        &prev_digest_hex,
                        &err,
                    );
                    return Err(err);
                }
            };

        let patch = match plan_mod_dependency_lock_patch(
            &self.active_lock_snapshot,
            &target_lock_snapshot,
            store_seq.max(1),
        ) {
            Ok(p) => p,
            Err(err) => {
                let tx_seq = self.next_tx_seq();
                self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
                let wrapped = wrap_patch_error(err);
                self.record_rejection_for_error(
                    tx_seq,
                    ModDependencyLockTxKind::HotSwapStorePatch,
                    Some(patch_id),
                    Some(store_seq),
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        self.execute_lock_patch_tx(
            ModDependencyLockTxKind::HotSwapStorePatch,
            &patch,
            Some(store_snapshot),
            Some(resulting_entries),
            Some(store),
            fault,
        )
    }

    pub fn rollback_last_transaction(
        &mut self,
    ) -> Result<ModDependencyLockTxOutcome, ModDependencyLockRuntimeBridgeError> {
        let tx_seq = self.next_tx_seq();
        let prev_digest_hex = self.active_lock_snapshot.snapshot_digest_hex();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);

        let Some(record) = self.rollback_stack.last().cloned() else {
            self.record_diagnostic(
                tx_seq,
                ModDependencyLockDiagnosticSeverity::Error,
                ModDependencyLockDiagnosticCode::RollbackUnavailable,
                None,
                String::from("rollback stack is empty"),
            );
            self.record_history(
                tx_seq,
                ModDependencyLockTxKind::RollbackLastTx,
                ModDependencyLockTxStatus::Rejected,
                None,
                self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq),
                &prev_digest_hex,
                &prev_digest_hex,
                self.active_lock_snapshot.lockfile.mods.len(),
                1,
            );
            self.recompute_state_digest();
            return Err(ModDependencyLockRuntimeBridgeError::NoRollbackAvailable);
        };

        let (restored_snapshot, preflight) = match apply_mod_dependency_lock_rollback_cloned(
            &self.active_lock_snapshot,
            &record.plan,
        ) {
            Ok(res) => res,
            Err(err) => {
                let wrapped = wrap_patch_error(err);
                self.record_rejection_for_error(
                    tx_seq,
                    ModDependencyLockTxKind::RollbackLastTx,
                    record.patch_id.clone(),
                    record
                        .previous_store_snapshot
                        .as_ref()
                        .map(|s| s.snapshot_seq),
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        let _ = self.rollback_stack.pop();
        let next_digest_hex = restored_snapshot.snapshot_digest_hex();
        let simulated_load_order: Vec<String> = preflight
            .simulated_load_order
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect();

        self.active_lock_snapshot = restored_snapshot;
        self.active_store_snapshot = record.previous_store_snapshot;
        self.active_store_entries = record.previous_store_entries;
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.explicit_rollbacks = self.stats.explicit_rollbacks.saturating_add(1);

        let store_seq = self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq);
        let patch_id = self
            .active_store_snapshot
            .as_ref()
            .map(|s| s.patch_id.clone());
        let active_mod_count = self.active_lock_snapshot.lockfile.mods.len();
        self.record_event(
            tx_seq,
            ModDependencyLockEventKind::RollbackCommitted,
            patch_id.clone(),
            &prev_digest_hex,
            &next_digest_hex,
            format!("rolled back last transaction to digest {next_digest_hex}"),
        );
        let tx_digest_blake3 = self.record_history(
            tx_seq,
            ModDependencyLockTxKind::RollbackLastTx,
            ModDependencyLockTxStatus::Committed,
            patch_id.clone(),
            store_seq,
            &prev_digest_hex,
            &next_digest_hex,
            active_mod_count,
            0,
        );
        self.recompute_state_digest();

        Ok(ModDependencyLockTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind: ModDependencyLockTxKind::RollbackLastTx,
            status: ModDependencyLockTxStatus::Committed,
            patch_id,
            store_snapshot_seq: store_seq,
            previous_snapshot_digest_hex: prev_digest_hex,
            current_snapshot_digest_hex: next_digest_hex,
            simulated_load_order,
            active_mod_count,
            rollback_available: !self.rollback_stack.is_empty(),
            preflight_report: Some(preflight),
            recovery_report: None,
            tx_digest_blake3,
        })
    }

    pub fn rollback_to_store_sequence(
        &mut self,
        store: &ModDependencyLockPatchStore,
        target_seq: u64,
        fault: ModDependencyLockHotSwapFault,
    ) -> Result<ModDependencyLockTxOutcome, ModDependencyLockRuntimeBridgeError> {
        let prev_digest_hex = self.active_lock_snapshot.snapshot_digest_hex();
        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            let err = ModDependencyLockRuntimeBridgeError::StoreWriteBlockedInPie {
                operation: "rollback_to_store_sequence",
            };
            self.record_rejection_for_error(
                tx_seq,
                ModDependencyLockTxKind::RollbackToStoreSequence,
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
                let wrapped = ModDependencyLockRuntimeBridgeError::Store(err);
                self.record_rejection_for_error(
                    tx_seq,
                    ModDependencyLockTxKind::RollbackToStoreSequence,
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
            ModDependencyLockTxKind::RollbackToStoreSequence,
            fault,
            |s, snap, store_fault| {
                s.rollback_to_sequence_with_fault(snap.snapshot_seq, store_fault)
            },
        )
    }

    pub fn rollback_to_store_patch_id(
        &mut self,
        store: &ModDependencyLockPatchStore,
        patch_id: &str,
        fault: ModDependencyLockHotSwapFault,
    ) -> Result<ModDependencyLockTxOutcome, ModDependencyLockRuntimeBridgeError> {
        let prev_digest_hex = self.active_lock_snapshot.snapshot_digest_hex();
        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            let err = ModDependencyLockRuntimeBridgeError::StoreWriteBlockedInPie {
                operation: "rollback_to_store_patch_id",
            };
            self.record_rejection_for_error(
                tx_seq,
                ModDependencyLockTxKind::RollbackToStorePatchId,
                Some(patch_id.to_owned()),
                None,
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }

        let target_snapshot = match store.load_history_by_patch_id(patch_id) {
            Ok(snap) => snap,
            Err(err) => {
                let tx_seq = self.next_tx_seq();
                self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
                let wrapped = ModDependencyLockRuntimeBridgeError::Store(err);
                self.record_rejection_for_error(
                    tx_seq,
                    ModDependencyLockTxKind::RollbackToStorePatchId,
                    Some(patch_id.to_owned()),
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
            ModDependencyLockTxKind::RollbackToStorePatchId,
            fault,
            |s, snap, store_fault| s.rollback_to_patch_id_with_fault(&snap.patch_id, store_fault),
        )
    }

    pub fn enter_pie_session(&mut self) -> Result<(), ModDependencyLockRuntimeBridgeError> {
        if self.pie_snapshot.is_some() {
            return Err(ModDependencyLockRuntimeBridgeError::PieSessionAlreadyActive);
        }
        self.capture_pie_snapshot();
        let tx_seq = self.next_tx_seq();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.stats.pie_sessions_entered = self.stats.pie_sessions_entered.saturating_add(1);
        let digest_hex = self.active_lock_snapshot.snapshot_digest_hex();
        let store_seq = self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq);
        let patch_id = self
            .active_store_snapshot
            .as_ref()
            .map(|s| s.patch_id.clone());
        let active_mod_count = self.active_lock_snapshot.lockfile.mods.len();
        self.record_event(
            tx_seq,
            ModDependencyLockEventKind::PieSessionEntered,
            patch_id.clone(),
            &digest_hex,
            &digest_hex,
            String::from("entered isolated PIE session"),
        );
        self.record_history(
            tx_seq,
            ModDependencyLockTxKind::PieEnter,
            ModDependencyLockTxStatus::Committed,
            patch_id,
            store_seq,
            &digest_hex,
            &digest_hex,
            active_mod_count,
            0,
        );
        self.recompute_state_digest();
        Ok(())
    }

    pub fn exit_pie_session(&mut self) -> Result<(), ModDependencyLockRuntimeBridgeError> {
        if self.pie_snapshot.is_none() {
            return Err(ModDependencyLockRuntimeBridgeError::PieSessionNotActive);
        }
        self.restore_pie_snapshot();
        Ok(())
    }

    #[must_use]
    pub fn capture_snapshot(&self) -> ModDependencyLockRuntimeSnapshot {
        let mut active_mods = BTreeMap::new();
        for locked in &self.active_lock_snapshot.lockfile.mods {
            let id_str = locked.id.as_str().to_owned();
            let store_entry = self.active_store_entries.get(&id_str);
            let dependencies = self
                .active_lock_snapshot
                .dependencies
                .get(&locked.id)
                .map(|deps| {
                    deps.iter()
                        .map(|(dep_id, dep)| (dep_id.as_str().to_owned(), dep.version_req.clone()))
                        .collect::<BTreeMap<String, String>>()
                })
                .unwrap_or_default();
            let conflicts = self
                .active_lock_snapshot
                .conflicts
                .get(&locked.id)
                .map(|set| {
                    set.iter()
                        .map(|cid| cid.as_str().to_owned())
                        .collect::<BTreeSet<String>>()
                })
                .unwrap_or_default();

            active_mods.insert(
                id_str.clone(),
                ModDependencyLockActiveModSummary {
                    mod_id: id_str,
                    version: locked.version.to_string(),
                    manifest_digest_hex: locked
                        .manifest_blake3
                        .as_ref()
                        .map(hash_to_hex)
                        .unwrap_or_default(),
                    pinned: store_entry.map(|entry| entry.pinned).unwrap_or(false),
                    required_by: store_entry
                        .map(|entry| entry.required_by.clone())
                        .unwrap_or_default(),
                    dependencies,
                    conflicts,
                },
            );
        }

        let mut snapshot = ModDependencyLockRuntimeSnapshot {
            schema_version: MOD_DEPENDENCY_LOCK_BRIDGE_SCHEMA_VERSION,
            runtime_generation: self.runtime_generation,
            tx_sequence: self.tx_sequence,
            event_sequence: self.event_sequence,
            diagnostic_sequence: self.diagnostic_sequence,
            pie_session_active: self.is_pie_session_active(),
            active_lock_snapshot_digest_hex: self.active_lock_snapshot.snapshot_digest_hex(),
            active_lockfile_digest_hex: hash_to_hex(
                &self.active_lock_snapshot.lockfile.lockfile_digest_blake3,
            ),
            active_store_snapshot_seq: self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq),
            active_store_patch_id: self
                .active_store_snapshot
                .as_ref()
                .map(|s| s.patch_id.clone()),
            active_store_content_digest_hex: self
                .active_store_snapshot
                .as_ref()
                .map(|s| s.content_blake3_hex.clone()),
            active_mods,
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

    fn execute_lock_patch_tx(
        &mut self,
        kind: ModDependencyLockTxKind,
        patch: &ModDependencyLockPatch,
        store_snapshot: Option<ModDependencyLockPatchSnapshot>,
        store_entries: Option<BTreeMap<String, ModDependencyLockEntry>>,
        persist_store: Option<&ModDependencyLockPatchStore>,
        fault: ModDependencyLockHotSwapFault,
    ) -> Result<ModDependencyLockTxOutcome, ModDependencyLockRuntimeBridgeError> {
        let tx_seq = self.next_tx_seq();
        let prev_digest_hex = self.active_lock_snapshot.snapshot_digest_hex();
        let patch_id = store_snapshot.as_ref().map(|s| s.patch_id.clone());
        let store_seq = store_snapshot.as_ref().map(|s| s.snapshot_seq);
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);

        if let Err(err) = verify_lock_patch_integrity(patch) {
            self.record_rejection_for_error(
                tx_seq,
                kind,
                patch_id,
                store_seq,
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }

        let options = self.policy.to_patch_options();
        let preflight = preflight_mod_dependency_lock_patch_with_options(
            &self.active_lock_snapshot,
            patch,
            &options,
        );
        if !preflight.is_passed() {
            let mut diag_count = 0_usize;
            for diag in &preflight.diagnostics {
                let sev = match diag.severity {
                    ModLockPatchDiagnosticSeverity::Info => {
                        ModDependencyLockDiagnosticSeverity::Info
                    }
                    ModLockPatchDiagnosticSeverity::Warning => {
                        ModDependencyLockDiagnosticSeverity::Warning
                    }
                    ModLockPatchDiagnosticSeverity::Error => {
                        ModDependencyLockDiagnosticSeverity::Error
                    }
                };
                self.record_diagnostic(
                    tx_seq,
                    sev,
                    map_patch_diag_code(diag.code),
                    diag.mod_id.as_ref().map(|id| id.as_str().to_owned()),
                    diag.detail.clone(),
                );
                diag_count = diag_count.saturating_add(1);
            }
            let first = preflight
                .diagnostics
                .iter()
                .find(|diag| diag.severity == ModLockPatchDiagnosticSeverity::Error);
            let (first_code, first_detail) = match first {
                Some(diag) => (diag.code, diag.detail.clone()),
                None => (
                    ModLockPatchDiagnosticCode::InvalidDeltaEntry,
                    String::from("preflight failed without error diagnostic"),
                ),
            };
            self.stats.rejected_hot_swaps = self.stats.rejected_hot_swaps.saturating_add(1);
            self.record_event(
                tx_seq,
                ModDependencyLockEventKind::HotSwapRejected,
                patch_id.clone(),
                &prev_digest_hex,
                &prev_digest_hex,
                format!("preflight rejected ({first_code:?}): {first_detail}"),
            );
            self.record_history(
                tx_seq,
                kind,
                ModDependencyLockTxStatus::Rejected,
                patch_id,
                store_seq,
                &prev_digest_hex,
                &prev_digest_hex,
                self.active_lock_snapshot.lockfile.mods.len(),
                diag_count,
            );
            self.recompute_state_digest();
            return Err(
                ModDependencyLockRuntimeBridgeError::HotSwapPreflightRejected {
                    code: first_code,
                    error_count: preflight.summary.error_count,
                    first_detail,
                },
            );
        }

        let (next_lock_snapshot, apply_outcome) = match apply_mod_dependency_lock_patch_cloned(
            &self.active_lock_snapshot,
            patch,
            &options,
        ) {
            Ok(res) => res,
            Err(err) => {
                let wrapped = wrap_patch_error(err);
                self.record_rejection_for_error(
                    tx_seq,
                    kind,
                    patch_id,
                    store_seq,
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        if let (Some(store), Some(snap)) = (persist_store, &store_snapshot) {
            let store_fault = match fault {
                ModDependencyLockHotSwapFault::FailDuringStorePersist(injected) => injected,
                _ => ModDependencyLockPatchFaultInjection::None,
            };
            if let Err(err) = store.save_snapshot_with_fault(snap, store_fault) {
                self.stats.fault_rollbacks = self.stats.fault_rollbacks.saturating_add(1);
                let diag_code =
                    if matches!(err, ModDependencyLockPatchStoreError::RolledBack { .. }) {
                        ModDependencyLockDiagnosticCode::FaultInjectedRollback
                    } else {
                        map_store_error_to_diag_code(&err)
                    };
                self.record_diagnostic(
                    tx_seq,
                    ModDependencyLockDiagnosticSeverity::Error,
                    diag_code,
                    None,
                    format!("store persist failed, runtime state rolled back: {err}"),
                );
                self.record_event(
                    tx_seq,
                    ModDependencyLockEventKind::HotSwapRolledBack,
                    patch_id.clone(),
                    &prev_digest_hex,
                    &prev_digest_hex,
                    format!("rolled back transaction after store persist error: {err}"),
                );
                self.record_history(
                    tx_seq,
                    kind,
                    ModDependencyLockTxStatus::RolledBack,
                    patch_id,
                    store_seq,
                    &prev_digest_hex,
                    &prev_digest_hex,
                    self.active_lock_snapshot.lockfile.mods.len(),
                    1,
                );
                self.recompute_state_digest();
                return Err(ModDependencyLockRuntimeBridgeError::Store(err));
            }
        }

        if matches!(fault, ModDependencyLockHotSwapFault::FailBeforeCommit) {
            self.stats.fault_rollbacks = self.stats.fault_rollbacks.saturating_add(1);
            let reason = String::from("injected fault before runtime hot-swap commit");
            self.record_diagnostic(
                tx_seq,
                ModDependencyLockDiagnosticSeverity::Error,
                ModDependencyLockDiagnosticCode::FaultInjectedRollback,
                None,
                reason.clone(),
            );
            self.record_event(
                tx_seq,
                ModDependencyLockEventKind::HotSwapRolledBack,
                patch_id.clone(),
                &prev_digest_hex,
                &prev_digest_hex,
                reason.clone(),
            );
            self.record_history(
                tx_seq,
                kind,
                ModDependencyLockTxStatus::RolledBack,
                patch_id,
                store_seq,
                &prev_digest_hex,
                &prev_digest_hex,
                self.active_lock_snapshot.lockfile.mods.len(),
                1,
            );
            self.recompute_state_digest();
            return Err(ModDependencyLockRuntimeBridgeError::HotSwapRolledBack { reason });
        }

        let simulated_load_order: Vec<String> = apply_outcome
            .preflight
            .simulated_load_order
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect();

        let is_noop = patch.is_no_op() && store_snapshot.is_none();
        if is_noop {
            self.stats.noop_hot_swaps = self.stats.noop_hot_swaps.saturating_add(1);
            let active_mod_count = self.active_lock_snapshot.lockfile.mods.len();
            self.record_event(
                tx_seq,
                ModDependencyLockEventKind::HotSwapNoOp,
                patch_id.clone(),
                &prev_digest_hex,
                &prev_digest_hex,
                String::from("hot-swap patch produced no state change"),
            );
            let tx_digest_blake3 = self.record_history(
                tx_seq,
                kind,
                ModDependencyLockTxStatus::NoOp,
                patch_id.clone(),
                store_seq,
                &prev_digest_hex,
                &prev_digest_hex,
                active_mod_count,
                0,
            );
            self.recompute_state_digest();
            return Ok(ModDependencyLockTxOutcome {
                tx_seq,
                runtime_generation: self.runtime_generation,
                kind,
                status: ModDependencyLockTxStatus::NoOp,
                patch_id,
                store_snapshot_seq: store_seq,
                previous_snapshot_digest_hex: prev_digest_hex.clone(),
                current_snapshot_digest_hex: prev_digest_hex,
                simulated_load_order,
                active_mod_count,
                rollback_available: !self.rollback_stack.is_empty(),
                preflight_report: Some(apply_outcome.preflight),
                recovery_report: None,
                tx_digest_blake3,
            });
        }

        let next_digest_hex = next_lock_snapshot.snapshot_digest_hex();
        self.push_rollback_record(ModDependencyLockRollbackRecord {
            plan: apply_outcome.rollback,
            previous_store_snapshot: self.active_store_snapshot.clone(),
            previous_store_entries: self.active_store_entries.clone(),
            patch_id: patch_id.clone(),
        });
        self.active_lock_snapshot = next_lock_snapshot;
        if let Some(snap) = store_snapshot {
            self.active_store_snapshot = Some(snap);
        }
        if let Some(entries) = store_entries {
            self.active_store_entries = entries;
        }
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.committed_hot_swaps = self.stats.committed_hot_swaps.saturating_add(1);

        let active_mod_count = self.active_lock_snapshot.lockfile.mods.len();
        self.record_event(
            tx_seq,
            ModDependencyLockEventKind::HotSwapCommitted,
            patch_id.clone(),
            &prev_digest_hex,
            &next_digest_hex,
            format!(
                "committed hot-swap transaction (generation={}, active_mods={active_mod_count})",
                self.runtime_generation
            ),
        );
        let tx_digest_blake3 = self.record_history(
            tx_seq,
            kind,
            ModDependencyLockTxStatus::Committed,
            patch_id.clone(),
            store_seq,
            &prev_digest_hex,
            &next_digest_hex,
            active_mod_count,
            0,
        );
        self.recompute_state_digest();

        Ok(ModDependencyLockTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind,
            status: ModDependencyLockTxStatus::Committed,
            patch_id,
            store_snapshot_seq: store_seq,
            previous_snapshot_digest_hex: prev_digest_hex,
            current_snapshot_digest_hex: next_digest_hex,
            simulated_load_order,
            active_mod_count,
            rollback_available: !self.rollback_stack.is_empty(),
            preflight_report: Some(apply_outcome.preflight),
            recovery_report: None,
            tx_digest_blake3,
        })
    }

    fn execute_store_rollback_tx<F>(
        &mut self,
        store: &ModDependencyLockPatchStore,
        target_snapshot: ModDependencyLockPatchSnapshot,
        kind: ModDependencyLockTxKind,
        fault: ModDependencyLockHotSwapFault,
        store_rollback_fn: F,
    ) -> Result<ModDependencyLockTxOutcome, ModDependencyLockRuntimeBridgeError>
    where
        F: FnOnce(
            &ModDependencyLockPatchStore,
            &ModDependencyLockPatchSnapshot,
            ModDependencyLockPatchFaultInjection,
        ) -> Result<
            unbound_engine_persist::ModDependencyLockPatchRollbackReport,
            ModDependencyLockPatchStoreError,
        >,
    {
        let tx_seq = self.next_tx_seq();
        let prev_digest_hex = self.active_lock_snapshot.snapshot_digest_hex();
        let patch_id = target_snapshot.patch_id.clone();
        let store_seq = target_snapshot.snapshot_seq;
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);

        let (target_lock_snapshot, resulting_entries) =
            match self.validate_and_project_store_snapshot(&target_snapshot) {
                Ok(projected) => projected,
                Err(err) => {
                    self.record_rejection_for_error(
                        tx_seq,
                        kind,
                        Some(patch_id),
                        Some(store_seq),
                        &prev_digest_hex,
                        &err,
                    );
                    return Err(err);
                }
            };

        let patch = match plan_mod_dependency_lock_patch(
            &self.active_lock_snapshot,
            &target_lock_snapshot,
            store_seq.max(1),
        ) {
            Ok(p) => p,
            Err(err) => {
                let wrapped = wrap_patch_error(err);
                self.record_rejection_for_error(
                    tx_seq,
                    kind,
                    Some(patch_id),
                    Some(store_seq),
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        let mut rollback_options = self.policy.to_patch_options();
        rollback_options.allow_downgrade = true;

        let (next_lock_snapshot, apply_outcome) = match apply_mod_dependency_lock_patch_cloned(
            &self.active_lock_snapshot,
            &patch,
            &rollback_options,
        ) {
            Ok(applied) => applied,
            Err(err) => {
                let wrapped = wrap_patch_error(err);
                self.record_rejection_for_error(
                    tx_seq,
                    kind,
                    Some(patch_id),
                    Some(store_seq),
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        let store_fault = match fault {
            ModDependencyLockHotSwapFault::FailDuringStorePersist(injected) => injected,
            _ => ModDependencyLockPatchFaultInjection::None,
        };
        if let Err(err) = store_rollback_fn(store, &target_snapshot, store_fault) {
            self.stats.fault_rollbacks = self.stats.fault_rollbacks.saturating_add(1);
            let diag_code = if matches!(err, ModDependencyLockPatchStoreError::RolledBack { .. }) {
                ModDependencyLockDiagnosticCode::FaultInjectedRollback
            } else {
                map_store_error_to_diag_code(&err)
            };
            self.record_diagnostic(
                tx_seq,
                ModDependencyLockDiagnosticSeverity::Error,
                diag_code,
                None,
                format!("store rollback failed, runtime state unchanged: {err}"),
            );
            self.record_event(
                tx_seq,
                ModDependencyLockEventKind::HotSwapRolledBack,
                Some(patch_id.clone()),
                &prev_digest_hex,
                &prev_digest_hex,
                format!("store rollback aborted: {err}"),
            );
            self.record_history(
                tx_seq,
                kind,
                ModDependencyLockTxStatus::RolledBack,
                Some(patch_id),
                Some(store_seq),
                &prev_digest_hex,
                &prev_digest_hex,
                self.active_lock_snapshot.lockfile.mods.len(),
                1,
            );
            self.recompute_state_digest();
            return Err(ModDependencyLockRuntimeBridgeError::Store(err));
        }

        if matches!(fault, ModDependencyLockHotSwapFault::FailBeforeCommit) {
            self.stats.fault_rollbacks = self.stats.fault_rollbacks.saturating_add(1);
            let reason = String::from("injected fault before store rollback commit");
            self.record_diagnostic(
                tx_seq,
                ModDependencyLockDiagnosticSeverity::Error,
                ModDependencyLockDiagnosticCode::FaultInjectedRollback,
                None,
                reason.clone(),
            );
            self.record_event(
                tx_seq,
                ModDependencyLockEventKind::HotSwapRolledBack,
                Some(patch_id.clone()),
                &prev_digest_hex,
                &prev_digest_hex,
                reason.clone(),
            );
            self.record_history(
                tx_seq,
                kind,
                ModDependencyLockTxStatus::RolledBack,
                Some(patch_id),
                Some(store_seq),
                &prev_digest_hex,
                &prev_digest_hex,
                self.active_lock_snapshot.lockfile.mods.len(),
                1,
            );
            self.recompute_state_digest();
            return Err(ModDependencyLockRuntimeBridgeError::HotSwapRolledBack { reason });
        }

        let next_digest_hex = next_lock_snapshot.snapshot_digest_hex();
        let simulated_load_order: Vec<String> = apply_outcome
            .preflight
            .simulated_load_order
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect();

        self.push_rollback_record(ModDependencyLockRollbackRecord {
            plan: apply_outcome.rollback,
            previous_store_snapshot: self.active_store_snapshot.clone(),
            previous_store_entries: self.active_store_entries.clone(),
            patch_id: Some(patch_id.clone()),
        });
        self.active_lock_snapshot = next_lock_snapshot;
        self.active_store_snapshot = Some(target_snapshot);
        self.active_store_entries = resulting_entries;
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.explicit_rollbacks = self.stats.explicit_rollbacks.saturating_add(1);

        let active_mod_count = self.active_lock_snapshot.lockfile.mods.len();
        self.record_event(
            tx_seq,
            ModDependencyLockEventKind::RollbackCommitted,
            Some(patch_id.clone()),
            &prev_digest_hex,
            &next_digest_hex,
            format!("rolled back store and runtime to seq={store_seq} patch_id=`{patch_id}`"),
        );
        let tx_digest_blake3 = self.record_history(
            tx_seq,
            kind,
            ModDependencyLockTxStatus::Committed,
            Some(patch_id.clone()),
            Some(store_seq),
            &prev_digest_hex,
            &next_digest_hex,
            active_mod_count,
            0,
        );
        self.recompute_state_digest();

        Ok(ModDependencyLockTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind,
            status: ModDependencyLockTxStatus::Committed,
            patch_id: Some(patch_id),
            store_snapshot_seq: Some(store_seq),
            previous_snapshot_digest_hex: prev_digest_hex,
            current_snapshot_digest_hex: next_digest_hex,
            simulated_load_order,
            active_mod_count,
            rollback_available: !self.rollback_stack.is_empty(),
            preflight_report: Some(apply_outcome.preflight),
            recovery_report: None,
            tx_digest_blake3,
        })
    }

    fn validate_and_project_store_snapshot(
        &self,
        store_snapshot: &ModDependencyLockPatchSnapshot,
    ) -> Result<
        (
            ModDependencyLockSnapshot,
            BTreeMap<String, ModDependencyLockEntry>,
        ),
        ModDependencyLockRuntimeBridgeError,
    > {
        let computed_payload = store_snapshot.compute_payload_blake3_hex();
        if computed_payload != store_snapshot.payload_blake3_hex {
            return Err(ModDependencyLockRuntimeBridgeError::TamperedSnapshot {
                context: format!("store snapshot `{}` payload", store_snapshot.patch_id),
                expected_hex: store_snapshot.payload_blake3_hex.clone(),
                actual_hex: computed_payload,
            });
        }
        let computed_content = store_snapshot.compute_content_blake3_hex();
        if computed_content != store_snapshot.content_blake3_hex {
            return Err(ModDependencyLockRuntimeBridgeError::TamperedSnapshot {
                context: format!("store snapshot `{}` envelope", store_snapshot.patch_id),
                expected_hex: store_snapshot.content_blake3_hex.clone(),
                actual_hex: computed_content,
            });
        }
        store_snapshot.validate()?;

        if !self
            .policy
            .upgrade_gate_policy
            .allows_verdict(store_snapshot.upgrade_audit.verdict)
        {
            return Err(ModDependencyLockRuntimeBridgeError::AuditVerdictRejected {
                patch_id: store_snapshot.patch_id.clone(),
                verdict: store_snapshot.upgrade_audit.verdict,
                policy: self.policy.upgrade_gate_policy,
            });
        }

        if self.policy.reject_blocked_risk_operations {
            for op in &store_snapshot.operations {
                if op.risk_level == ModDependencyRiskLevel::Blocked {
                    return Err(
                        ModDependencyLockRuntimeBridgeError::BlockedRiskOperationRejected {
                            patch_id: store_snapshot.patch_id.clone(),
                            mod_id: op.mod_id.clone(),
                            rationale: op.rationale.clone(),
                        },
                    );
                }
            }
        }

        let resulting_entries = store_snapshot.preview_resulting_lock_entries()?;
        let lock_snapshot = project_store_entries_to_lock_snapshot(&resulting_entries)?;
        Ok((lock_snapshot, resulting_entries))
    }

    fn record_rejection_for_error(
        &mut self,
        tx_seq: u64,
        kind: ModDependencyLockTxKind,
        patch_id: Option<String>,
        store_seq: Option<u64>,
        prev_digest_hex: &str,
        err: &ModDependencyLockRuntimeBridgeError,
    ) {
        self.stats.rejected_hot_swaps = self.stats.rejected_hot_swaps.saturating_add(1);
        let (code, mod_id) = match err {
            ModDependencyLockRuntimeBridgeError::TamperedSnapshot { .. } => {
                (ModDependencyLockDiagnosticCode::TamperDetected, None)
            }
            ModDependencyLockRuntimeBridgeError::AuditVerdictRejected { .. } => {
                (ModDependencyLockDiagnosticCode::AuditVerdictRejected, None)
            }
            ModDependencyLockRuntimeBridgeError::BlockedRiskOperationRejected {
                mod_id, ..
            } => (
                ModDependencyLockDiagnosticCode::BlockedRiskRejected,
                Some(mod_id.clone()),
            ),
            ModDependencyLockRuntimeBridgeError::HotSwapPreflightRejected { code, .. } => {
                (map_patch_diag_code(*code), None)
            }
            ModDependencyLockRuntimeBridgeError::StoreWriteBlockedInPie { .. } => {
                (ModDependencyLockDiagnosticCode::PieStoreWriteBlocked, None)
            }
            ModDependencyLockRuntimeBridgeError::Store(store_err) => {
                (map_store_error_to_diag_code(store_err), None)
            }
            ModDependencyLockRuntimeBridgeError::LockPatch(patch_err) => {
                (map_patch_error_to_diag_code(patch_err), None)
            }
            ModDependencyLockRuntimeBridgeError::InvalidPolicy { .. } => {
                (ModDependencyLockDiagnosticCode::InvalidPolicy, None)
            }
            _ => (ModDependencyLockDiagnosticCode::InvalidPayload, None),
        };
        self.record_diagnostic(
            tx_seq,
            ModDependencyLockDiagnosticSeverity::Error,
            code,
            mod_id,
            err.to_string(),
        );
        self.record_event(
            tx_seq,
            ModDependencyLockEventKind::HotSwapRejected,
            patch_id.clone(),
            prev_digest_hex,
            prev_digest_hex,
            err.to_string(),
        );
        self.record_history(
            tx_seq,
            kind,
            ModDependencyLockTxStatus::Rejected,
            patch_id,
            store_seq,
            prev_digest_hex,
            prev_digest_hex,
            self.active_lock_snapshot.lockfile.mods.len(),
            1,
        );
        self.recompute_state_digest();
    }

    fn current_load_order(&self) -> Vec<String> {
        self.active_lock_snapshot
            .lockfile
            .mods
            .iter()
            .map(|m| m.id.as_str().to_owned())
            .collect()
    }

    fn next_tx_seq(&mut self) -> u64 {
        self.tx_sequence = self.tx_sequence.saturating_add(1);
        self.tx_sequence
    }

    fn push_rollback_record(&mut self, record: ModDependencyLockRollbackRecord) {
        self.rollback_stack.push(record);
        if self.rollback_stack.len() > self.policy.max_rollback_stack_len {
            let overflow = self.rollback_stack.len() - self.policy.max_rollback_stack_len;
            self.rollback_stack.drain(0..overflow);
        }
    }

    fn record_event(
        &mut self,
        tx_seq: u64,
        kind: ModDependencyLockEventKind,
        patch_id: Option<String>,
        from_digest: &str,
        to_digest: &str,
        detail: String,
    ) {
        self.event_sequence = self.event_sequence.saturating_add(1);
        self.events.push(ModDependencyLockRuntimeEvent {
            event_seq: self.event_sequence,
            runtime_generation: self.runtime_generation,
            tx_seq,
            kind,
            patch_id,
            from_snapshot_digest_hex: from_digest.to_owned(),
            to_snapshot_digest_hex: to_digest.to_owned(),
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
        severity: ModDependencyLockDiagnosticSeverity,
        code: ModDependencyLockDiagnosticCode,
        mod_id: Option<String>,
        detail: String,
    ) {
        self.diagnostic_sequence = self.diagnostic_sequence.saturating_add(1);
        self.diagnostics.push(ModDependencyLockRuntimeDiagnostic {
            diag_seq: self.diagnostic_sequence,
            runtime_generation: self.runtime_generation,
            tx_seq,
            severity,
            code,
            mod_id,
            detail,
        });
        if self.diagnostics.len() > self.policy.max_diagnostics_len {
            let overflow = self.diagnostics.len() - self.policy.max_diagnostics_len;
            self.diagnostics.drain(0..overflow);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_history(
        &mut self,
        tx_seq: u64,
        kind: ModDependencyLockTxKind,
        status: ModDependencyLockTxStatus,
        patch_id: Option<String>,
        store_snapshot_seq: Option<u64>,
        from_digest: &str,
        to_digest: &str,
        active_mod_count: usize,
        diagnostic_count: usize,
    ) -> [u8; 32] {
        let tx_digest_blake3 = compute_tx_digest(
            tx_seq,
            self.runtime_generation,
            kind,
            status,
            patch_id.as_deref(),
            store_snapshot_seq,
            from_digest,
            to_digest,
            active_mod_count,
            diagnostic_count,
        );
        self.history.push(ModDependencyLockTxHistoryEntry {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind,
            status,
            patch_id,
            store_snapshot_seq,
            from_snapshot_digest_hex: from_digest.to_owned(),
            to_snapshot_digest_hex: to_digest.to_owned(),
            active_mod_count,
            diagnostic_count,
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
        hasher.write_bytes(MOD_DEPENDENCY_LOCK_BRIDGE_STATE_DIGEST_DOMAIN);
        hasher.write_u32(MOD_DEPENDENCY_LOCK_BRIDGE_SCHEMA_VERSION);
        hasher.write_u64(self.runtime_generation);
        hasher.write_u64(self.tx_sequence);
        hasher.write_u64(self.event_sequence);
        hasher.write_u64(self.diagnostic_sequence);
        hasher.write_bool(self.pie_snapshot.is_some());
        hasher.write_bytes(&self.active_lock_snapshot.snapshot_digest_blake3);
        hasher.write_bytes(&self.active_lock_snapshot.lockfile.lockfile_digest_blake3);
        hash_opt_u64(
            &mut hasher,
            self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq),
        );
        hash_opt_str(
            &mut hasher,
            self.active_store_snapshot
                .as_ref()
                .map(|s| s.patch_id.as_str()),
        );
        hash_opt_str(
            &mut hasher,
            self.active_store_snapshot
                .as_ref()
                .map(|s| s.content_blake3_hex.as_str()),
        );
        hasher.write_u64(self.active_store_entries.len() as u64);
        for (mod_id, entry) in &self.active_store_entries {
            hasher.write_str(mod_id);
            hasher.write_str(&entry.version);
            hasher.write_str(&entry.artifact_blake3_hex);
            hasher.write_bool(entry.pinned);
            hasher.write_u64(entry.required_by.len() as u64);
            for req in &entry.required_by {
                hasher.write_str(req);
            }
        }
        hasher.write_u64(self.rollback_stack.len() as u64);
        for rec in &self.rollback_stack {
            hasher.write_bytes(&rec.plan.rollback_digest_blake3);
            hash_opt_str(&mut hasher, rec.patch_id.as_deref());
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

impl PieParticipant for ModDependencyLockRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        MOD_DEPENDENCY_LOCK_BRIDGE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ModDependencyLockPieSnapshot {
            runtime_generation: self.runtime_generation,
            tx_sequence: self.tx_sequence,
            event_sequence: self.event_sequence,
            diagnostic_sequence: self.diagnostic_sequence,
            policy: self.policy.clone(),
            active_lock_snapshot: self.active_lock_snapshot.clone(),
            active_store_snapshot: self.active_store_snapshot.clone(),
            active_store_entries: self.active_store_entries.clone(),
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
            self.active_lock_snapshot = saved.active_lock_snapshot.clone();
            self.active_store_snapshot = saved.active_store_snapshot.clone();
            self.active_store_entries = saved.active_store_entries.clone();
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
            self.active_lock_snapshot = saved.active_lock_snapshot;
            self.active_store_snapshot = saved.active_store_snapshot;
            self.active_store_entries = saved.active_store_entries;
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

fn verify_lock_snapshot_integrity(
    snapshot: &ModDependencyLockSnapshot,
    context: &str,
) -> Result<(), ModDependencyLockRuntimeBridgeError> {
    if !snapshot.verify_self_digest() {
        let mut scratch = Vec::with_capacity(256);
        let actual = snapshot.compute_digest_blake3_into(&mut scratch);
        return Err(ModDependencyLockRuntimeBridgeError::TamperedSnapshot {
            context: context.to_owned(),
            expected_hex: snapshot.snapshot_digest_hex(),
            actual_hex: hash_to_hex(&actual),
        });
    }
    snapshot.validate_integrity()?;
    Ok(())
}

fn verify_lock_patch_integrity(
    patch: &ModDependencyLockPatch,
) -> Result<(), ModDependencyLockRuntimeBridgeError> {
    if !patch.verify_self_digest() {
        let mut scratch = Vec::with_capacity(256);
        let actual = patch.compute_digest_blake3_into(&mut scratch);
        return Err(ModDependencyLockRuntimeBridgeError::TamperedSnapshot {
            context: String::from("hot_swap_lock_patch"),
            expected_hex: patch.patch_digest_hex(),
            actual_hex: hash_to_hex(&actual),
        });
    }
    patch.validate_integrity()?;
    Ok(())
}

fn project_store_entries_to_lock_snapshot(
    entries: &BTreeMap<String, ModDependencyLockEntry>,
) -> Result<ModDependencyLockSnapshot, ModDependencyLockRuntimeBridgeError> {
    let mut builder = ModDependencyLockSnapshot::builder();
    for (idx, (mod_id_str, entry)) in entries.iter().enumerate() {
        let mod_id = ModId::parse(mod_id_str).map_err(|err| {
            ModDependencyLockRuntimeBridgeError::LockPatch(
                ModDependencyLockPatchError::InvalidSnapshot {
                    reason: format!("invalid mod_id `{mod_id_str}`: {err}"),
                },
            )
        })?;
        let version = ModSemVer::parse(&entry.version).map_err(|err| {
            ModDependencyLockRuntimeBridgeError::LockPatch(
                ModDependencyLockPatchError::InvalidSnapshot {
                    reason: format!(
                        "invalid semver `{}` for `{mod_id_str}`: {err}",
                        entry.version
                    ),
                },
            )
        })?;
        let digest = hex_to_hash(&entry.artifact_blake3_hex).ok_or_else(|| {
            ModDependencyLockRuntimeBridgeError::TamperedSnapshot {
                context: format!("artifact_blake3_hex for `{mod_id_str}`"),
                expected_hex: String::from("<64-char lowercase hex>"),
                actual_hex: entry.artifact_blake3_hex.clone(),
            }
        })?;
        builder = builder
            .add_mod(ModLockfileModInput::new(mod_id, version, idx).with_manifest_blake3(digest));
    }
    Ok(builder.build()?)
}

fn wrap_patch_error(err: ModDependencyLockPatchError) -> ModDependencyLockRuntimeBridgeError {
    match err {
        ModDependencyLockPatchError::PreflightRejected {
            error_count,
            first_code,
            first_detail,
        } => ModDependencyLockRuntimeBridgeError::HotSwapPreflightRejected {
            code: first_code,
            error_count,
            first_detail,
        },
        ModDependencyLockPatchError::SelfDigestMismatch {
            subject,
            expected_hex,
            actual_hex,
        } => ModDependencyLockRuntimeBridgeError::TamperedSnapshot {
            context: subject.to_owned(),
            expected_hex,
            actual_hex,
        },
        other => ModDependencyLockRuntimeBridgeError::LockPatch(other),
    }
}

fn map_patch_diag_code(code: ModLockPatchDiagnosticCode) -> ModDependencyLockDiagnosticCode {
    match code {
        ModLockPatchDiagnosticCode::VersionConstraintConflict => {
            ModDependencyLockDiagnosticCode::VersionViolation
        }
        ModLockPatchDiagnosticCode::MutualConflict => {
            ModDependencyLockDiagnosticCode::DependencyConflict
        }
        ModLockPatchDiagnosticCode::DependencyCycle => {
            ModDependencyLockDiagnosticCode::DependencyCycle
        }
        ModLockPatchDiagnosticCode::MissingDependency => {
            ModDependencyLockDiagnosticCode::MissingDependency
        }
        ModLockPatchDiagnosticCode::DowngradeRisk => {
            ModDependencyLockDiagnosticCode::DowngradeRejected
        }
        ModLockPatchDiagnosticCode::MaxActiveModsExceeded => {
            ModDependencyLockDiagnosticCode::MaxActiveModsExceeded
        }
        ModLockPatchDiagnosticCode::PreconditionDrift => {
            ModDependencyLockDiagnosticCode::PreconditionDrift
        }
        ModLockPatchDiagnosticCode::SelfDigestMismatch
        | ModLockPatchDiagnosticCode::BaseLockfileDigestMismatch
        | ModLockPatchDiagnosticCode::BaseSnapshotDigestMismatch
        | ModLockPatchDiagnosticCode::TargetLockfileDigestMismatch
        | ModLockPatchDiagnosticCode::TargetSnapshotDigestMismatch => {
            ModDependencyLockDiagnosticCode::TamperDetected
        }
        _ => ModDependencyLockDiagnosticCode::InvalidPayload,
    }
}

fn map_patch_error_to_diag_code(
    err: &ModDependencyLockPatchError,
) -> ModDependencyLockDiagnosticCode {
    match err {
        ModDependencyLockPatchError::SelfDigestMismatch { .. }
        | ModDependencyLockPatchError::BaseDigestMismatch { .. }
        | ModDependencyLockPatchError::TargetDigestMismatch { .. } => {
            ModDependencyLockDiagnosticCode::TamperDetected
        }
        ModDependencyLockPatchError::PreflightRejected { first_code, .. } => {
            map_patch_diag_code(*first_code)
        }
        _ => ModDependencyLockDiagnosticCode::InvalidPayload,
    }
}

fn map_store_error_to_diag_code(
    err: &ModDependencyLockPatchStoreError,
) -> ModDependencyLockDiagnosticCode {
    match err {
        ModDependencyLockPatchStoreError::IntegrityMismatch { .. }
        | ModDependencyLockPatchStoreError::InvalidDigestHex { .. } => {
            ModDependencyLockDiagnosticCode::TamperDetected
        }
        ModDependencyLockPatchStoreError::RolledBack { .. } => {
            ModDependencyLockDiagnosticCode::FaultInjectedRollback
        }
        _ => ModDependencyLockDiagnosticCode::StoreLoadFailed,
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_tx_digest(
    tx_seq: u64,
    runtime_generation: u64,
    kind: ModDependencyLockTxKind,
    status: ModDependencyLockTxStatus,
    patch_id: Option<&str>,
    store_snapshot_seq: Option<u64>,
    from_digest: &str,
    to_digest: &str,
    active_mod_count: usize,
    diagnostic_count: usize,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_DEPENDENCY_LOCK_BRIDGE_TX_DIGEST_DOMAIN);
    hasher.write_u64(tx_seq);
    hasher.write_u64(runtime_generation);
    hasher.write_bytes(&[kind.tag(), status.tag()]);
    hash_opt_str(&mut hasher, patch_id);
    hash_opt_u64(&mut hasher, store_snapshot_seq);
    hasher.write_str(from_digest);
    hasher.write_str(to_digest);
    hasher.write_u64(active_mod_count as u64);
    hasher.write_u64(diagnostic_count as u64);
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

fn hash_policy(hasher: &mut Blake3Hasher, policy: &ModDependencyLockRuntimePolicy) {
    hasher.write_bool(policy.allow_downgrade);
    hasher.write_u64(policy.max_active_mods as u64);
    hasher.write_bytes(&[
        policy.upgrade_gate_policy.tag(),
        policy.store_load_mode.tag(),
    ]);
    hasher.write_bool(policy.reject_blocked_risk_operations);
    hasher.write_bool(policy.reject_store_writes_during_pie);
    hasher.write_u64(policy.max_history_len as u64);
    hasher.write_u64(policy.max_diagnostics_len as u64);
    hasher.write_u64(policy.max_events_len as u64);
    hasher.write_u64(policy.max_rollback_stack_len as u64);
}

fn hash_stats(hasher: &mut Blake3Hasher, stats: &ModDependencyLockRuntimeStats) {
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

fn hash_active_mod_summary(hasher: &mut Blake3Hasher, summary: &ModDependencyLockActiveModSummary) {
    hasher.write_str(&summary.mod_id);
    hasher.write_str(&summary.version);
    hasher.write_str(&summary.manifest_digest_hex);
    hasher.write_bool(summary.pinned);
    hasher.write_u64(summary.required_by.len() as u64);
    for req in &summary.required_by {
        hasher.write_str(req);
    }
    hasher.write_u64(summary.dependencies.len() as u64);
    for (dep_id, req) in &summary.dependencies {
        hasher.write_str(dep_id);
        hasher.write_str(req);
    }
    hasher.write_u64(summary.conflicts.len() as u64);
    for cid in &summary.conflicts {
        hasher.write_str(cid);
    }
}

fn hash_history_entry(hasher: &mut Blake3Hasher, entry: &ModDependencyLockTxHistoryEntry) {
    hasher.write_u64(entry.tx_seq);
    hasher.write_u64(entry.runtime_generation);
    hasher.write_bytes(&[entry.kind.tag(), entry.status.tag()]);
    hash_opt_str(hasher, entry.patch_id.as_deref());
    hash_opt_u64(hasher, entry.store_snapshot_seq);
    hasher.write_str(&entry.from_snapshot_digest_hex);
    hasher.write_str(&entry.to_snapshot_digest_hex);
    hasher.write_u64(entry.active_mod_count as u64);
    hasher.write_u64(entry.diagnostic_count as u64);
    hasher.write_bytes(&entry.tx_digest_blake3);
}

fn hash_event_entry(hasher: &mut Blake3Hasher, event: &ModDependencyLockRuntimeEvent) {
    hasher.write_u64(event.event_seq);
    hasher.write_u64(event.runtime_generation);
    hasher.write_u64(event.tx_seq);
    hasher.write_bytes(&[event.kind.tag()]);
    hash_opt_str(hasher, event.patch_id.as_deref());
    hasher.write_str(&event.from_snapshot_digest_hex);
    hasher.write_str(&event.to_snapshot_digest_hex);
    hasher.write_str(&event.detail);
}

fn hash_diagnostic_entry(hasher: &mut Blake3Hasher, diag: &ModDependencyLockRuntimeDiagnostic) {
    hasher.write_u64(diag.diag_seq);
    hasher.write_u64(diag.runtime_generation);
    hasher.write_u64(diag.tx_seq);
    hasher.write_bytes(&[diag.severity.tag(), diag.code.tag()]);
    hash_opt_str(hasher, diag.mod_id.as_deref());
    hasher.write_str(&diag.detail);
}

fn check_size_limit(bytes: usize) -> Result<(), ModDependencyLockRuntimeBridgeError> {
    if bytes > MAX_SERIALIZED_BYTES {
        return Err(ModDependencyLockRuntimeBridgeError::SizeLimitExceeded {
            bytes,
            max_bytes: MAX_SERIALIZED_BYTES,
        });
    }
    Ok(())
}

fn parse_err(
    format: &'static str,
    message: impl Into<String>,
) -> ModDependencyLockRuntimeBridgeError {
    ModDependencyLockRuntimeBridgeError::Deserialize {
        format,
        message: message.into(),
    }
}

// ============================================================================
// Canonical RON & Deterministic JSON Writer / Parser
// ============================================================================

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

fn write_snapshot_ron(w: &mut RonWriter<'_>, snap: &ModDependencyLockRuntimeSnapshot) {
    w.out.push_str("(\n");
    w.indent += 1;

    write_ron_field_u64(w, "schema_version", u64::from(snap.schema_version));
    write_ron_field_u64(w, "runtime_generation", snap.runtime_generation);
    write_ron_field_u64(w, "tx_sequence", snap.tx_sequence);
    write_ron_field_u64(w, "event_sequence", snap.event_sequence);
    write_ron_field_u64(w, "diagnostic_sequence", snap.diagnostic_sequence);
    write_ron_field_bool(w, "pie_session_active", snap.pie_session_active);
    write_ron_field_str(
        w,
        "active_lock_snapshot_digest_hex",
        &snap.active_lock_snapshot_digest_hex,
    );
    write_ron_field_str(
        w,
        "active_lockfile_digest_hex",
        &snap.active_lockfile_digest_hex,
    );
    write_ron_field_opt_u64(
        w,
        "active_store_snapshot_seq",
        snap.active_store_snapshot_seq,
    );
    write_ron_field_opt_str(
        w,
        "active_store_patch_id",
        snap.active_store_patch_id.as_deref(),
    );
    write_ron_field_opt_str(
        w,
        "active_store_content_digest_hex",
        snap.active_store_content_digest_hex.as_deref(),
    );

    w.write_indent();
    w.out.push_str("active_mods: {");
    if snap.active_mods.is_empty() {
        w.out.push_str("},\n");
    } else {
        w.out.push('\n');
        w.indent += 1;
        for (mod_id, summary) in &snap.active_mods {
            w.write_indent();
            w.write_str_lit(mod_id);
            w.out.push_str(": (\n");
            w.indent += 1;
            write_ron_field_str(w, "mod_id", &summary.mod_id);
            write_ron_field_str(w, "version", &summary.version);
            write_ron_field_str(w, "manifest_digest_hex", &summary.manifest_digest_hex);
            write_ron_field_bool(w, "pinned", summary.pinned);
            write_ron_field_str_set(w, "required_by", &summary.required_by);
            write_ron_field_str_map(w, "dependencies", &summary.dependencies);
            write_ron_field_str_set(w, "conflicts", &summary.conflicts);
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
    write_ron_field_bool(w, "allow_downgrade", snap.policy.allow_downgrade);
    write_ron_field_u64(w, "max_active_mods", snap.policy.max_active_mods as u64);
    write_ron_field_str(
        w,
        "upgrade_gate_policy",
        snap.policy.upgrade_gate_policy.as_str(),
    );
    write_ron_field_bool(
        w,
        "reject_blocked_risk_operations",
        snap.policy.reject_blocked_risk_operations,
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
            write_ron_field_opt_str(w, "patch_id", entry.patch_id.as_deref());
            write_ron_field_opt_u64(w, "store_snapshot_seq", entry.store_snapshot_seq);
            write_ron_field_str(
                w,
                "from_snapshot_digest_hex",
                &entry.from_snapshot_digest_hex,
            );
            write_ron_field_str(w, "to_snapshot_digest_hex", &entry.to_snapshot_digest_hex);
            write_ron_field_u64(w, "active_mod_count", entry.active_mod_count as u64);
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
            write_ron_field_opt_str(w, "patch_id", event.patch_id.as_deref());
            write_ron_field_str(
                w,
                "from_snapshot_digest_hex",
                &event.from_snapshot_digest_hex,
            );
            write_ron_field_str(w, "to_snapshot_digest_hex", &event.to_snapshot_digest_hex);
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
            write_ron_field_opt_str(w, "mod_id", diag.mod_id.as_deref());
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

fn write_snapshot_json(w: &mut JsonWriter<'_>, snap: &ModDependencyLockRuntimeSnapshot) {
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
    w.write_key("active_lock_snapshot_digest_hex", &mut first);
    w.write_str_val(&snap.active_lock_snapshot_digest_hex);
    w.write_key("active_lockfile_digest_hex", &mut first);
    w.write_str_val(&snap.active_lockfile_digest_hex);
    w.write_key("active_store_snapshot_seq", &mut first);
    w.write_opt_u64_val(snap.active_store_snapshot_seq);
    w.write_key("active_store_patch_id", &mut first);
    w.write_opt_str_val(snap.active_store_patch_id.as_deref());
    w.write_key("active_store_content_digest_hex", &mut first);
    w.write_opt_str_val(snap.active_store_content_digest_hex.as_deref());

    w.write_key("active_mods", &mut first);
    w.out.push('{');
    if !snap.active_mods.is_empty() {
        w.indent += 1;
        let mut mod_first = true;
        for (mod_id, summary) in &snap.active_mods {
            w.write_key(mod_id, &mut mod_first);
            w.out.push('{');
            w.indent += 1;
            let mut f = true;
            w.write_key("mod_id", &mut f);
            w.write_str_val(&summary.mod_id);
            w.write_key("version", &mut f);
            w.write_str_val(&summary.version);
            w.write_key("manifest_digest_hex", &mut f);
            w.write_str_val(&summary.manifest_digest_hex);
            w.write_key("pinned", &mut f);
            let _ = write!(w.out, "{}", summary.pinned);
            w.write_key("required_by", &mut f);
            write_json_str_set(w, &summary.required_by);
            w.write_key("dependencies", &mut f);
            write_json_str_map(w, &summary.dependencies);
            w.write_key("conflicts", &mut f);
            write_json_str_set(w, &summary.conflicts);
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
    w.write_key("allow_downgrade", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.allow_downgrade);
    w.write_key("max_active_mods", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.max_active_mods);
    w.write_key("upgrade_gate_policy", &mut pf);
    w.write_str_val(snap.policy.upgrade_gate_policy.as_str());
    w.write_key("reject_blocked_risk_operations", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.reject_blocked_risk_operations);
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
            w.write_key("patch_id", &mut hf);
            w.write_opt_str_val(entry.patch_id.as_deref());
            w.write_key("store_snapshot_seq", &mut hf);
            w.write_opt_u64_val(entry.store_snapshot_seq);
            w.write_key("from_snapshot_digest_hex", &mut hf);
            w.write_str_val(&entry.from_snapshot_digest_hex);
            w.write_key("to_snapshot_digest_hex", &mut hf);
            w.write_str_val(&entry.to_snapshot_digest_hex);
            w.write_key("active_mod_count", &mut hf);
            let _ = write!(w.out, "{}", entry.active_mod_count);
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
            w.write_key("patch_id", &mut ef);
            w.write_opt_str_val(event.patch_id.as_deref());
            w.write_key("from_snapshot_digest_hex", &mut ef);
            w.write_str_val(&event.from_snapshot_digest_hex);
            w.write_key("to_snapshot_digest_hex", &mut ef);
            w.write_str_val(&event.to_snapshot_digest_hex);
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
            w.write_key("mod_id", &mut df);
            w.write_opt_str_val(diag.mod_id.as_deref());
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

    fn expect_byte(&mut self, expected: u8) -> Result<(), ModDependencyLockRuntimeBridgeError> {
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

    fn parse_string(&mut self) -> Result<String, ModDependencyLockRuntimeBridgeError> {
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
                    // Decode UTF-8 sequence starting at pos - 1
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

    fn parse_hex4(&mut self) -> Result<u32, ModDependencyLockRuntimeBridgeError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(parse_err(self.format, "truncated \\uXXXX escape"));
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| parse_err(self.format, "non-ASCII \\uXXXX escape"))?;
        self.pos += 4;
        u32::from_str_radix(hex, 16)
            .map_err(|_| parse_err(self.format, format!("invalid hex escape `{hex}`")))
    }

    fn parse_u64(&mut self) -> Result<u64, ModDependencyLockRuntimeBridgeError> {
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

    fn parse_ident(&mut self) -> Result<String, ModDependencyLockRuntimeBridgeError> {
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

fn parse_json_value(raw: &str) -> Result<ParsedValue, ModDependencyLockRuntimeBridgeError> {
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
) -> Result<ParsedValue, ModDependencyLockRuntimeBridgeError> {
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

fn parse_ron_value(raw: &str) -> Result<ParsedValue, ModDependencyLockRuntimeBridgeError> {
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
) -> Result<ParsedValue, ModDependencyLockRuntimeBridgeError> {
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
) -> Result<&'a BTreeMap<String, ParsedValue>, ModDependencyLockRuntimeBridgeError> {
    match value {
        ParsedValue::Map(m) => Ok(m),
        _ => Err(parse_err(format, format!("expected map for {context}"))),
    }
}

fn req_field<'a>(
    map: &'a BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<&'a ParsedValue, ModDependencyLockRuntimeBridgeError> {
    map.get(key)
        .ok_or_else(|| parse_err(format, format!("missing required field `{key}`")))
}

fn req_u64(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<u64, ModDependencyLockRuntimeBridgeError> {
    match req_field(map, key, format)? {
        ParsedValue::U64(v) => Ok(*v),
        _ => Err(parse_err(format, format!("expected u64 for `{key}`"))),
    }
}

fn req_opt_u64(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<Option<u64>, ModDependencyLockRuntimeBridgeError> {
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
) -> Result<bool, ModDependencyLockRuntimeBridgeError> {
    match req_field(map, key, format)? {
        ParsedValue::Bool(v) => Ok(*v),
        _ => Err(parse_err(format, format!("expected bool for `{key}`"))),
    }
}

fn req_str(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<String, ModDependencyLockRuntimeBridgeError> {
    match req_field(map, key, format)? {
        ParsedValue::Str(v) => Ok(v.clone()),
        _ => Err(parse_err(format, format!("expected string for `{key}`"))),
    }
}

fn req_opt_str(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<Option<String>, ModDependencyLockRuntimeBridgeError> {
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
) -> Result<[u8; 32], ModDependencyLockRuntimeBridgeError> {
    let raw = req_str(map, key, format)?;
    hex_to_hash(&raw)
        .ok_or_else(|| parse_err(format, format!("invalid 64-char hex digest for `{key}`")))
}

fn req_str_set(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<BTreeSet<String>, ModDependencyLockRuntimeBridgeError> {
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
) -> Result<BTreeMap<String, String>, ModDependencyLockRuntimeBridgeError> {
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

fn decode_snapshot_value(
    value: &ParsedValue,
    format: &'static str,
) -> Result<ModDependencyLockRuntimeSnapshot, ModDependencyLockRuntimeBridgeError> {
    let root = as_map(value, format, "snapshot root")?;

    let schema_version = u32::try_from(req_u64(root, "schema_version", format)?)
        .map_err(|_| parse_err(format, "schema_version out of u32 range"))?;
    let runtime_generation = req_u64(root, "runtime_generation", format)?;
    let tx_sequence = req_u64(root, "tx_sequence", format)?;
    let event_sequence = req_u64(root, "event_sequence", format)?;
    let diagnostic_sequence = req_u64(root, "diagnostic_sequence", format)?;
    let pie_session_active = req_bool(root, "pie_session_active", format)?;
    let active_lock_snapshot_digest_hex = req_str(root, "active_lock_snapshot_digest_hex", format)?;
    let active_lockfile_digest_hex = req_str(root, "active_lockfile_digest_hex", format)?;
    let active_store_snapshot_seq = req_opt_u64(root, "active_store_snapshot_seq", format)?;
    let active_store_patch_id = req_opt_str(root, "active_store_patch_id", format)?;
    let active_store_content_digest_hex =
        req_opt_str(root, "active_store_content_digest_hex", format)?;

    let active_mods_raw = as_map(
        req_field(root, "active_mods", format)?,
        format,
        "active_mods",
    )?;
    let mut active_mods = BTreeMap::new();
    for (mod_key, mod_val) in active_mods_raw {
        let m = as_map(mod_val, format, "active_mods entry")?;
        active_mods.insert(
            mod_key.clone(),
            ModDependencyLockActiveModSummary {
                mod_id: req_str(m, "mod_id", format)?,
                version: req_str(m, "version", format)?,
                manifest_digest_hex: req_str(m, "manifest_digest_hex", format)?,
                pinned: req_bool(m, "pinned", format)?,
                required_by: req_str_set(m, "required_by", format)?,
                dependencies: req_str_map(m, "dependencies", format)?,
                conflicts: req_str_set(m, "conflicts", format)?,
            },
        );
    }

    let rollback_stack_depth = usize::try_from(req_u64(root, "rollback_stack_depth", format)?)
        .map_err(|_| parse_err(format, "rollback_stack_depth out of usize range"))?;

    let policy_map = as_map(req_field(root, "policy", format)?, format, "policy")?;
    let policy = ModDependencyLockRuntimePolicy {
        allow_downgrade: req_bool(policy_map, "allow_downgrade", format)?,
        max_active_mods: usize::try_from(req_u64(policy_map, "max_active_mods", format)?)
            .map_err(|_| parse_err(format, "max_active_mods out of usize range"))?,
        upgrade_gate_policy: ModDependencyLockUpgradeGatePolicy::parse_str(&req_str(
            policy_map,
            "upgrade_gate_policy",
            format,
        )?)?,
        reject_blocked_risk_operations: req_bool(
            policy_map,
            "reject_blocked_risk_operations",
            format,
        )?,
        reject_store_writes_during_pie: req_bool(
            policy_map,
            "reject_store_writes_during_pie",
            format,
        )?,
        store_load_mode: ModDependencyLockStoreLoadMode::parse_str(&req_str(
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
    let stats = ModDependencyLockRuntimeStats {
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
        history.push(ModDependencyLockTxHistoryEntry {
            tx_seq: req_u64(h, "tx_seq", format)?,
            runtime_generation: req_u64(h, "runtime_generation", format)?,
            kind: ModDependencyLockTxKind::parse_str(&req_str(h, "kind", format)?)?,
            status: ModDependencyLockTxStatus::parse_str(&req_str(h, "status", format)?)?,
            patch_id: req_opt_str(h, "patch_id", format)?,
            store_snapshot_seq: req_opt_u64(h, "store_snapshot_seq", format)?,
            from_snapshot_digest_hex: req_str(h, "from_snapshot_digest_hex", format)?,
            to_snapshot_digest_hex: req_str(h, "to_snapshot_digest_hex", format)?,
            active_mod_count: usize::try_from(req_u64(h, "active_mod_count", format)?)
                .map_err(|_| parse_err(format, "active_mod_count out of usize range"))?,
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
        events.push(ModDependencyLockRuntimeEvent {
            event_seq: req_u64(e, "event_seq", format)?,
            runtime_generation: req_u64(e, "runtime_generation", format)?,
            tx_seq: req_u64(e, "tx_seq", format)?,
            kind: ModDependencyLockEventKind::parse_str(&req_str(e, "kind", format)?)?,
            patch_id: req_opt_str(e, "patch_id", format)?,
            from_snapshot_digest_hex: req_str(e, "from_snapshot_digest_hex", format)?,
            to_snapshot_digest_hex: req_str(e, "to_snapshot_digest_hex", format)?,
            detail: req_str(e, "detail", format)?,
        });
    }

    let ParsedValue::List(diags_raw) = req_field(root, "diagnostics", format)? else {
        return Err(parse_err(format, "expected list for `diagnostics`"));
    };
    let mut diagnostics = Vec::with_capacity(diags_raw.len());
    for item in diags_raw {
        let d = as_map(item, format, "diagnostics entry")?;
        diagnostics.push(ModDependencyLockRuntimeDiagnostic {
            diag_seq: req_u64(d, "diag_seq", format)?,
            runtime_generation: req_u64(d, "runtime_generation", format)?,
            tx_seq: req_u64(d, "tx_seq", format)?,
            severity: ModDependencyLockDiagnosticSeverity::parse_str(&req_str(
                d, "severity", format,
            )?)?,
            code: ModDependencyLockDiagnosticCode::parse_str(&req_str(d, "code", format)?)?,
            mod_id: req_opt_str(d, "mod_id", format)?,
            detail: req_str(d, "detail", format)?,
        });
    }

    let state_digest_blake3 = req_hash32(root, "state_digest_hex", format)?;
    let snapshot_digest_blake3 = req_hash32(root, "snapshot_digest_hex", format)?;

    Ok(ModDependencyLockRuntimeSnapshot {
        schema_version,
        runtime_generation,
        tx_sequence,
        event_sequence,
        diagnostic_sequence,
        pie_session_active,
        active_lock_snapshot_digest_hex,
        active_lockfile_digest_hex,
        active_store_snapshot_seq,
        active_store_patch_id,
        active_store_content_digest_hex,
        active_mods,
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
    use unbound_engine_assets::{ModDependency, ModLoadOrder};
    use unbound_engine_persist::{
        ModDependencyPatchOpKind, ModDependencyPatchOperation, ModDependencyUpgradeAudit,
    };

    fn demo_hex(byte: u8) -> String {
        hash_to_hex(&[byte; 32])
    }

    fn build_snapshot(mods: &[(&str, &str, u8)]) -> ModDependencyLockSnapshot {
        let mut builder = ModDependencyLockSnapshot::builder();
        for (idx, (id, ver, digest_byte)) in mods.iter().enumerate() {
            builder = builder.add_mod(
                ModLockfileModInput::new(
                    ModId::parse(*id).expect("mod id"),
                    ModSemVer::parse(ver).expect("semver"),
                    idx,
                )
                .with_manifest_blake3([*digest_byte; 32]),
            );
        }
        builder.build().expect("valid lock snapshot")
    }

    fn build_store_snapshot(
        seq: u64,
        patch_id: &str,
        verdict: ModDependencyUpgradeVerdict,
        risk: ModDependencyRiskLevel,
    ) -> ModDependencyLockPatchSnapshot {
        let baseline = vec![ModDependencyLockEntry {
            mod_id: String::from("core_lib"),
            version: String::from("1.0.0"),
            artifact_blake3_hex: demo_hex(0x11),
            pinned: true,
            required_by: BTreeSet::new(),
        }];
        let ops = vec![ModDependencyPatchOperation {
            mod_id: String::from("gameplay_pack"),
            op_kind: ModDependencyPatchOpKind::Add,
            from_version: None,
            to_version: Some(String::from("1.2.0")),
            from_artifact_blake3_hex: None,
            to_artifact_blake3_hex: Some(demo_hex(0x22)),
            risk_level: risk,
            rationale: String::from("add gameplay pack"),
        }];
        let audit =
            ModDependencyUpgradeAudit::from_operations("ci-auditor", seq, verdict, &ops, vec![])
                .expect("valid upgrade audit");
        ModDependencyLockPatchSnapshot::new(
            seq,
            patch_id,
            "1.0.0",
            demo_hex(0xAA),
            baseline,
            ops,
            audit,
        )
        .expect("valid store snapshot")
    }

    #[test]
    fn hot_swap_upgrade_rollback_and_downgrade_rejection() {
        let base = build_snapshot(&[("core_lib", "1.0.0", 0x11)]);
        let upgraded =
            build_snapshot(&[("core_lib", "1.1.0", 0x12), ("combat_mod", "1.0.0", 0x22)]);

        let mut bridge = ModDependencyLockRuntimeBridge::new(
            base.clone(),
            ModDependencyLockRuntimePolicy::default(),
        )
        .expect("bootstrap");
        assert_eq!(bridge.runtime_generation(), 1);
        assert!(bridge.is_mod_active("core_lib"));
        assert!(!bridge.is_mod_active("combat_mod"));

        let outcome = bridge
            .apply_target_snapshot(&upgraded, 1)
            .expect("upgrade hot-swap");
        assert_eq!(outcome.status, ModDependencyLockTxStatus::Committed);
        assert_eq!(bridge.runtime_generation(), 2);
        assert!(bridge.is_mod_active("combat_mod"));
        assert_eq!(bridge.rollback_stack_len(), 1);

        // Downgrade should be rejected under default policy without mutating active state
        let digest_before = bridge.state_digest_blake3();
        let err = bridge
            .apply_target_snapshot(&base, 2)
            .expect_err("downgrade must be rejected");
        assert!(matches!(
            err,
            ModDependencyLockRuntimeBridgeError::HotSwapPreflightRejected {
                code: ModLockPatchDiagnosticCode::DowngradeRisk,
                ..
            }
        ));
        assert_eq!(bridge.active_lock_snapshot(), &upgraded);
        assert_ne!(bridge.state_digest_blake3(), digest_before); // diagnostic recorded

        // Explicit rollback restores exact base lock snapshot
        let rb = bridge.rollback_last_transaction().expect("rollback");
        assert_eq!(rb.status, ModDependencyLockTxStatus::Committed);
        assert_eq!(bridge.active_lock_snapshot(), &base);
        assert_eq!(bridge.rollback_stack_len(), 0);
    }

    #[test]
    fn fault_injection_rolls_back_without_mutating_active_lock() {
        let base = build_snapshot(&[("core_lib", "1.0.0", 0x11)]);
        let next = build_snapshot(&[("core_lib", "1.2.0", 0x13)]);
        let mut bridge = ModDependencyLockRuntimeBridge::new(
            base.clone(),
            ModDependencyLockRuntimePolicy::default(),
        )
        .expect("bootstrap");

        let err = bridge
            .apply_target_snapshot_with_fault(
                &next,
                1,
                ModDependencyLockHotSwapFault::FailBeforeCommit,
            )
            .expect_err("fault should abort commit");
        assert!(matches!(
            err,
            ModDependencyLockRuntimeBridgeError::HotSwapRolledBack { .. }
        ));
        assert_eq!(bridge.active_lock_snapshot(), &base);
        assert_eq!(bridge.stats().fault_rollbacks, 1);
    }

    #[test]
    fn conflict_and_version_violation_are_intercepted() {
        let base = build_snapshot(&[("core_lib", "1.0.0", 0x11)]);
        let mut bridge = ModDependencyLockRuntimeBridge::new(
            base.clone(),
            ModDependencyLockRuntimePolicy::default(),
        )
        .expect("bootstrap");

        // Target with unsatisfied version requirement
        let bad_target = ModDependencyLockSnapshot::builder()
            .add_mod(
                ModLockfileModInput::new(
                    ModId::parse("core_lib").expect("id"),
                    ModSemVer::parse("1.0.0").expect("ver"),
                    0,
                )
                .with_manifest_blake3([0x11; 32]),
            )
            .add_mod(
                ModLockfileModInput::new(
                    ModId::parse("addon_mod").expect("id"),
                    ModSemVer::parse("1.0.0").expect("ver"),
                    1,
                )
                .with_manifest_blake3([0x22; 32]),
            )
            .add_dependency(
                ModId::parse("addon_mod").expect("id"),
                ModId::parse("core_lib").expect("id"),
                ModDependency {
                    version_req: String::from(">=2.0.0"),
                    optional: false,
                    order: ModLoadOrder::LoadAfter,
                },
            )
            .build()
            .expect("snapshot builds");

        let err = bridge
            .apply_target_snapshot(&bad_target, 1)
            .expect_err("version violation must be rejected");
        assert!(matches!(
            err,
            ModDependencyLockRuntimeBridgeError::HotSwapPreflightRejected {
                code: ModLockPatchDiagnosticCode::VersionConstraintConflict,
                ..
            }
        ));
        assert_eq!(bridge.active_lock_snapshot(), &base);
    }

    #[test]
    fn store_patch_tamper_and_audit_gate_rejection() {
        let mut bridge = ModDependencyLockRuntimeBridge::empty(
            ModDependencyLockRuntimePolicy::default()
                .with_upgrade_gate_policy(ModDependencyLockUpgradeGatePolicy::StrictApproveOnly),
        )
        .expect("empty bridge");

        let warning_snap = build_store_snapshot(
            1,
            "patch-warn-001",
            ModDependencyUpgradeVerdict::ApproveWithWarnings,
            ModDependencyRiskLevel::MinorUpgrade,
        );
        let err = bridge
            .apply_store_patch_snapshot(warning_snap, ModDependencyLockHotSwapFault::None)
            .expect_err("warning verdict blocked by StrictApproveOnly");
        assert!(matches!(
            err,
            ModDependencyLockRuntimeBridgeError::AuditVerdictRejected { .. }
        ));

        let mut tampered = build_store_snapshot(
            2,
            "patch-tamper-002",
            ModDependencyUpgradeVerdict::Approve,
            ModDependencyRiskLevel::Compatible,
        );
        tampered.baseline_lock_version = String::from("9.9.9");
        let err = bridge
            .apply_store_patch_snapshot(tampered, ModDependencyLockHotSwapFault::None)
            .expect_err("tampered snapshot must fail");
        assert!(matches!(
            err,
            ModDependencyLockRuntimeBridgeError::TamperedSnapshot { .. }
        ));
    }

    #[test]
    fn pie_session_isolates_mutations_and_restores_bit_exact_state() {
        let base = build_snapshot(&[("core_lib", "1.0.0", 0x11)]);
        let pie_mod =
            build_snapshot(&[("core_lib", "1.1.0", 0x12), ("pie_only_mod", "1.0.0", 0x33)]);
        let mut bridge = ModDependencyLockRuntimeBridge::new(
            base.clone(),
            ModDependencyLockRuntimePolicy::default(),
        )
        .expect("bootstrap");

        let pre_pie_hash = bridge.state_hash();
        let pre_pie_gen = bridge.runtime_generation();

        bridge.enter_pie_session().expect("enter PIE");
        assert!(bridge.is_pie_session_active());
        bridge
            .apply_target_snapshot(&pie_mod, 1)
            .expect("PIE hot-swap");
        assert!(bridge.is_mod_active("pie_only_mod"));
        assert_ne!(bridge.state_hash(), pre_pie_hash);

        bridge.exit_pie_session().expect("exit PIE");
        assert!(!bridge.is_pie_session_active());
        assert_eq!(bridge.state_hash(), pre_pie_hash);
        assert_eq!(bridge.runtime_generation(), pre_pie_gen);
        assert_eq!(bridge.active_lock_snapshot(), &base);
        assert!(!bridge.is_mod_active("pie_only_mod"));
    }

    #[test]
    fn diagnostic_snapshot_ron_and_json_roundtrip_and_tamper_detection() {
        let base = build_snapshot(&[("core_lib", "1.0.0", 0x11)]);
        let bridge =
            ModDependencyLockRuntimeBridge::new(base, ModDependencyLockRuntimePolicy::default())
                .expect("bootstrap");

        let snap = bridge.capture_snapshot();
        assert!(snap.verify_self_digest());

        let ron = snap.to_canonical_ron();
        let parsed_ron = ModDependencyLockRuntimeSnapshot::from_ron_str(&ron).expect("RON parse");
        assert_eq!(parsed_ron, snap);

        let json_pretty = snap.to_deterministic_json(true);
        let parsed_json =
            ModDependencyLockRuntimeSnapshot::from_json_str(&json_pretty).expect("JSON parse");
        assert_eq!(parsed_json, snap);

        let tampered_json =
            json_pretty.replace("\"runtime_generation\": 1", "\"runtime_generation\": 99");
        let err = ModDependencyLockRuntimeSnapshot::from_json_str(&tampered_json)
            .expect_err("tampered snapshot must fail digest check");
        assert!(matches!(
            err,
            ModDependencyLockRuntimeBridgeError::SelfDigestMismatch { .. }
        ));
    }
}
