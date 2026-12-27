use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_assets::{
    ModAuditPackageInput, ModId, ModPackageKind, ModSandboxAttestationBundle,
    ModSandboxAttestationDecision, ModSandboxAttestationDiagnosticKind,
    ModSandboxAttestationVerificationReport, ModSandboxAttestationVerifyOptions,
    ModSandboxQuotaError, ModSandboxQuotaPolicy, ModSandboxRevocationList,
    verify_mod_sandbox_attestation,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

pub const MOD_SANDBOX_ATTESTATION_BRIDGE_SCHEMA_VERSION: u32 = 1;

pub const MOD_SANDBOX_ATTESTATION_BRIDGE_PARTICIPANT_NAME: &str =
    "mod_sandbox_attestation_runtime_bridge";

pub const MOD_SANDBOX_ATTESTATION_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-sandbox-attestation-runtime-state:v1\0";

pub const MOD_SANDBOX_ATTESTATION_BRIDGE_PROJECTION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-sandbox-attestation-runtime-projection:v1\0";

pub const MOD_SANDBOX_ATTESTATION_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-sandbox-attestation-runtime-snapshot:v1\0";

pub const MOD_SANDBOX_ATTESTATION_BRIDGE_ADMISSION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-sandbox-attestation-admission-outcome:v1\0";

pub const MOD_SANDBOX_ATTESTATION_BRIDGE_RECONCILE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-sandbox-attestation-reconcile-outcome:v1\0";

pub const DEFAULT_MAX_ATTESTATION_BLOCKED_MODS: usize = 64;

pub const DEFAULT_MAX_ATTESTATION_AUDIT_EVENTS: usize = 128;

const MAX_ATTESTATION_BRIDGE_SERIALIZED_BYTES: usize = 8 * 1024 * 1024;
const MAX_PARSE_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModSandboxAttestationEnforcementMode {
    #[default]
    Strict,
    DegradeToSafeMode,
    CircuitBreak,
}

impl ModSandboxAttestationEnforcementMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::DegradeToSafeMode => "degrade_to_safe_mode",
            Self::CircuitBreak => "circuit_break",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, ModSandboxAttestationRuntimeBridgeError> {
        match raw {
            "strict" => Ok(Self::Strict),
            "degrade_to_safe_mode" => Ok(Self::DegradeToSafeMode),
            "circuit_break" => Ok(Self::CircuitBreak),
            other => Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("unknown ModSandboxAttestationEnforcementMode `{other}`"),
            }),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Strict => 0,
            Self::DegradeToSafeMode => 1,
            Self::CircuitBreak => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModAttestationRuntimeStatus {
    Active,
    ActiveWithWarnings,
    Degraded,
    Blocked,
}

impl ModAttestationRuntimeStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::ActiveWithWarnings => "active_with_warnings",
            Self::Degraded => "degraded",
            Self::Blocked => "blocked",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, ModSandboxAttestationRuntimeBridgeError> {
        match raw {
            "active" => Ok(Self::Active),
            "active_with_warnings" => Ok(Self::ActiveWithWarnings),
            "degraded" => Ok(Self::Degraded),
            "blocked" => Ok(Self::Blocked),
            other => Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("unknown ModAttestationRuntimeStatus `{other}`"),
            }),
        }
    }

    #[must_use]
    pub const fn is_admitted(self) -> bool {
        matches!(
            self,
            Self::Active | Self::ActiveWithWarnings | Self::Degraded
        )
    }

    #[must_use]
    pub const fn is_degraded(self) -> bool {
        matches!(self, Self::Degraded)
    }

    #[must_use]
    pub const fn is_blocked(self) -> bool {
        matches!(self, Self::Blocked)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Active => 0,
            Self::ActiveWithWarnings => 1,
            Self::Degraded => 2,
            Self::Blocked => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationAuditEventKind {
    ModAdmitted,
    ModAdmittedWithWarnings,
    ModDegraded,
    ModBlocked,
    ModRevokedAtRuntime,
    RevocationListUpdated,
    EpochAdvanced,
    PolicySwitched,
    HotReloadApplied,
    CircuitBreakerTripped,
    CircuitBreakerRejected,
    CircuitBreakerReset,
    BlockedRosterEvicted,
    BlockedModReleased,
}

impl ModSandboxAttestationAuditEventKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModAdmitted => "mod_admitted",
            Self::ModAdmittedWithWarnings => "mod_admitted_with_warnings",
            Self::ModDegraded => "mod_degraded",
            Self::ModBlocked => "mod_blocked",
            Self::ModRevokedAtRuntime => "mod_revoked_at_runtime",
            Self::RevocationListUpdated => "revocation_list_updated",
            Self::EpochAdvanced => "epoch_advanced",
            Self::PolicySwitched => "policy_switched",
            Self::HotReloadApplied => "hot_reload_applied",
            Self::CircuitBreakerTripped => "circuit_breaker_tripped",
            Self::CircuitBreakerRejected => "circuit_breaker_rejected",
            Self::CircuitBreakerReset => "circuit_breaker_reset",
            Self::BlockedRosterEvicted => "blocked_roster_evicted",
            Self::BlockedModReleased => "blocked_mod_released",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, ModSandboxAttestationRuntimeBridgeError> {
        match raw {
            "mod_admitted" => Ok(Self::ModAdmitted),
            "mod_admitted_with_warnings" => Ok(Self::ModAdmittedWithWarnings),
            "mod_degraded" => Ok(Self::ModDegraded),
            "mod_blocked" => Ok(Self::ModBlocked),
            "mod_revoked_at_runtime" => Ok(Self::ModRevokedAtRuntime),
            "revocation_list_updated" => Ok(Self::RevocationListUpdated),
            "epoch_advanced" => Ok(Self::EpochAdvanced),
            "policy_switched" => Ok(Self::PolicySwitched),
            "hot_reload_applied" => Ok(Self::HotReloadApplied),
            "circuit_breaker_tripped" => Ok(Self::CircuitBreakerTripped),
            "circuit_breaker_rejected" => Ok(Self::CircuitBreakerRejected),
            "circuit_breaker_reset" => Ok(Self::CircuitBreakerReset),
            "blocked_roster_evicted" => Ok(Self::BlockedRosterEvicted),
            "blocked_mod_released" => Ok(Self::BlockedModReleased),
            other => Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("unknown ModSandboxAttestationAuditEventKind `{other}`"),
            }),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::ModAdmitted => 0,
            Self::ModAdmittedWithWarnings => 1,
            Self::ModDegraded => 2,
            Self::ModBlocked => 3,
            Self::ModRevokedAtRuntime => 4,
            Self::RevocationListUpdated => 5,
            Self::EpochAdvanced => 6,
            Self::PolicySwitched => 7,
            Self::HotReloadApplied => 8,
            Self::CircuitBreakerTripped => 9,
            Self::CircuitBreakerRejected => 10,
            Self::CircuitBreakerReset => 11,
            Self::BlockedRosterEvicted => 12,
            Self::BlockedModReleased => 13,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxAttestationRuntimeBridgeError {
    InvalidPolicy {
        reason: String,
    },
    QuotaError {
        message: String,
    },
    DuplicateModInReloadBatch {
        mod_id: String,
    },
    EpochRegression {
        current_epoch: u64,
        requested_epoch: u64,
    },
    UnsupportedSchemaVersion {
        expected: u32,
        actual: u32,
    },
    SizeLimitExceeded {
        bytes: usize,
        max_bytes: usize,
    },
    Deserialize {
        message: String,
    },
    DigestMismatch {
        subject: &'static str,
        expected_hex: String,
        actual_hex: String,
    },
    PieSessionAlreadyActive,
    PieSessionNotActive,
}

impl fmt::Display for ModSandboxAttestationRuntimeBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy { reason } => {
                write!(
                    f,
                    "invalid mod sandbox attestation runtime policy: {reason}"
                )
            }
            Self::QuotaError { message } => write!(f, "mod sandbox quota error: {message}"),
            Self::DuplicateModInReloadBatch { mod_id } => {
                write!(
                    f,
                    "duplicate mod id `{mod_id}` in attestation hot-reload batch"
                )
            }
            Self::EpochRegression {
                current_epoch,
                requested_epoch,
            } => write!(
                f,
                "cannot regress runtime epoch from {current_epoch} to {requested_epoch}"
            ),
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported mod sandbox attestation runtime bridge schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "serialized payload size {bytes} bytes exceeds limit {max_bytes} bytes"
            ),
            Self::Deserialize { message } => write!(
                f,
                "failed to deserialize mod sandbox attestation runtime payload: {message}"
            ),
            Self::DigestMismatch {
                subject,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "{subject} digest mismatch: expected `{expected_hex}`, computed `{actual_hex}`"
            ),
            Self::PieSessionAlreadyActive => write!(
                f,
                "PIE session is already active on mod sandbox attestation bridge"
            ),
            Self::PieSessionNotActive => write!(
                f,
                "PIE session is not active on mod sandbox attestation bridge"
            ),
        }
    }
}

impl std::error::Error for ModSandboxAttestationRuntimeBridgeError {}

impl From<ModSandboxQuotaError> for ModSandboxAttestationRuntimeBridgeError {
    fn from(err: ModSandboxQuotaError) -> Self {
        Self::QuotaError {
            message: err.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationRuntimePolicy {
    pub enforcement_mode: ModSandboxAttestationEnforcementMode,
    pub allow_warnings: bool,
    pub expected_quota_policy: Option<ModSandboxQuotaPolicy>,
    pub circuit_breaker_threshold: Option<u32>,
    pub max_blocked_mods: usize,
    pub max_audit_events_len: usize,
}

impl Default for ModSandboxAttestationRuntimePolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl ModSandboxAttestationRuntimePolicy {
    #[must_use]
    pub fn strict() -> Self {
        Self {
            enforcement_mode: ModSandboxAttestationEnforcementMode::Strict,
            allow_warnings: true,
            expected_quota_policy: None,
            circuit_breaker_threshold: None,
            max_blocked_mods: DEFAULT_MAX_ATTESTATION_BLOCKED_MODS,
            max_audit_events_len: DEFAULT_MAX_ATTESTATION_AUDIT_EVENTS,
        }
    }

    #[must_use]
    pub fn degrade_to_safe_mode() -> Self {
        Self {
            enforcement_mode: ModSandboxAttestationEnforcementMode::DegradeToSafeMode,
            allow_warnings: true,
            expected_quota_policy: None,
            circuit_breaker_threshold: None,
            max_blocked_mods: DEFAULT_MAX_ATTESTATION_BLOCKED_MODS,
            max_audit_events_len: DEFAULT_MAX_ATTESTATION_AUDIT_EVENTS,
        }
    }

    #[must_use]
    pub fn circuit_break(threshold: u32) -> Self {
        Self {
            enforcement_mode: ModSandboxAttestationEnforcementMode::CircuitBreak,
            allow_warnings: true,
            expected_quota_policy: None,
            circuit_breaker_threshold: Some(threshold),
            max_blocked_mods: DEFAULT_MAX_ATTESTATION_BLOCKED_MODS,
            max_audit_events_len: DEFAULT_MAX_ATTESTATION_AUDIT_EVENTS,
        }
    }

    #[must_use]
    pub const fn with_enforcement_mode(
        mut self,
        mode: ModSandboxAttestationEnforcementMode,
    ) -> Self {
        self.enforcement_mode = mode;
        self
    }

    #[must_use]
    pub const fn with_allow_warnings(mut self, allow_warnings: bool) -> Self {
        self.allow_warnings = allow_warnings;
        self
    }

    #[must_use]
    pub fn with_expected_quota_policy(mut self, policy: Option<ModSandboxQuotaPolicy>) -> Self {
        self.expected_quota_policy = policy;
        self
    }

    #[must_use]
    pub const fn with_circuit_breaker_threshold(mut self, threshold: Option<u32>) -> Self {
        self.circuit_breaker_threshold = threshold;
        self
    }

    #[must_use]
    pub const fn with_max_blocked_mods(mut self, max_blocked_mods: usize) -> Self {
        self.max_blocked_mods = max_blocked_mods;
        self
    }

    #[must_use]
    pub const fn with_max_audit_events_len(mut self, max_audit_events_len: usize) -> Self {
        self.max_audit_events_len = max_audit_events_len;
        self
    }

    pub fn validate(&self) -> Result<(), ModSandboxAttestationRuntimeBridgeError> {
        if let Some(quota) = &self.expected_quota_policy {
            quota.validate()?;
        }
        if self.max_blocked_mods == 0 {
            return Err(ModSandboxAttestationRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_blocked_mods must be greater than 0"),
            });
        }
        if self.circuit_breaker_threshold == Some(0) {
            return Err(ModSandboxAttestationRuntimeBridgeError::InvalidPolicy {
                reason: String::from("circuit_breaker_threshold must be greater than 0 when set"),
            });
        }
        if self.enforcement_mode == ModSandboxAttestationEnforcementMode::CircuitBreak
            && self.circuit_breaker_threshold.is_none()
        {
            return Err(ModSandboxAttestationRuntimeBridgeError::InvalidPolicy {
                reason: String::from(
                    "circuit_breaker_threshold must be set when enforcement_mode is CircuitBreak",
                ),
            });
        }
        Ok(())
    }

    #[must_use]
    pub fn canonicalized(&self) -> Self {
        let mut cloned = self.clone();
        cloned.expected_quota_policy = self
            .expected_quota_policy
            .as_ref()
            .map(ModSandboxQuotaPolicy::canonicalized);
        cloned
    }

    #[must_use]
    pub fn expected_quota_policy_digest_hex(&self) -> Option<String> {
        self.expected_quota_policy
            .as_ref()
            .map(|p| p.canonicalized().digest_hex())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationAdmissionInput {
    pub bundle: ModSandboxAttestationBundle,
    pub expected_package_digest_blake3: Option<[u8; 32]>,
    pub expected_package_input: Option<ModAuditPackageInput>,
}

impl ModSandboxAttestationAdmissionInput {
    #[must_use]
    pub const fn new(bundle: ModSandboxAttestationBundle) -> Self {
        Self {
            bundle,
            expected_package_digest_blake3: None,
            expected_package_input: None,
        }
    }

    #[must_use]
    pub const fn with_expected_package_digest(mut self, digest_blake3: [u8; 32]) -> Self {
        self.expected_package_digest_blake3 = Some(digest_blake3);
        self
    }

    #[must_use]
    pub fn with_expected_package_input(mut self, input: ModAuditPackageInput) -> Self {
        self.expected_package_input = Some(input);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveAttestedModRecord {
    pub mod_id: String,
    pub package_kind: ModPackageKind,
    pub issuer_id: String,
    pub issued_epoch: u64,
    pub valid_until_epoch: u64,
    pub status: ModAttestationRuntimeStatus,
    pub decision: ModSandboxAttestationDecision,
    pub warning_count: u64,
    pub error_count: u64,
    pub last_verified_tick: u64,
    pub last_verified_epoch: u64,
    pub attestation_digest_hex: String,
    pub package_digest_hex: String,
    pub report_digest_hex: String,
    pub diagnostic_kinds: Vec<ModSandboxAttestationDiagnosticKind>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedAttestedModRecord {
    pub mod_id: String,
    pub package_kind: ModPackageKind,
    pub issuer_id: String,
    pub block_sequence: u64,
    pub blocked_at_tick: u64,
    pub blocked_at_epoch: u64,
    pub enforcement_mode: ModSandboxAttestationEnforcementMode,
    pub warning_count: u64,
    pub error_count: u64,
    pub revoked: bool,
    pub circuit_breaker_blocked: bool,
    pub attestation_digest_hex: String,
    pub package_digest_hex: String,
    pub report_digest_hex: String,
    pub diagnostic_kinds: Vec<ModSandboxAttestationDiagnosticKind>,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ModSandboxAttestationRuntimeStats {
    pub total_verifications: u64,
    pub active_admissions: u64,
    pub active_with_warnings_admissions: u64,
    pub degraded_admissions: u64,
    pub blocked_admissions: u64,
    pub runtime_revocations: u64,
    pub revocation_updates: u64,
    pub epoch_advances: u64,
    pub policy_switches: u64,
    pub hot_reloads: u64,
    pub circuit_breaker_trips: u64,
    pub circuit_breaker_rejections: u64,
    pub blocked_evictions: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationAuditEvent {
    pub sequence: u64,
    pub tick: u64,
    pub epoch: u64,
    pub kind: ModSandboxAttestationAuditEventKind,
    pub mod_id: Option<String>,
    pub severity: String,
    pub code: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationAdmissionOutcome {
    pub schema_version: u32,
    pub runtime_generation: u64,
    pub tick: u64,
    pub current_epoch: u64,
    pub mod_id: String,
    pub package_kind: ModPackageKind,
    pub enforcement_mode: ModSandboxAttestationEnforcementMode,
    pub status: ModAttestationRuntimeStatus,
    pub verification_report: ModSandboxAttestationVerificationReport,
    pub circuit_breaker_tripped: bool,
    pub evicted_blocked_mod_id: Option<String>,
    pub state_digest_blake3: [u8; 32],
    pub outcome_digest_blake3: [u8; 32],
}

impl ModSandboxAttestationAdmissionOutcome {
    #[must_use]
    pub const fn is_admitted(&self) -> bool {
        self.status.is_admitted()
    }

    #[must_use]
    pub const fn is_degraded(&self) -> bool {
        self.status.is_degraded()
    }

    #[must_use]
    pub const fn is_blocked(&self) -> bool {
        self.status.is_blocked()
    }

    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    #[must_use]
    pub fn outcome_digest_hex(&self) -> String {
        hash_to_hex(&self.outcome_digest_blake3)
    }

    pub fn to_canonical_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_admission_outcome_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_canonical_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_json_into(&mut out, pretty);
        out
    }

    pub fn to_canonical_ron_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = RonWriter::new(out, pretty);
        write_admission_outcome_ron(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_canonical_ron(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out, pretty);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationReconcileOutcome {
    pub schema_version: u32,
    pub runtime_generation_before: u64,
    pub runtime_generation_after: u64,
    pub tick: u64,
    pub current_epoch: u64,
    pub enforcement_mode_before: ModSandboxAttestationEnforcementMode,
    pub enforcement_mode_after: ModSandboxAttestationEnforcementMode,
    pub active_mod_ids: Vec<String>,
    pub degraded_mod_ids: Vec<String>,
    pub blocked_mod_ids: Vec<String>,
    pub newly_revoked_mod_ids: Vec<String>,
    pub circuit_breaker_tripped: bool,
    pub state_digest_before: [u8; 32],
    pub state_digest_after: [u8; 32],
    pub reconcile_digest_blake3: [u8; 32],
}

impl ModSandboxAttestationReconcileOutcome {
    #[must_use]
    pub fn state_digest_after_hex(&self) -> String {
        hash_to_hex(&self.state_digest_after)
    }

    #[must_use]
    pub fn reconcile_digest_hex(&self) -> String {
        hash_to_hex(&self.reconcile_digest_blake3)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationRuntimeProjection {
    pub schema_version: u32,
    pub runtime_generation: u64,
    pub current_epoch: u64,
    pub in_pie_session: bool,
    pub enforcement_mode: ModSandboxAttestationEnforcementMode,
    pub allow_warnings: bool,
    pub expected_quota_policy_digest_hex: Option<String>,
    pub circuit_breaker_threshold: Option<u32>,
    pub circuit_breaker_tripped: bool,
    pub consecutive_violation_count: u32,
    pub revocation_digest_hex: String,
    pub active_mod_ids: Vec<String>,
    pub degraded_mod_ids: Vec<String>,
    pub blocked_mod_ids: Vec<String>,
    pub stats: ModSandboxAttestationRuntimeStats,
    pub state_digest_hex: String,
    pub projection_digest_blake3: [u8; 32],
    pub projection_digest_hex: String,
}

impl ModSandboxAttestationRuntimeProjection {
    pub fn validate_integrity(&self) -> Result<(), ModSandboxAttestationRuntimeBridgeError> {
        if self.schema_version != MOD_SANDBOX_ATTESTATION_BRIDGE_SCHEMA_VERSION {
            return Err(
                ModSandboxAttestationRuntimeBridgeError::UnsupportedSchemaVersion {
                    expected: MOD_SANDBOX_ATTESTATION_BRIDGE_SCHEMA_VERSION,
                    actual: self.schema_version,
                },
            );
        }
        let computed = compute_projection_digest(self);
        let computed_hex = hash_to_hex(&computed);
        if computed != self.projection_digest_blake3 || computed_hex != self.projection_digest_hex {
            return Err(ModSandboxAttestationRuntimeBridgeError::DigestMismatch {
                subject: "mod sandbox attestation runtime projection",
                expected_hex: self.projection_digest_hex.clone(),
                actual_hex: computed_hex,
            });
        }
        Ok(())
    }

    pub fn to_canonical_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_projection_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_canonical_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_json_into(&mut out, pretty);
        out
    }

    pub fn from_canonical_json(
        input: &str,
    ) -> Result<Self, ModSandboxAttestationRuntimeBridgeError> {
        check_serialized_size(input)?;
        let value = parse_json_str(input)?;
        let projection = decode_projection_value(&value)?;
        projection.validate_integrity()?;
        Ok(projection)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = RonWriter::new(out, pretty);
        write_projection_ron(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_canonical_ron(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out, pretty);
        out
    }

    pub fn from_canonical_ron(
        input: &str,
    ) -> Result<Self, ModSandboxAttestationRuntimeBridgeError> {
        check_serialized_size(input)?;
        let value = parse_ron_str(input)?;
        let projection = decode_projection_value(&value)?;
        projection.validate_integrity()?;
        Ok(projection)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationRuntimeSnapshot {
    pub schema_version: u32,
    pub runtime_generation: u64,
    pub event_sequence: u64,
    pub current_epoch: u64,
    pub in_pie_session: bool,
    pub enforcement_mode: ModSandboxAttestationEnforcementMode,
    pub allow_warnings: bool,
    pub expected_quota_policy_digest_hex: Option<String>,
    pub circuit_breaker_threshold: Option<u32>,
    pub circuit_breaker_tripped: bool,
    pub consecutive_violation_count: u32,
    pub max_blocked_mods: usize,
    pub max_audit_events_len: usize,
    pub revocations: ModSandboxRevocationList,
    pub revocation_digest_hex: String,
    pub active_mods: BTreeMap<String, ActiveAttestedModRecord>,
    pub degraded_mods: BTreeMap<String, ActiveAttestedModRecord>,
    pub blocked_mods: BTreeMap<String, BlockedAttestedModRecord>,
    pub stats: ModSandboxAttestationRuntimeStats,
    pub audit_events: Vec<ModSandboxAttestationAuditEvent>,
    pub state_digest_hex: String,
    pub snapshot_digest_blake3: [u8; 32],
    pub snapshot_digest_hex: String,
}

impl ModSandboxAttestationRuntimeSnapshot {
    pub fn validate_integrity(&self) -> Result<(), ModSandboxAttestationRuntimeBridgeError> {
        if self.schema_version != MOD_SANDBOX_ATTESTATION_BRIDGE_SCHEMA_VERSION {
            return Err(
                ModSandboxAttestationRuntimeBridgeError::UnsupportedSchemaVersion {
                    expected: MOD_SANDBOX_ATTESTATION_BRIDGE_SCHEMA_VERSION,
                    actual: self.schema_version,
                },
            );
        }
        let computed = compute_snapshot_digest(self);
        let computed_hex = hash_to_hex(&computed);
        if computed != self.snapshot_digest_blake3 || computed_hex != self.snapshot_digest_hex {
            return Err(ModSandboxAttestationRuntimeBridgeError::DigestMismatch {
                subject: "mod sandbox attestation runtime snapshot",
                expected_hex: self.snapshot_digest_hex.clone(),
                actual_hex: computed_hex,
            });
        }
        Ok(())
    }

    pub fn to_canonical_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_snapshot_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_canonical_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(1024);
        self.to_canonical_json_into(&mut out, pretty);
        out
    }

    pub fn from_canonical_json(
        input: &str,
    ) -> Result<Self, ModSandboxAttestationRuntimeBridgeError> {
        check_serialized_size(input)?;
        let value = parse_json_str(input)?;
        let snapshot = decode_snapshot_value(&value)?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = RonWriter::new(out, pretty);
        write_snapshot_ron(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_canonical_ron(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out, pretty);
        out
    }

    pub fn from_canonical_ron(
        input: &str,
    ) -> Result<Self, ModSandboxAttestationRuntimeBridgeError> {
        check_serialized_size(input)?;
        let value = parse_ron_str(input)?;
        let snapshot = decode_snapshot_value(&value)?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }
}

#[derive(Debug, Clone)]
struct AttestationBridgePieSnapshot {
    policy: ModSandboxAttestationRuntimePolicy,
    expected_quota_policy_digest_hex: Option<String>,
    current_epoch: u64,
    runtime_generation: u64,
    event_sequence: u64,
    block_sequence: u64,
    circuit_breaker_tripped: bool,
    consecutive_violation_count: u32,
    revocations: ModSandboxRevocationList,
    revocation_digest_hex: String,
    registered_inputs: BTreeMap<String, ModSandboxAttestationAdmissionInput>,
    active_mods: BTreeMap<String, ActiveAttestedModRecord>,
    degraded_mods: BTreeMap<String, ActiveAttestedModRecord>,
    blocked_mods: BTreeMap<String, BlockedAttestedModRecord>,
    stats: ModSandboxAttestationRuntimeStats,
    audit_events: Vec<ModSandboxAttestationAuditEvent>,
    state_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct ModSandboxAttestationRuntimeBridge {
    policy: ModSandboxAttestationRuntimePolicy,
    expected_quota_policy_digest_hex: Option<String>,
    current_epoch: u64,
    runtime_generation: u64,
    event_sequence: u64,
    block_sequence: u64,
    circuit_breaker_tripped: bool,
    consecutive_violation_count: u32,
    revocations: ModSandboxRevocationList,
    revocation_digest_hex: String,
    registered_inputs: BTreeMap<String, ModSandboxAttestationAdmissionInput>,
    active_mods: BTreeMap<String, ActiveAttestedModRecord>,
    degraded_mods: BTreeMap<String, ActiveAttestedModRecord>,
    blocked_mods: BTreeMap<String, BlockedAttestedModRecord>,
    stats: ModSandboxAttestationRuntimeStats,
    audit_events: Vec<ModSandboxAttestationAuditEvent>,
    state_digest_blake3: [u8; 32],
    pie_snapshot: Option<AttestationBridgePieSnapshot>,
}

impl ModSandboxAttestationRuntimeBridge {
    pub fn new(
        current_epoch: u64,
        policy: ModSandboxAttestationRuntimePolicy,
    ) -> Result<Self, ModSandboxAttestationRuntimeBridgeError> {
        let canonical = policy.canonicalized();
        canonical.validate()?;
        let expected_quota_policy_digest_hex = canonical.expected_quota_policy_digest_hex();
        let revocations = ModSandboxRevocationList::new();
        let revocation_digest_hex = hash_to_hex(&compute_revocation_digest(&revocations));
        let mut bridge = Self {
            policy: canonical,
            expected_quota_policy_digest_hex,
            current_epoch,
            runtime_generation: 0,
            event_sequence: 0,
            block_sequence: 0,
            circuit_breaker_tripped: false,
            consecutive_violation_count: 0,
            revocations,
            revocation_digest_hex,
            registered_inputs: BTreeMap::new(),
            active_mods: BTreeMap::new(),
            degraded_mods: BTreeMap::new(),
            blocked_mods: BTreeMap::new(),
            stats: ModSandboxAttestationRuntimeStats::default(),
            audit_events: Vec::new(),
            state_digest_blake3: [0_u8; 32],
            pie_snapshot: None,
        };
        bridge.refresh_state_digest();
        Ok(bridge)
    }

    pub fn with_default_policy(
        current_epoch: u64,
    ) -> Result<Self, ModSandboxAttestationRuntimeBridgeError> {
        Self::new(current_epoch, ModSandboxAttestationRuntimePolicy::default())
    }

    #[must_use]
    pub const fn policy(&self) -> &ModSandboxAttestationRuntimePolicy {
        &self.policy
    }

    #[must_use]
    pub const fn enforcement_mode(&self) -> ModSandboxAttestationEnforcementMode {
        self.policy.enforcement_mode
    }

    #[must_use]
    pub const fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    #[must_use]
    pub const fn runtime_generation(&self) -> u64 {
        self.runtime_generation
    }

    #[must_use]
    pub const fn is_circuit_breaker_tripped(&self) -> bool {
        self.circuit_breaker_tripped
    }

    #[must_use]
    pub const fn consecutive_violation_count(&self) -> u32 {
        self.consecutive_violation_count
    }

    #[must_use]
    pub const fn revocations(&self) -> &ModSandboxRevocationList {
        &self.revocations
    }

    #[must_use]
    pub fn revocation_digest_hex(&self) -> &str {
        &self.revocation_digest_hex
    }

    #[must_use]
    pub const fn active_mods(&self) -> &BTreeMap<String, ActiveAttestedModRecord> {
        &self.active_mods
    }

    #[must_use]
    pub fn active_mod(&self, mod_id: &str) -> Option<&ActiveAttestedModRecord> {
        self.active_mods.get(mod_id)
    }

    #[must_use]
    pub fn is_mod_active(&self, mod_id: &str) -> bool {
        self.active_mods.contains_key(mod_id)
    }

    #[must_use]
    pub const fn degraded_mods(&self) -> &BTreeMap<String, ActiveAttestedModRecord> {
        &self.degraded_mods
    }

    #[must_use]
    pub fn degraded_mod(&self, mod_id: &str) -> Option<&ActiveAttestedModRecord> {
        self.degraded_mods.get(mod_id)
    }

    #[must_use]
    pub fn is_mod_degraded(&self, mod_id: &str) -> bool {
        self.degraded_mods.contains_key(mod_id)
    }

    #[must_use]
    pub const fn blocked_mods(&self) -> &BTreeMap<String, BlockedAttestedModRecord> {
        &self.blocked_mods
    }

    #[must_use]
    pub fn blocked_mod(&self, mod_id: &str) -> Option<&BlockedAttestedModRecord> {
        self.blocked_mods.get(mod_id)
    }

    #[must_use]
    pub fn is_mod_blocked(&self, mod_id: &str) -> bool {
        self.blocked_mods.contains_key(mod_id)
    }

    #[must_use]
    pub const fn stats(&self) -> &ModSandboxAttestationRuntimeStats {
        &self.stats
    }

    #[must_use]
    pub fn audit_events(&self) -> &[ModSandboxAttestationAuditEvent] {
        &self.audit_events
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
    pub const fn is_in_pie_session(&self) -> bool {
        self.pie_snapshot.is_some()
    }

    pub fn enter_pie_session(
        &mut self,
    ) -> Result<[u8; 32], ModSandboxAttestationRuntimeBridgeError> {
        if self.pie_snapshot.is_some() {
            return Err(ModSandboxAttestationRuntimeBridgeError::PieSessionAlreadyActive);
        }
        let pre_pie_digest = self.state_digest_blake3;
        self.capture_pie_snapshot();
        Ok(pre_pie_digest)
    }

    pub fn exit_pie_session(
        &mut self,
    ) -> Result<[u8; 32], ModSandboxAttestationRuntimeBridgeError> {
        if self.pie_snapshot.is_none() {
            return Err(ModSandboxAttestationRuntimeBridgeError::PieSessionNotActive);
        }
        self.restore_pie_snapshot();
        Ok(self.state_digest_blake3)
    }

    pub fn admit_attestation(
        &mut self,
        tick: u64,
        input: ModSandboxAttestationAdmissionInput,
    ) -> ModSandboxAttestationAdmissionOutcome {
        let mut shadow = self.clone_without_pie();
        let (status, verification_report, evicted_blocked_mod_id) =
            shadow.evaluate_and_apply_single(tick, input, false);
        shadow.runtime_generation = shadow.runtime_generation.saturating_add(1);
        shadow.refresh_state_digest();

        let runtime_generation = shadow.runtime_generation;
        let current_epoch = shadow.current_epoch;
        let mod_id = verification_report.mod_id.as_str().to_owned();
        let package_kind = verification_report.package_kind;
        let enforcement_mode = shadow.policy.enforcement_mode;
        let circuit_breaker_tripped = shadow.circuit_breaker_tripped;
        let state_digest_blake3 = shadow.state_digest_blake3;

        let outcome_digest_blake3 = compute_admission_outcome_digest(
            runtime_generation,
            tick,
            current_epoch,
            &mod_id,
            package_kind,
            enforcement_mode,
            status,
            &verification_report.report_digest_blake3,
            circuit_breaker_tripped,
            evicted_blocked_mod_id.as_deref(),
            &state_digest_blake3,
        );

        self.commit_shadow(shadow);

        ModSandboxAttestationAdmissionOutcome {
            schema_version: MOD_SANDBOX_ATTESTATION_BRIDGE_SCHEMA_VERSION,
            runtime_generation,
            tick,
            current_epoch,
            mod_id,
            package_kind,
            enforcement_mode,
            status,
            verification_report,
            circuit_breaker_tripped,
            evicted_blocked_mod_id,
            state_digest_blake3,
            outcome_digest_blake3,
        }
    }

    pub fn hot_reload_attestations<I>(
        &mut self,
        tick: u64,
        inputs: I,
    ) -> Result<ModSandboxAttestationReconcileOutcome, ModSandboxAttestationRuntimeBridgeError>
    where
        I: IntoIterator<Item = ModSandboxAttestationAdmissionInput>,
    {
        let mut ordered = BTreeMap::new();
        for input in inputs {
            let key = input.bundle.mod_id.as_str().to_owned();
            if ordered.contains_key(&key) {
                return Err(
                    ModSandboxAttestationRuntimeBridgeError::DuplicateModInReloadBatch {
                        mod_id: key,
                    },
                );
            }
            ordered.insert(key, input);
        }

        let generation_before = self.runtime_generation;
        let mode_before = self.policy.enforcement_mode;
        let state_digest_before = self.state_digest_blake3;
        let previously_admitted: BTreeSet<String> = self
            .active_mods
            .keys()
            .chain(self.degraded_mods.keys())
            .cloned()
            .collect();

        let mut shadow = self.clone_without_pie();
        shadow.stats.hot_reloads = shadow.stats.hot_reloads.saturating_add(1);
        let ordered_vec: Vec<ModSandboxAttestationAdmissionInput> = ordered.into_values().collect();
        let (active_mod_ids, degraded_mod_ids, blocked_mod_ids, newly_revoked_mod_ids) =
            shadow.reconcile_inputs(tick, ordered_vec, &previously_admitted, false);

        shadow.push_audit_event(
            tick,
            ModSandboxAttestationAuditEventKind::HotReloadApplied,
            None,
            "info",
            "MOD_ATTESTATION_HOT_RELOAD_APPLIED",
            format!(
                "reloaded attestation set at epoch {} under mode `{}` (active={}, degraded={}, blocked={})",
                shadow.current_epoch,
                shadow.policy.enforcement_mode.as_str(),
                active_mod_ids.len(),
                degraded_mod_ids.len(),
                blocked_mod_ids.len()
            ),
        );
        shadow.runtime_generation = shadow.runtime_generation.saturating_add(1);
        shadow.refresh_state_digest();

        let outcome = build_reconcile_outcome(
            generation_before,
            shadow.runtime_generation,
            tick,
            shadow.current_epoch,
            mode_before,
            shadow.policy.enforcement_mode,
            active_mod_ids,
            degraded_mod_ids,
            blocked_mod_ids,
            newly_revoked_mod_ids,
            shadow.circuit_breaker_tripped,
            state_digest_before,
            shadow.state_digest_blake3,
        );
        self.commit_shadow(shadow);
        Ok(outcome)
    }

    pub fn apply_revocation_list(
        &mut self,
        tick: u64,
        revocations: ModSandboxRevocationList,
    ) -> ModSandboxAttestationReconcileOutcome {
        let normalized = canonicalize_revocations(revocations);
        let generation_before = self.runtime_generation;
        let mode_before = self.policy.enforcement_mode;
        let state_digest_before = self.state_digest_blake3;
        let previously_admitted: BTreeSet<String> = self
            .active_mods
            .keys()
            .chain(self.degraded_mods.keys())
            .cloned()
            .collect();

        let mut shadow = self.clone_without_pie();
        shadow.revocations = normalized;
        shadow.revocation_digest_hex = hash_to_hex(&compute_revocation_digest(&shadow.revocations));
        shadow.stats.revocation_updates = shadow.stats.revocation_updates.saturating_add(1);

        let inputs: Vec<ModSandboxAttestationAdmissionInput> =
            shadow.registered_inputs.values().cloned().collect();
        let (active_mod_ids, degraded_mod_ids, blocked_mod_ids, newly_revoked_mod_ids) =
            shadow.reconcile_inputs(tick, inputs, &previously_admitted, true);

        shadow.push_audit_event(
            tick,
            ModSandboxAttestationAuditEventKind::RevocationListUpdated,
            None,
            if newly_revoked_mod_ids.is_empty() {
                "info"
            } else {
                "warning"
            },
            "MOD_ATTESTATION_REVOCATION_LIST_UPDATED",
            format!(
                "applied revocation list `{}` (newly_revoked={}, active={}, degraded={}, blocked={})",
                &shadow.revocation_digest_hex[..16],
                newly_revoked_mod_ids.len(),
                active_mod_ids.len(),
                degraded_mod_ids.len(),
                blocked_mod_ids.len()
            ),
        );
        shadow.runtime_generation = shadow.runtime_generation.saturating_add(1);
        shadow.refresh_state_digest();

        let outcome = build_reconcile_outcome(
            generation_before,
            shadow.runtime_generation,
            tick,
            shadow.current_epoch,
            mode_before,
            shadow.policy.enforcement_mode,
            active_mod_ids,
            degraded_mod_ids,
            blocked_mod_ids,
            newly_revoked_mod_ids,
            shadow.circuit_breaker_tripped,
            state_digest_before,
            shadow.state_digest_blake3,
        );
        self.commit_shadow(shadow);
        outcome
    }

    pub fn revoke_mod_id(
        &mut self,
        tick: u64,
        mod_id: ModId,
    ) -> ModSandboxAttestationReconcileOutcome {
        let next = self.revocations.clone().revoke_mod_id(mod_id);
        self.apply_revocation_list(tick, next)
    }

    pub fn revoke_attestation_digest(
        &mut self,
        tick: u64,
        digest_hex: impl Into<String>,
    ) -> ModSandboxAttestationReconcileOutcome {
        let next = self
            .revocations
            .clone()
            .revoke_attestation_digest(digest_hex);
        self.apply_revocation_list(tick, next)
    }

    pub fn revoke_package_digest(
        &mut self,
        tick: u64,
        digest_hex: impl Into<String>,
    ) -> ModSandboxAttestationReconcileOutcome {
        let next = self.revocations.clone().revoke_package_digest(digest_hex);
        self.apply_revocation_list(tick, next)
    }

    pub fn revoke_issuer(
        &mut self,
        tick: u64,
        issuer_id: impl Into<String>,
    ) -> ModSandboxAttestationReconcileOutcome {
        let next = self.revocations.clone().revoke_issuer(issuer_id);
        self.apply_revocation_list(tick, next)
    }

    pub fn advance_epoch(
        &mut self,
        tick: u64,
        new_epoch: u64,
    ) -> Result<ModSandboxAttestationReconcileOutcome, ModSandboxAttestationRuntimeBridgeError>
    {
        if new_epoch < self.current_epoch {
            return Err(ModSandboxAttestationRuntimeBridgeError::EpochRegression {
                current_epoch: self.current_epoch,
                requested_epoch: new_epoch,
            });
        }

        let generation_before = self.runtime_generation;
        let mode_before = self.policy.enforcement_mode;
        let state_digest_before = self.state_digest_blake3;
        let previously_admitted: BTreeSet<String> = self
            .active_mods
            .keys()
            .chain(self.degraded_mods.keys())
            .cloned()
            .collect();

        let mut shadow = self.clone_without_pie();
        let prev_epoch = shadow.current_epoch;
        shadow.current_epoch = new_epoch;
        shadow.stats.epoch_advances = shadow.stats.epoch_advances.saturating_add(1);

        let inputs: Vec<ModSandboxAttestationAdmissionInput> =
            shadow.registered_inputs.values().cloned().collect();
        let (active_mod_ids, degraded_mod_ids, blocked_mod_ids, newly_revoked_mod_ids) =
            shadow.reconcile_inputs(tick, inputs, &previously_admitted, false);

        shadow.push_audit_event(
            tick,
            ModSandboxAttestationAuditEventKind::EpochAdvanced,
            None,
            "info",
            "MOD_ATTESTATION_EPOCH_ADVANCED",
            format!(
                "advanced attestation epoch {prev_epoch} -> {new_epoch} (active={}, degraded={}, blocked={})",
                active_mod_ids.len(),
                degraded_mod_ids.len(),
                blocked_mod_ids.len()
            ),
        );
        shadow.runtime_generation = shadow.runtime_generation.saturating_add(1);
        shadow.refresh_state_digest();

        let outcome = build_reconcile_outcome(
            generation_before,
            shadow.runtime_generation,
            tick,
            shadow.current_epoch,
            mode_before,
            shadow.policy.enforcement_mode,
            active_mod_ids,
            degraded_mod_ids,
            blocked_mod_ids,
            newly_revoked_mod_ids,
            shadow.circuit_breaker_tripped,
            state_digest_before,
            shadow.state_digest_blake3,
        );
        self.commit_shadow(shadow);
        Ok(outcome)
    }

    pub fn switch_policy(
        &mut self,
        tick: u64,
        new_policy: ModSandboxAttestationRuntimePolicy,
    ) -> Result<ModSandboxAttestationReconcileOutcome, ModSandboxAttestationRuntimeBridgeError>
    {
        let canonical = new_policy.canonicalized();
        canonical.validate()?;

        let generation_before = self.runtime_generation;
        let mode_before = self.policy.enforcement_mode;
        let state_digest_before = self.state_digest_blake3;
        let previously_admitted: BTreeSet<String> = self
            .active_mods
            .keys()
            .chain(self.degraded_mods.keys())
            .cloned()
            .collect();

        let mut shadow = self.clone_without_pie();
        shadow.expected_quota_policy_digest_hex = canonical.expected_quota_policy_digest_hex();
        shadow.policy = canonical;
        shadow.stats.policy_switches = shadow.stats.policy_switches.saturating_add(1);

        let inputs: Vec<ModSandboxAttestationAdmissionInput> =
            shadow.registered_inputs.values().cloned().collect();
        let (active_mod_ids, degraded_mod_ids, blocked_mod_ids, newly_revoked_mod_ids) =
            shadow.reconcile_inputs(tick, inputs, &previously_admitted, false);

        shadow.push_audit_event(
            tick,
            ModSandboxAttestationAuditEventKind::PolicySwitched,
            None,
            "info",
            "MOD_ATTESTATION_POLICY_SWITCHED",
            format!(
                "switched enforcement mode `{}` -> `{}` (active={}, degraded={}, blocked={})",
                mode_before.as_str(),
                shadow.policy.enforcement_mode.as_str(),
                active_mod_ids.len(),
                degraded_mod_ids.len(),
                blocked_mod_ids.len()
            ),
        );
        shadow.runtime_generation = shadow.runtime_generation.saturating_add(1);
        shadow.refresh_state_digest();

        let outcome = build_reconcile_outcome(
            generation_before,
            shadow.runtime_generation,
            tick,
            shadow.current_epoch,
            mode_before,
            shadow.policy.enforcement_mode,
            active_mod_ids,
            degraded_mod_ids,
            blocked_mod_ids,
            newly_revoked_mod_ids,
            shadow.circuit_breaker_tripped,
            state_digest_before,
            shadow.state_digest_blake3,
        );
        self.commit_shadow(shadow);
        Ok(outcome)
    }

    pub fn reset_circuit_breaker(&mut self, tick: u64) -> bool {
        if !self.circuit_breaker_tripped && self.consecutive_violation_count == 0 {
            return false;
        }
        self.circuit_breaker_tripped = false;
        self.consecutive_violation_count = 0;
        self.push_audit_event(
            tick,
            ModSandboxAttestationAuditEventKind::CircuitBreakerReset,
            None,
            "info",
            "MOD_ATTESTATION_CIRCUIT_BREAKER_RESET",
            String::from("reset attestation circuit breaker and consecutive violation counter"),
        );
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.refresh_state_digest();
        true
    }

    pub fn release_blocked_mod(&mut self, tick: u64, mod_id: &str) -> bool {
        if self.blocked_mods.remove(mod_id).is_none() {
            return false;
        }
        self.registered_inputs.remove(mod_id);
        self.push_audit_event(
            tick,
            ModSandboxAttestationAuditEventKind::BlockedModReleased,
            Some(mod_id.to_owned()),
            "info",
            "MOD_ATTESTATION_BLOCKED_MOD_RELEASED",
            format!("released mod `{mod_id}` from attestation blocked roster"),
        );
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.refresh_state_digest();
        true
    }

    #[must_use]
    pub fn export_projection(&self) -> ModSandboxAttestationRuntimeProjection {
        let mut projection = ModSandboxAttestationRuntimeProjection {
            schema_version: MOD_SANDBOX_ATTESTATION_BRIDGE_SCHEMA_VERSION,
            runtime_generation: self.runtime_generation,
            current_epoch: self.current_epoch,
            in_pie_session: self.is_in_pie_session(),
            enforcement_mode: self.policy.enforcement_mode,
            allow_warnings: self.policy.allow_warnings,
            expected_quota_policy_digest_hex: self.expected_quota_policy_digest_hex.clone(),
            circuit_breaker_threshold: self.policy.circuit_breaker_threshold,
            circuit_breaker_tripped: self.circuit_breaker_tripped,
            consecutive_violation_count: self.consecutive_violation_count,
            revocation_digest_hex: self.revocation_digest_hex.clone(),
            active_mod_ids: self.active_mods.keys().cloned().collect(),
            degraded_mod_ids: self.degraded_mods.keys().cloned().collect(),
            blocked_mod_ids: self.blocked_mods.keys().cloned().collect(),
            stats: self.stats,
            state_digest_hex: hash_to_hex(&self.state_digest_blake3),
            projection_digest_blake3: [0_u8; 32],
            projection_digest_hex: String::new(),
        };
        let digest = compute_projection_digest(&projection);
        projection.projection_digest_blake3 = digest;
        projection.projection_digest_hex = hash_to_hex(&digest);
        projection
    }

    #[must_use]
    pub fn export_snapshot(&self) -> ModSandboxAttestationRuntimeSnapshot {
        let mut snapshot = ModSandboxAttestationRuntimeSnapshot {
            schema_version: MOD_SANDBOX_ATTESTATION_BRIDGE_SCHEMA_VERSION,
            runtime_generation: self.runtime_generation,
            event_sequence: self.event_sequence,
            current_epoch: self.current_epoch,
            in_pie_session: self.is_in_pie_session(),
            enforcement_mode: self.policy.enforcement_mode,
            allow_warnings: self.policy.allow_warnings,
            expected_quota_policy_digest_hex: self.expected_quota_policy_digest_hex.clone(),
            circuit_breaker_threshold: self.policy.circuit_breaker_threshold,
            circuit_breaker_tripped: self.circuit_breaker_tripped,
            consecutive_violation_count: self.consecutive_violation_count,
            max_blocked_mods: self.policy.max_blocked_mods,
            max_audit_events_len: self.policy.max_audit_events_len,
            revocations: self.revocations.clone(),
            revocation_digest_hex: self.revocation_digest_hex.clone(),
            active_mods: self.active_mods.clone(),
            degraded_mods: self.degraded_mods.clone(),
            blocked_mods: self.blocked_mods.clone(),
            stats: self.stats,
            audit_events: self.audit_events.clone(),
            state_digest_hex: hash_to_hex(&self.state_digest_blake3),
            snapshot_digest_blake3: [0_u8; 32],
            snapshot_digest_hex: String::new(),
        };
        let digest = compute_snapshot_digest(&snapshot);
        snapshot.snapshot_digest_blake3 = digest;
        snapshot.snapshot_digest_hex = hash_to_hex(&digest);
        snapshot
    }

    pub fn export_canonical_json_into(&self, out: &mut String, pretty: bool) {
        self.export_snapshot().to_canonical_json_into(out, pretty);
    }

    #[must_use]
    pub fn export_canonical_json(&self, pretty: bool) -> String {
        self.export_snapshot().to_canonical_json(pretty)
    }

    pub fn export_canonical_ron_into(&self, out: &mut String, pretty: bool) {
        self.export_snapshot().to_canonical_ron_into(out, pretty);
    }

    #[must_use]
    pub fn export_canonical_ron(&self, pretty: bool) -> String {
        self.export_snapshot().to_canonical_ron(pretty)
    }

    pub fn export_projection_json_into(&self, out: &mut String, pretty: bool) {
        self.export_projection().to_canonical_json_into(out, pretty);
    }

    #[must_use]
    pub fn export_projection_json(&self, pretty: bool) -> String {
        self.export_projection().to_canonical_json(pretty)
    }

    pub fn export_projection_ron_into(&self, out: &mut String, pretty: bool) {
        self.export_projection().to_canonical_ron_into(out, pretty);
    }

    #[must_use]
    pub fn export_projection_ron(&self, pretty: bool) -> String {
        self.export_projection().to_canonical_ron(pretty)
    }

    fn clone_without_pie(&self) -> Self {
        Self {
            policy: self.policy.clone(),
            expected_quota_policy_digest_hex: self.expected_quota_policy_digest_hex.clone(),
            current_epoch: self.current_epoch,
            runtime_generation: self.runtime_generation,
            event_sequence: self.event_sequence,
            block_sequence: self.block_sequence,
            circuit_breaker_tripped: self.circuit_breaker_tripped,
            consecutive_violation_count: self.consecutive_violation_count,
            revocations: self.revocations.clone(),
            revocation_digest_hex: self.revocation_digest_hex.clone(),
            registered_inputs: self.registered_inputs.clone(),
            active_mods: self.active_mods.clone(),
            degraded_mods: self.degraded_mods.clone(),
            blocked_mods: self.blocked_mods.clone(),
            stats: self.stats,
            audit_events: self.audit_events.clone(),
            state_digest_blake3: self.state_digest_blake3,
            pie_snapshot: None,
        }
    }

    fn commit_shadow(&mut self, shadow: Self) {
        self.policy = shadow.policy;
        self.expected_quota_policy_digest_hex = shadow.expected_quota_policy_digest_hex;
        self.current_epoch = shadow.current_epoch;
        self.runtime_generation = shadow.runtime_generation;
        self.event_sequence = shadow.event_sequence;
        self.block_sequence = shadow.block_sequence;
        self.circuit_breaker_tripped = shadow.circuit_breaker_tripped;
        self.consecutive_violation_count = shadow.consecutive_violation_count;
        self.revocations = shadow.revocations;
        self.revocation_digest_hex = shadow.revocation_digest_hex;
        self.registered_inputs = shadow.registered_inputs;
        self.active_mods = shadow.active_mods;
        self.degraded_mods = shadow.degraded_mods;
        self.blocked_mods = shadow.blocked_mods;
        self.stats = shadow.stats;
        self.audit_events = shadow.audit_events;
        self.state_digest_blake3 = shadow.state_digest_blake3;
    }

    fn reconcile_inputs(
        &mut self,
        tick: u64,
        mut inputs: Vec<ModSandboxAttestationAdmissionInput>,
        previously_admitted: &BTreeSet<String>,
        revocation_trigger: bool,
    ) -> (Vec<String>, Vec<String>, Vec<String>, Vec<String>) {
        inputs.sort_by(|a, b| a.bundle.mod_id.cmp(&b.bundle.mod_id));

        self.registered_inputs.clear();
        self.active_mods.clear();
        self.degraded_mods.clear();
        self.blocked_mods.clear();

        let mut active_mod_ids = Vec::new();
        let mut degraded_mod_ids = Vec::new();
        let mut blocked_mod_ids = Vec::new();
        let mut newly_revoked_mod_ids = Vec::new();

        for input in inputs {
            let mod_id = input.bundle.mod_id.as_str().to_owned();
            let was_admitted = previously_admitted.contains(&mod_id);
            let (status, report, _) =
                self.evaluate_and_apply_single(tick, input, revocation_trigger && was_admitted);
            match status {
                ModAttestationRuntimeStatus::Active
                | ModAttestationRuntimeStatus::ActiveWithWarnings => active_mod_ids.push(mod_id),
                ModAttestationRuntimeStatus::Degraded => degraded_mod_ids.push(mod_id),
                ModAttestationRuntimeStatus::Blocked => {
                    if was_admitted
                        && report.has_diagnostic(ModSandboxAttestationDiagnosticKind::RevocationHit)
                    {
                        newly_revoked_mod_ids.push(mod_id.clone());
                    }
                    blocked_mod_ids.push(mod_id);
                }
            }
        }

        (
            active_mod_ids,
            degraded_mod_ids,
            blocked_mod_ids,
            newly_revoked_mod_ids,
        )
    }

    fn build_verify_options(
        &self,
        input: &ModSandboxAttestationAdmissionInput,
    ) -> ModSandboxAttestationVerifyOptions {
        let mut opts = ModSandboxAttestationVerifyOptions::at_epoch(self.current_epoch)
            .with_allow_warnings(self.policy.allow_warnings)
            .with_revocations(self.revocations.clone());
        if let Some(expected_policy) = &self.policy.expected_quota_policy {
            opts = opts.with_expected_policy(expected_policy.clone());
        }
        if let Some(pkg_digest) = input.expected_package_digest_blake3 {
            opts = opts.with_expected_package_digest(pkg_digest);
        }
        if let Some(pkg_input) = &input.expected_package_input {
            opts = opts.with_expected_package_input(pkg_input.clone());
        }
        opts
    }

    fn evaluate_and_apply_single(
        &mut self,
        tick: u64,
        input: ModSandboxAttestationAdmissionInput,
        runtime_revocation_event: bool,
    ) -> (
        ModAttestationRuntimeStatus,
        ModSandboxAttestationVerificationReport,
        Option<String>,
    ) {
        self.stats.total_verifications = self.stats.total_verifications.saturating_add(1);
        let mod_id = input.bundle.mod_id.as_str().to_owned();
        let verify_options = self.build_verify_options(&input);
        let report = verify_mod_sandbox_attestation(&input.bundle, &verify_options);
        let diagnostic_kinds: Vec<ModSandboxAttestationDiagnosticKind> =
            report.diagnostic_counts.keys().copied().collect();
        let revoked = report.has_diagnostic(ModSandboxAttestationDiagnosticKind::RevocationHit);

        self.registered_inputs.insert(mod_id.clone(), input.clone());

        let circuit_breaker_blocked = self.circuit_breaker_tripped;
        let status = if circuit_breaker_blocked {
            ModAttestationRuntimeStatus::Blocked
        } else {
            match report.decision {
                ModSandboxAttestationDecision::Allow => ModAttestationRuntimeStatus::Active,
                ModSandboxAttestationDecision::AllowWithWarnings => {
                    ModAttestationRuntimeStatus::ActiveWithWarnings
                }
                ModSandboxAttestationDecision::Deny => {
                    let has_hard_security_error = diagnostic_kinds
                        .iter()
                        .any(|kind| is_hard_security_diagnostic(*kind));
                    if self.policy.enforcement_mode
                        == ModSandboxAttestationEnforcementMode::DegradeToSafeMode
                        && !has_hard_security_error
                    {
                        ModAttestationRuntimeStatus::Degraded
                    } else {
                        ModAttestationRuntimeStatus::Blocked
                    }
                }
            }
        };

        let mut evicted_blocked_mod_id = None;

        match status {
            ModAttestationRuntimeStatus::Active
            | ModAttestationRuntimeStatus::ActiveWithWarnings => {
                self.consecutive_violation_count = 0;
                self.degraded_mods.remove(&mod_id);
                self.blocked_mods.remove(&mod_id);
                self.active_mods.insert(
                    mod_id.clone(),
                    ActiveAttestedModRecord {
                        mod_id: mod_id.clone(),
                        package_kind: report.package_kind,
                        issuer_id: input.bundle.issuer_id.clone(),
                        issued_epoch: input.bundle.issued_epoch,
                        valid_until_epoch: input.bundle.valid_until_epoch,
                        status,
                        decision: report.decision,
                        warning_count: report.warning_count,
                        error_count: report.error_count,
                        last_verified_tick: tick,
                        last_verified_epoch: self.current_epoch,
                        attestation_digest_hex: input.bundle.attestation_digest_hex(),
                        package_digest_hex: input.bundle.package_digest_hex(),
                        report_digest_hex: report.report_digest_hex(),
                        diagnostic_kinds,
                    },
                );
                if status == ModAttestationRuntimeStatus::Active {
                    self.stats.active_admissions = self.stats.active_admissions.saturating_add(1);
                    self.push_audit_event(
                        tick,
                        ModSandboxAttestationAuditEventKind::ModAdmitted,
                        Some(mod_id.clone()),
                        "info",
                        "MOD_ATTESTATION_ADMITTED",
                        format!(
                            "admitted attested mod `{mod_id}` ({}, epoch={})",
                            report.package_kind.as_str(),
                            self.current_epoch
                        ),
                    );
                } else {
                    self.stats.active_with_warnings_admissions =
                        self.stats.active_with_warnings_admissions.saturating_add(1);
                    self.push_audit_event(
                        tick,
                        ModSandboxAttestationAuditEventKind::ModAdmittedWithWarnings,
                        Some(mod_id.clone()),
                        "warning",
                        "MOD_ATTESTATION_ADMITTED_WITH_WARNINGS",
                        format!(
                            "admitted attested mod `{mod_id}` with {} warning(s) at epoch {}",
                            report.warning_count, self.current_epoch
                        ),
                    );
                }
            }
            ModAttestationRuntimeStatus::Degraded => {
                self.consecutive_violation_count = 0;
                self.active_mods.remove(&mod_id);
                self.blocked_mods.remove(&mod_id);
                self.stats.degraded_admissions = self.stats.degraded_admissions.saturating_add(1);
                self.degraded_mods.insert(
                    mod_id.clone(),
                    ActiveAttestedModRecord {
                        mod_id: mod_id.clone(),
                        package_kind: report.package_kind,
                        issuer_id: input.bundle.issuer_id.clone(),
                        issued_epoch: input.bundle.issued_epoch,
                        valid_until_epoch: input.bundle.valid_until_epoch,
                        status,
                        decision: report.decision,
                        warning_count: report.warning_count,
                        error_count: report.error_count,
                        last_verified_tick: tick,
                        last_verified_epoch: self.current_epoch,
                        attestation_digest_hex: input.bundle.attestation_digest_hex(),
                        package_digest_hex: input.bundle.package_digest_hex(),
                        report_digest_hex: report.report_digest_hex(),
                        diagnostic_kinds: diagnostic_kinds.clone(),
                    },
                );
                self.push_audit_event(
                    tick,
                    ModSandboxAttestationAuditEventKind::ModDegraded,
                    Some(mod_id.clone()),
                    "warning",
                    "MOD_ATTESTATION_DEGRADED",
                    format!(
                        "degraded mod `{mod_id}` to safe mode due to {} attestation error(s) at epoch {}",
                        report.error_count, self.current_epoch
                    ),
                );
            }
            ModAttestationRuntimeStatus::Blocked => {
                self.active_mods.remove(&mod_id);
                self.degraded_mods.remove(&mod_id);
                self.stats.blocked_admissions = self.stats.blocked_admissions.saturating_add(1);
                if circuit_breaker_blocked {
                    self.stats.circuit_breaker_rejections =
                        self.stats.circuit_breaker_rejections.saturating_add(1);
                } else {
                    self.consecutive_violation_count =
                        self.consecutive_violation_count.saturating_add(1);
                }

                if !self.blocked_mods.contains_key(&mod_id)
                    && self.blocked_mods.len() >= self.policy.max_blocked_mods
                    && let Some(evicted) = self.evict_oldest_blocked_mod(tick)
                {
                    evicted_blocked_mod_id = Some(evicted);
                }

                self.block_sequence = self.block_sequence.saturating_add(1);
                let reason = if circuit_breaker_blocked {
                    String::from("rejected while attestation circuit breaker is tripped")
                } else if revoked {
                    format!(
                        "revoked by runtime revocation list `{}`",
                        &self.revocation_digest_hex[..16]
                    )
                } else {
                    format!(
                        "denied attestation verification with {} error(s) under mode `{}`",
                        report.error_count,
                        self.policy.enforcement_mode.as_str()
                    )
                };

                self.blocked_mods.insert(
                    mod_id.clone(),
                    BlockedAttestedModRecord {
                        mod_id: mod_id.clone(),
                        package_kind: report.package_kind,
                        issuer_id: input.bundle.issuer_id.clone(),
                        block_sequence: self.block_sequence,
                        blocked_at_tick: tick,
                        blocked_at_epoch: self.current_epoch,
                        enforcement_mode: self.policy.enforcement_mode,
                        warning_count: report.warning_count,
                        error_count: report.error_count,
                        revoked,
                        circuit_breaker_blocked,
                        attestation_digest_hex: input.bundle.attestation_digest_hex(),
                        package_digest_hex: input.bundle.package_digest_hex(),
                        report_digest_hex: report.report_digest_hex(),
                        diagnostic_kinds,
                        reason: reason.clone(),
                    },
                );

                if circuit_breaker_blocked {
                    self.push_audit_event(
                        tick,
                        ModSandboxAttestationAuditEventKind::CircuitBreakerRejected,
                        Some(mod_id.clone()),
                        "error",
                        "MOD_ATTESTATION_CIRCUIT_BREAKER_REJECTED",
                        format!("blocked `{mod_id}`: {reason}"),
                    );
                } else if runtime_revocation_event && revoked {
                    self.stats.runtime_revocations =
                        self.stats.runtime_revocations.saturating_add(1);
                    self.push_audit_event(
                        tick,
                        ModSandboxAttestationAuditEventKind::ModRevokedAtRuntime,
                        Some(mod_id.clone()),
                        "error",
                        "MOD_ATTESTATION_REVOKED_AT_RUNTIME",
                        format!("revoked active mod `{mod_id}` immediately: {reason}"),
                    );
                } else {
                    self.push_audit_event(
                        tick,
                        ModSandboxAttestationAuditEventKind::ModBlocked,
                        Some(mod_id.clone()),
                        "error",
                        "MOD_ATTESTATION_BLOCKED",
                        format!("blocked `{mod_id}`: {reason}"),
                    );
                }

                if !self.circuit_breaker_tripped
                    && let Some(threshold) = self.policy.circuit_breaker_threshold
                    && self.consecutive_violation_count >= threshold
                {
                    self.circuit_breaker_tripped = true;
                    self.stats.circuit_breaker_trips =
                        self.stats.circuit_breaker_trips.saturating_add(1);
                    self.push_audit_event(
                        tick,
                        ModSandboxAttestationAuditEventKind::CircuitBreakerTripped,
                        Some(mod_id),
                        "error",
                        "MOD_ATTESTATION_CIRCUIT_BREAKER_TRIPPED",
                        format!(
                            "tripped attestation circuit breaker after {} consecutive violation(s) (threshold={threshold})",
                            self.consecutive_violation_count
                        ),
                    );
                }
            }
        }

        (status, report, evicted_blocked_mod_id)
    }

    fn evict_oldest_blocked_mod(&mut self, tick: u64) -> Option<String> {
        let victim = self
            .blocked_mods
            .values()
            .min_by(|a, b| {
                a.block_sequence
                    .cmp(&b.block_sequence)
                    .then_with(|| a.mod_id.cmp(&b.mod_id))
            })
            .map(|rec| rec.mod_id.clone())?;

        self.blocked_mods.remove(&victim);
        self.stats.blocked_evictions = self.stats.blocked_evictions.saturating_add(1);
        self.push_audit_event(
            tick,
            ModSandboxAttestationAuditEventKind::BlockedRosterEvicted,
            Some(victim.clone()),
            "warning",
            "MOD_ATTESTATION_BLOCKED_EVICTED",
            format!(
                "evicted oldest blocked mod `{victim}` to enforce max_blocked_mods={}",
                self.policy.max_blocked_mods
            ),
        );
        Some(victim)
    }

    fn push_audit_event(
        &mut self,
        tick: u64,
        kind: ModSandboxAttestationAuditEventKind,
        mod_id: Option<String>,
        severity: &str,
        code: &str,
        detail: String,
    ) {
        self.event_sequence = self.event_sequence.saturating_add(1);
        if self.policy.max_audit_events_len == 0 {
            return;
        }
        self.audit_events.push(ModSandboxAttestationAuditEvent {
            sequence: self.event_sequence,
            tick,
            epoch: self.current_epoch,
            kind,
            mod_id,
            severity: severity.to_owned(),
            code: code.to_owned(),
            detail,
        });
        if self.audit_events.len() > self.policy.max_audit_events_len {
            let overflow = self.audit_events.len() - self.policy.max_audit_events_len;
            self.audit_events.drain(0..overflow);
        }
    }

    fn refresh_state_digest(&mut self) {
        self.state_digest_blake3 = compute_runtime_state_digest(
            self.runtime_generation,
            self.event_sequence,
            self.current_epoch,
            self.policy.enforcement_mode,
            self.policy.allow_warnings,
            self.expected_quota_policy_digest_hex.as_deref(),
            self.policy.circuit_breaker_threshold,
            self.circuit_breaker_tripped,
            self.consecutive_violation_count,
            self.policy.max_blocked_mods,
            self.policy.max_audit_events_len,
            &self.revocation_digest_hex,
            &self.active_mods,
            &self.degraded_mods,
            &self.blocked_mods,
            &self.stats,
            &self.audit_events,
        );
    }
}

impl PieParticipant for ModSandboxAttestationRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        MOD_SANDBOX_ATTESTATION_BRIDGE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(AttestationBridgePieSnapshot {
            policy: self.policy.clone(),
            expected_quota_policy_digest_hex: self.expected_quota_policy_digest_hex.clone(),
            current_epoch: self.current_epoch,
            runtime_generation: self.runtime_generation,
            event_sequence: self.event_sequence,
            block_sequence: self.block_sequence,
            circuit_breaker_tripped: self.circuit_breaker_tripped,
            consecutive_violation_count: self.consecutive_violation_count,
            revocations: self.revocations.clone(),
            revocation_digest_hex: self.revocation_digest_hex.clone(),
            registered_inputs: self.registered_inputs.clone(),
            active_mods: self.active_mods.clone(),
            degraded_mods: self.degraded_mods.clone(),
            blocked_mods: self.blocked_mods.clone(),
            stats: self.stats,
            audit_events: self.audit_events.clone(),
            state_digest_blake3: self.state_digest_blake3,
        });
    }

    fn reset_pie_state(&mut self) {
        if let Some(saved) = self.pie_snapshot.as_ref() {
            self.policy = saved.policy.clone();
            self.expected_quota_policy_digest_hex = saved.expected_quota_policy_digest_hex.clone();
            self.current_epoch = saved.current_epoch;
            self.runtime_generation = saved.runtime_generation;
            self.event_sequence = saved.event_sequence;
            self.block_sequence = saved.block_sequence;
            self.circuit_breaker_tripped = saved.circuit_breaker_tripped;
            self.consecutive_violation_count = saved.consecutive_violation_count;
            self.revocations = saved.revocations.clone();
            self.revocation_digest_hex = saved.revocation_digest_hex.clone();
            self.registered_inputs = saved.registered_inputs.clone();
            self.active_mods = saved.active_mods.clone();
            self.degraded_mods = saved.degraded_mods.clone();
            self.blocked_mods = saved.blocked_mods.clone();
            self.stats = saved.stats;
            self.audit_events = saved.audit_events.clone();
            self.state_digest_blake3 = saved.state_digest_blake3;
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.policy = saved.policy;
            self.expected_quota_policy_digest_hex = saved.expected_quota_policy_digest_hex;
            self.current_epoch = saved.current_epoch;
            self.runtime_generation = saved.runtime_generation;
            self.event_sequence = saved.event_sequence;
            self.block_sequence = saved.block_sequence;
            self.circuit_breaker_tripped = saved.circuit_breaker_tripped;
            self.consecutive_violation_count = saved.consecutive_violation_count;
            self.revocations = saved.revocations;
            self.revocation_digest_hex = saved.revocation_digest_hex;
            self.registered_inputs = saved.registered_inputs;
            self.active_mods = saved.active_mods;
            self.degraded_mods = saved.degraded_mods;
            self.blocked_mods = saved.blocked_mods;
            self.stats = saved.stats;
            self.audit_events = saved.audit_events;
            self.state_digest_blake3 = saved.state_digest_blake3;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest_blake3
    }
}

const fn is_hard_security_diagnostic(kind: ModSandboxAttestationDiagnosticKind) -> bool {
    matches!(
        kind,
        ModSandboxAttestationDiagnosticKind::UnsupportedSchemaVersion
            | ModSandboxAttestationDiagnosticKind::SelfDigestTampered
            | ModSandboxAttestationDiagnosticKind::PackageDigestMismatch
            | ModSandboxAttestationDiagnosticKind::EpochWindowInverted
            | ModSandboxAttestationDiagnosticKind::BlockerOmitted
            | ModSandboxAttestationDiagnosticKind::AuditReportMismatch
            | ModSandboxAttestationDiagnosticKind::RevocationHit
            | ModSandboxAttestationDiagnosticKind::NonCanonicalOrdering
    )
}

fn canonicalize_revocations(revocations: ModSandboxRevocationList) -> ModSandboxRevocationList {
    let mut normalized = ModSandboxRevocationList::new();
    for digest in revocations.revoked_attestation_digests {
        normalized = normalized.revoke_attestation_digest(digest);
    }
    for digest in revocations.revoked_package_digests {
        normalized = normalized.revoke_package_digest(digest);
    }
    for mod_id in revocations.revoked_mod_ids {
        normalized = normalized.revoke_mod_id(mod_id);
    }
    for issuer in revocations.revoked_issuers {
        normalized = normalized.revoke_issuer(issuer);
    }
    normalized
}

fn compute_revocation_digest(revocations: &ModSandboxRevocationList) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(b"unbound-engine:mod-sandbox-attestation-revocations:v1\0");
    hasher.write_u64(revocations.revoked_attestation_digests.len() as u64);
    for d in &revocations.revoked_attestation_digests {
        hash_len_str(&mut hasher, d);
    }
    hasher.write_u64(revocations.revoked_package_digests.len() as u64);
    for d in &revocations.revoked_package_digests {
        hash_len_str(&mut hasher, d);
    }
    hasher.write_u64(revocations.revoked_mod_ids.len() as u64);
    for id in &revocations.revoked_mod_ids {
        hash_len_str(&mut hasher, id.as_str());
    }
    hasher.write_u64(revocations.revoked_issuers.len() as u64);
    for issuer in &revocations.revoked_issuers {
        hash_len_str(&mut hasher, issuer);
    }
    hasher.finalize()
}

#[allow(clippy::too_many_arguments)]
fn build_reconcile_outcome(
    runtime_generation_before: u64,
    runtime_generation_after: u64,
    tick: u64,
    current_epoch: u64,
    enforcement_mode_before: ModSandboxAttestationEnforcementMode,
    enforcement_mode_after: ModSandboxAttestationEnforcementMode,
    active_mod_ids: Vec<String>,
    degraded_mod_ids: Vec<String>,
    blocked_mod_ids: Vec<String>,
    newly_revoked_mod_ids: Vec<String>,
    circuit_breaker_tripped: bool,
    state_digest_before: [u8; 32],
    state_digest_after: [u8; 32],
) -> ModSandboxAttestationReconcileOutcome {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_BRIDGE_RECONCILE_DIGEST_DOMAIN);
    hasher.write_u32(MOD_SANDBOX_ATTESTATION_BRIDGE_SCHEMA_VERSION);
    hasher.write_u64(runtime_generation_before);
    hasher.write_u64(runtime_generation_after);
    hasher.write_u64(tick);
    hasher.write_u64(current_epoch);
    hasher.write_bytes(&[enforcement_mode_before.tag()]);
    hasher.write_bytes(&[enforcement_mode_after.tag()]);
    hash_str_slice(&mut hasher, &active_mod_ids);
    hash_str_slice(&mut hasher, &degraded_mod_ids);
    hash_str_slice(&mut hasher, &blocked_mod_ids);
    hash_str_slice(&mut hasher, &newly_revoked_mod_ids);
    hasher.write_bool(circuit_breaker_tripped);
    hasher.write_bytes(&state_digest_before);
    hasher.write_bytes(&state_digest_after);
    let reconcile_digest_blake3 = hasher.finalize();

    ModSandboxAttestationReconcileOutcome {
        schema_version: MOD_SANDBOX_ATTESTATION_BRIDGE_SCHEMA_VERSION,
        runtime_generation_before,
        runtime_generation_after,
        tick,
        current_epoch,
        enforcement_mode_before,
        enforcement_mode_after,
        active_mod_ids,
        degraded_mod_ids,
        blocked_mod_ids,
        newly_revoked_mod_ids,
        circuit_breaker_tripped,
        state_digest_before,
        state_digest_after,
        reconcile_digest_blake3,
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_runtime_state_digest(
    runtime_generation: u64,
    event_sequence: u64,
    current_epoch: u64,
    enforcement_mode: ModSandboxAttestationEnforcementMode,
    allow_warnings: bool,
    expected_quota_policy_digest_hex: Option<&str>,
    circuit_breaker_threshold: Option<u32>,
    circuit_breaker_tripped: bool,
    consecutive_violation_count: u32,
    max_blocked_mods: usize,
    max_audit_events_len: usize,
    revocation_digest_hex: &str,
    active_mods: &BTreeMap<String, ActiveAttestedModRecord>,
    degraded_mods: &BTreeMap<String, ActiveAttestedModRecord>,
    blocked_mods: &BTreeMap<String, BlockedAttestedModRecord>,
    stats: &ModSandboxAttestationRuntimeStats,
    audit_events: &[ModSandboxAttestationAuditEvent],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_BRIDGE_STATE_DIGEST_DOMAIN);
    hasher.write_u32(MOD_SANDBOX_ATTESTATION_BRIDGE_SCHEMA_VERSION);
    hasher.write_u64(runtime_generation);
    hasher.write_u64(event_sequence);
    hasher.write_u64(current_epoch);
    hasher.write_bytes(&[enforcement_mode.tag()]);
    hasher.write_bool(allow_warnings);
    hash_opt_str(&mut hasher, expected_quota_policy_digest_hex);
    hash_opt_u32(&mut hasher, circuit_breaker_threshold);
    hasher.write_bool(circuit_breaker_tripped);
    hasher.write_u32(consecutive_violation_count);
    hasher.write_u64(max_blocked_mods as u64);
    hasher.write_u64(max_audit_events_len as u64);
    hash_len_str(&mut hasher, revocation_digest_hex);
    hash_active_map(&mut hasher, active_mods);
    hash_active_map(&mut hasher, degraded_mods);
    hash_blocked_map(&mut hasher, blocked_mods);
    hash_stats(&mut hasher, stats);
    hash_audit_events(&mut hasher, audit_events);
    hasher.finalize()
}

#[allow(clippy::too_many_arguments)]
fn compute_admission_outcome_digest(
    runtime_generation: u64,
    tick: u64,
    current_epoch: u64,
    mod_id: &str,
    package_kind: ModPackageKind,
    enforcement_mode: ModSandboxAttestationEnforcementMode,
    status: ModAttestationRuntimeStatus,
    report_digest_blake3: &[u8; 32],
    circuit_breaker_tripped: bool,
    evicted_blocked_mod_id: Option<&str>,
    state_digest_blake3: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_BRIDGE_ADMISSION_DIGEST_DOMAIN);
    hasher.write_u32(MOD_SANDBOX_ATTESTATION_BRIDGE_SCHEMA_VERSION);
    hasher.write_u64(runtime_generation);
    hasher.write_u64(tick);
    hasher.write_u64(current_epoch);
    hash_len_str(&mut hasher, mod_id);
    hash_len_str(&mut hasher, package_kind.as_str());
    hasher.write_bytes(&[enforcement_mode.tag()]);
    hasher.write_bytes(&[status.tag()]);
    hasher.write_bytes(report_digest_blake3);
    hasher.write_bool(circuit_breaker_tripped);
    hash_opt_str(&mut hasher, evicted_blocked_mod_id);
    hasher.write_bytes(state_digest_blake3);
    hasher.finalize()
}

fn compute_projection_digest(proj: &ModSandboxAttestationRuntimeProjection) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_BRIDGE_PROJECTION_DIGEST_DOMAIN);
    hasher.write_u32(proj.schema_version);
    hasher.write_u64(proj.runtime_generation);
    hasher.write_u64(proj.current_epoch);
    hasher.write_bool(proj.in_pie_session);
    hasher.write_bytes(&[proj.enforcement_mode.tag()]);
    hasher.write_bool(proj.allow_warnings);
    hash_opt_str(
        &mut hasher,
        proj.expected_quota_policy_digest_hex.as_deref(),
    );
    hash_opt_u32(&mut hasher, proj.circuit_breaker_threshold);
    hasher.write_bool(proj.circuit_breaker_tripped);
    hasher.write_u32(proj.consecutive_violation_count);
    hash_len_str(&mut hasher, &proj.revocation_digest_hex);
    hash_str_slice(&mut hasher, &proj.active_mod_ids);
    hash_str_slice(&mut hasher, &proj.degraded_mod_ids);
    hash_str_slice(&mut hasher, &proj.blocked_mod_ids);
    hash_stats(&mut hasher, &proj.stats);
    hash_len_str(&mut hasher, &proj.state_digest_hex);
    hasher.finalize()
}

fn compute_snapshot_digest(snap: &ModSandboxAttestationRuntimeSnapshot) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
    hasher.write_u32(snap.schema_version);
    hasher.write_u64(snap.runtime_generation);
    hasher.write_u64(snap.event_sequence);
    hasher.write_u64(snap.current_epoch);
    hasher.write_bool(snap.in_pie_session);
    hasher.write_bytes(&[snap.enforcement_mode.tag()]);
    hasher.write_bool(snap.allow_warnings);
    hash_opt_str(
        &mut hasher,
        snap.expected_quota_policy_digest_hex.as_deref(),
    );
    hash_opt_u32(&mut hasher, snap.circuit_breaker_threshold);
    hasher.write_bool(snap.circuit_breaker_tripped);
    hasher.write_u32(snap.consecutive_violation_count);
    hasher.write_u64(snap.max_blocked_mods as u64);
    hasher.write_u64(snap.max_audit_events_len as u64);
    hasher.write_bytes(&compute_revocation_digest(&snap.revocations));
    hash_len_str(&mut hasher, &snap.revocation_digest_hex);
    hash_active_map(&mut hasher, &snap.active_mods);
    hash_active_map(&mut hasher, &snap.degraded_mods);
    hash_blocked_map(&mut hasher, &snap.blocked_mods);
    hash_stats(&mut hasher, &snap.stats);
    hash_audit_events(&mut hasher, &snap.audit_events);
    hash_len_str(&mut hasher, &snap.state_digest_hex);
    hasher.finalize()
}

fn hash_active_map(hasher: &mut Blake3Hasher, map: &BTreeMap<String, ActiveAttestedModRecord>) {
    hasher.write_u64(map.len() as u64);
    for (key, rec) in map {
        hash_len_str(hasher, key);
        hash_len_str(hasher, &rec.mod_id);
        hash_len_str(hasher, rec.package_kind.as_str());
        hash_len_str(hasher, &rec.issuer_id);
        hasher.write_u64(rec.issued_epoch);
        hasher.write_u64(rec.valid_until_epoch);
        hasher.write_bytes(&[rec.status.tag()]);
        hash_len_str(hasher, rec.decision.as_str());
        hasher.write_u64(rec.warning_count);
        hasher.write_u64(rec.error_count);
        hasher.write_u64(rec.last_verified_tick);
        hasher.write_u64(rec.last_verified_epoch);
        hash_len_str(hasher, &rec.attestation_digest_hex);
        hash_len_str(hasher, &rec.package_digest_hex);
        hash_len_str(hasher, &rec.report_digest_hex);
        hasher.write_u64(rec.diagnostic_kinds.len() as u64);
        for kind in &rec.diagnostic_kinds {
            hash_len_str(hasher, kind.as_str());
        }
    }
}

fn hash_blocked_map(hasher: &mut Blake3Hasher, map: &BTreeMap<String, BlockedAttestedModRecord>) {
    hasher.write_u64(map.len() as u64);
    for (key, rec) in map {
        hash_len_str(hasher, key);
        hash_len_str(hasher, &rec.mod_id);
        hash_len_str(hasher, rec.package_kind.as_str());
        hash_len_str(hasher, &rec.issuer_id);
        hasher.write_u64(rec.block_sequence);
        hasher.write_u64(rec.blocked_at_tick);
        hasher.write_u64(rec.blocked_at_epoch);
        hasher.write_bytes(&[rec.enforcement_mode.tag()]);
        hasher.write_u64(rec.warning_count);
        hasher.write_u64(rec.error_count);
        hasher.write_bool(rec.revoked);
        hasher.write_bool(rec.circuit_breaker_blocked);
        hash_len_str(hasher, &rec.attestation_digest_hex);
        hash_len_str(hasher, &rec.package_digest_hex);
        hash_len_str(hasher, &rec.report_digest_hex);
        hasher.write_u64(rec.diagnostic_kinds.len() as u64);
        for kind in &rec.diagnostic_kinds {
            hash_len_str(hasher, kind.as_str());
        }
        hash_len_str(hasher, &rec.reason);
    }
}

fn hash_stats(hasher: &mut Blake3Hasher, stats: &ModSandboxAttestationRuntimeStats) {
    hasher.write_u64(stats.total_verifications);
    hasher.write_u64(stats.active_admissions);
    hasher.write_u64(stats.active_with_warnings_admissions);
    hasher.write_u64(stats.degraded_admissions);
    hasher.write_u64(stats.blocked_admissions);
    hasher.write_u64(stats.runtime_revocations);
    hasher.write_u64(stats.revocation_updates);
    hasher.write_u64(stats.epoch_advances);
    hasher.write_u64(stats.policy_switches);
    hasher.write_u64(stats.hot_reloads);
    hasher.write_u64(stats.circuit_breaker_trips);
    hasher.write_u64(stats.circuit_breaker_rejections);
    hasher.write_u64(stats.blocked_evictions);
}

fn hash_audit_events(hasher: &mut Blake3Hasher, events: &[ModSandboxAttestationAuditEvent]) {
    hasher.write_u64(events.len() as u64);
    for ev in events {
        hasher.write_u64(ev.sequence);
        hasher.write_u64(ev.tick);
        hasher.write_u64(ev.epoch);
        hasher.write_bytes(&[ev.kind.tag()]);
        hash_opt_str(hasher, ev.mod_id.as_deref());
        hash_len_str(hasher, &ev.severity);
        hash_len_str(hasher, &ev.code);
        hash_len_str(hasher, &ev.detail);
    }
}

fn hash_len_str(hasher: &mut Blake3Hasher, value: &str) {
    hasher.write_u64(value.len() as u64);
    hasher.write_bytes(value.as_bytes());
}

fn hash_str_slice(hasher: &mut Blake3Hasher, values: &[String]) {
    hasher.write_u64(values.len() as u64);
    for value in values {
        hash_len_str(hasher, value);
    }
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hash_len_str(hasher, v);
        }
        None => hasher.write_bool(false),
    }
}

fn hash_opt_u32(hasher: &mut Blake3Hasher, value: Option<u32>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_u32(v);
        }
        None => hasher.write_bool(false),
    }
}

fn check_serialized_size(raw: &str) -> Result<(), ModSandboxAttestationRuntimeBridgeError> {
    if raw.len() > MAX_ATTESTATION_BRIDGE_SERIALIZED_BYTES {
        return Err(ModSandboxAttestationRuntimeBridgeError::SizeLimitExceeded {
            bytes: raw.len(),
            max_bytes: MAX_ATTESTATION_BRIDGE_SERIALIZED_BYTES,
        });
    }
    Ok(())
}

fn decode_lower_hex_32(value: &str) -> Result<[u8; 32], ModSandboxAttestationRuntimeBridgeError> {
    if value.len() != 64 {
        return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
            message: format!("expected 64-char hex digest, got {} bytes", value.len()),
        });
    }
    let bytes = value.as_bytes();
    let mut out = [0_u8; 32];
    for idx in 0..32 {
        let hi = decode_hex_nibble(bytes[idx * 2])?;
        let lo = decode_hex_nibble(bytes[idx * 2 + 1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_hex_nibble(byte: u8) -> Result<u8, ModSandboxAttestationRuntimeBridgeError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
            message: format!("invalid lowercase hex character `{}`", byte as char),
        }),
    }
}

fn parse_package_kind(
    raw: &str,
) -> Result<ModPackageKind, ModSandboxAttestationRuntimeBridgeError> {
    match raw {
        "FullBundle" => Ok(ModPackageKind::FullBundle),
        "DeltaPatch" => Ok(ModPackageKind::DeltaPatch),
        other => Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
            message: format!("unknown ModPackageKind `{other}`"),
        }),
    }
}

fn parse_attestation_decision(
    raw: &str,
) -> Result<ModSandboxAttestationDecision, ModSandboxAttestationRuntimeBridgeError> {
    match raw {
        "Allow" => Ok(ModSandboxAttestationDecision::Allow),
        "AllowWithWarnings" => Ok(ModSandboxAttestationDecision::AllowWithWarnings),
        "Deny" => Ok(ModSandboxAttestationDecision::Deny),
        other => Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
            message: format!("unknown ModSandboxAttestationDecision `{other}`"),
        }),
    }
}

fn parse_diagnostic_kind(
    raw: &str,
) -> Result<ModSandboxAttestationDiagnosticKind, ModSandboxAttestationRuntimeBridgeError> {
    match raw {
        "UnsupportedSchemaVersion" => {
            Ok(ModSandboxAttestationDiagnosticKind::UnsupportedSchemaVersion)
        }
        "SelfDigestTampered" => Ok(ModSandboxAttestationDiagnosticKind::SelfDigestTampered),
        "PolicyDrift" => Ok(ModSandboxAttestationDiagnosticKind::PolicyDrift),
        "PackageDigestMismatch" => Ok(ModSandboxAttestationDiagnosticKind::PackageDigestMismatch),
        "EpochWindowInverted" => Ok(ModSandboxAttestationDiagnosticKind::EpochWindowInverted),
        "NotYetValidEpoch" => Ok(ModSandboxAttestationDiagnosticKind::NotYetValidEpoch),
        "ExpiredEpoch" => Ok(ModSandboxAttestationDiagnosticKind::ExpiredEpoch),
        "BlockerOmitted" => Ok(ModSandboxAttestationDiagnosticKind::BlockerOmitted),
        "AuditReportMismatch" => Ok(ModSandboxAttestationDiagnosticKind::AuditReportMismatch),
        "RevocationHit" => Ok(ModSandboxAttestationDiagnosticKind::RevocationHit),
        "NonCanonicalOrdering" => Ok(ModSandboxAttestationDiagnosticKind::NonCanonicalOrdering),
        "VerdictBlocked" => Ok(ModSandboxAttestationDiagnosticKind::VerdictBlocked),
        "VerdictHasWarnings" => Ok(ModSandboxAttestationDiagnosticKind::VerdictHasWarnings),
        other => Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
            message: format!("unknown ModSandboxAttestationDiagnosticKind `{other}`"),
        }),
    }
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

    fn finish_lf(self) {
        if !self.out.ends_with('\n') {
            self.out.push('\n');
        }
    }

    fn write_indent(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("  ");
        }
    }

    fn write_str(&mut self, value: &str) {
        self.out.push('"');
        for ch in value.chars() {
            match ch {
                '"' => self.out.push_str("\\\""),
                '\\' => self.out.push_str("\\\\"),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                '\t' => self.out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.out, "\\u{:04x}", c as u32);
                }
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }

    fn write_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(v) => self.write_str(v),
            None => self.out.push_str("null"),
        }
    }

    fn write_u64(&mut self, value: u64) {
        let _ = write!(self.out, "{value}");
    }

    fn write_opt_u32(&mut self, value: Option<u32>) {
        match value {
            Some(v) => self.write_u64(u64::from(v)),
            None => self.out.push_str("null"),
        }
    }

    fn write_bool(&mut self, value: bool) {
        self.out.push_str(if value { "true" } else { "false" });
    }

    fn write_object<F>(&mut self, body: F)
    where
        F: FnOnce(&mut JsonObjectWriter<'_, 'a>),
    {
        self.out.push('{');
        self.indent += 1;
        let mut obj = JsonObjectWriter {
            writer: self,
            first: true,
        };
        body(&mut obj);
        let had_fields = !obj.first;
        self.indent -= 1;
        if had_fields && self.pretty {
            self.out.push('\n');
            self.write_indent();
        }
        self.out.push('}');
    }

    fn write_array<F>(&mut self, body: F)
    where
        F: FnOnce(&mut JsonArrayWriter<'_, 'a>),
    {
        self.out.push('[');
        self.indent += 1;
        let mut arr = JsonArrayWriter {
            writer: self,
            first: true,
        };
        body(&mut arr);
        let had_items = !arr.first;
        self.indent -= 1;
        if had_items && self.pretty {
            self.out.push('\n');
            self.write_indent();
        }
        self.out.push(']');
    }
}

struct JsonObjectWriter<'w, 'a> {
    writer: &'w mut JsonWriter<'a>,
    first: bool,
}

impl<'a> JsonObjectWriter<'_, 'a> {
    fn field<F>(&mut self, key: &str, value: F)
    where
        F: FnOnce(&mut JsonWriter<'a>),
    {
        if !self.first {
            self.writer.out.push(',');
        }
        self.first = false;
        if self.writer.pretty {
            self.writer.out.push('\n');
            self.writer.write_indent();
        }
        self.writer.write_str(key);
        self.writer
            .out
            .push_str(if self.writer.pretty { ": " } else { ":" });
        value(self.writer);
    }
}

struct JsonArrayWriter<'w, 'a> {
    writer: &'w mut JsonWriter<'a>,
    first: bool,
}

impl<'a> JsonArrayWriter<'_, 'a> {
    fn item<F>(&mut self, value: F)
    where
        F: FnOnce(&mut JsonWriter<'a>),
    {
        if !self.first {
            self.writer.out.push(',');
        }
        self.first = false;
        if self.writer.pretty {
            self.writer.out.push('\n');
            self.writer.write_indent();
        }
        value(self.writer);
    }
}

struct RonWriter<'a> {
    out: &'a mut String,
    pretty: bool,
    indent: usize,
}

impl<'a> RonWriter<'a> {
    fn new(out: &'a mut String, pretty: bool) -> Self {
        Self {
            out,
            pretty,
            indent: 0,
        }
    }

    fn finish_lf(self) {
        if !self.out.ends_with('\n') {
            self.out.push('\n');
        }
    }

    fn write_indent(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("  ");
        }
    }

    fn write_str(&mut self, value: &str) {
        self.out.push('"');
        for ch in value.chars() {
            match ch {
                '"' => self.out.push_str("\\\""),
                '\\' => self.out.push_str("\\\\"),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                '\t' => self.out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.out, "\\u{{{:x}}}", c as u32);
                }
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }

    fn write_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(v) => {
                self.out.push_str("Some(");
                self.write_str(v);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
    }

    fn write_u64(&mut self, value: u64) {
        let _ = write!(self.out, "{value}");
    }

    fn write_opt_u32(&mut self, value: Option<u32>) {
        match value {
            Some(v) => {
                self.out.push_str("Some(");
                self.write_u64(u64::from(v));
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
    }

    fn write_bool(&mut self, value: bool) {
        self.out.push_str(if value { "true" } else { "false" });
    }

    fn write_struct<F>(&mut self, body: F)
    where
        F: FnOnce(&mut RonStructWriter<'_, 'a>),
    {
        self.out.push('(');
        self.indent += 1;
        let mut st = RonStructWriter {
            writer: self,
            first: true,
        };
        body(&mut st);
        let had_fields = !st.first;
        self.indent -= 1;
        if had_fields && self.pretty {
            self.out.push('\n');
            self.write_indent();
        }
        self.out.push(')');
    }

    fn write_list<F>(&mut self, body: F)
    where
        F: FnOnce(&mut RonListWriter<'_, 'a>),
    {
        self.out.push('[');
        self.indent += 1;
        let mut list = RonListWriter {
            writer: self,
            first: true,
        };
        body(&mut list);
        let had_items = !list.first;
        self.indent -= 1;
        if had_items && self.pretty {
            self.out.push('\n');
            self.write_indent();
        }
        self.out.push(']');
    }

    fn write_map<F>(&mut self, body: F)
    where
        F: FnOnce(&mut RonMapWriter<'_, 'a>),
    {
        self.out.push('{');
        self.indent += 1;
        let mut map = RonMapWriter {
            writer: self,
            first: true,
        };
        body(&mut map);
        let had_items = !map.first;
        self.indent -= 1;
        if had_items && self.pretty {
            self.out.push('\n');
            self.write_indent();
        }
        self.out.push('}');
    }
}

struct RonStructWriter<'w, 'a> {
    writer: &'w mut RonWriter<'a>,
    first: bool,
}

impl<'a> RonStructWriter<'_, 'a> {
    fn field<F>(&mut self, key: &str, value: F)
    where
        F: FnOnce(&mut RonWriter<'a>),
    {
        if !self.first {
            self.writer.out.push(',');
        }
        self.first = false;
        if self.writer.pretty {
            self.writer.out.push('\n');
            self.writer.write_indent();
        }
        self.writer.out.push_str(key);
        self.writer
            .out
            .push_str(if self.writer.pretty { ": " } else { ":" });
        value(self.writer);
    }
}

struct RonListWriter<'w, 'a> {
    writer: &'w mut RonWriter<'a>,
    first: bool,
}

impl<'a> RonListWriter<'_, 'a> {
    fn item<F>(&mut self, value: F)
    where
        F: FnOnce(&mut RonWriter<'a>),
    {
        if !self.first {
            self.writer.out.push(',');
        }
        self.first = false;
        if self.writer.pretty {
            self.writer.out.push('\n');
            self.writer.write_indent();
        }
        value(self.writer);
    }
}

struct RonMapWriter<'w, 'a> {
    writer: &'w mut RonWriter<'a>,
    first: bool,
}

impl<'a> RonMapWriter<'_, 'a> {
    fn entry<F>(&mut self, key: &str, value: F)
    where
        F: FnOnce(&mut RonWriter<'a>),
    {
        if !self.first {
            self.writer.out.push(',');
        }
        self.first = false;
        if self.writer.pretty {
            self.writer.out.push('\n');
            self.writer.write_indent();
        }
        self.writer.write_str(key);
        self.writer
            .out
            .push_str(if self.writer.pretty { ": " } else { ":" });
        value(self.writer);
    }
}

fn write_stats_json(writer: &mut JsonWriter<'_>, stats: &ModSandboxAttestationRuntimeStats) {
    writer.write_object(|obj| {
        obj.field("total_verifications", |w| {
            w.write_u64(stats.total_verifications)
        });
        obj.field("active_admissions", |w| {
            w.write_u64(stats.active_admissions)
        });
        obj.field("active_with_warnings_admissions", |w| {
            w.write_u64(stats.active_with_warnings_admissions)
        });
        obj.field("degraded_admissions", |w| {
            w.write_u64(stats.degraded_admissions)
        });
        obj.field("blocked_admissions", |w| {
            w.write_u64(stats.blocked_admissions)
        });
        obj.field("runtime_revocations", |w| {
            w.write_u64(stats.runtime_revocations)
        });
        obj.field("revocation_updates", |w| {
            w.write_u64(stats.revocation_updates)
        });
        obj.field("epoch_advances", |w| w.write_u64(stats.epoch_advances));
        obj.field("policy_switches", |w| w.write_u64(stats.policy_switches));
        obj.field("hot_reloads", |w| w.write_u64(stats.hot_reloads));
        obj.field("circuit_breaker_trips", |w| {
            w.write_u64(stats.circuit_breaker_trips)
        });
        obj.field("circuit_breaker_rejections", |w| {
            w.write_u64(stats.circuit_breaker_rejections)
        });
        obj.field("blocked_evictions", |w| {
            w.write_u64(stats.blocked_evictions)
        });
    });
}

fn write_stats_ron(writer: &mut RonWriter<'_>, stats: &ModSandboxAttestationRuntimeStats) {
    writer.write_struct(|st| {
        st.field("total_verifications", |w| {
            w.write_u64(stats.total_verifications)
        });
        st.field("active_admissions", |w| {
            w.write_u64(stats.active_admissions)
        });
        st.field("active_with_warnings_admissions", |w| {
            w.write_u64(stats.active_with_warnings_admissions)
        });
        st.field("degraded_admissions", |w| {
            w.write_u64(stats.degraded_admissions)
        });
        st.field("blocked_admissions", |w| {
            w.write_u64(stats.blocked_admissions)
        });
        st.field("runtime_revocations", |w| {
            w.write_u64(stats.runtime_revocations)
        });
        st.field("revocation_updates", |w| {
            w.write_u64(stats.revocation_updates)
        });
        st.field("epoch_advances", |w| w.write_u64(stats.epoch_advances));
        st.field("policy_switches", |w| w.write_u64(stats.policy_switches));
        st.field("hot_reloads", |w| w.write_u64(stats.hot_reloads));
        st.field("circuit_breaker_trips", |w| {
            w.write_u64(stats.circuit_breaker_trips)
        });
        st.field("circuit_breaker_rejections", |w| {
            w.write_u64(stats.circuit_breaker_rejections)
        });
        st.field("blocked_evictions", |w| {
            w.write_u64(stats.blocked_evictions)
        });
    });
}

fn write_revocations_json(writer: &mut JsonWriter<'_>, revocations: &ModSandboxRevocationList) {
    writer.write_object(|obj| {
        obj.field("revoked_attestation_digests", |w| {
            w.write_array(|arr| {
                for item in &revocations.revoked_attestation_digests {
                    arr.item(|iw| iw.write_str(item));
                }
            });
        });
        obj.field("revoked_package_digests", |w| {
            w.write_array(|arr| {
                for item in &revocations.revoked_package_digests {
                    arr.item(|iw| iw.write_str(item));
                }
            });
        });
        obj.field("revoked_mod_ids", |w| {
            w.write_array(|arr| {
                for item in &revocations.revoked_mod_ids {
                    arr.item(|iw| iw.write_str(item.as_str()));
                }
            });
        });
        obj.field("revoked_issuers", |w| {
            w.write_array(|arr| {
                for item in &revocations.revoked_issuers {
                    arr.item(|iw| iw.write_str(item));
                }
            });
        });
    });
}

fn write_revocations_ron(writer: &mut RonWriter<'_>, revocations: &ModSandboxRevocationList) {
    writer.write_struct(|st| {
        st.field("revoked_attestation_digests", |w| {
            w.write_list(|list| {
                for item in &revocations.revoked_attestation_digests {
                    list.item(|iw| iw.write_str(item));
                }
            });
        });
        st.field("revoked_package_digests", |w| {
            w.write_list(|list| {
                for item in &revocations.revoked_package_digests {
                    list.item(|iw| iw.write_str(item));
                }
            });
        });
        st.field("revoked_mod_ids", |w| {
            w.write_list(|list| {
                for item in &revocations.revoked_mod_ids {
                    list.item(|iw| iw.write_str(item.as_str()));
                }
            });
        });
        st.field("revoked_issuers", |w| {
            w.write_list(|list| {
                for item in &revocations.revoked_issuers {
                    list.item(|iw| iw.write_str(item));
                }
            });
        });
    });
}

fn write_active_record_json(writer: &mut JsonWriter<'_>, rec: &ActiveAttestedModRecord) {
    writer.write_object(|obj| {
        obj.field("mod_id", |w| w.write_str(&rec.mod_id));
        obj.field("package_kind", |w| w.write_str(rec.package_kind.as_str()));
        obj.field("issuer_id", |w| w.write_str(&rec.issuer_id));
        obj.field("issued_epoch", |w| w.write_u64(rec.issued_epoch));
        obj.field("valid_until_epoch", |w| w.write_u64(rec.valid_until_epoch));
        obj.field("status", |w| w.write_str(rec.status.as_str()));
        obj.field("decision", |w| w.write_str(rec.decision.as_str()));
        obj.field("warning_count", |w| w.write_u64(rec.warning_count));
        obj.field("error_count", |w| w.write_u64(rec.error_count));
        obj.field("last_verified_tick", |w| {
            w.write_u64(rec.last_verified_tick)
        });
        obj.field("last_verified_epoch", |w| {
            w.write_u64(rec.last_verified_epoch)
        });
        obj.field("attestation_digest_hex", |w| {
            w.write_str(&rec.attestation_digest_hex)
        });
        obj.field("package_digest_hex", |w| {
            w.write_str(&rec.package_digest_hex)
        });
        obj.field("report_digest_hex", |w| w.write_str(&rec.report_digest_hex));
        obj.field("diagnostic_kinds", |w| {
            w.write_array(|arr| {
                for kind in &rec.diagnostic_kinds {
                    arr.item(|iw| iw.write_str(kind.as_str()));
                }
            });
        });
    });
}

fn write_active_record_ron(writer: &mut RonWriter<'_>, rec: &ActiveAttestedModRecord) {
    writer.write_struct(|st| {
        st.field("mod_id", |w| w.write_str(&rec.mod_id));
        st.field("package_kind", |w| w.write_str(rec.package_kind.as_str()));
        st.field("issuer_id", |w| w.write_str(&rec.issuer_id));
        st.field("issued_epoch", |w| w.write_u64(rec.issued_epoch));
        st.field("valid_until_epoch", |w| w.write_u64(rec.valid_until_epoch));
        st.field("status", |w| w.write_str(rec.status.as_str()));
        st.field("decision", |w| w.write_str(rec.decision.as_str()));
        st.field("warning_count", |w| w.write_u64(rec.warning_count));
        st.field("error_count", |w| w.write_u64(rec.error_count));
        st.field("last_verified_tick", |w| {
            w.write_u64(rec.last_verified_tick)
        });
        st.field("last_verified_epoch", |w| {
            w.write_u64(rec.last_verified_epoch)
        });
        st.field("attestation_digest_hex", |w| {
            w.write_str(&rec.attestation_digest_hex)
        });
        st.field("package_digest_hex", |w| {
            w.write_str(&rec.package_digest_hex)
        });
        st.field("report_digest_hex", |w| w.write_str(&rec.report_digest_hex));
        st.field("diagnostic_kinds", |w| {
            w.write_list(|list| {
                for kind in &rec.diagnostic_kinds {
                    list.item(|iw| iw.write_str(kind.as_str()));
                }
            });
        });
    });
}

fn write_blocked_record_json(writer: &mut JsonWriter<'_>, rec: &BlockedAttestedModRecord) {
    writer.write_object(|obj| {
        obj.field("mod_id", |w| w.write_str(&rec.mod_id));
        obj.field("package_kind", |w| w.write_str(rec.package_kind.as_str()));
        obj.field("issuer_id", |w| w.write_str(&rec.issuer_id));
        obj.field("block_sequence", |w| w.write_u64(rec.block_sequence));
        obj.field("blocked_at_tick", |w| w.write_u64(rec.blocked_at_tick));
        obj.field("blocked_at_epoch", |w| w.write_u64(rec.blocked_at_epoch));
        obj.field("enforcement_mode", |w| {
            w.write_str(rec.enforcement_mode.as_str())
        });
        obj.field("warning_count", |w| w.write_u64(rec.warning_count));
        obj.field("error_count", |w| w.write_u64(rec.error_count));
        obj.field("revoked", |w| w.write_bool(rec.revoked));
        obj.field("circuit_breaker_blocked", |w| {
            w.write_bool(rec.circuit_breaker_blocked)
        });
        obj.field("attestation_digest_hex", |w| {
            w.write_str(&rec.attestation_digest_hex)
        });
        obj.field("package_digest_hex", |w| {
            w.write_str(&rec.package_digest_hex)
        });
        obj.field("report_digest_hex", |w| w.write_str(&rec.report_digest_hex));
        obj.field("diagnostic_kinds", |w| {
            w.write_array(|arr| {
                for kind in &rec.diagnostic_kinds {
                    arr.item(|iw| iw.write_str(kind.as_str()));
                }
            });
        });
        obj.field("reason", |w| w.write_str(&rec.reason));
    });
}

fn write_blocked_record_ron(writer: &mut RonWriter<'_>, rec: &BlockedAttestedModRecord) {
    writer.write_struct(|st| {
        st.field("mod_id", |w| w.write_str(&rec.mod_id));
        st.field("package_kind", |w| w.write_str(rec.package_kind.as_str()));
        st.field("issuer_id", |w| w.write_str(&rec.issuer_id));
        st.field("block_sequence", |w| w.write_u64(rec.block_sequence));
        st.field("blocked_at_tick", |w| w.write_u64(rec.blocked_at_tick));
        st.field("blocked_at_epoch", |w| w.write_u64(rec.blocked_at_epoch));
        st.field("enforcement_mode", |w| {
            w.write_str(rec.enforcement_mode.as_str())
        });
        st.field("warning_count", |w| w.write_u64(rec.warning_count));
        st.field("error_count", |w| w.write_u64(rec.error_count));
        st.field("revoked", |w| w.write_bool(rec.revoked));
        st.field("circuit_breaker_blocked", |w| {
            w.write_bool(rec.circuit_breaker_blocked)
        });
        st.field("attestation_digest_hex", |w| {
            w.write_str(&rec.attestation_digest_hex)
        });
        st.field("package_digest_hex", |w| {
            w.write_str(&rec.package_digest_hex)
        });
        st.field("report_digest_hex", |w| w.write_str(&rec.report_digest_hex));
        st.field("diagnostic_kinds", |w| {
            w.write_list(|list| {
                for kind in &rec.diagnostic_kinds {
                    list.item(|iw| iw.write_str(kind.as_str()));
                }
            });
        });
        st.field("reason", |w| w.write_str(&rec.reason));
    });
}

fn write_audit_event_json(writer: &mut JsonWriter<'_>, ev: &ModSandboxAttestationAuditEvent) {
    writer.write_object(|obj| {
        obj.field("sequence", |w| w.write_u64(ev.sequence));
        obj.field("tick", |w| w.write_u64(ev.tick));
        obj.field("epoch", |w| w.write_u64(ev.epoch));
        obj.field("kind", |w| w.write_str(ev.kind.as_str()));
        obj.field("mod_id", |w| w.write_opt_str(ev.mod_id.as_deref()));
        obj.field("severity", |w| w.write_str(&ev.severity));
        obj.field("code", |w| w.write_str(&ev.code));
        obj.field("detail", |w| w.write_str(&ev.detail));
    });
}

fn write_audit_event_ron(writer: &mut RonWriter<'_>, ev: &ModSandboxAttestationAuditEvent) {
    writer.write_struct(|st| {
        st.field("sequence", |w| w.write_u64(ev.sequence));
        st.field("tick", |w| w.write_u64(ev.tick));
        st.field("epoch", |w| w.write_u64(ev.epoch));
        st.field("kind", |w| w.write_str(ev.kind.as_str()));
        st.field("mod_id", |w| w.write_opt_str(ev.mod_id.as_deref()));
        st.field("severity", |w| w.write_str(&ev.severity));
        st.field("code", |w| w.write_str(&ev.code));
        st.field("detail", |w| w.write_str(&ev.detail));
    });
}

fn write_admission_outcome_json(
    writer: &mut JsonWriter<'_>,
    outcome: &ModSandboxAttestationAdmissionOutcome,
) {
    let report_hex = outcome.verification_report.report_digest_hex();
    let state_hex = outcome.state_digest_hex();
    let outcome_hex = outcome.outcome_digest_hex();
    writer.write_object(|obj| {
        obj.field("schema_version", |w| {
            w.write_u64(u64::from(outcome.schema_version))
        });
        obj.field("runtime_generation", |w| {
            w.write_u64(outcome.runtime_generation)
        });
        obj.field("tick", |w| w.write_u64(outcome.tick));
        obj.field("current_epoch", |w| w.write_u64(outcome.current_epoch));
        obj.field("mod_id", |w| w.write_str(&outcome.mod_id));
        obj.field("package_kind", |w| {
            w.write_str(outcome.package_kind.as_str())
        });
        obj.field("enforcement_mode", |w| {
            w.write_str(outcome.enforcement_mode.as_str())
        });
        obj.field("status", |w| w.write_str(outcome.status.as_str()));
        obj.field("decision", |w| {
            w.write_str(outcome.verification_report.decision.as_str())
        });
        obj.field("warning_count", |w| {
            w.write_u64(outcome.verification_report.warning_count)
        });
        obj.field("error_count", |w| {
            w.write_u64(outcome.verification_report.error_count)
        });
        obj.field("circuit_breaker_tripped", |w| {
            w.write_bool(outcome.circuit_breaker_tripped)
        });
        obj.field("evicted_blocked_mod_id", |w| {
            w.write_opt_str(outcome.evicted_blocked_mod_id.as_deref())
        });
        obj.field("report_digest_hex", |w| w.write_str(&report_hex));
        obj.field("state_digest_hex", |w| w.write_str(&state_hex));
        obj.field("outcome_digest_hex", |w| w.write_str(&outcome_hex));
    });
}

fn write_admission_outcome_ron(
    writer: &mut RonWriter<'_>,
    outcome: &ModSandboxAttestationAdmissionOutcome,
) {
    let report_hex = outcome.verification_report.report_digest_hex();
    let state_hex = outcome.state_digest_hex();
    let outcome_hex = outcome.outcome_digest_hex();
    writer.write_struct(|st| {
        st.field("schema_version", |w| {
            w.write_u64(u64::from(outcome.schema_version))
        });
        st.field("runtime_generation", |w| {
            w.write_u64(outcome.runtime_generation)
        });
        st.field("tick", |w| w.write_u64(outcome.tick));
        st.field("current_epoch", |w| w.write_u64(outcome.current_epoch));
        st.field("mod_id", |w| w.write_str(&outcome.mod_id));
        st.field("package_kind", |w| {
            w.write_str(outcome.package_kind.as_str())
        });
        st.field("enforcement_mode", |w| {
            w.write_str(outcome.enforcement_mode.as_str())
        });
        st.field("status", |w| w.write_str(outcome.status.as_str()));
        st.field("decision", |w| {
            w.write_str(outcome.verification_report.decision.as_str())
        });
        st.field("warning_count", |w| {
            w.write_u64(outcome.verification_report.warning_count)
        });
        st.field("error_count", |w| {
            w.write_u64(outcome.verification_report.error_count)
        });
        st.field("circuit_breaker_tripped", |w| {
            w.write_bool(outcome.circuit_breaker_tripped)
        });
        st.field("evicted_blocked_mod_id", |w| {
            w.write_opt_str(outcome.evicted_blocked_mod_id.as_deref())
        });
        st.field("report_digest_hex", |w| w.write_str(&report_hex));
        st.field("state_digest_hex", |w| w.write_str(&state_hex));
        st.field("outcome_digest_hex", |w| w.write_str(&outcome_hex));
    });
}

fn write_projection_json(
    writer: &mut JsonWriter<'_>,
    proj: &ModSandboxAttestationRuntimeProjection,
) {
    writer.write_object(|obj| {
        obj.field("schema_version", |w| {
            w.write_u64(u64::from(proj.schema_version))
        });
        obj.field("runtime_generation", |w| {
            w.write_u64(proj.runtime_generation)
        });
        obj.field("current_epoch", |w| w.write_u64(proj.current_epoch));
        obj.field("in_pie_session", |w| w.write_bool(proj.in_pie_session));
        obj.field("enforcement_mode", |w| {
            w.write_str(proj.enforcement_mode.as_str())
        });
        obj.field("allow_warnings", |w| w.write_bool(proj.allow_warnings));
        obj.field("expected_quota_policy_digest_hex", |w| {
            w.write_opt_str(proj.expected_quota_policy_digest_hex.as_deref())
        });
        obj.field("circuit_breaker_threshold", |w| {
            w.write_opt_u32(proj.circuit_breaker_threshold)
        });
        obj.field("circuit_breaker_tripped", |w| {
            w.write_bool(proj.circuit_breaker_tripped)
        });
        obj.field("consecutive_violation_count", |w| {
            w.write_u64(u64::from(proj.consecutive_violation_count))
        });
        obj.field("revocation_digest_hex", |w| {
            w.write_str(&proj.revocation_digest_hex)
        });
        obj.field("active_mod_ids", |w| {
            w.write_array(|arr| {
                for id in &proj.active_mod_ids {
                    arr.item(|iw| iw.write_str(id));
                }
            });
        });
        obj.field("degraded_mod_ids", |w| {
            w.write_array(|arr| {
                for id in &proj.degraded_mod_ids {
                    arr.item(|iw| iw.write_str(id));
                }
            });
        });
        obj.field("blocked_mod_ids", |w| {
            w.write_array(|arr| {
                for id in &proj.blocked_mod_ids {
                    arr.item(|iw| iw.write_str(id));
                }
            });
        });
        obj.field("stats", |w| write_stats_json(w, &proj.stats));
        obj.field("state_digest_hex", |w| w.write_str(&proj.state_digest_hex));
        obj.field("projection_digest_hex", |w| {
            w.write_str(&proj.projection_digest_hex)
        });
    });
}

fn write_projection_ron(writer: &mut RonWriter<'_>, proj: &ModSandboxAttestationRuntimeProjection) {
    writer.write_struct(|st| {
        st.field("schema_version", |w| {
            w.write_u64(u64::from(proj.schema_version))
        });
        st.field("runtime_generation", |w| {
            w.write_u64(proj.runtime_generation)
        });
        st.field("current_epoch", |w| w.write_u64(proj.current_epoch));
        st.field("in_pie_session", |w| w.write_bool(proj.in_pie_session));
        st.field("enforcement_mode", |w| {
            w.write_str(proj.enforcement_mode.as_str())
        });
        st.field("allow_warnings", |w| w.write_bool(proj.allow_warnings));
        st.field("expected_quota_policy_digest_hex", |w| {
            w.write_opt_str(proj.expected_quota_policy_digest_hex.as_deref())
        });
        st.field("circuit_breaker_threshold", |w| {
            w.write_opt_u32(proj.circuit_breaker_threshold)
        });
        st.field("circuit_breaker_tripped", |w| {
            w.write_bool(proj.circuit_breaker_tripped)
        });
        st.field("consecutive_violation_count", |w| {
            w.write_u64(u64::from(proj.consecutive_violation_count))
        });
        st.field("revocation_digest_hex", |w| {
            w.write_str(&proj.revocation_digest_hex)
        });
        st.field("active_mod_ids", |w| {
            w.write_list(|list| {
                for id in &proj.active_mod_ids {
                    list.item(|iw| iw.write_str(id));
                }
            });
        });
        st.field("degraded_mod_ids", |w| {
            w.write_list(|list| {
                for id in &proj.degraded_mod_ids {
                    list.item(|iw| iw.write_str(id));
                }
            });
        });
        st.field("blocked_mod_ids", |w| {
            w.write_list(|list| {
                for id in &proj.blocked_mod_ids {
                    list.item(|iw| iw.write_str(id));
                }
            });
        });
        st.field("stats", |w| write_stats_ron(w, &proj.stats));
        st.field("state_digest_hex", |w| w.write_str(&proj.state_digest_hex));
        st.field("projection_digest_hex", |w| {
            w.write_str(&proj.projection_digest_hex)
        });
    });
}

fn write_snapshot_json(writer: &mut JsonWriter<'_>, snap: &ModSandboxAttestationRuntimeSnapshot) {
    writer.write_object(|obj| {
        obj.field("schema_version", |w| {
            w.write_u64(u64::from(snap.schema_version))
        });
        obj.field("runtime_generation", |w| {
            w.write_u64(snap.runtime_generation)
        });
        obj.field("event_sequence", |w| w.write_u64(snap.event_sequence));
        obj.field("current_epoch", |w| w.write_u64(snap.current_epoch));
        obj.field("in_pie_session", |w| w.write_bool(snap.in_pie_session));
        obj.field("enforcement_mode", |w| {
            w.write_str(snap.enforcement_mode.as_str())
        });
        obj.field("allow_warnings", |w| w.write_bool(snap.allow_warnings));
        obj.field("expected_quota_policy_digest_hex", |w| {
            w.write_opt_str(snap.expected_quota_policy_digest_hex.as_deref())
        });
        obj.field("circuit_breaker_threshold", |w| {
            w.write_opt_u32(snap.circuit_breaker_threshold)
        });
        obj.field("circuit_breaker_tripped", |w| {
            w.write_bool(snap.circuit_breaker_tripped)
        });
        obj.field("consecutive_violation_count", |w| {
            w.write_u64(u64::from(snap.consecutive_violation_count))
        });
        obj.field("max_blocked_mods", |w| {
            w.write_u64(snap.max_blocked_mods as u64)
        });
        obj.field("max_audit_events_len", |w| {
            w.write_u64(snap.max_audit_events_len as u64)
        });
        obj.field("revocations", |w| {
            write_revocations_json(w, &snap.revocations)
        });
        obj.field("revocation_digest_hex", |w| {
            w.write_str(&snap.revocation_digest_hex)
        });
        obj.field("active_mods", |w| {
            w.write_object(|mo| {
                for (k, rec) in &snap.active_mods {
                    mo.field(k, |rw| write_active_record_json(rw, rec));
                }
            });
        });
        obj.field("degraded_mods", |w| {
            w.write_object(|mo| {
                for (k, rec) in &snap.degraded_mods {
                    mo.field(k, |rw| write_active_record_json(rw, rec));
                }
            });
        });
        obj.field("blocked_mods", |w| {
            w.write_object(|mo| {
                for (k, rec) in &snap.blocked_mods {
                    mo.field(k, |rw| write_blocked_record_json(rw, rec));
                }
            });
        });
        obj.field("stats", |w| write_stats_json(w, &snap.stats));
        obj.field("audit_events", |w| {
            w.write_array(|arr| {
                for ev in &snap.audit_events {
                    arr.item(|ew| write_audit_event_json(ew, ev));
                }
            });
        });
        obj.field("state_digest_hex", |w| w.write_str(&snap.state_digest_hex));
        obj.field("snapshot_digest_hex", |w| {
            w.write_str(&snap.snapshot_digest_hex)
        });
    });
}

fn write_snapshot_ron(writer: &mut RonWriter<'_>, snap: &ModSandboxAttestationRuntimeSnapshot) {
    writer.write_struct(|st| {
        st.field("schema_version", |w| {
            w.write_u64(u64::from(snap.schema_version))
        });
        st.field("runtime_generation", |w| {
            w.write_u64(snap.runtime_generation)
        });
        st.field("event_sequence", |w| w.write_u64(snap.event_sequence));
        st.field("current_epoch", |w| w.write_u64(snap.current_epoch));
        st.field("in_pie_session", |w| w.write_bool(snap.in_pie_session));
        st.field("enforcement_mode", |w| {
            w.write_str(snap.enforcement_mode.as_str())
        });
        st.field("allow_warnings", |w| w.write_bool(snap.allow_warnings));
        st.field("expected_quota_policy_digest_hex", |w| {
            w.write_opt_str(snap.expected_quota_policy_digest_hex.as_deref())
        });
        st.field("circuit_breaker_threshold", |w| {
            w.write_opt_u32(snap.circuit_breaker_threshold)
        });
        st.field("circuit_breaker_tripped", |w| {
            w.write_bool(snap.circuit_breaker_tripped)
        });
        st.field("consecutive_violation_count", |w| {
            w.write_u64(u64::from(snap.consecutive_violation_count))
        });
        st.field("max_blocked_mods", |w| {
            w.write_u64(snap.max_blocked_mods as u64)
        });
        st.field("max_audit_events_len", |w| {
            w.write_u64(snap.max_audit_events_len as u64)
        });
        st.field("revocations", |w| {
            write_revocations_ron(w, &snap.revocations)
        });
        st.field("revocation_digest_hex", |w| {
            w.write_str(&snap.revocation_digest_hex)
        });
        st.field("active_mods", |w| {
            w.write_map(|mo| {
                for (k, rec) in &snap.active_mods {
                    mo.entry(k, |rw| write_active_record_ron(rw, rec));
                }
            });
        });
        st.field("degraded_mods", |w| {
            w.write_map(|mo| {
                for (k, rec) in &snap.degraded_mods {
                    mo.entry(k, |rw| write_active_record_ron(rw, rec));
                }
            });
        });
        st.field("blocked_mods", |w| {
            w.write_map(|mo| {
                for (k, rec) in &snap.blocked_mods {
                    mo.entry(k, |rw| write_blocked_record_ron(rw, rec));
                }
            });
        });
        st.field("stats", |w| write_stats_ron(w, &snap.stats));
        st.field("audit_events", |w| {
            w.write_list(|list| {
                for ev in &snap.audit_events {
                    list.item(|ew| write_audit_event_ron(ew, ev));
                }
            });
        });
        st.field("state_digest_hex", |w| w.write_str(&snap.state_digest_hex));
        st.field("snapshot_digest_hex", |w| {
            w.write_str(&snap.snapshot_digest_hex)
        });
    });
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedValue {
    Null,
    Bool(bool),
    U64(u64),
    String(String),
    Array(Vec<ParsedValue>),
    Map(BTreeMap<String, ParsedValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<ParsedValue, ModSandboxAttestationRuntimeBridgeError> {
        self.skip_ws();
        let byte =
            self.peek()
                .ok_or_else(|| ModSandboxAttestationRuntimeBridgeError::Deserialize {
                    message: String::from("unexpected end of JSON input"),
                })?;
        match byte {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(ParsedValue::String),
            b't' => self.expect_literal(b"true", ParsedValue::Bool(true)),
            b'f' => self.expect_literal(b"false", ParsedValue::Bool(false)),
            b'n' => self.expect_literal(b"null", ParsedValue::Null),
            b'0'..=b'9' => self.parse_u64().map(ParsedValue::U64),
            other => Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!(
                    "unexpected JSON token `{}` at byte {}",
                    other as char, self.pos
                ),
            }),
        }
    }

    fn expect_literal(
        &mut self,
        literal: &[u8],
        value: ParsedValue,
    ) -> Result<ParsedValue, ModSandboxAttestationRuntimeBridgeError> {
        if self.bytes.get(self.pos..self.pos + literal.len()) == Some(literal) {
            self.pos += literal.len();
            Ok(value)
        } else {
            Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("invalid JSON literal at byte {}", self.pos),
            })
        }
    }

    fn parse_u64(&mut self) -> Result<u64, ModSandboxAttestationRuntimeBridgeError> {
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|err| {
            ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("invalid UTF-8 integer: {err}"),
            }
        })?;
        if slice.len() > 1 && slice.starts_with('0') {
            return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("leading zeros are not allowed in JSON integer `{slice}`"),
            });
        }
        slice
            .parse::<u64>()
            .map_err(|err| ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("invalid u64 `{slice}`: {err}"),
            })
    }

    fn parse_string(&mut self) -> Result<String, ModSandboxAttestationRuntimeBridgeError> {
        if self.peek() != Some(b'"') {
            return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("expected `\"` at byte {}", self.pos),
            });
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| {
                        ModSandboxAttestationRuntimeBridgeError::Deserialize {
                            message: String::from("unterminated JSON escape"),
                        }
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self.bytes.get(self.pos..self.pos + 4).ok_or_else(|| {
                                ModSandboxAttestationRuntimeBridgeError::Deserialize {
                                    message: String::from("truncated \\u escape"),
                                }
                            })?;
                            let hex_str = std::str::from_utf8(hex).map_err(|_| {
                                ModSandboxAttestationRuntimeBridgeError::Deserialize {
                                    message: String::from("invalid \\u escape"),
                                }
                            })?;
                            let code = u32::from_str_radix(hex_str, 16).map_err(|_| {
                                ModSandboxAttestationRuntimeBridgeError::Deserialize {
                                    message: format!("invalid \\u escape `{hex_str}`"),
                                }
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                ModSandboxAttestationRuntimeBridgeError::Deserialize {
                                    message: format!("invalid Unicode scalar U+{code:04X}"),
                                }
                            })?;
                            out.push(ch);
                            self.pos += 4;
                        }
                        other => {
                            return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                                message: format!("unsupported JSON escape `\\{}`", other as char),
                            });
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                        message: format!(
                            "unescaped control character in JSON string at byte {}",
                            self.pos
                        ),
                    });
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|err| {
                        ModSandboxAttestationRuntimeBridgeError::Deserialize {
                            message: format!("invalid UTF-8 in JSON string: {err}"),
                        }
                    })?;
                    let ch = rest.chars().next().ok_or_else(|| {
                        ModSandboxAttestationRuntimeBridgeError::Deserialize {
                            message: String::from("unexpected end of JSON string"),
                        }
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
            message: String::from("unterminated JSON string"),
        })
    }

    fn parse_array(&mut self) -> Result<ParsedValue, ModSandboxAttestationRuntimeBridgeError> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: String::from("JSON nesting depth exceeded"),
            });
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ParsedValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(ParsedValue::Array(items));
                }
                _ => {
                    return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                        message: format!("expected `,` or `]` at byte {}", self.pos),
                    });
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<ParsedValue, ModSandboxAttestationRuntimeBridgeError> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: String::from("JSON nesting depth exceeded"),
            });
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ParsedValue::Map(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                    message: format!("expected `:` at byte {}", self.pos),
                });
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                    message: format!("duplicate JSON object key `{key}`"),
                });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(ParsedValue::Map(map));
                }
                _ => {
                    return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                        message: format!("expected `,` or `}}` at byte {}", self.pos),
                    });
                }
            }
        }
    }
}

fn parse_json_str(raw: &str) -> Result<ParsedValue, ModSandboxAttestationRuntimeBridgeError> {
    let mut parser = JsonParser::new(raw);
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
            message: format!("trailing JSON content at byte {}", parser.pos),
        });
    }
    Ok(value)
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<ParsedValue, ModSandboxAttestationRuntimeBridgeError> {
        self.skip_ws();
        let byte =
            self.peek()
                .ok_or_else(|| ModSandboxAttestationRuntimeBridgeError::Deserialize {
                    message: String::from("unexpected end of RON input"),
                })?;
        match byte {
            b'(' => self.parse_struct(),
            b'{' => self.parse_map(),
            b'[' => self.parse_list(),
            b'"' => self.parse_string().map(ParsedValue::String),
            b'0'..=b'9' => self.parse_u64().map(ParsedValue::U64),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => self.parse_ident_or_option(),
            other => Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!(
                    "unexpected RON token `{}` at byte {}",
                    other as char, self.pos
                ),
            }),
        }
    }

    fn parse_ident(&mut self) -> Result<&'a str, ModSandboxAttestationRuntimeBridgeError> {
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|err| {
            ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("invalid UTF-8 RON identifier: {err}"),
            }
        })
    }

    fn parse_ident_or_option(
        &mut self,
    ) -> Result<ParsedValue, ModSandboxAttestationRuntimeBridgeError> {
        let ident = self.parse_ident()?;
        match ident {
            "true" => Ok(ParsedValue::Bool(true)),
            "false" => Ok(ParsedValue::Bool(false)),
            "None" => Ok(ParsedValue::Null),
            "Some" => {
                self.skip_ws();
                if self.peek() != Some(b'(') {
                    return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                        message: format!("expected `(` after `Some` at byte {}", self.pos),
                    });
                }
                self.pos += 1;
                let inner = self.parse_value()?;
                self.skip_ws();
                if self.peek() != Some(b')') {
                    return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                        message: format!("expected `)` closing `Some(...)` at byte {}", self.pos),
                    });
                }
                self.pos += 1;
                Ok(inner)
            }
            other => Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("unexpected RON identifier `{other}`"),
            }),
        }
    }

    fn parse_u64(&mut self) -> Result<u64, ModSandboxAttestationRuntimeBridgeError> {
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|err| {
            ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("invalid UTF-8 RON integer: {err}"),
            }
        })?;
        slice
            .parse::<u64>()
            .map_err(|err| ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("invalid RON u64 `{slice}`: {err}"),
            })
    }

    fn parse_string(&mut self) -> Result<String, ModSandboxAttestationRuntimeBridgeError> {
        if self.peek() != Some(b'"') {
            return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("expected `\"` at byte {}", self.pos),
            });
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| {
                        ModSandboxAttestationRuntimeBridgeError::Deserialize {
                            message: String::from("unterminated RON escape"),
                        }
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.peek() != Some(b'{') {
                                return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                                    message: String::from("expected `{` in RON \\u{...} escape"),
                                });
                            }
                            self.pos += 1;
                            let hex_start = self.pos;
                            while let Some(&hb) = self.bytes.get(self.pos) {
                                if hb == b'}' {
                                    break;
                                }
                                self.pos += 1;
                            }
                            if self.peek() != Some(b'}') {
                                return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                                    message: String::from("unterminated RON \\u{...} escape"),
                                });
                            }
                            let hex_str = std::str::from_utf8(&self.bytes[hex_start..self.pos])
                                .map_err(|_| {
                                    ModSandboxAttestationRuntimeBridgeError::Deserialize {
                                        message: String::from("invalid RON \\u escape"),
                                    }
                                })?;
                            let code = u32::from_str_radix(hex_str, 16).map_err(|_| {
                                ModSandboxAttestationRuntimeBridgeError::Deserialize {
                                    message: format!("invalid RON \\u escape `{hex_str}`"),
                                }
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                ModSandboxAttestationRuntimeBridgeError::Deserialize {
                                    message: format!("invalid Unicode scalar U+{code:04X}"),
                                }
                            })?;
                            out.push(ch);
                            self.pos += 1;
                        }
                        other => {
                            return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                                message: format!("unsupported RON escape `\\{}`", other as char),
                            });
                        }
                    }
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|err| {
                        ModSandboxAttestationRuntimeBridgeError::Deserialize {
                            message: format!("invalid UTF-8 in RON string: {err}"),
                        }
                    })?;
                    let ch = rest.chars().next().ok_or_else(|| {
                        ModSandboxAttestationRuntimeBridgeError::Deserialize {
                            message: String::from("unexpected end of RON string"),
                        }
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
            message: String::from("unterminated RON string"),
        })
    }

    fn parse_list(&mut self) -> Result<ParsedValue, ModSandboxAttestationRuntimeBridgeError> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: String::from("RON nesting depth exceeded"),
            });
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ParsedValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(ParsedValue::Array(items));
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(ParsedValue::Array(items));
                }
                _ => {
                    return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                        message: format!("expected `,` or `]` at byte {}", self.pos),
                    });
                }
            }
        }
    }

    fn parse_struct(&mut self) -> Result<ParsedValue, ModSandboxAttestationRuntimeBridgeError> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: String::from("RON nesting depth exceeded"),
            });
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b')') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ParsedValue::Map(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_ident()?.to_owned();
            if key.is_empty() {
                return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                    message: format!("expected RON field name at byte {}", self.pos),
                });
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                    message: format!("expected `:` at byte {}", self.pos),
                });
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                    message: format!("duplicate RON struct field `{key}`"),
                });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b')') {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(ParsedValue::Map(map));
                    }
                }
                Some(b')') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(ParsedValue::Map(map));
                }
                _ => {
                    return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                        message: format!("expected `,` or `)` at byte {}", self.pos),
                    });
                }
            }
        }
    }

    fn parse_map(&mut self) -> Result<ParsedValue, ModSandboxAttestationRuntimeBridgeError> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: String::from("RON nesting depth exceeded"),
            });
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ParsedValue::Map(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                    message: format!("expected `:` at byte {}", self.pos),
                });
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                    message: format!("duplicate RON map key `{key}`"),
                });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(ParsedValue::Map(map));
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(ParsedValue::Map(map));
                }
                _ => {
                    return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                        message: format!("expected `,` or `}}` at byte {}", self.pos),
                    });
                }
            }
        }
    }
}

fn parse_ron_str(raw: &str) -> Result<ParsedValue, ModSandboxAttestationRuntimeBridgeError> {
    let mut parser = RonParser::new(raw);
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
            message: format!("trailing RON content at byte {}", parser.pos),
        });
    }
    Ok(value)
}

fn expect_map<'a>(
    value: &'a ParsedValue,
    context: &str,
) -> Result<&'a BTreeMap<String, ParsedValue>, ModSandboxAttestationRuntimeBridgeError> {
    match value {
        ParsedValue::Map(map) => Ok(map),
        _ => Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
            message: format!("expected object/struct for {context}"),
        }),
    }
}

fn expect_exact_keys(
    map: &BTreeMap<String, ParsedValue>,
    expected: &[&str],
    context: &str,
) -> Result<(), ModSandboxAttestationRuntimeBridgeError> {
    for key in map.keys() {
        if !expected.contains(&key.as_str()) {
            return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("unknown field `{key}` in {context}"),
            });
        }
    }
    for key in expected {
        if !map.contains_key(*key) {
            return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("missing field `{key}` in {context}"),
            });
        }
    }
    Ok(())
}

fn expect_u64(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
) -> Result<u64, ModSandboxAttestationRuntimeBridgeError> {
    match map.get(key) {
        Some(ParsedValue::U64(num)) => Ok(*num),
        _ => Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
            message: format!("expected u64 for field `{key}`"),
        }),
    }
}

fn expect_u32(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
) -> Result<u32, ModSandboxAttestationRuntimeBridgeError> {
    let val = expect_u64(map, key)?;
    u32::try_from(val).map_err(|_| ModSandboxAttestationRuntimeBridgeError::Deserialize {
        message: format!("u32 overflow for field `{key}`: {val}"),
    })
}

fn expect_opt_u32(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
) -> Result<Option<u32>, ModSandboxAttestationRuntimeBridgeError> {
    match map.get(key) {
        Some(ParsedValue::U64(num)) => {
            let val = u32::try_from(*num).map_err(|_| {
                ModSandboxAttestationRuntimeBridgeError::Deserialize {
                    message: format!("u32 overflow for field `{key}`: {num}"),
                }
            })?;
            Ok(Some(val))
        }
        Some(ParsedValue::Null) => Ok(None),
        _ => Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
            message: format!("expected optional u32 for field `{key}`"),
        }),
    }
}

fn expect_usize(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
) -> Result<usize, ModSandboxAttestationRuntimeBridgeError> {
    let val = expect_u64(map, key)?;
    usize::try_from(val).map_err(|_| ModSandboxAttestationRuntimeBridgeError::Deserialize {
        message: format!("usize overflow for field `{key}`: {val}"),
    })
}

fn expect_bool(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
) -> Result<bool, ModSandboxAttestationRuntimeBridgeError> {
    match map.get(key) {
        Some(ParsedValue::Bool(flag)) => Ok(*flag),
        _ => Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
            message: format!("expected bool for field `{key}`"),
        }),
    }
}

fn expect_str<'a>(
    map: &'a BTreeMap<String, ParsedValue>,
    key: &str,
) -> Result<&'a str, ModSandboxAttestationRuntimeBridgeError> {
    match map.get(key) {
        Some(ParsedValue::String(text)) => Ok(text.as_str()),
        _ => Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
            message: format!("expected string for field `{key}`"),
        }),
    }
}

fn expect_opt_str(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
) -> Result<Option<String>, ModSandboxAttestationRuntimeBridgeError> {
    match map.get(key) {
        Some(ParsedValue::String(text)) => Ok(Some(text.clone())),
        Some(ParsedValue::Null) => Ok(None),
        _ => Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
            message: format!("expected optional string for field `{key}`"),
        }),
    }
}

fn expect_str_vec(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
) -> Result<Vec<String>, ModSandboxAttestationRuntimeBridgeError> {
    let items = match map.get(key) {
        Some(ParsedValue::Array(items)) => items,
        _ => {
            return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("expected string array for field `{key}`"),
            });
        }
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            ParsedValue::String(s) => out.push(s.clone()),
            _ => {
                return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                    message: format!("expected string element in `{key}`"),
                });
            }
        }
    }
    Ok(out)
}

fn decode_stats(
    value: &ParsedValue,
) -> Result<ModSandboxAttestationRuntimeStats, ModSandboxAttestationRuntimeBridgeError> {
    let obj = expect_map(value, "ModSandboxAttestationRuntimeStats")?;
    expect_exact_keys(
        obj,
        &[
            "total_verifications",
            "active_admissions",
            "active_with_warnings_admissions",
            "degraded_admissions",
            "blocked_admissions",
            "runtime_revocations",
            "revocation_updates",
            "epoch_advances",
            "policy_switches",
            "hot_reloads",
            "circuit_breaker_trips",
            "circuit_breaker_rejections",
            "blocked_evictions",
        ],
        "ModSandboxAttestationRuntimeStats",
    )?;
    Ok(ModSandboxAttestationRuntimeStats {
        total_verifications: expect_u64(obj, "total_verifications")?,
        active_admissions: expect_u64(obj, "active_admissions")?,
        active_with_warnings_admissions: expect_u64(obj, "active_with_warnings_admissions")?,
        degraded_admissions: expect_u64(obj, "degraded_admissions")?,
        blocked_admissions: expect_u64(obj, "blocked_admissions")?,
        runtime_revocations: expect_u64(obj, "runtime_revocations")?,
        revocation_updates: expect_u64(obj, "revocation_updates")?,
        epoch_advances: expect_u64(obj, "epoch_advances")?,
        policy_switches: expect_u64(obj, "policy_switches")?,
        hot_reloads: expect_u64(obj, "hot_reloads")?,
        circuit_breaker_trips: expect_u64(obj, "circuit_breaker_trips")?,
        circuit_breaker_rejections: expect_u64(obj, "circuit_breaker_rejections")?,
        blocked_evictions: expect_u64(obj, "blocked_evictions")?,
    })
}

fn decode_revocations(
    value: &ParsedValue,
) -> Result<ModSandboxRevocationList, ModSandboxAttestationRuntimeBridgeError> {
    let obj = expect_map(value, "ModSandboxRevocationList")?;
    expect_exact_keys(
        obj,
        &[
            "revoked_attestation_digests",
            "revoked_package_digests",
            "revoked_mod_ids",
            "revoked_issuers",
        ],
        "ModSandboxRevocationList",
    )?;
    let mut revocations = ModSandboxRevocationList::new();
    for d in expect_str_vec(obj, "revoked_attestation_digests")? {
        revocations = revocations.revoke_attestation_digest(d);
    }
    for d in expect_str_vec(obj, "revoked_package_digests")? {
        revocations = revocations.revoke_package_digest(d);
    }
    for raw_id in expect_str_vec(obj, "revoked_mod_ids")? {
        let mod_id = ModId::parse(raw_id.clone()).map_err(|err| {
            ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("invalid revoked mod_id `{raw_id}`: {err}"),
            }
        })?;
        revocations = revocations.revoke_mod_id(mod_id);
    }
    for issuer in expect_str_vec(obj, "revoked_issuers")? {
        revocations = revocations.revoke_issuer(issuer);
    }
    Ok(revocations)
}

fn decode_active_record(
    value: &ParsedValue,
) -> Result<ActiveAttestedModRecord, ModSandboxAttestationRuntimeBridgeError> {
    let obj = expect_map(value, "ActiveAttestedModRecord")?;
    expect_exact_keys(
        obj,
        &[
            "mod_id",
            "package_kind",
            "issuer_id",
            "issued_epoch",
            "valid_until_epoch",
            "status",
            "decision",
            "warning_count",
            "error_count",
            "last_verified_tick",
            "last_verified_epoch",
            "attestation_digest_hex",
            "package_digest_hex",
            "report_digest_hex",
            "diagnostic_kinds",
        ],
        "ActiveAttestedModRecord",
    )?;
    let kind_strs = expect_str_vec(obj, "diagnostic_kinds")?;
    let mut diagnostic_kinds = Vec::with_capacity(kind_strs.len());
    for raw in &kind_strs {
        diagnostic_kinds.push(parse_diagnostic_kind(raw)?);
    }
    Ok(ActiveAttestedModRecord {
        mod_id: expect_str(obj, "mod_id")?.to_owned(),
        package_kind: parse_package_kind(expect_str(obj, "package_kind")?)?,
        issuer_id: expect_str(obj, "issuer_id")?.to_owned(),
        issued_epoch: expect_u64(obj, "issued_epoch")?,
        valid_until_epoch: expect_u64(obj, "valid_until_epoch")?,
        status: ModAttestationRuntimeStatus::parse_str(expect_str(obj, "status")?)?,
        decision: parse_attestation_decision(expect_str(obj, "decision")?)?,
        warning_count: expect_u64(obj, "warning_count")?,
        error_count: expect_u64(obj, "error_count")?,
        last_verified_tick: expect_u64(obj, "last_verified_tick")?,
        last_verified_epoch: expect_u64(obj, "last_verified_epoch")?,
        attestation_digest_hex: expect_str(obj, "attestation_digest_hex")?.to_owned(),
        package_digest_hex: expect_str(obj, "package_digest_hex")?.to_owned(),
        report_digest_hex: expect_str(obj, "report_digest_hex")?.to_owned(),
        diagnostic_kinds,
    })
}

fn decode_blocked_record(
    value: &ParsedValue,
) -> Result<BlockedAttestedModRecord, ModSandboxAttestationRuntimeBridgeError> {
    let obj = expect_map(value, "BlockedAttestedModRecord")?;
    expect_exact_keys(
        obj,
        &[
            "mod_id",
            "package_kind",
            "issuer_id",
            "block_sequence",
            "blocked_at_tick",
            "blocked_at_epoch",
            "enforcement_mode",
            "warning_count",
            "error_count",
            "revoked",
            "circuit_breaker_blocked",
            "attestation_digest_hex",
            "package_digest_hex",
            "report_digest_hex",
            "diagnostic_kinds",
            "reason",
        ],
        "BlockedAttestedModRecord",
    )?;
    let kind_strs = expect_str_vec(obj, "diagnostic_kinds")?;
    let mut diagnostic_kinds = Vec::with_capacity(kind_strs.len());
    for raw in &kind_strs {
        diagnostic_kinds.push(parse_diagnostic_kind(raw)?);
    }
    Ok(BlockedAttestedModRecord {
        mod_id: expect_str(obj, "mod_id")?.to_owned(),
        package_kind: parse_package_kind(expect_str(obj, "package_kind")?)?,
        issuer_id: expect_str(obj, "issuer_id")?.to_owned(),
        block_sequence: expect_u64(obj, "block_sequence")?,
        blocked_at_tick: expect_u64(obj, "blocked_at_tick")?,
        blocked_at_epoch: expect_u64(obj, "blocked_at_epoch")?,
        enforcement_mode: ModSandboxAttestationEnforcementMode::parse_str(expect_str(
            obj,
            "enforcement_mode",
        )?)?,
        warning_count: expect_u64(obj, "warning_count")?,
        error_count: expect_u64(obj, "error_count")?,
        revoked: expect_bool(obj, "revoked")?,
        circuit_breaker_blocked: expect_bool(obj, "circuit_breaker_blocked")?,
        attestation_digest_hex: expect_str(obj, "attestation_digest_hex")?.to_owned(),
        package_digest_hex: expect_str(obj, "package_digest_hex")?.to_owned(),
        report_digest_hex: expect_str(obj, "report_digest_hex")?.to_owned(),
        diagnostic_kinds,
        reason: expect_str(obj, "reason")?.to_owned(),
    })
}

fn decode_audit_event(
    value: &ParsedValue,
) -> Result<ModSandboxAttestationAuditEvent, ModSandboxAttestationRuntimeBridgeError> {
    let obj = expect_map(value, "ModSandboxAttestationAuditEvent")?;
    expect_exact_keys(
        obj,
        &[
            "sequence", "tick", "epoch", "kind", "mod_id", "severity", "code", "detail",
        ],
        "ModSandboxAttestationAuditEvent",
    )?;
    Ok(ModSandboxAttestationAuditEvent {
        sequence: expect_u64(obj, "sequence")?,
        tick: expect_u64(obj, "tick")?,
        epoch: expect_u64(obj, "epoch")?,
        kind: ModSandboxAttestationAuditEventKind::parse_str(expect_str(obj, "kind")?)?,
        mod_id: expect_opt_str(obj, "mod_id")?,
        severity: expect_str(obj, "severity")?.to_owned(),
        code: expect_str(obj, "code")?.to_owned(),
        detail: expect_str(obj, "detail")?.to_owned(),
    })
}

fn decode_projection_value(
    value: &ParsedValue,
) -> Result<ModSandboxAttestationRuntimeProjection, ModSandboxAttestationRuntimeBridgeError> {
    let obj = expect_map(value, "ModSandboxAttestationRuntimeProjection")?;
    expect_exact_keys(
        obj,
        &[
            "schema_version",
            "runtime_generation",
            "current_epoch",
            "in_pie_session",
            "enforcement_mode",
            "allow_warnings",
            "expected_quota_policy_digest_hex",
            "circuit_breaker_threshold",
            "circuit_breaker_tripped",
            "consecutive_violation_count",
            "revocation_digest_hex",
            "active_mod_ids",
            "degraded_mod_ids",
            "blocked_mod_ids",
            "stats",
            "state_digest_hex",
            "projection_digest_hex",
        ],
        "ModSandboxAttestationRuntimeProjection",
    )?;
    let stats_val =
        obj.get("stats")
            .ok_or_else(|| ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: String::from("missing `stats`"),
            })?;
    let projection_digest_hex = expect_str(obj, "projection_digest_hex")?.to_owned();
    let projection_digest_blake3 = decode_lower_hex_32(&projection_digest_hex)?;

    Ok(ModSandboxAttestationRuntimeProjection {
        schema_version: expect_u32(obj, "schema_version")?,
        runtime_generation: expect_u64(obj, "runtime_generation")?,
        current_epoch: expect_u64(obj, "current_epoch")?,
        in_pie_session: expect_bool(obj, "in_pie_session")?,
        enforcement_mode: ModSandboxAttestationEnforcementMode::parse_str(expect_str(
            obj,
            "enforcement_mode",
        )?)?,
        allow_warnings: expect_bool(obj, "allow_warnings")?,
        expected_quota_policy_digest_hex: expect_opt_str(obj, "expected_quota_policy_digest_hex")?,
        circuit_breaker_threshold: expect_opt_u32(obj, "circuit_breaker_threshold")?,
        circuit_breaker_tripped: expect_bool(obj, "circuit_breaker_tripped")?,
        consecutive_violation_count: expect_u32(obj, "consecutive_violation_count")?,
        revocation_digest_hex: expect_str(obj, "revocation_digest_hex")?.to_owned(),
        active_mod_ids: expect_str_vec(obj, "active_mod_ids")?,
        degraded_mod_ids: expect_str_vec(obj, "degraded_mod_ids")?,
        blocked_mod_ids: expect_str_vec(obj, "blocked_mod_ids")?,
        stats: decode_stats(stats_val)?,
        state_digest_hex: expect_str(obj, "state_digest_hex")?.to_owned(),
        projection_digest_blake3,
        projection_digest_hex,
    })
}

fn decode_active_map_field(
    obj: &BTreeMap<String, ParsedValue>,
    field: &str,
) -> Result<BTreeMap<String, ActiveAttestedModRecord>, ModSandboxAttestationRuntimeBridgeError> {
    let val =
        obj.get(field)
            .ok_or_else(|| ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("missing `{field}`"),
            })?;
    let map = expect_map(val, field)?;
    let mut out = BTreeMap::new();
    for (k, v) in map {
        let _ = ModId::parse(k.clone()).map_err(|err| {
            ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("invalid mod_id `{k}` in `{field}`: {err}"),
            }
        })?;
        out.insert(k.clone(), decode_active_record(v)?);
    }
    Ok(out)
}

fn decode_snapshot_value(
    value: &ParsedValue,
) -> Result<ModSandboxAttestationRuntimeSnapshot, ModSandboxAttestationRuntimeBridgeError> {
    let obj = expect_map(value, "ModSandboxAttestationRuntimeSnapshot")?;
    expect_exact_keys(
        obj,
        &[
            "schema_version",
            "runtime_generation",
            "event_sequence",
            "current_epoch",
            "in_pie_session",
            "enforcement_mode",
            "allow_warnings",
            "expected_quota_policy_digest_hex",
            "circuit_breaker_threshold",
            "circuit_breaker_tripped",
            "consecutive_violation_count",
            "max_blocked_mods",
            "max_audit_events_len",
            "revocations",
            "revocation_digest_hex",
            "active_mods",
            "degraded_mods",
            "blocked_mods",
            "stats",
            "audit_events",
            "state_digest_hex",
            "snapshot_digest_hex",
        ],
        "ModSandboxAttestationRuntimeSnapshot",
    )?;

    let rev_val = obj.get("revocations").ok_or_else(|| {
        ModSandboxAttestationRuntimeBridgeError::Deserialize {
            message: String::from("missing `revocations`"),
        }
    })?;
    let revocations = decode_revocations(rev_val)?;

    let active_mods = decode_active_map_field(obj, "active_mods")?;
    let degraded_mods = decode_active_map_field(obj, "degraded_mods")?;

    let blocked_val = obj.get("blocked_mods").ok_or_else(|| {
        ModSandboxAttestationRuntimeBridgeError::Deserialize {
            message: String::from("missing `blocked_mods`"),
        }
    })?;
    let blocked_map = expect_map(blocked_val, "blocked_mods")?;
    let mut blocked_mods = BTreeMap::new();
    for (k, v) in blocked_map {
        let _ = ModId::parse(k.clone()).map_err(|err| {
            ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: format!("invalid blocked mod_id `{k}`: {err}"),
            }
        })?;
        blocked_mods.insert(k.clone(), decode_blocked_record(v)?);
    }

    let stats_val =
        obj.get("stats")
            .ok_or_else(|| ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: String::from("missing `stats`"),
            })?;
    let stats = decode_stats(stats_val)?;

    let event_items = match obj.get("audit_events") {
        Some(ParsedValue::Array(items)) => items,
        _ => {
            return Err(ModSandboxAttestationRuntimeBridgeError::Deserialize {
                message: String::from("expected array for `audit_events`"),
            });
        }
    };
    let mut audit_events = Vec::with_capacity(event_items.len());
    for item in event_items {
        audit_events.push(decode_audit_event(item)?);
    }

    let snapshot_digest_hex = expect_str(obj, "snapshot_digest_hex")?.to_owned();
    let snapshot_digest_blake3 = decode_lower_hex_32(&snapshot_digest_hex)?;

    Ok(ModSandboxAttestationRuntimeSnapshot {
        schema_version: expect_u32(obj, "schema_version")?,
        runtime_generation: expect_u64(obj, "runtime_generation")?,
        event_sequence: expect_u64(obj, "event_sequence")?,
        current_epoch: expect_u64(obj, "current_epoch")?,
        in_pie_session: expect_bool(obj, "in_pie_session")?,
        enforcement_mode: ModSandboxAttestationEnforcementMode::parse_str(expect_str(
            obj,
            "enforcement_mode",
        )?)?,
        allow_warnings: expect_bool(obj, "allow_warnings")?,
        expected_quota_policy_digest_hex: expect_opt_str(obj, "expected_quota_policy_digest_hex")?,
        circuit_breaker_threshold: expect_opt_u32(obj, "circuit_breaker_threshold")?,
        circuit_breaker_tripped: expect_bool(obj, "circuit_breaker_tripped")?,
        consecutive_violation_count: expect_u32(obj, "consecutive_violation_count")?,
        max_blocked_mods: expect_usize(obj, "max_blocked_mods")?,
        max_audit_events_len: expect_usize(obj, "max_audit_events_len")?,
        revocations,
        revocation_digest_hex: expect_str(obj, "revocation_digest_hex")?.to_owned(),
        active_mods,
        degraded_mods,
        blocked_mods,
        stats,
        audit_events,
        state_digest_hex: expect_str(obj, "state_digest_hex")?.to_owned(),
        snapshot_digest_blake3,
        snapshot_digest_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_assets::{
        ModAuditAssetEntry, ModSandboxAttestationIssueOptions, issue_mod_sandbox_attestation,
    };

    fn make_attestation(
        mod_id: &str,
        issued_epoch: u64,
        valid_until_epoch: u64,
        policy: &ModSandboxQuotaPolicy,
    ) -> ModSandboxAttestationAdmissionInput {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(mod_id.as_bytes());
        let content_hex = hash_to_hex(&hasher.finalize());
        let pkg = ModAuditPackageInput::full_bundle(
            ModId::parse(mod_id).expect("valid mod id"),
            vec![
                ModAuditAssetEntry::new(format!("data/{mod_id}.ron"), 512)
                    .with_content_blake3_hex(content_hex),
            ],
        );
        let opts =
            ModSandboxAttestationIssueOptions::new("ci-issuer", issued_epoch, valid_until_epoch);
        let bundle = issue_mod_sandbox_attestation(&pkg, policy, &opts).expect("issue bundle");
        ModSandboxAttestationAdmissionInput::new(bundle).with_expected_package_input(pkg)
    }

    #[test]
    fn unit_admission_revocation_and_pie_rollback() {
        let quota = ModSandboxQuotaPolicy::standard();
        let policy = ModSandboxAttestationRuntimePolicy::strict()
            .with_expected_quota_policy(Some(quota.clone()));
        let mut bridge =
            ModSandboxAttestationRuntimeBridge::new(10, policy).expect("create bridge");

        let alpha = make_attestation("alpha_mod", 1, 50, &quota);
        let admitted = bridge.admit_attestation(1, alpha);
        assert_eq!(admitted.status, ModAttestationRuntimeStatus::Active);
        assert!(bridge.is_mod_active("alpha_mod"));

        let pre_pie = bridge.enter_pie_session().expect("enter PIE");
        assert!(bridge.is_in_pie_session());

        let rev = bridge.revoke_mod_id(2, ModId::parse("alpha_mod").expect("valid id"));
        assert_eq!(rev.newly_revoked_mod_ids, vec![String::from("alpha_mod")]);
        assert!(!bridge.is_mod_active("alpha_mod"));
        assert!(bridge.is_mod_blocked("alpha_mod"));
        assert_ne!(bridge.state_digest_blake3(), pre_pie);

        let restored = bridge.exit_pie_session().expect("exit PIE");
        assert_eq!(restored, pre_pie);
        assert!(!bridge.is_in_pie_session());
        assert!(bridge.is_mod_active("alpha_mod"));
        assert!(!bridge.is_mod_blocked("alpha_mod"));
    }

    #[test]
    fn unit_ron_json_roundtrip_and_into_reuse() {
        let quota = ModSandboxQuotaPolicy::standard();
        let mut bridge =
            ModSandboxAttestationRuntimeBridge::with_default_policy(10).expect("create bridge");
        let _ = bridge.admit_attestation(1, make_attestation("beta_mod", 1, 100, &quota));

        let snap = bridge.export_snapshot();
        let json = snap.to_canonical_json(true);
        let ron = snap.to_canonical_ron(true);
        assert!(!json.contains('\r'));
        assert!(!ron.contains('\r'));

        let parsed_json =
            ModSandboxAttestationRuntimeSnapshot::from_canonical_json(&json.replace('\n', "\r\n"))
                .expect("roundtrip json crlf");
        let parsed_ron =
            ModSandboxAttestationRuntimeSnapshot::from_canonical_ron(&ron.replace('\n', "\r\n"))
                .expect("roundtrip ron crlf");
        assert_eq!(parsed_json, snap);
        assert_eq!(parsed_ron, snap);

        let mut buf = String::with_capacity(8192);
        buf.push_str("SENTINEL");
        let cap = buf.capacity();
        snap.to_canonical_json_into(&mut buf, true);
        assert_eq!(buf, json);
        assert_eq!(buf.capacity(), cap);
        snap.to_canonical_ron_into(&mut buf, true);
        assert_eq!(buf, ron);
        assert_eq!(buf.capacity(), cap);
    }
}
