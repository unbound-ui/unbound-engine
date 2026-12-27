//! Deterministic user locale preference & fallback-chain delta patch and safe-merge verification engine.
//!
//! Aligns with `mod_sandbox_attestation_delta_patch`, `mod_i18n_overlay_delta_patch`, and
//! `i18n_locale_catalog_delta_patch` in `unbound-engine-assets`, and complements
//! `unbound-engine-persist::i18n_locale_pref_store` with offline, zero-side-effect delta planning,
//! dual-layer domain-separated BLAKE3 integrity verification, locked-key policy enforcement,
//! atomic apply, single-step reversible rollback, and canonical LF RON/JSON serialization.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_i18n_overlay::{
    DEFAULT_FALLBACK_LOCALE, MAX_I18N_KEY_LEN, MAX_I18N_LOCALE_LEN, normalize_locale_tag,
};

pub const I18N_LOCALE_PREF_DELTA_SCHEMA_VERSION: u32 = 1;
pub const MAX_I18N_LOCALE_PREF_DELTA_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_LOCALE_PREF_FALLBACK_CHAIN_LEN: usize = 16;
pub const MAX_LOCALE_PREF_PROFILE_ID_LEN: usize = 128;
pub const MAX_LOCALE_PREF_VALUE_LEN: usize = 512;
pub const MAX_LOCALE_PREF_TAG_LEN: usize = 64;
pub const MAX_LOCALE_PREF_TAGS_PER_OVERRIDE: usize = 32;

pub const LOCK_KEY_PRIMARY_LOCALE: &str = "@primary_locale";
pub const LOCK_KEY_FALLBACK_CHAIN: &str = "@fallback_chain";

pub const I18N_LOCALE_PREF_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-locale-pref-snapshot:v1\0";
pub const I18N_LOCALE_PREF_DELTA_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-locale-pref-delta-payload:v1\0";
pub const I18N_LOCALE_PREF_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-locale-pref-delta-patch:v1\0";
pub const I18N_LOCALE_PREF_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-locale-pref-delta-rollback:v1\0";
pub const I18N_LOCALE_PREF_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-locale-pref-delta-verification:v1\0";
pub const I18N_LOCALE_PREF_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-locale-pref-delta-diagnostic:v1\0";

const MAX_JSON_DEPTH: usize = 64;

mod hex32_serde {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut hex = String::with_capacity(64);
        for byte in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        serializer.serialize_str(&hex)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        super::decode_hex32(&s).map_err(de::Error::custom)
    }
}

fn encode_hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn decode_hex32(raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 {
        return Err(format!(
            "expected 64-character lowercase hex digest, got length {}",
            raw.len()
        ));
    }
    let mut out = [0u8; 32];
    let bytes = raw.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(format!(
            "invalid lowercase hex character '{}'",
            char::from(b)
        )),
    }
}

/// Preference override category covered by a locale preference snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LocalePrefDomain {
    Region,
    Font,
    Subtitle,
    Voiceover,
    NumberFormat,
}

impl LocalePrefDomain {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Region => "Region",
            Self::Font => "Font",
            Self::Subtitle => "Subtitle",
            Self::Voiceover => "Voiceover",
            Self::NumberFormat => "NumberFormat",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Region" => Ok(Self::Region),
            "Font" => Ok(Self::Font),
            "Subtitle" => Ok(Self::Subtitle),
            "Voiceover" => Ok(Self::Voiceover),
            "NumberFormat" => Ok(Self::NumberFormat),
            other => Err(format!("unknown LocalePrefDomain '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::Region => 1,
            Self::Font => 2,
            Self::Subtitle => 3,
            Self::Voiceover => 4,
            Self::NumberFormat => 5,
        }
    }
}

/// A single strongly-typed locale preference override entry (region/font/subtitle/voiceover/number format).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePrefOverrideEntry {
    pub domain: LocalePrefDomain,
    pub value: String,
    pub locale_scope: Option<String>,
    pub priority: u16,
    pub tags: BTreeSet<String>,
}

impl LocalePrefOverrideEntry {
    pub fn new(domain: LocalePrefDomain, value: impl Into<String>) -> Self {
        Self {
            domain,
            value: value.into(),
            locale_scope: None,
            priority: 100,
            tags: BTreeSet::new(),
        }
    }

    pub fn with_locale_scope(mut self, locale: impl Into<String>) -> Self {
        self.locale_scope = Some(locale.into());
        self
    }

    pub const fn with_priority(mut self, priority: u16) -> Self {
        self.priority = priority;
        self
    }

    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.insert(tag.into());
        self
    }
}

/// Immutable, digest-sealed snapshot of a user's locale preferences, fallback chain, and lock policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePrefSnapshot {
    pub schema_version: u32,
    pub profile_id: String,
    pub revision: u64,
    pub primary_locale: String,
    pub fallback_chain: Vec<String>,
    pub overrides: BTreeMap<String, LocalePrefOverrideEntry>,
    pub locked_keys: BTreeSet<String>,
    #[serde(with = "hex32_serde")]
    pub snapshot_digest_blake3: [u8; 32],
}

/// Builder for creating canonical, digest-sealed [`LocalePrefSnapshot`] instances.
#[derive(Debug, Clone)]
pub struct LocalePrefSnapshotBuilder {
    profile_id: String,
    revision: u64,
    primary_locale: String,
    fallback_chain: Vec<String>,
    overrides: BTreeMap<String, LocalePrefOverrideEntry>,
    locked_keys: BTreeSet<String>,
}

impl LocalePrefSnapshotBuilder {
    pub fn new(profile_id: impl Into<String>, revision: u64) -> Self {
        Self {
            profile_id: profile_id.into(),
            revision,
            primary_locale: DEFAULT_FALLBACK_LOCALE.to_owned(),
            fallback_chain: Vec::new(),
            overrides: BTreeMap::new(),
            locked_keys: BTreeSet::new(),
        }
    }

    pub fn primary_locale(mut self, locale: impl Into<String>) -> Self {
        self.primary_locale = locale.into();
        self
    }

    pub fn fallback_chain<I, S>(mut self, chain: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.fallback_chain = chain.into_iter().map(Into::into).collect();
        self
    }

    pub fn override_entry(
        mut self,
        key: impl Into<String>,
        entry: LocalePrefOverrideEntry,
    ) -> Self {
        self.overrides.insert(key.into(), entry);
        self
    }

    pub fn lock_key(mut self, key: impl Into<String>) -> Self {
        self.locked_keys.insert(key.into());
        self
    }

    pub fn locked_keys<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.locked_keys = keys.into_iter().map(Into::into).collect();
        self
    }

    pub fn build(self) -> Result<LocalePrefSnapshot, LocalePrefDeltaError> {
        validate_locale_pref_profile_id(&self.profile_id)?;
        if self.revision == 0 {
            return Err(LocalePrefDeltaError::InvalidRevision {
                revision: self.revision,
                detail: "snapshot revision must be >= 1".to_owned(),
            });
        }
        let primary_locale = validate_locale_pref_bcp47_tag(&self.primary_locale)?;
        let mut fallback_chain = Vec::with_capacity(self.fallback_chain.len());
        for raw in &self.fallback_chain {
            fallback_chain.push(validate_locale_pref_bcp47_tag(raw)?);
        }
        validate_fallback_chain_semantics(&primary_locale, &fallback_chain)?;

        let mut overrides = BTreeMap::new();
        for (key, mut entry) in self.overrides {
            validate_locale_pref_key(&key)?;
            entry.value = normalize_and_validate_override_value(&key, &entry.value)?;
            if let Some(scope) = entry.locale_scope.as_deref() {
                entry.locale_scope = Some(validate_locale_pref_bcp47_tag(scope)?);
            }
            validate_override_tags(&key, &entry.tags)?;
            overrides.insert(key, entry);
        }

        for lock_key in &self.locked_keys {
            validate_locale_pref_lock_key(lock_key)?;
        }

        let mut snapshot = LocalePrefSnapshot {
            schema_version: I18N_LOCALE_PREF_DELTA_SCHEMA_VERSION,
            profile_id: self.profile_id,
            revision: self.revision,
            primary_locale,
            fallback_chain,
            overrides,
            locked_keys: self.locked_keys,
            snapshot_digest_blake3: [0u8; 32],
        };
        let mut scratch = Vec::with_capacity(512);
        snapshot.snapshot_digest_blake3 = snapshot.compute_digest_blake3_into(&mut scratch);
        Ok(snapshot)
    }
}

/// Scalar field transition (before -> after) for `primary_locale`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePrefScalarDelta {
    pub before: String,
    pub after: String,
}

/// Ordered fallback-chain transition (before -> after).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePrefFallbackChainDelta {
    pub before: Vec<String>,
    pub after: Vec<String>,
}

/// Kind of delta operation applied to an override entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LocalePrefDeltaOpKind {
    Add,
    Update,
    Remove,
}

/// Override entry delta operation payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LocalePrefOverrideDeltaOp {
    Add {
        after: LocalePrefOverrideEntry,
    },
    Update {
        before: LocalePrefOverrideEntry,
        after: LocalePrefOverrideEntry,
    },
    Remove {
        before: LocalePrefOverrideEntry,
    },
}

impl LocalePrefOverrideDeltaOp {
    pub const fn kind(&self) -> LocalePrefDeltaOpKind {
        match self {
            Self::Add { .. } => LocalePrefDeltaOpKind::Add,
            Self::Update { .. } => LocalePrefDeltaOpKind::Update,
            Self::Remove { .. } => LocalePrefDeltaOpKind::Remove,
        }
    }
}

/// Single key-sorted override delta record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePrefOverrideDelta {
    pub key: String,
    pub op: LocalePrefOverrideDeltaOp,
}

/// Operation on a protected lock-policy key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LocalePrefLockDeltaOp {
    Lock,
    Unlock,
}

impl LocalePrefLockDeltaOp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lock => "Lock",
            Self::Unlock => "Unlock",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Lock" => Ok(Self::Lock),
            "Unlock" => Ok(Self::Unlock),
            other => Err(format!("unknown LocalePrefLockDeltaOp '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::Lock => 1,
            Self::Unlock => 2,
        }
    }
}

/// Single key-sorted lock-policy delta record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePrefLockDelta {
    pub key: String,
    pub op: LocalePrefLockDeltaOp,
}

/// Summary operation counts embedded in a [`LocalePrefDeltaPatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePrefDeltaStats {
    pub primary_locale_changed: bool,
    pub fallback_chain_changed: bool,
    pub added_overrides: u32,
    pub updated_overrides: u32,
    pub removed_overrides: u32,
    pub locked_keys_added: u32,
    pub locked_keys_removed: u32,
    pub total_operations: u32,
}

/// Dual-layer BLAKE3 sealed delta patch transitioning a [`LocalePrefSnapshot`] from `base` to `target`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePrefDeltaPatch {
    pub schema_version: u32,
    pub profile_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_digest_blake3: [u8; 32],
    pub primary_locale_delta: Option<LocalePrefScalarDelta>,
    pub fallback_chain_delta: Option<LocalePrefFallbackChainDelta>,
    pub override_deltas: Vec<LocalePrefOverrideDelta>,
    pub lock_deltas: Vec<LocalePrefLockDelta>,
    pub stats: LocalePrefDeltaStats,
    #[serde(with = "hex32_serde")]
    pub payload_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

/// Single-step reversible rollback plan sealed with its own domain-separated BLAKE3 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePrefDeltaRollbackPlan {
    pub schema_version: u32,
    pub profile_id: String,
    pub from_revision: u64,
    pub to_revision: u64,
    #[serde(with = "hex32_serde")]
    pub expected_current_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub restored_digest_blake3: [u8; 32],
    pub inverse_patch: LocalePrefDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest_blake3: [u8; 32],
}

/// Policy knobs controlling offline preflight, verification, and application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePrefDeltaPreflightOptions {
    pub allow_locked_key_mutation: bool,
    pub allow_lock_policy_change: bool,
    pub allow_noop_patch: bool,
    pub require_strictly_increasing_revision: bool,
}

impl Default for LocalePrefDeltaPreflightOptions {
    fn default() -> Self {
        Self {
            allow_locked_key_mutation: false,
            allow_lock_policy_change: false,
            allow_noop_patch: true,
            require_strictly_increasing_revision: true,
        }
    }
}

/// Severity of a structured preflight diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LocalePrefDeltaDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl LocalePrefDeltaDiagnosticSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Info" => Ok(Self::Info),
            "Warning" => Ok(Self::Warning),
            "Error" => Ok(Self::Error),
            other => Err(format!(
                "unknown LocalePrefDeltaDiagnosticSeverity '{other}'"
            )),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Error => 3,
        }
    }
}

/// Machine-readable diagnostic code emitted during offline preflight and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LocalePrefDeltaDiagnosticCode {
    UnsupportedSchemaVersion,
    InvalidProfileId,
    ProfileIdMismatch,
    InvalidRevision,
    RevisionDrift,
    SnapshotDigestMismatch,
    BaseDigestDrift,
    PayloadDigestMismatch,
    PatchDigestMismatch,
    TargetDigestMismatch,
    InvalidLocaleTag,
    FallbackChainDuplicate,
    FallbackChainCycle,
    FallbackChainIncludesPrimary,
    FallbackChainTooLong,
    InvalidPreferenceKey,
    InvalidOverrideValue,
    LockedKeyMutationDenied,
    LockPolicyMutationDenied,
    EmptyTargetState,
    MissingKeyForRemoval,
    MissingKeyForUpdate,
    DuplicateKeyOnAdd,
    BeforeStateMismatch,
    UnsortedOrDuplicateDelta,
    StatsMismatch,
    NoOpPatchDisallowed,
}

impl LocalePrefDeltaDiagnosticCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion => "UnsupportedSchemaVersion",
            Self::InvalidProfileId => "InvalidProfileId",
            Self::ProfileIdMismatch => "ProfileIdMismatch",
            Self::InvalidRevision => "InvalidRevision",
            Self::RevisionDrift => "RevisionDrift",
            Self::SnapshotDigestMismatch => "SnapshotDigestMismatch",
            Self::BaseDigestDrift => "BaseDigestDrift",
            Self::PayloadDigestMismatch => "PayloadDigestMismatch",
            Self::PatchDigestMismatch => "PatchDigestMismatch",
            Self::TargetDigestMismatch => "TargetDigestMismatch",
            Self::InvalidLocaleTag => "InvalidLocaleTag",
            Self::FallbackChainDuplicate => "FallbackChainDuplicate",
            Self::FallbackChainCycle => "FallbackChainCycle",
            Self::FallbackChainIncludesPrimary => "FallbackChainIncludesPrimary",
            Self::FallbackChainTooLong => "FallbackChainTooLong",
            Self::InvalidPreferenceKey => "InvalidPreferenceKey",
            Self::InvalidOverrideValue => "InvalidOverrideValue",
            Self::LockedKeyMutationDenied => "LockedKeyMutationDenied",
            Self::LockPolicyMutationDenied => "LockPolicyMutationDenied",
            Self::EmptyTargetState => "EmptyTargetState",
            Self::MissingKeyForRemoval => "MissingKeyForRemoval",
            Self::MissingKeyForUpdate => "MissingKeyForUpdate",
            Self::DuplicateKeyOnAdd => "DuplicateKeyOnAdd",
            Self::BeforeStateMismatch => "BeforeStateMismatch",
            Self::UnsortedOrDuplicateDelta => "UnsortedOrDuplicateDelta",
            Self::StatsMismatch => "StatsMismatch",
            Self::NoOpPatchDisallowed => "NoOpPatchDisallowed",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "UnsupportedSchemaVersion" => Ok(Self::UnsupportedSchemaVersion),
            "InvalidProfileId" => Ok(Self::InvalidProfileId),
            "ProfileIdMismatch" => Ok(Self::ProfileIdMismatch),
            "InvalidRevision" => Ok(Self::InvalidRevision),
            "RevisionDrift" => Ok(Self::RevisionDrift),
            "SnapshotDigestMismatch" => Ok(Self::SnapshotDigestMismatch),
            "BaseDigestDrift" => Ok(Self::BaseDigestDrift),
            "PayloadDigestMismatch" => Ok(Self::PayloadDigestMismatch),
            "PatchDigestMismatch" => Ok(Self::PatchDigestMismatch),
            "TargetDigestMismatch" => Ok(Self::TargetDigestMismatch),
            "InvalidLocaleTag" => Ok(Self::InvalidLocaleTag),
            "FallbackChainDuplicate" => Ok(Self::FallbackChainDuplicate),
            "FallbackChainCycle" => Ok(Self::FallbackChainCycle),
            "FallbackChainIncludesPrimary" => Ok(Self::FallbackChainIncludesPrimary),
            "FallbackChainTooLong" => Ok(Self::FallbackChainTooLong),
            "InvalidPreferenceKey" => Ok(Self::InvalidPreferenceKey),
            "InvalidOverrideValue" => Ok(Self::InvalidOverrideValue),
            "LockedKeyMutationDenied" => Ok(Self::LockedKeyMutationDenied),
            "LockPolicyMutationDenied" => Ok(Self::LockPolicyMutationDenied),
            "EmptyTargetState" => Ok(Self::EmptyTargetState),
            "MissingKeyForRemoval" => Ok(Self::MissingKeyForRemoval),
            "MissingKeyForUpdate" => Ok(Self::MissingKeyForUpdate),
            "DuplicateKeyOnAdd" => Ok(Self::DuplicateKeyOnAdd),
            "BeforeStateMismatch" => Ok(Self::BeforeStateMismatch),
            "UnsortedOrDuplicateDelta" => Ok(Self::UnsortedOrDuplicateDelta),
            "StatsMismatch" => Ok(Self::StatsMismatch),
            "NoOpPatchDisallowed" => Ok(Self::NoOpPatchDisallowed),
            other => Err(format!("unknown LocalePrefDeltaDiagnosticCode '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::UnsupportedSchemaVersion => 1,
            Self::InvalidProfileId => 2,
            Self::ProfileIdMismatch => 3,
            Self::InvalidRevision => 4,
            Self::RevisionDrift => 5,
            Self::SnapshotDigestMismatch => 6,
            Self::BaseDigestDrift => 7,
            Self::PayloadDigestMismatch => 8,
            Self::PatchDigestMismatch => 9,
            Self::TargetDigestMismatch => 10,
            Self::InvalidLocaleTag => 11,
            Self::FallbackChainDuplicate => 12,
            Self::FallbackChainCycle => 13,
            Self::FallbackChainIncludesPrimary => 14,
            Self::FallbackChainTooLong => 15,
            Self::InvalidPreferenceKey => 16,
            Self::InvalidOverrideValue => 17,
            Self::LockedKeyMutationDenied => 18,
            Self::LockPolicyMutationDenied => 19,
            Self::EmptyTargetState => 20,
            Self::MissingKeyForRemoval => 21,
            Self::MissingKeyForUpdate => 22,
            Self::DuplicateKeyOnAdd => 23,
            Self::BeforeStateMismatch => 24,
            Self::UnsortedOrDuplicateDelta => 25,
            Self::StatsMismatch => 26,
            Self::NoOpPatchDisallowed => 27,
        }
    }
}

/// Single diagnostic item produced during preflight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePrefDeltaDiagnostic {
    pub severity: LocalePrefDeltaDiagnosticSeverity,
    pub code: LocalePrefDeltaDiagnosticCode,
    pub target_key: Option<String>,
    pub message: String,
}

/// Aggregate diagnostic severity counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePrefDeltaDiagnosticSummary {
    pub error_count: u32,
    pub warning_count: u32,
    pub info_count: u32,
}

/// Structured offline preflight report sealed with a deterministic BLAKE3 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePrefDeltaDiagnosticReport {
    pub schema_version: u32,
    pub profile_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    pub passed: bool,
    pub summary: LocalePrefDeltaDiagnosticSummary,
    pub diagnostics: Vec<LocalePrefDeltaDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

/// Verification receipt returned when preflight succeeds without errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePrefDeltaVerificationReport {
    pub schema_version: u32,
    pub profile_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub payload_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    pub stats: LocalePrefDeltaStats,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

/// Outcome of atomically applying a [`LocalePrefDeltaPatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalePrefDeltaApplyOutcome {
    pub applied_snapshot: LocalePrefSnapshot,
    pub rollback_plan: LocalePrefDeltaRollbackPlan,
    pub verification_report: LocalePrefDeltaVerificationReport,
}

/// Error returned by planning, verification, application, rollback, or serialization APIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalePrefDeltaError {
    UnsupportedSchemaVersion {
        kind: &'static str,
        expected: u32,
        found: u32,
    },
    InvalidProfileId {
        profile_id: String,
        detail: String,
    },
    ProfileIdMismatch {
        base: String,
        target: String,
    },
    InvalidRevision {
        revision: u64,
        detail: String,
    },
    InvalidLocaleTag {
        raw: String,
        detail: String,
    },
    InvalidFallbackChain {
        code: LocalePrefDeltaDiagnosticCode,
        detail: String,
    },
    InvalidPreferenceKey {
        key: String,
        detail: String,
    },
    InvalidOverrideValue {
        key: String,
        detail: String,
    },
    DigestMismatch {
        kind: &'static str,
        expected: String,
        actual: String,
    },
    PreflightFailed {
        report: Box<LocalePrefDeltaDiagnosticReport>,
    },
    PayloadTooLarge {
        max_bytes: usize,
        actual_bytes: usize,
    },
    Serialize {
        detail: String,
    },
    Deserialize {
        detail: String,
    },
}

impl fmt::Display for LocalePrefDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion {
                kind,
                expected,
                found,
            } => write!(
                f,
                "unsupported {kind} schema_version: expected {expected}, found {found}"
            ),
            Self::InvalidProfileId { profile_id, detail } => {
                write!(f, "invalid profile_id '{profile_id}': {detail}")
            }
            Self::ProfileIdMismatch { base, target } => {
                write!(f, "profile_id mismatch: base='{base}', target='{target}'")
            }
            Self::InvalidRevision { revision, detail } => {
                write!(f, "invalid revision {revision}: {detail}")
            }
            Self::InvalidLocaleTag { raw, detail } => {
                write!(f, "invalid BCP-47 locale tag '{raw}': {detail}")
            }
            Self::InvalidFallbackChain { code, detail } => {
                write!(f, "invalid fallback chain ({}): {detail}", code.as_str())
            }
            Self::InvalidPreferenceKey { key, detail } => {
                write!(f, "invalid preference key '{key}': {detail}")
            }
            Self::InvalidOverrideValue { key, detail } => {
                write!(f, "invalid override value for '{key}': {detail}")
            }
            Self::DigestMismatch {
                kind,
                expected,
                actual,
            } => write!(
                f,
                "{kind} digest mismatch: expected {expected}, actual {actual}"
            ),
            Self::PreflightFailed { report } => write!(
                f,
                "locale preference delta preflight failed with {} error(s) for profile '{}'",
                report.summary.error_count, report.profile_id
            ),
            Self::PayloadTooLarge {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "serialized payload too large: {actual_bytes} bytes exceeds limit {max_bytes}"
            ),
            Self::Serialize { detail } => write!(f, "serialization error: {detail}"),
            Self::Deserialize { detail } => write!(f, "deserialization error: {detail}"),
        }
    }
}

impl std::error::Error for LocalePrefDeltaError {}

impl From<LocalePrefDeltaError> for AssetError {
    fn from(value: LocalePrefDeltaError) -> Self {
        AssetError::Serialize {
            message: value.to_string(),
        }
    }
}

/// Validates a canonical profile identifier (`[A-Za-z0-9._:-]`, non-empty, bounded length).
pub fn validate_locale_pref_profile_id(profile_id: &str) -> Result<(), LocalePrefDeltaError> {
    if profile_id.is_empty() || profile_id.len() > MAX_LOCALE_PREF_PROFILE_ID_LEN {
        return Err(LocalePrefDeltaError::InvalidProfileId {
            profile_id: profile_id.to_owned(),
            detail: format!("length must be in 1..={MAX_LOCALE_PREF_PROFILE_ID_LEN}"),
        });
    }
    if profile_id.starts_with('.') || profile_id.ends_with('.') || profile_id.contains("..") {
        return Err(LocalePrefDeltaError::InvalidProfileId {
            profile_id: profile_id.to_owned(),
            detail: "must not start/end with '.' or contain '..'".to_owned(),
        });
    }
    if !profile_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(LocalePrefDeltaError::InvalidProfileId {
            profile_id: profile_id.to_owned(),
            detail:
                "contains disallowed characters (allowed: ASCII alphanumeric, '.', '_', '-', ':')"
                    .to_owned(),
        });
    }
    Ok(())
}

/// Validates and canonicalizes a BCP-47 locale tag using strict ASCII subtag rules.
pub fn validate_locale_pref_bcp47_tag(raw: &str) -> Result<String, LocalePrefDeltaError> {
    if raw.is_empty() || raw.len() > MAX_I18N_LOCALE_LEN {
        return Err(LocalePrefDeltaError::InvalidLocaleTag {
            raw: raw.to_owned(),
            detail: format!("length must be in 1..={MAX_I18N_LOCALE_LEN}"),
        });
    }
    if raw.contains('_')
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(LocalePrefDeltaError::InvalidLocaleTag {
            raw: raw.to_owned(),
            detail: "must use '-' subtag separators without whitespace, underscores, or control characters".to_owned(),
        });
    }
    let segments: Vec<&str> = raw.split('-').collect();
    if segments.iter().any(|seg| seg.is_empty()) {
        return Err(LocalePrefDeltaError::InvalidLocaleTag {
            raw: raw.to_owned(),
            detail: "contains empty BCP-47 subtag".to_owned(),
        });
    }
    let primary = segments[0];
    if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(LocalePrefDeltaError::InvalidLocaleTag {
            raw: raw.to_owned(),
            detail: "primary language subtag must be 2-3 ASCII letters".to_owned(),
        });
    }
    for subtag in &segments[1..] {
        if subtag.len() > 8 || !subtag.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(LocalePrefDeltaError::InvalidLocaleTag {
                raw: raw.to_owned(),
                detail: format!("invalid BCP-47 subtag '{subtag}'"),
            });
        }
    }
    normalize_locale_tag(raw).map_err(|err| LocalePrefDeltaError::InvalidLocaleTag {
        raw: raw.to_owned(),
        detail: err.to_string(),
    })
}

/// Validates a preference override key (e.g. `"font.ui_family"`, `"subtitle.language"`).
pub fn validate_locale_pref_key(key: &str) -> Result<(), LocalePrefDeltaError> {
    if key.is_empty() || key.len() > MAX_I18N_KEY_LEN {
        return Err(LocalePrefDeltaError::InvalidPreferenceKey {
            key: key.to_owned(),
            detail: format!("length must be in 1..={MAX_I18N_KEY_LEN}"),
        });
    }
    if key.starts_with('.') || key.ends_with('.') || key.contains("..") {
        return Err(LocalePrefDeltaError::InvalidPreferenceKey {
            key: key.to_owned(),
            detail: "must not start/end with '.' or contain '..'".to_owned(),
        });
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(LocalePrefDeltaError::InvalidPreferenceKey {
            key: key.to_owned(),
            detail: "must contain only lowercase ASCII, digits, '.', '_', or '-'".to_owned(),
        });
    }
    Ok(())
}

/// Validates a lock-policy key (either a reserved `@primary_locale` / `@fallback_chain` token or a valid preference key).
pub fn validate_locale_pref_lock_key(key: &str) -> Result<(), LocalePrefDeltaError> {
    if key == LOCK_KEY_PRIMARY_LOCALE || key == LOCK_KEY_FALLBACK_CHAIN {
        return Ok(());
    }
    validate_locale_pref_key(key)
}

fn normalize_and_validate_override_value(
    key: &str,
    raw: &str,
) -> Result<String, LocalePrefDeltaError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_LOCALE_PREF_VALUE_LEN {
        return Err(LocalePrefDeltaError::InvalidOverrideValue {
            key: key.to_owned(),
            detail: format!("trimmed value length must be in 1..={MAX_LOCALE_PREF_VALUE_LEN}"),
        });
    }
    if trimmed.chars().any(char::is_control) {
        return Err(LocalePrefDeltaError::InvalidOverrideValue {
            key: key.to_owned(),
            detail: "value must not contain control characters".to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_override_tags(key: &str, tags: &BTreeSet<String>) -> Result<(), LocalePrefDeltaError> {
    if tags.len() > MAX_LOCALE_PREF_TAGS_PER_OVERRIDE {
        return Err(LocalePrefDeltaError::InvalidOverrideValue {
            key: key.to_owned(),
            detail: format!(
                "tag count {} exceeds maximum {MAX_LOCALE_PREF_TAGS_PER_OVERRIDE}",
                tags.len()
            ),
        });
    }
    for tag in tags {
        if tag.is_empty()
            || tag.len() > MAX_LOCALE_PREF_TAG_LEN
            || !tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
        {
            return Err(LocalePrefDeltaError::InvalidOverrideValue {
                key: key.to_owned(),
                detail: format!("invalid override tag '{tag}'"),
            });
        }
    }
    Ok(())
}

fn validate_fallback_chain_semantics(
    primary_locale: &str,
    fallback_chain: &[String],
) -> Result<(), LocalePrefDeltaError> {
    if fallback_chain.len() > MAX_LOCALE_PREF_FALLBACK_CHAIN_LEN {
        return Err(LocalePrefDeltaError::InvalidFallbackChain {
            code: LocalePrefDeltaDiagnosticCode::FallbackChainTooLong,
            detail: format!(
                "fallback_chain length {} exceeds maximum {MAX_LOCALE_PREF_FALLBACK_CHAIN_LEN}",
                fallback_chain.len()
            ),
        });
    }
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, locale) in fallback_chain.iter().enumerate() {
        if locale == primary_locale {
            return Err(LocalePrefDeltaError::InvalidFallbackChain {
                code: LocalePrefDeltaDiagnosticCode::FallbackChainIncludesPrimary,
                detail: format!(
                    "fallback_chain[{idx}] ('{locale}') duplicates primary_locale '{primary_locale}'"
                ),
            });
        }
        if let Some(&prev_idx) = seen.get(locale.as_str()) {
            let code = if idx == prev_idx + 1 {
                LocalePrefDeltaDiagnosticCode::FallbackChainDuplicate
            } else {
                LocalePrefDeltaDiagnosticCode::FallbackChainCycle
            };
            return Err(LocalePrefDeltaError::InvalidFallbackChain {
                code,
                detail: format!(
                    "fallback_chain repeats '{locale}' at indices {prev_idx} and {idx}"
                ),
            });
        }
        seen.insert(locale.as_str(), idx);
    }
    Ok(())
}

// ============================================================================
// Canonical byte encoding helpers for domain-separated BLAKE3 digests
// ============================================================================

fn push_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}

fn push_bool(out: &mut Vec<u8>, v: bool) {
    out.push(u8::from(v));
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_u32(out, u32::try_from(s.len()).unwrap_or(u32::MAX));
    out.extend_from_slice(s.as_bytes());
}

fn push_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(v) => {
            push_u8(out, 1);
            push_str(out, v);
        }
        None => push_u8(out, 0),
    }
}

fn encode_override_entry(out: &mut Vec<u8>, entry: &LocalePrefOverrideEntry) {
    push_u8(out, entry.domain.tag_byte());
    push_str(out, &entry.value);
    push_opt_str(out, entry.locale_scope.as_deref());
    push_u16(out, entry.priority);
    push_u32(out, u32::try_from(entry.tags.len()).unwrap_or(u32::MAX));
    for tag in &entry.tags {
        push_str(out, tag);
    }
}

fn encode_stats(out: &mut Vec<u8>, stats: &LocalePrefDeltaStats) {
    push_bool(out, stats.primary_locale_changed);
    push_bool(out, stats.fallback_chain_changed);
    push_u32(out, stats.added_overrides);
    push_u32(out, stats.updated_overrides);
    push_u32(out, stats.removed_overrides);
    push_u32(out, stats.locked_keys_added);
    push_u32(out, stats.locked_keys_removed);
    push_u32(out, stats.total_operations);
}

fn blake3_domain_digest(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

// ============================================================================
// Digest, integrity & RON/JSON methods on core types
// ============================================================================

fn canonical_ron_config() -> PrettyConfig {
    PrettyConfig::new()
        .depth_limit(16)
        .struct_names(true)
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .new_line("\n".to_owned())
}

fn serialize_canonical_ron_into<T: Serialize>(
    value: &T,
    out: &mut String,
) -> Result<(), LocalePrefDeltaError> {
    out.clear();
    let rendered = ron::ser::to_string_pretty(value, canonical_ron_config()).map_err(|err| {
        LocalePrefDeltaError::Serialize {
            detail: err.to_string(),
        }
    })?;
    out.reserve(rendered.len() + 1);
    for ch in rendered.chars() {
        if ch != '\r' {
            out.push(ch);
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

fn check_payload_size(raw: &str) -> Result<(), LocalePrefDeltaError> {
    if raw.len() > MAX_I18N_LOCALE_PREF_DELTA_BYTES {
        return Err(LocalePrefDeltaError::PayloadTooLarge {
            max_bytes: MAX_I18N_LOCALE_PREF_DELTA_BYTES,
            actual_bytes: raw.len(),
        });
    }
    Ok(())
}

impl LocalePrefSnapshot {
    pub fn builder(profile_id: impl Into<String>, revision: u64) -> LocalePrefSnapshotBuilder {
        LocalePrefSnapshotBuilder::new(profile_id, revision)
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.profile_id);
        push_u64(out, self.revision);
        push_str(out, &self.primary_locale);
        push_u32(
            out,
            u32::try_from(self.fallback_chain.len()).unwrap_or(u32::MAX),
        );
        for loc in &self.fallback_chain {
            push_str(out, loc);
        }
        push_u32(out, u32::try_from(self.overrides.len()).unwrap_or(u32::MAX));
        for (key, entry) in &self.overrides {
            push_str(out, key);
            encode_override_entry(out, entry);
        }
        push_u32(
            out,
            u32::try_from(self.locked_keys.len()).unwrap_or(u32::MAX),
        );
        for key in &self.locked_keys {
            push_str(out, key);
        }
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        blake3_domain_digest(I18N_LOCALE_PREF_SNAPSHOT_DIGEST_DOMAIN, scratch)
    }

    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.snapshot_digest_blake3
    }

    pub fn snapshot_digest_hex(&self) -> String {
        encode_hex32(&self.snapshot_digest_blake3)
    }

    pub fn validate_integrity(&self) -> Result<(), LocalePrefDeltaError> {
        if self.schema_version != I18N_LOCALE_PREF_DELTA_SCHEMA_VERSION {
            return Err(LocalePrefDeltaError::UnsupportedSchemaVersion {
                kind: "LocalePrefSnapshot",
                expected: I18N_LOCALE_PREF_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        validate_locale_pref_profile_id(&self.profile_id)?;
        if self.revision == 0 {
            return Err(LocalePrefDeltaError::InvalidRevision {
                revision: self.revision,
                detail: "snapshot revision must be >= 1".to_owned(),
            });
        }
        let canonical_primary = validate_locale_pref_bcp47_tag(&self.primary_locale)?;
        if canonical_primary != self.primary_locale {
            return Err(LocalePrefDeltaError::InvalidLocaleTag {
                raw: self.primary_locale.clone(),
                detail: format!("non-canonical BCP-47 tag (expected '{canonical_primary}')"),
            });
        }
        for loc in &self.fallback_chain {
            let canonical = validate_locale_pref_bcp47_tag(loc)?;
            if canonical != *loc {
                return Err(LocalePrefDeltaError::InvalidLocaleTag {
                    raw: loc.clone(),
                    detail: format!("non-canonical BCP-47 tag (expected '{canonical}')"),
                });
            }
        }
        validate_fallback_chain_semantics(&self.primary_locale, &self.fallback_chain)?;
        for (key, entry) in &self.overrides {
            validate_locale_pref_key(key)?;
            let normalized = normalize_and_validate_override_value(key, &entry.value)?;
            if normalized != entry.value {
                return Err(LocalePrefDeltaError::InvalidOverrideValue {
                    key: key.clone(),
                    detail: "override value must be trimmed".to_owned(),
                });
            }
            if let Some(scope) = entry.locale_scope.as_deref() {
                let canonical = validate_locale_pref_bcp47_tag(scope)?;
                if canonical != scope {
                    return Err(LocalePrefDeltaError::InvalidLocaleTag {
                        raw: scope.to_owned(),
                        detail: format!(
                            "non-canonical BCP-47 locale_scope (expected '{canonical}')"
                        ),
                    });
                }
            }
            validate_override_tags(key, &entry.tags)?;
        }
        for lock_key in &self.locked_keys {
            validate_locale_pref_lock_key(lock_key)?;
        }
        let mut scratch = Vec::with_capacity(512);
        let actual = self.compute_digest_blake3_into(&mut scratch);
        if actual != self.snapshot_digest_blake3 {
            return Err(LocalePrefDeltaError::DigestMismatch {
                kind: "LocalePrefSnapshot",
                expected: encode_hex32(&self.snapshot_digest_blake3),
                actual: encode_hex32(&actual),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), LocalePrefDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, LocalePrefDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, LocalePrefDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self = ron::from_str(raw).map_err(|err| LocalePrefDeltaError::Deserialize {
            detail: err.to_string(),
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        out.clear();
        let mut w = JsonWriter::new(out);
        w.write_snapshot(self);
        out.push('\n');
    }

    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, LocalePrefDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_snapshot()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| LocalePrefDeltaError::Deserialize { detail })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

impl LocalePrefDeltaPatch {
    pub fn encode_payload_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        match &self.primary_locale_delta {
            Some(delta) => {
                push_u8(out, 1);
                push_str(out, &delta.before);
                push_str(out, &delta.after);
            }
            None => push_u8(out, 0),
        }
        match &self.fallback_chain_delta {
            Some(delta) => {
                push_u8(out, 1);
                push_u32(out, u32::try_from(delta.before.len()).unwrap_or(u32::MAX));
                for loc in &delta.before {
                    push_str(out, loc);
                }
                push_u32(out, u32::try_from(delta.after.len()).unwrap_or(u32::MAX));
                for loc in &delta.after {
                    push_str(out, loc);
                }
            }
            None => push_u8(out, 0),
        }
        push_u32(
            out,
            u32::try_from(self.override_deltas.len()).unwrap_or(u32::MAX),
        );
        for delta in &self.override_deltas {
            push_str(out, &delta.key);
            match &delta.op {
                LocalePrefOverrideDeltaOp::Add { after } => {
                    push_u8(out, 1);
                    encode_override_entry(out, after);
                }
                LocalePrefOverrideDeltaOp::Update { before, after } => {
                    push_u8(out, 2);
                    encode_override_entry(out, before);
                    encode_override_entry(out, after);
                }
                LocalePrefOverrideDeltaOp::Remove { before } => {
                    push_u8(out, 3);
                    encode_override_entry(out, before);
                }
            }
        }
        push_u32(
            out,
            u32::try_from(self.lock_deltas.len()).unwrap_or(u32::MAX),
        );
        for delta in &self.lock_deltas {
            push_str(out, &delta.key);
            push_u8(out, delta.op.tag_byte());
        }
    }

    pub fn compute_payload_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_payload_canonical_bytes_into(scratch);
        blake3_domain_digest(I18N_LOCALE_PREF_DELTA_PAYLOAD_DIGEST_DOMAIN, scratch)
    }

    pub fn encode_envelope_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.profile_id);
        push_u64(out, self.base_revision);
        push_u64(out, self.target_revision);
        out.extend_from_slice(&self.base_digest_blake3);
        out.extend_from_slice(&self.target_digest_blake3);
        encode_stats(out, &self.stats);
        out.extend_from_slice(&self.payload_digest_blake3);
    }

    pub fn compute_patch_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_envelope_canonical_bytes_into(scratch);
        blake3_domain_digest(I18N_LOCALE_PREF_DELTA_PATCH_DIGEST_DOMAIN, scratch)
    }

    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        let payload_ok =
            self.compute_payload_digest_blake3_into(&mut scratch) == self.payload_digest_blake3;
        let envelope_ok =
            self.compute_patch_digest_blake3_into(&mut scratch) == self.patch_digest_blake3;
        payload_ok && envelope_ok
    }

    pub fn payload_digest_hex(&self) -> String {
        encode_hex32(&self.payload_digest_blake3)
    }

    pub fn patch_digest_hex(&self) -> String {
        encode_hex32(&self.patch_digest_blake3)
    }

    pub fn recompute_stats(&self) -> LocalePrefDeltaStats {
        let primary_locale_changed = self.primary_locale_delta.is_some();
        let fallback_chain_changed = self.fallback_chain_delta.is_some();
        let mut added_overrides = 0u32;
        let mut updated_overrides = 0u32;
        let mut removed_overrides = 0u32;
        for delta in &self.override_deltas {
            match delta.op {
                LocalePrefOverrideDeltaOp::Add { .. } => added_overrides += 1,
                LocalePrefOverrideDeltaOp::Update { .. } => updated_overrides += 1,
                LocalePrefOverrideDeltaOp::Remove { .. } => removed_overrides += 1,
            }
        }
        let mut locked_keys_added = 0u32;
        let mut locked_keys_removed = 0u32;
        for delta in &self.lock_deltas {
            match delta.op {
                LocalePrefLockDeltaOp::Lock => locked_keys_added += 1,
                LocalePrefLockDeltaOp::Unlock => locked_keys_removed += 1,
            }
        }
        let total_operations = u32::from(primary_locale_changed)
            + u32::from(fallback_chain_changed)
            + added_overrides
            + updated_overrides
            + removed_overrides
            + locked_keys_added
            + locked_keys_removed;
        LocalePrefDeltaStats {
            primary_locale_changed,
            fallback_chain_changed,
            added_overrides,
            updated_overrides,
            removed_overrides,
            locked_keys_added,
            locked_keys_removed,
            total_operations,
        }
    }

    pub fn validate_integrity(&self) -> Result<(), LocalePrefDeltaError> {
        if self.schema_version != I18N_LOCALE_PREF_DELTA_SCHEMA_VERSION {
            return Err(LocalePrefDeltaError::UnsupportedSchemaVersion {
                kind: "LocalePrefDeltaPatch",
                expected: I18N_LOCALE_PREF_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        validate_locale_pref_profile_id(&self.profile_id)?;
        let mut scratch = Vec::with_capacity(512);
        let actual_payload = self.compute_payload_digest_blake3_into(&mut scratch);
        if actual_payload != self.payload_digest_blake3 {
            return Err(LocalePrefDeltaError::DigestMismatch {
                kind: "LocalePrefDeltaPatch.payload",
                expected: encode_hex32(&self.payload_digest_blake3),
                actual: encode_hex32(&actual_payload),
            });
        }
        let actual_patch = self.compute_patch_digest_blake3_into(&mut scratch);
        if actual_patch != self.patch_digest_blake3 {
            return Err(LocalePrefDeltaError::DigestMismatch {
                kind: "LocalePrefDeltaPatch.envelope",
                expected: encode_hex32(&self.patch_digest_blake3),
                actual: encode_hex32(&actual_patch),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), LocalePrefDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, LocalePrefDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, LocalePrefDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self = ron::from_str(raw).map_err(|err| LocalePrefDeltaError::Deserialize {
            detail: err.to_string(),
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        out.clear();
        let mut w = JsonWriter::new(out);
        w.write_patch(self);
        out.push('\n');
    }

    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, LocalePrefDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_patch()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| LocalePrefDeltaError::Deserialize { detail })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

impl LocalePrefDeltaRollbackPlan {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.profile_id);
        push_u64(out, self.from_revision);
        push_u64(out, self.to_revision);
        out.extend_from_slice(&self.expected_current_digest_blake3);
        out.extend_from_slice(&self.restored_digest_blake3);
        out.extend_from_slice(&self.inverse_patch.payload_digest_blake3);
        out.extend_from_slice(&self.inverse_patch.patch_digest_blake3);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        blake3_domain_digest(I18N_LOCALE_PREF_DELTA_ROLLBACK_DIGEST_DOMAIN, scratch)
    }

    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.inverse_patch.verify_self_digest()
            && self.compute_digest_blake3_into(&mut scratch) == self.rollback_digest_blake3
    }

    pub fn rollback_digest_hex(&self) -> String {
        encode_hex32(&self.rollback_digest_blake3)
    }

    pub fn validate_integrity(&self) -> Result<(), LocalePrefDeltaError> {
        if self.schema_version != I18N_LOCALE_PREF_DELTA_SCHEMA_VERSION {
            return Err(LocalePrefDeltaError::UnsupportedSchemaVersion {
                kind: "LocalePrefDeltaRollbackPlan",
                expected: I18N_LOCALE_PREF_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        validate_locale_pref_profile_id(&self.profile_id)?;
        self.inverse_patch.validate_integrity()?;
        let mut scratch = Vec::with_capacity(256);
        let actual = self.compute_digest_blake3_into(&mut scratch);
        if actual != self.rollback_digest_blake3 {
            return Err(LocalePrefDeltaError::DigestMismatch {
                kind: "LocalePrefDeltaRollbackPlan",
                expected: encode_hex32(&self.rollback_digest_blake3),
                actual: encode_hex32(&actual),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), LocalePrefDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, LocalePrefDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, LocalePrefDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self = ron::from_str(raw).map_err(|err| LocalePrefDeltaError::Deserialize {
            detail: err.to_string(),
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        out.clear();
        let mut w = JsonWriter::new(out);
        w.write_rollback_plan(self);
        out.push('\n');
    }

    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, LocalePrefDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_rollback_plan()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| LocalePrefDeltaError::Deserialize { detail })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

impl LocalePrefDeltaVerificationReport {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.profile_id);
        push_u64(out, self.base_revision);
        push_u64(out, self.target_revision);
        out.extend_from_slice(&self.base_digest_blake3);
        out.extend_from_slice(&self.target_digest_blake3);
        out.extend_from_slice(&self.payload_digest_blake3);
        out.extend_from_slice(&self.patch_digest_blake3);
        encode_stats(out, &self.stats);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        blake3_domain_digest(I18N_LOCALE_PREF_DELTA_VERIFICATION_DIGEST_DOMAIN, scratch)
    }

    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    pub fn report_digest_hex(&self) -> String {
        encode_hex32(&self.report_digest_blake3)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), LocalePrefDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, LocalePrefDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, LocalePrefDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self = ron::from_str(raw).map_err(|err| LocalePrefDeltaError::Deserialize {
            detail: err.to_string(),
        })?;
        if !parsed.verify_self_digest() {
            return Err(LocalePrefDeltaError::DigestMismatch {
                kind: "LocalePrefDeltaVerificationReport",
                expected: encode_hex32(&parsed.report_digest_blake3),
                actual: encode_hex32(&parsed.compute_digest_blake3_into(&mut Vec::new())),
            });
        }
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        out.clear();
        let mut w = JsonWriter::new(out);
        w.write_verification_report(self);
        out.push('\n');
    }

    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, LocalePrefDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_verification_report()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| LocalePrefDeltaError::Deserialize { detail })?;
        if !parsed.verify_self_digest() {
            return Err(LocalePrefDeltaError::DigestMismatch {
                kind: "LocalePrefDeltaVerificationReport",
                expected: encode_hex32(&parsed.report_digest_blake3),
                actual: encode_hex32(&parsed.compute_digest_blake3_into(&mut Vec::new())),
            });
        }
        Ok(parsed)
    }
}

impl LocalePrefDeltaDiagnosticReport {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.profile_id);
        push_u64(out, self.base_revision);
        push_u64(out, self.target_revision);
        out.extend_from_slice(&self.base_digest_blake3);
        out.extend_from_slice(&self.patch_digest_blake3);
        push_bool(out, self.passed);
        push_u32(out, self.summary.error_count);
        push_u32(out, self.summary.warning_count);
        push_u32(out, self.summary.info_count);
        push_u32(
            out,
            u32::try_from(self.diagnostics.len()).unwrap_or(u32::MAX),
        );
        for d in &self.diagnostics {
            push_u8(out, d.severity.tag_byte());
            push_u8(out, d.code.tag_byte());
            push_opt_str(out, d.target_key.as_deref());
            push_str(out, &d.message);
        }
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        blake3_domain_digest(I18N_LOCALE_PREF_DELTA_DIAGNOSTIC_DIGEST_DOMAIN, scratch)
    }

    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    pub fn report_digest_hex(&self) -> String {
        encode_hex32(&self.report_digest_blake3)
    }

    pub fn has_code(&self, code: LocalePrefDeltaDiagnosticCode) -> bool {
        self.diagnostics.iter().any(|d| d.code == code)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), LocalePrefDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, LocalePrefDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, LocalePrefDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self = ron::from_str(raw).map_err(|err| LocalePrefDeltaError::Deserialize {
            detail: err.to_string(),
        })?;
        if !parsed.verify_self_digest() {
            return Err(LocalePrefDeltaError::DigestMismatch {
                kind: "LocalePrefDeltaDiagnosticReport",
                expected: encode_hex32(&parsed.report_digest_blake3),
                actual: encode_hex32(&parsed.compute_digest_blake3_into(&mut Vec::new())),
            });
        }
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        out.clear();
        let mut w = JsonWriter::new(out);
        w.write_diagnostic_report(self);
        out.push('\n');
    }

    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, LocalePrefDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_diagnostic_report()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| LocalePrefDeltaError::Deserialize { detail })?;
        if !parsed.verify_self_digest() {
            return Err(LocalePrefDeltaError::DigestMismatch {
                kind: "LocalePrefDeltaDiagnosticReport",
                expected: encode_hex32(&parsed.report_digest_blake3),
                actual: encode_hex32(&parsed.compute_digest_blake3_into(&mut Vec::new())),
            });
        }
        Ok(parsed)
    }
}

// ============================================================================
// Delta planning, preflight diagnostics, verification, atomic apply & rollback
// ============================================================================

/// Computes a canonical, minimal, dual-layer BLAKE3-sealed delta patch from `base` to `target`.
pub fn plan_i18n_locale_pref_delta(
    base: &LocalePrefSnapshot,
    target: &LocalePrefSnapshot,
) -> Result<LocalePrefDeltaPatch, LocalePrefDeltaError> {
    base.validate_integrity()?;
    target.validate_integrity()?;
    if base.profile_id != target.profile_id {
        return Err(LocalePrefDeltaError::ProfileIdMismatch {
            base: base.profile_id.clone(),
            target: target.profile_id.clone(),
        });
    }
    Ok(build_patch_unchecked(base, target))
}

/// Computes both the forward delta patch and its paired single-step rollback plan.
pub fn plan_i18n_locale_pref_delta_with_rollback(
    base: &LocalePrefSnapshot,
    target: &LocalePrefSnapshot,
) -> Result<(LocalePrefDeltaPatch, LocalePrefDeltaRollbackPlan), LocalePrefDeltaError> {
    let forward = plan_i18n_locale_pref_delta(base, target)?;
    let rollback = build_rollback_plan_unchecked(base, target);
    Ok((forward, rollback))
}

/// Builds a sealed rollback plan that reverts `target` back to `base`.
pub fn build_i18n_locale_pref_rollback_plan(
    base: &LocalePrefSnapshot,
    target: &LocalePrefSnapshot,
) -> Result<LocalePrefDeltaRollbackPlan, LocalePrefDeltaError> {
    base.validate_integrity()?;
    target.validate_integrity()?;
    if base.profile_id != target.profile_id {
        return Err(LocalePrefDeltaError::ProfileIdMismatch {
            base: base.profile_id.clone(),
            target: target.profile_id.clone(),
        });
    }
    Ok(build_rollback_plan_unchecked(base, target))
}

fn build_patch_unchecked(
    base: &LocalePrefSnapshot,
    target: &LocalePrefSnapshot,
) -> LocalePrefDeltaPatch {
    let primary_locale_delta = if base.primary_locale != target.primary_locale {
        Some(LocalePrefScalarDelta {
            before: base.primary_locale.clone(),
            after: target.primary_locale.clone(),
        })
    } else {
        None
    };

    let fallback_chain_delta = if base.fallback_chain != target.fallback_chain {
        Some(LocalePrefFallbackChainDelta {
            before: base.fallback_chain.clone(),
            after: target.fallback_chain.clone(),
        })
    } else {
        None
    };

    let mut all_override_keys: BTreeSet<&str> = BTreeSet::new();
    for key in base.overrides.keys() {
        all_override_keys.insert(key.as_str());
    }
    for key in target.overrides.keys() {
        all_override_keys.insert(key.as_str());
    }

    let mut override_deltas = Vec::new();
    for key in all_override_keys {
        match (base.overrides.get(key), target.overrides.get(key)) {
            (None, Some(after)) => override_deltas.push(LocalePrefOverrideDelta {
                key: key.to_owned(),
                op: LocalePrefOverrideDeltaOp::Add {
                    after: after.clone(),
                },
            }),
            (Some(before), Some(after)) if before != after => {
                override_deltas.push(LocalePrefOverrideDelta {
                    key: key.to_owned(),
                    op: LocalePrefOverrideDeltaOp::Update {
                        before: before.clone(),
                        after: after.clone(),
                    },
                });
            }
            (Some(before), None) => override_deltas.push(LocalePrefOverrideDelta {
                key: key.to_owned(),
                op: LocalePrefOverrideDeltaOp::Remove {
                    before: before.clone(),
                },
            }),
            _ => {}
        }
    }

    let mut all_lock_keys: BTreeSet<&str> = BTreeSet::new();
    for key in &base.locked_keys {
        all_lock_keys.insert(key.as_str());
    }
    for key in &target.locked_keys {
        all_lock_keys.insert(key.as_str());
    }

    let mut lock_deltas = Vec::new();
    for key in all_lock_keys {
        let in_base = base.locked_keys.contains(key);
        let in_target = target.locked_keys.contains(key);
        if !in_base && in_target {
            lock_deltas.push(LocalePrefLockDelta {
                key: key.to_owned(),
                op: LocalePrefLockDeltaOp::Lock,
            });
        } else if in_base && !in_target {
            lock_deltas.push(LocalePrefLockDelta {
                key: key.to_owned(),
                op: LocalePrefLockDeltaOp::Unlock,
            });
        }
    }

    let mut patch = LocalePrefDeltaPatch {
        schema_version: I18N_LOCALE_PREF_DELTA_SCHEMA_VERSION,
        profile_id: base.profile_id.clone(),
        base_revision: base.revision,
        target_revision: target.revision,
        base_digest_blake3: base.snapshot_digest_blake3,
        target_digest_blake3: target.snapshot_digest_blake3,
        primary_locale_delta,
        fallback_chain_delta,
        override_deltas,
        lock_deltas,
        stats: LocalePrefDeltaStats::default(),
        payload_digest_blake3: [0u8; 32],
        patch_digest_blake3: [0u8; 32],
    };
    patch.stats = patch.recompute_stats();
    let mut scratch = Vec::with_capacity(512);
    patch.payload_digest_blake3 = patch.compute_payload_digest_blake3_into(&mut scratch);
    patch.patch_digest_blake3 = patch.compute_patch_digest_blake3_into(&mut scratch);
    patch
}

fn build_rollback_plan_unchecked(
    base: &LocalePrefSnapshot,
    target: &LocalePrefSnapshot,
) -> LocalePrefDeltaRollbackPlan {
    let inverse_patch = build_patch_unchecked(target, base);
    let mut plan = LocalePrefDeltaRollbackPlan {
        schema_version: I18N_LOCALE_PREF_DELTA_SCHEMA_VERSION,
        profile_id: base.profile_id.clone(),
        from_revision: target.revision,
        to_revision: base.revision,
        expected_current_digest_blake3: target.snapshot_digest_blake3,
        restored_digest_blake3: base.snapshot_digest_blake3,
        inverse_patch,
        rollback_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    plan.rollback_digest_blake3 = plan.compute_digest_blake3_into(&mut scratch);
    plan
}

/// Runs a zero-side-effect offline preflight check with default options.
pub fn preflight_i18n_locale_pref_delta(
    base: &LocalePrefSnapshot,
    patch: &LocalePrefDeltaPatch,
) -> LocalePrefDeltaDiagnosticReport {
    preflight_i18n_locale_pref_delta_with_options(
        base,
        patch,
        LocalePrefDeltaPreflightOptions::default(),
    )
}

/// Runs a zero-side-effect offline preflight check with explicit policy options.
pub fn preflight_i18n_locale_pref_delta_with_options(
    base: &LocalePrefSnapshot,
    patch: &LocalePrefDeltaPatch,
    options: LocalePrefDeltaPreflightOptions,
) -> LocalePrefDeltaDiagnosticReport {
    let (report, _) = evaluate_preflight(base, patch, options);
    report
}

/// Alias for [`preflight_i18n_locale_pref_delta`] matching sibling `diagnose_*` modules.
pub fn diagnose_i18n_locale_pref_delta(
    base: &LocalePrefSnapshot,
    patch: &LocalePrefDeltaPatch,
) -> LocalePrefDeltaDiagnosticReport {
    preflight_i18n_locale_pref_delta(base, patch)
}

/// Alias for [`preflight_i18n_locale_pref_delta_with_options`] matching sibling `diagnose_*` modules.
pub fn diagnose_i18n_locale_pref_delta_with_options(
    base: &LocalePrefSnapshot,
    patch: &LocalePrefDeltaPatch,
    options: LocalePrefDeltaPreflightOptions,
) -> LocalePrefDeltaDiagnosticReport {
    preflight_i18n_locale_pref_delta_with_options(base, patch, options)
}

/// Verifies `patch` against `base` using default options and returns a sealed verification receipt.
pub fn verify_i18n_locale_pref_delta(
    base: &LocalePrefSnapshot,
    patch: &LocalePrefDeltaPatch,
) -> Result<LocalePrefDeltaVerificationReport, LocalePrefDeltaError> {
    verify_i18n_locale_pref_delta_with_options(
        base,
        patch,
        LocalePrefDeltaPreflightOptions::default(),
    )
}

/// Verifies `patch` against `base` with explicit options and returns a sealed verification receipt.
pub fn verify_i18n_locale_pref_delta_with_options(
    base: &LocalePrefSnapshot,
    patch: &LocalePrefDeltaPatch,
    options: LocalePrefDeltaPreflightOptions,
) -> Result<LocalePrefDeltaVerificationReport, LocalePrefDeltaError> {
    let (diag_report, candidate) = evaluate_preflight(base, patch, options);
    if !diag_report.passed {
        return Err(LocalePrefDeltaError::PreflightFailed {
            report: Box::new(diag_report),
        });
    }
    let _candidate = candidate.ok_or_else(|| LocalePrefDeltaError::PreflightFailed {
        report: Box::new(diag_report.clone()),
    })?;
    Ok(build_verification_report(base, patch))
}

/// Atomically verifies and applies `patch` in-place to `snapshot` using default options.
/// On any failure, `snapshot` is left completely untouched.
pub fn apply_i18n_locale_pref_delta(
    snapshot: &mut LocalePrefSnapshot,
    patch: &LocalePrefDeltaPatch,
) -> Result<LocalePrefDeltaApplyOutcome, LocalePrefDeltaError> {
    apply_i18n_locale_pref_delta_with_options(
        snapshot,
        patch,
        LocalePrefDeltaPreflightOptions::default(),
    )
}

/// Atomically verifies and applies `patch` in-place to `snapshot` with explicit options.
/// On any failure, `snapshot` is left completely untouched.
pub fn apply_i18n_locale_pref_delta_with_options(
    snapshot: &mut LocalePrefSnapshot,
    patch: &LocalePrefDeltaPatch,
    options: LocalePrefDeltaPreflightOptions,
) -> Result<LocalePrefDeltaApplyOutcome, LocalePrefDeltaError> {
    let outcome = apply_i18n_locale_pref_delta_cloned_with_options(snapshot, patch, options)?;
    *snapshot = outcome.applied_snapshot.clone();
    Ok(outcome)
}

/// Verifies and applies `patch` to a clone of `base` using default options.
pub fn apply_i18n_locale_pref_delta_cloned(
    base: &LocalePrefSnapshot,
    patch: &LocalePrefDeltaPatch,
) -> Result<LocalePrefDeltaApplyOutcome, LocalePrefDeltaError> {
    apply_i18n_locale_pref_delta_cloned_with_options(
        base,
        patch,
        LocalePrefDeltaPreflightOptions::default(),
    )
}

/// Verifies and applies `patch` to a clone of `base` with explicit options.
pub fn apply_i18n_locale_pref_delta_cloned_with_options(
    base: &LocalePrefSnapshot,
    patch: &LocalePrefDeltaPatch,
    options: LocalePrefDeltaPreflightOptions,
) -> Result<LocalePrefDeltaApplyOutcome, LocalePrefDeltaError> {
    let (diag_report, candidate) = evaluate_preflight(base, patch, options);
    if !diag_report.passed {
        return Err(LocalePrefDeltaError::PreflightFailed {
            report: Box::new(diag_report),
        });
    }
    let applied_snapshot = candidate.ok_or_else(|| LocalePrefDeltaError::PreflightFailed {
        report: Box::new(diag_report),
    })?;
    let rollback_plan = build_rollback_plan_unchecked(base, &applied_snapshot);
    let verification_report = build_verification_report(base, patch);
    Ok(LocalePrefDeltaApplyOutcome {
        applied_snapshot,
        rollback_plan,
        verification_report,
    })
}

/// Atomically verifies and applies a [`LocalePrefDeltaRollbackPlan`] in-place to `snapshot`.
/// On any failure, `snapshot` is left completely untouched.
pub fn apply_i18n_locale_pref_delta_rollback(
    snapshot: &mut LocalePrefSnapshot,
    rollback: &LocalePrefDeltaRollbackPlan,
) -> Result<LocalePrefDeltaVerificationReport, LocalePrefDeltaError> {
    let (restored, report) = apply_i18n_locale_pref_delta_rollback_cloned(snapshot, rollback)?;
    *snapshot = restored;
    Ok(report)
}

/// Verifies and applies a [`LocalePrefDeltaRollbackPlan`] to a clone of `current`.
pub fn apply_i18n_locale_pref_delta_rollback_cloned(
    current: &LocalePrefSnapshot,
    rollback: &LocalePrefDeltaRollbackPlan,
) -> Result<(LocalePrefSnapshot, LocalePrefDeltaVerificationReport), LocalePrefDeltaError> {
    rollback.validate_integrity()?;
    current.validate_integrity()?;
    if current.profile_id != rollback.profile_id {
        return Err(LocalePrefDeltaError::ProfileIdMismatch {
            base: current.profile_id.clone(),
            target: rollback.profile_id.clone(),
        });
    }
    if current.snapshot_digest_blake3 != rollback.expected_current_digest_blake3 {
        return Err(LocalePrefDeltaError::DigestMismatch {
            kind: "LocalePrefDeltaRollbackPlan.expected_current",
            expected: encode_hex32(&rollback.expected_current_digest_blake3),
            actual: encode_hex32(&current.snapshot_digest_blake3),
        });
    }
    let rollback_options = LocalePrefDeltaPreflightOptions {
        allow_locked_key_mutation: true,
        allow_lock_policy_change: true,
        allow_noop_patch: true,
        require_strictly_increasing_revision: false,
    };
    let outcome = apply_i18n_locale_pref_delta_cloned_with_options(
        current,
        &rollback.inverse_patch,
        rollback_options,
    )?;
    if outcome.applied_snapshot.snapshot_digest_blake3 != rollback.restored_digest_blake3 {
        return Err(LocalePrefDeltaError::DigestMismatch {
            kind: "LocalePrefDeltaRollbackPlan.restored",
            expected: encode_hex32(&rollback.restored_digest_blake3),
            actual: encode_hex32(&outcome.applied_snapshot.snapshot_digest_blake3),
        });
    }
    Ok((outcome.applied_snapshot, outcome.verification_report))
}

fn build_verification_report(
    base: &LocalePrefSnapshot,
    patch: &LocalePrefDeltaPatch,
) -> LocalePrefDeltaVerificationReport {
    let mut report = LocalePrefDeltaVerificationReport {
        schema_version: I18N_LOCALE_PREF_DELTA_SCHEMA_VERSION,
        profile_id: base.profile_id.clone(),
        base_revision: base.revision,
        target_revision: patch.target_revision,
        base_digest_blake3: base.snapshot_digest_blake3,
        target_digest_blake3: patch.target_digest_blake3,
        payload_digest_blake3: patch.payload_digest_blake3,
        patch_digest_blake3: patch.patch_digest_blake3,
        stats: patch.stats,
        report_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    report
}

fn push_diag(
    diagnostics: &mut Vec<LocalePrefDeltaDiagnostic>,
    severity: LocalePrefDeltaDiagnosticSeverity,
    code: LocalePrefDeltaDiagnosticCode,
    target_key: Option<&str>,
    message: impl Into<String>,
) {
    diagnostics.push(LocalePrefDeltaDiagnostic {
        severity,
        code,
        target_key: target_key.map(ToOwned::to_owned),
        message: message.into(),
    });
}

fn evaluate_preflight(
    base: &LocalePrefSnapshot,
    patch: &LocalePrefDeltaPatch,
    options: LocalePrefDeltaPreflightOptions,
) -> (LocalePrefDeltaDiagnosticReport, Option<LocalePrefSnapshot>) {
    let mut diagnostics = Vec::new();
    let mut scratch = Vec::with_capacity(512);

    // 1. Schema versions & profile identifiers.
    if base.schema_version != I18N_LOCALE_PREF_DELTA_SCHEMA_VERSION {
        push_diag(
            &mut diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::UnsupportedSchemaVersion,
            None,
            format!(
                "base snapshot schema_version {} != expected {}",
                base.schema_version, I18N_LOCALE_PREF_DELTA_SCHEMA_VERSION
            ),
        );
    }
    if patch.schema_version != I18N_LOCALE_PREF_DELTA_SCHEMA_VERSION {
        push_diag(
            &mut diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::UnsupportedSchemaVersion,
            None,
            format!(
                "patch schema_version {} != expected {}",
                patch.schema_version, I18N_LOCALE_PREF_DELTA_SCHEMA_VERSION
            ),
        );
    }
    if let Err(err) = validate_locale_pref_profile_id(&base.profile_id) {
        push_diag(
            &mut diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::InvalidProfileId,
            None,
            err.to_string(),
        );
    }
    if let Err(err) = validate_locale_pref_profile_id(&patch.profile_id) {
        push_diag(
            &mut diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::InvalidProfileId,
            None,
            err.to_string(),
        );
    }
    if base.profile_id != patch.profile_id {
        push_diag(
            &mut diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::ProfileIdMismatch,
            None,
            format!(
                "profile_id mismatch: base='{}', patch='{}'",
                base.profile_id, patch.profile_id
            ),
        );
    }

    // 2. Revisions & baseline digest drift + dual-layer patch digest verification.
    if base.revision == 0 {
        push_diag(
            &mut diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::InvalidRevision,
            None,
            "base snapshot revision must be >= 1",
        );
    }
    if patch.target_revision == 0 {
        push_diag(
            &mut diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::InvalidRevision,
            None,
            "patch target_revision must be >= 1",
        );
    }
    if base.revision != patch.base_revision {
        push_diag(
            &mut diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::RevisionDrift,
            None,
            format!(
                "base revision drift: snapshot={}, patch.base_revision={}",
                base.revision, patch.base_revision
            ),
        );
    }
    if options.require_strictly_increasing_revision
        && patch.stats.total_operations > 0
        && patch.target_revision <= patch.base_revision
    {
        push_diag(
            &mut diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::InvalidRevision,
            None,
            format!(
                "target_revision ({}) must be > base_revision ({}) for non-empty patch",
                patch.target_revision, patch.base_revision
            ),
        );
    }

    let computed_base_digest = base.compute_digest_blake3_into(&mut scratch);
    if computed_base_digest != base.snapshot_digest_blake3 {
        push_diag(
            &mut diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::SnapshotDigestMismatch,
            None,
            format!(
                "base snapshot digest mismatch: recorded={}, computed={}",
                encode_hex32(&base.snapshot_digest_blake3),
                encode_hex32(&computed_base_digest)
            ),
        );
    }
    if base.snapshot_digest_blake3 != patch.base_digest_blake3 {
        push_diag(
            &mut diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::BaseDigestDrift,
            None,
            format!(
                "baseline drift: base={}, patch.base_digest={}",
                encode_hex32(&base.snapshot_digest_blake3),
                encode_hex32(&patch.base_digest_blake3)
            ),
        );
    }

    let computed_payload_digest = patch.compute_payload_digest_blake3_into(&mut scratch);
    if computed_payload_digest != patch.payload_digest_blake3 {
        push_diag(
            &mut diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::PayloadDigestMismatch,
            None,
            format!(
                "patch payload digest mismatch: recorded={}, computed={}",
                encode_hex32(&patch.payload_digest_blake3),
                encode_hex32(&computed_payload_digest)
            ),
        );
    }
    let computed_patch_digest = patch.compute_patch_digest_blake3_into(&mut scratch);
    if computed_patch_digest != patch.patch_digest_blake3 {
        push_diag(
            &mut diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::PatchDigestMismatch,
            None,
            format!(
                "patch envelope digest mismatch: recorded={}, computed={}",
                encode_hex32(&patch.patch_digest_blake3),
                encode_hex32(&computed_patch_digest)
            ),
        );
    }

    let recomputed_stats = patch.recompute_stats();
    if recomputed_stats != patch.stats {
        push_diag(
            &mut diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::StatsMismatch,
            None,
            format!(
                "patch stats mismatch: recorded total_operations={}, recomputed={}",
                patch.stats.total_operations, recomputed_stats.total_operations
            ),
        );
    }
    if !options.allow_noop_patch && recomputed_stats.total_operations == 0 {
        push_diag(
            &mut diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::NoOpPatchDisallowed,
            None,
            "no-op patch rejected by preflight options",
        );
    }

    // 3. Validate delta ordering, uniqueness, lock policies, and simulate candidate state.
    let mut candidate_primary = base.primary_locale.clone();
    let mut candidate_fallback = base.fallback_chain.clone();
    let mut candidate_overrides = base.overrides.clone();
    let mut candidate_locked = base.locked_keys.clone();

    if let Some(delta) = &patch.primary_locale_delta {
        if !options.allow_locked_key_mutation && base.locked_keys.contains(LOCK_KEY_PRIMARY_LOCALE)
        {
            push_diag(
                &mut diagnostics,
                LocalePrefDeltaDiagnosticSeverity::Error,
                LocalePrefDeltaDiagnosticCode::LockedKeyMutationDenied,
                Some(LOCK_KEY_PRIMARY_LOCALE),
                "cannot modify primary_locale while '@primary_locale' is locked",
            );
        }
        if delta.before != base.primary_locale {
            push_diag(
                &mut diagnostics,
                LocalePrefDeltaDiagnosticSeverity::Error,
                LocalePrefDeltaDiagnosticCode::BeforeStateMismatch,
                Some(LOCK_KEY_PRIMARY_LOCALE),
                format!(
                    "primary_locale before mismatch: base='{}', delta.before='{}'",
                    base.primary_locale, delta.before
                ),
            );
        }
        if delta.after.trim().is_empty() {
            push_diag(
                &mut diagnostics,
                LocalePrefDeltaDiagnosticSeverity::Error,
                LocalePrefDeltaDiagnosticCode::EmptyTargetState,
                Some(LOCK_KEY_PRIMARY_LOCALE),
                "target primary_locale must not be empty",
            );
        } else {
            match validate_locale_pref_bcp47_tag(&delta.after) {
                Ok(canonical) if canonical == delta.after => {
                    candidate_primary = delta.after.clone();
                }
                Ok(canonical) => {
                    push_diag(
                        &mut diagnostics,
                        LocalePrefDeltaDiagnosticSeverity::Error,
                        LocalePrefDeltaDiagnosticCode::InvalidLocaleTag,
                        Some(LOCK_KEY_PRIMARY_LOCALE),
                        format!(
                            "non-canonical primary_locale '{}' (expected '{canonical}')",
                            delta.after
                        ),
                    );
                }
                Err(err) => {
                    push_diag(
                        &mut diagnostics,
                        LocalePrefDeltaDiagnosticSeverity::Error,
                        LocalePrefDeltaDiagnosticCode::InvalidLocaleTag,
                        Some(LOCK_KEY_PRIMARY_LOCALE),
                        err.to_string(),
                    );
                }
            }
        }
    }

    if let Some(delta) = &patch.fallback_chain_delta {
        if !options.allow_locked_key_mutation && base.locked_keys.contains(LOCK_KEY_FALLBACK_CHAIN)
        {
            push_diag(
                &mut diagnostics,
                LocalePrefDeltaDiagnosticSeverity::Error,
                LocalePrefDeltaDiagnosticCode::LockedKeyMutationDenied,
                Some(LOCK_KEY_FALLBACK_CHAIN),
                "cannot modify fallback_chain while '@fallback_chain' is locked",
            );
        }
        if delta.before != base.fallback_chain {
            push_diag(
                &mut diagnostics,
                LocalePrefDeltaDiagnosticSeverity::Error,
                LocalePrefDeltaDiagnosticCode::BeforeStateMismatch,
                Some(LOCK_KEY_FALLBACK_CHAIN),
                "fallback_chain before state does not match base snapshot",
            );
        }
        let mut all_tags_valid = true;
        for (idx, tag) in delta.after.iter().enumerate() {
            match validate_locale_pref_bcp47_tag(tag) {
                Ok(canonical) if canonical == *tag => {}
                Ok(canonical) => {
                    all_tags_valid = false;
                    push_diag(
                        &mut diagnostics,
                        LocalePrefDeltaDiagnosticSeverity::Error,
                        LocalePrefDeltaDiagnosticCode::InvalidLocaleTag,
                        Some(LOCK_KEY_FALLBACK_CHAIN),
                        format!(
                            "fallback_chain[{idx}] tag '{tag}' is non-canonical (expected '{canonical}')"
                        ),
                    );
                }
                Err(err) => {
                    all_tags_valid = false;
                    push_diag(
                        &mut diagnostics,
                        LocalePrefDeltaDiagnosticSeverity::Error,
                        LocalePrefDeltaDiagnosticCode::InvalidLocaleTag,
                        Some(LOCK_KEY_FALLBACK_CHAIN),
                        format!("fallback_chain[{idx}]: {err}"),
                    );
                }
            }
        }
        if all_tags_valid {
            candidate_fallback = delta.after.clone();
        }
    }

    // Validate combined primary_locale + fallback_chain semantics (catches cycle/dup/primary-redundancy
    // even when only primary_locale or only fallback_chain changed).
    if let Err(LocalePrefDeltaError::InvalidFallbackChain { code, detail }) =
        validate_fallback_chain_semantics(&candidate_primary, &candidate_fallback)
    {
        push_diag(
            &mut diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            code,
            Some(LOCK_KEY_FALLBACK_CHAIN),
            detail,
        );
    }

    // Validate override deltas (strictly ascending unique keys).
    let mut prev_override_key: Option<&str> = None;
    for delta in &patch.override_deltas {
        if let Some(prev) = prev_override_key
            && delta.key.as_str() <= prev
        {
            push_diag(
                &mut diagnostics,
                LocalePrefDeltaDiagnosticSeverity::Error,
                LocalePrefDeltaDiagnosticCode::UnsortedOrDuplicateDelta,
                Some(&delta.key),
                format!(
                    "override_deltas not strictly sorted/unique at key '{}'",
                    delta.key
                ),
            );
        }
        prev_override_key = Some(delta.key.as_str());

        if let Err(err) = validate_locale_pref_key(&delta.key) {
            push_diag(
                &mut diagnostics,
                LocalePrefDeltaDiagnosticSeverity::Error,
                LocalePrefDeltaDiagnosticCode::InvalidPreferenceKey,
                Some(&delta.key),
                err.to_string(),
            );
        }

        if !options.allow_locked_key_mutation && base.locked_keys.contains(&delta.key) {
            push_diag(
                &mut diagnostics,
                LocalePrefDeltaDiagnosticSeverity::Error,
                LocalePrefDeltaDiagnosticCode::LockedKeyMutationDenied,
                Some(&delta.key),
                format!(
                    "preference key '{}' is locked and cannot be mutated",
                    delta.key
                ),
            );
        }

        match &delta.op {
            LocalePrefOverrideDeltaOp::Add { after } => {
                if candidate_overrides.contains_key(&delta.key) {
                    push_diag(
                        &mut diagnostics,
                        LocalePrefDeltaDiagnosticSeverity::Error,
                        LocalePrefDeltaDiagnosticCode::DuplicateKeyOnAdd,
                        Some(&delta.key),
                        format!(
                            "cannot add override key '{}' because it already exists",
                            delta.key
                        ),
                    );
                }
                validate_override_entry_for_preflight(&delta.key, after, &mut diagnostics);
                candidate_overrides.insert(delta.key.clone(), after.clone());
            }
            LocalePrefOverrideDeltaOp::Update { before, after } => {
                match candidate_overrides.get(&delta.key) {
                    None => {
                        push_diag(
                            &mut diagnostics,
                            LocalePrefDeltaDiagnosticSeverity::Error,
                            LocalePrefDeltaDiagnosticCode::MissingKeyForUpdate,
                            Some(&delta.key),
                            format!(
                                "cannot update override key '{}' because it does not exist in base",
                                delta.key
                            ),
                        );
                    }
                    Some(existing) if existing != before => {
                        push_diag(
                            &mut diagnostics,
                            LocalePrefDeltaDiagnosticSeverity::Error,
                            LocalePrefDeltaDiagnosticCode::BeforeStateMismatch,
                            Some(&delta.key),
                            format!(
                                "override key '{}' before state does not match base snapshot",
                                delta.key
                            ),
                        );
                    }
                    Some(_) => {}
                }
                validate_override_entry_for_preflight(&delta.key, after, &mut diagnostics);
                candidate_overrides.insert(delta.key.clone(), after.clone());
            }
            LocalePrefOverrideDeltaOp::Remove { before } => {
                match candidate_overrides.get(&delta.key) {
                    None => {
                        push_diag(
                            &mut diagnostics,
                            LocalePrefDeltaDiagnosticSeverity::Error,
                            LocalePrefDeltaDiagnosticCode::MissingKeyForRemoval,
                            Some(&delta.key),
                            format!(
                                "cannot remove override key '{}' because it does not exist in base",
                                delta.key
                            ),
                        );
                    }
                    Some(existing) if existing != before => {
                        push_diag(
                            &mut diagnostics,
                            LocalePrefDeltaDiagnosticSeverity::Error,
                            LocalePrefDeltaDiagnosticCode::BeforeStateMismatch,
                            Some(&delta.key),
                            format!(
                                "override key '{}' remove before state does not match base snapshot",
                                delta.key
                            ),
                        );
                    }
                    Some(_) => {
                        candidate_overrides.remove(&delta.key);
                    }
                }
            }
        }
    }

    // Validate lock-policy deltas.
    let mut prev_lock_key: Option<&str> = None;
    for delta in &patch.lock_deltas {
        if let Some(prev) = prev_lock_key
            && delta.key.as_str() <= prev
        {
            push_diag(
                &mut diagnostics,
                LocalePrefDeltaDiagnosticSeverity::Error,
                LocalePrefDeltaDiagnosticCode::UnsortedOrDuplicateDelta,
                Some(&delta.key),
                format!(
                    "lock_deltas not strictly sorted/unique at key '{}'",
                    delta.key
                ),
            );
        }
        prev_lock_key = Some(delta.key.as_str());

        if let Err(err) = validate_locale_pref_lock_key(&delta.key) {
            push_diag(
                &mut diagnostics,
                LocalePrefDeltaDiagnosticSeverity::Error,
                LocalePrefDeltaDiagnosticCode::InvalidPreferenceKey,
                Some(&delta.key),
                err.to_string(),
            );
        }

        if !options.allow_lock_policy_change {
            push_diag(
                &mut diagnostics,
                LocalePrefDeltaDiagnosticSeverity::Error,
                LocalePrefDeltaDiagnosticCode::LockPolicyMutationDenied,
                Some(&delta.key),
                format!(
                    "lock policy change ({}) on '{}' denied by preflight options",
                    delta.op.as_str(),
                    delta.key
                ),
            );
        }

        match delta.op {
            LocalePrefLockDeltaOp::Lock => {
                if candidate_locked.contains(&delta.key) {
                    push_diag(
                        &mut diagnostics,
                        LocalePrefDeltaDiagnosticSeverity::Error,
                        LocalePrefDeltaDiagnosticCode::DuplicateKeyOnAdd,
                        Some(&delta.key),
                        format!("lock key '{}' is already locked", delta.key),
                    );
                } else {
                    candidate_locked.insert(delta.key.clone());
                }
            }
            LocalePrefLockDeltaOp::Unlock => {
                if !candidate_locked.remove(&delta.key) {
                    push_diag(
                        &mut diagnostics,
                        LocalePrefDeltaDiagnosticSeverity::Error,
                        LocalePrefDeltaDiagnosticCode::MissingKeyForRemoval,
                        Some(&delta.key),
                        format!("cannot unlock key '{}' because it is not locked", delta.key),
                    );
                }
            }
        }
    }

    // 4. Construct candidate snapshot & verify target digest if no structural errors so far.
    let mut candidate_snapshot = LocalePrefSnapshot {
        schema_version: I18N_LOCALE_PREF_DELTA_SCHEMA_VERSION,
        profile_id: base.profile_id.clone(),
        revision: patch.target_revision,
        primary_locale: candidate_primary,
        fallback_chain: candidate_fallback,
        overrides: candidate_overrides,
        locked_keys: candidate_locked,
        snapshot_digest_blake3: [0u8; 32],
    };
    candidate_snapshot.snapshot_digest_blake3 =
        candidate_snapshot.compute_digest_blake3_into(&mut scratch);

    let has_pre_target_errors = diagnostics
        .iter()
        .any(|d| d.severity == LocalePrefDeltaDiagnosticSeverity::Error);
    if !has_pre_target_errors
        && candidate_snapshot.snapshot_digest_blake3 != patch.target_digest_blake3
    {
        push_diag(
            &mut diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::TargetDigestMismatch,
            None,
            format!(
                "computed target snapshot digest {} != patch.target_digest {}",
                encode_hex32(&candidate_snapshot.snapshot_digest_blake3),
                encode_hex32(&patch.target_digest_blake3)
            ),
        );
    }

    let mut summary = LocalePrefDeltaDiagnosticSummary::default();
    for d in &diagnostics {
        match d.severity {
            LocalePrefDeltaDiagnosticSeverity::Error => summary.error_count += 1,
            LocalePrefDeltaDiagnosticSeverity::Warning => summary.warning_count += 1,
            LocalePrefDeltaDiagnosticSeverity::Info => summary.info_count += 1,
        }
    }
    let passed = summary.error_count == 0;
    let mut report = LocalePrefDeltaDiagnosticReport {
        schema_version: I18N_LOCALE_PREF_DELTA_SCHEMA_VERSION,
        profile_id: base.profile_id.clone(),
        base_revision: base.revision,
        target_revision: patch.target_revision,
        base_digest_blake3: base.snapshot_digest_blake3,
        patch_digest_blake3: patch.patch_digest_blake3,
        passed,
        summary,
        diagnostics,
        report_digest_blake3: [0u8; 32],
    };
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);

    let out_candidate = if passed {
        Some(candidate_snapshot)
    } else {
        None
    };
    (report, out_candidate)
}

fn validate_override_entry_for_preflight(
    key: &str,
    entry: &LocalePrefOverrideEntry,
    diagnostics: &mut Vec<LocalePrefDeltaDiagnostic>,
) {
    match normalize_and_validate_override_value(key, &entry.value) {
        Ok(normalized) if normalized == entry.value => {}
        Ok(_) => push_diag(
            diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::InvalidOverrideValue,
            Some(key),
            format!("override value for '{key}' must be trimmed"),
        ),
        Err(err) => push_diag(
            diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::InvalidOverrideValue,
            Some(key),
            err.to_string(),
        ),
    }
    if let Some(scope) = entry.locale_scope.as_deref() {
        match validate_locale_pref_bcp47_tag(scope) {
            Ok(canonical) if canonical == scope => {}
            Ok(canonical) => push_diag(
                diagnostics,
                LocalePrefDeltaDiagnosticSeverity::Error,
                LocalePrefDeltaDiagnosticCode::InvalidLocaleTag,
                Some(key),
                format!("non-canonical locale_scope '{scope}' (expected '{canonical}')"),
            ),
            Err(err) => push_diag(
                diagnostics,
                LocalePrefDeltaDiagnosticSeverity::Error,
                LocalePrefDeltaDiagnosticCode::InvalidLocaleTag,
                Some(key),
                err.to_string(),
            ),
        }
    }
    if let Err(err) = validate_override_tags(key, &entry.tags) {
        push_diag(
            diagnostics,
            LocalePrefDeltaDiagnosticSeverity::Error,
            LocalePrefDeltaDiagnosticCode::InvalidOverrideValue,
            Some(key),
            err.to_string(),
        );
    }
}

// ============================================================================
// Deterministic JSON Writer & Strict Recursive-Descent Parser (zero new deps)
// ============================================================================

struct JsonWriter<'a> {
    out: &'a mut String,
}

impl<'a> JsonWriter<'a> {
    fn new(out: &'a mut String) -> Self {
        Self { out }
    }

    fn write_str(&mut self, s: &str) {
        self.out.push('"');
        for ch in s.chars() {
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

    fn write_opt_str(&mut self, s: Option<&str>) {
        match s {
            Some(v) => self.write_str(v),
            None => self.out.push_str("null"),
        }
    }

    fn write_bool(&mut self, v: bool) {
        self.out.push_str(if v { "true" } else { "false" });
    }

    fn write_u16(&mut self, v: u16) {
        let _ = write!(self.out, "{v}");
    }

    fn write_u32(&mut self, v: u32) {
        let _ = write!(self.out, "{v}");
    }

    fn write_u64(&mut self, v: u64) {
        let _ = write!(self.out, "{v}");
    }

    fn write_hex32(&mut self, bytes: &[u8; 32]) {
        self.out.push('"');
        for b in bytes {
            let _ = write!(self.out, "{b:02x}");
        }
        self.out.push('"');
    }

    fn write_str_slice(&mut self, items: &[String]) {
        self.out.push('[');
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(item);
        }
        self.out.push(']');
    }

    fn write_str_set(&mut self, items: &BTreeSet<String>) {
        self.out.push('[');
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(item);
        }
        self.out.push(']');
    }

    fn write_override_entry(&mut self, entry: &LocalePrefOverrideEntry) {
        self.out.push_str("{\"domain\":");
        self.write_str(entry.domain.as_str());
        self.out.push_str(",\"locale_scope\":");
        self.write_opt_str(entry.locale_scope.as_deref());
        self.out.push_str(",\"priority\":");
        self.write_u16(entry.priority);
        self.out.push_str(",\"tags\":");
        self.write_str_set(&entry.tags);
        self.out.push_str(",\"value\":");
        self.write_str(&entry.value);
        self.out.push('}');
    }

    fn write_snapshot(&mut self, snap: &LocalePrefSnapshot) {
        self.out.push_str("{\"fallback_chain\":");
        self.write_str_slice(&snap.fallback_chain);
        self.out.push_str(",\"locked_keys\":");
        self.write_str_set(&snap.locked_keys);
        self.out.push_str(",\"overrides\":{");
        for (i, (key, entry)) in snap.overrides.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(key);
            self.out.push(':');
            self.write_override_entry(entry);
        }
        self.out.push_str("},\"primary_locale\":");
        self.write_str(&snap.primary_locale);
        self.out.push_str(",\"profile_id\":");
        self.write_str(&snap.profile_id);
        self.out.push_str(",\"revision\":");
        self.write_u64(snap.revision);
        self.out.push_str(",\"schema_version\":");
        self.write_u32(snap.schema_version);
        self.out.push_str(",\"snapshot_digest_blake3\":");
        self.write_hex32(&snap.snapshot_digest_blake3);
        self.out.push('}');
    }

    fn write_stats(&mut self, stats: &LocalePrefDeltaStats) {
        self.out.push_str("{\"added_overrides\":");
        self.write_u32(stats.added_overrides);
        self.out.push_str(",\"fallback_chain_changed\":");
        self.write_bool(stats.fallback_chain_changed);
        self.out.push_str(",\"locked_keys_added\":");
        self.write_u32(stats.locked_keys_added);
        self.out.push_str(",\"locked_keys_removed\":");
        self.write_u32(stats.locked_keys_removed);
        self.out.push_str(",\"primary_locale_changed\":");
        self.write_bool(stats.primary_locale_changed);
        self.out.push_str(",\"removed_overrides\":");
        self.write_u32(stats.removed_overrides);
        self.out.push_str(",\"total_operations\":");
        self.write_u32(stats.total_operations);
        self.out.push_str(",\"updated_overrides\":");
        self.write_u32(stats.updated_overrides);
        self.out.push('}');
    }

    fn write_override_delta(&mut self, delta: &LocalePrefOverrideDelta) {
        self.out.push_str("{\"key\":");
        self.write_str(&delta.key);
        self.out.push_str(",\"op\":");
        match &delta.op {
            LocalePrefOverrideDeltaOp::Add { after } => {
                self.out.push_str("{\"Add\":{\"after\":");
                self.write_override_entry(after);
                self.out.push_str("}}");
            }
            LocalePrefOverrideDeltaOp::Update { before, after } => {
                self.out.push_str("{\"Update\":{\"after\":");
                self.write_override_entry(after);
                self.out.push_str(",\"before\":");
                self.write_override_entry(before);
                self.out.push_str("}}");
            }
            LocalePrefOverrideDeltaOp::Remove { before } => {
                self.out.push_str("{\"Remove\":{\"before\":");
                self.write_override_entry(before);
                self.out.push_str("}}");
            }
        }
        self.out.push('}');
    }

    fn write_lock_delta(&mut self, delta: &LocalePrefLockDelta) {
        self.out.push_str("{\"key\":");
        self.write_str(&delta.key);
        self.out.push_str(",\"op\":");
        self.write_str(delta.op.as_str());
        self.out.push('}');
    }

    fn write_patch(&mut self, patch: &LocalePrefDeltaPatch) {
        self.out.push_str("{\"base_digest_blake3\":");
        self.write_hex32(&patch.base_digest_blake3);
        self.out.push_str(",\"base_revision\":");
        self.write_u64(patch.base_revision);
        self.out.push_str(",\"fallback_chain_delta\":");
        match &patch.fallback_chain_delta {
            Some(d) => {
                self.out.push_str("{\"after\":");
                self.write_str_slice(&d.after);
                self.out.push_str(",\"before\":");
                self.write_str_slice(&d.before);
                self.out.push('}');
            }
            None => self.out.push_str("null"),
        }
        self.out.push_str(",\"lock_deltas\":[");
        for (i, d) in patch.lock_deltas.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_lock_delta(d);
        }
        self.out.push_str("],\"override_deltas\":[");
        for (i, d) in patch.override_deltas.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_override_delta(d);
        }
        self.out.push_str("],\"patch_digest_blake3\":");
        self.write_hex32(&patch.patch_digest_blake3);
        self.out.push_str(",\"payload_digest_blake3\":");
        self.write_hex32(&patch.payload_digest_blake3);
        self.out.push_str(",\"primary_locale_delta\":");
        match &patch.primary_locale_delta {
            Some(d) => {
                self.out.push_str("{\"after\":");
                self.write_str(&d.after);
                self.out.push_str(",\"before\":");
                self.write_str(&d.before);
                self.out.push('}');
            }
            None => self.out.push_str("null"),
        }
        self.out.push_str(",\"profile_id\":");
        self.write_str(&patch.profile_id);
        self.out.push_str(",\"schema_version\":");
        self.write_u32(patch.schema_version);
        self.out.push_str(",\"stats\":");
        self.write_stats(&patch.stats);
        self.out.push_str(",\"target_digest_blake3\":");
        self.write_hex32(&patch.target_digest_blake3);
        self.out.push_str(",\"target_revision\":");
        self.write_u64(patch.target_revision);
        self.out.push('}');
    }

    fn write_rollback_plan(&mut self, plan: &LocalePrefDeltaRollbackPlan) {
        self.out.push_str("{\"expected_current_digest_blake3\":");
        self.write_hex32(&plan.expected_current_digest_blake3);
        self.out.push_str(",\"from_revision\":");
        self.write_u64(plan.from_revision);
        self.out.push_str(",\"inverse_patch\":");
        self.write_patch(&plan.inverse_patch);
        self.out.push_str(",\"profile_id\":");
        self.write_str(&plan.profile_id);
        self.out.push_str(",\"restored_digest_blake3\":");
        self.write_hex32(&plan.restored_digest_blake3);
        self.out.push_str(",\"rollback_digest_blake3\":");
        self.write_hex32(&plan.rollback_digest_blake3);
        self.out.push_str(",\"schema_version\":");
        self.write_u32(plan.schema_version);
        self.out.push_str(",\"to_revision\":");
        self.write_u64(plan.to_revision);
        self.out.push('}');
    }

    fn write_verification_report(&mut self, report: &LocalePrefDeltaVerificationReport) {
        self.out.push_str("{\"base_digest_blake3\":");
        self.write_hex32(&report.base_digest_blake3);
        self.out.push_str(",\"base_revision\":");
        self.write_u64(report.base_revision);
        self.out.push_str(",\"patch_digest_blake3\":");
        self.write_hex32(&report.patch_digest_blake3);
        self.out.push_str(",\"payload_digest_blake3\":");
        self.write_hex32(&report.payload_digest_blake3);
        self.out.push_str(",\"profile_id\":");
        self.write_str(&report.profile_id);
        self.out.push_str(",\"report_digest_blake3\":");
        self.write_hex32(&report.report_digest_blake3);
        self.out.push_str(",\"schema_version\":");
        self.write_u32(report.schema_version);
        self.out.push_str(",\"stats\":");
        self.write_stats(&report.stats);
        self.out.push_str(",\"target_digest_blake3\":");
        self.write_hex32(&report.target_digest_blake3);
        self.out.push_str(",\"target_revision\":");
        self.write_u64(report.target_revision);
        self.out.push('}');
    }

    fn write_diagnostic_report(&mut self, report: &LocalePrefDeltaDiagnosticReport) {
        self.out.push_str("{\"base_digest_blake3\":");
        self.write_hex32(&report.base_digest_blake3);
        self.out.push_str(",\"base_revision\":");
        self.write_u64(report.base_revision);
        self.out.push_str(",\"diagnostics\":[");
        for (i, d) in report.diagnostics.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"code\":");
            self.write_str(d.code.as_str());
            self.out.push_str(",\"message\":");
            self.write_str(&d.message);
            self.out.push_str(",\"severity\":");
            self.write_str(d.severity.as_str());
            self.out.push_str(",\"target_key\":");
            self.write_opt_str(d.target_key.as_deref());
            self.out.push('}');
        }
        self.out.push_str("],\"passed\":");
        self.write_bool(report.passed);
        self.out.push_str(",\"patch_digest_blake3\":");
        self.write_hex32(&report.patch_digest_blake3);
        self.out.push_str(",\"profile_id\":");
        self.write_str(&report.profile_id);
        self.out.push_str(",\"report_digest_blake3\":");
        self.write_hex32(&report.report_digest_blake3);
        self.out.push_str(",\"schema_version\":");
        self.write_u32(report.schema_version);
        self.out.push_str(",\"summary\":{\"error_count\":");
        self.write_u32(report.summary.error_count);
        self.out.push_str(",\"info_count\":");
        self.write_u32(report.summary.info_count);
        self.out.push_str(",\"warning_count\":");
        self.write_u32(report.summary.warning_count);
        self.out.push_str("},\"target_revision\":");
        self.write_u64(report.target_revision);
        self.out.push('}');
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn finish(&mut self) -> Result<(), String> {
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!("trailing bytes at offset {}", self.pos));
        }
        Ok(())
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        self.skip_ws();
        match self.bytes.get(self.pos) {
            Some(&b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(&b) => Err(format!(
                "expected '{}' at offset {}, found '{}'",
                char::from(expected),
                self.pos,
                char::from(b)
            )),
            None => Err(format!(
                "unexpected EOF waiting for '{}'",
                char::from(expected)
            )),
        }
    }

    fn enter_container(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(format!("JSON nesting exceeds limit {MAX_JSON_DEPTH}"));
        }
        Ok(())
    }

    fn exit_container(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_null(&mut self) -> Result<bool, String> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn parse_bool(&mut self) -> Result<bool, String> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(format!("expected boolean at offset {}", self.pos))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected unsigned integer at offset {}", self.pos));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in integer".to_owned())?;
        slice
            .parse::<u64>()
            .map_err(|err| format!("invalid u64 '{slice}': {err}"))
    }

    fn parse_u32(&mut self) -> Result<u32, String> {
        let v = self.parse_u64()?;
        u32::try_from(v).map_err(|_| format!("u32 overflow: {v}"))
    }

    fn parse_u16(&mut self) -> Result<u16, String> {
        let v = self.parse_u64()?;
        u16::try_from(v).map_err(|_| format!("u16 overflow: {v}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("unterminated escape sequence".to_owned());
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err("short \\u escape".to_owned());
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| "invalid UTF-8 in \\u escape".to_owned())?;
                            self.pos += 4;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| format!("invalid \\u escape '{hex}'"))?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| format!("invalid Unicode scalar U+{code:04X}"))?;
                            out.push(ch);
                        }
                        other => return Err(format!("invalid escape '\\{}'", char::from(other))),
                    }
                }
                c if c < 0x20 => {
                    return Err(format!("unescaped control byte 0x{c:02x} in JSON string"));
                }
                _ => {
                    let start = self.pos - 1;
                    let ch = std::str::from_utf8(&self.bytes[start..])
                        .ok()
                        .and_then(|s| s.chars().next())
                        .ok_or_else(|| "invalid UTF-8 in JSON string".to_owned())?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_opt_string(&mut self) -> Result<Option<String>, String> {
        if self.parse_null()? {
            Ok(None)
        } else {
            Ok(Some(self.parse_string()?))
        }
    }

    fn parse_hex32(&mut self) -> Result<[u8; 32], String> {
        let s = self.parse_string()?;
        decode_hex32(&s)
    }

    fn parse_object<F>(&mut self, mut on_field: F) -> Result<(), String>
    where
        F: FnMut(&mut Self, &str) -> Result<(), String>,
    {
        self.expect_byte(b'{')?;
        self.enter_container()?;
        let mut seen = BTreeSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.exit_container();
            return Ok(());
        }
        loop {
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(format!("duplicate JSON object key '{key}'"));
            }
            self.expect_byte(b':')?;
            on_field(self, &key)?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.exit_container();
                    return Ok(());
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }

    fn parse_array<T, F>(&mut self, mut on_item: F) -> Result<Vec<T>, String>
    where
        F: FnMut(&mut Self) -> Result<T, String>,
    {
        self.expect_byte(b'[')?;
        self.enter_container()?;
        let mut out = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.exit_container();
            return Ok(out);
        }
        loop {
            out.push(on_item(self)?);
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.exit_container();
                    return Ok(out);
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_string_vec(&mut self) -> Result<Vec<String>, String> {
        self.parse_array(Self::parse_string)
    }

    fn parse_string_set(&mut self) -> Result<BTreeSet<String>, String> {
        let items = self.parse_string_vec()?;
        let mut set = BTreeSet::new();
        for item in items {
            if !set.insert(item.clone()) {
                return Err(format!("duplicate set item '{item}'"));
            }
        }
        Ok(set)
    }

    fn parse_override_entry(&mut self) -> Result<LocalePrefOverrideEntry, String> {
        let mut domain = None;
        let mut value = None;
        let mut locale_scope = None;
        let mut priority = None;
        let mut tags = None;
        self.parse_object(|p, key| match key {
            "domain" => {
                let s = p.parse_string()?;
                domain = Some(LocalePrefDomain::from_str_strict(&s)?);
                Ok(())
            }
            "value" => {
                value = Some(p.parse_string()?);
                Ok(())
            }
            "locale_scope" => {
                locale_scope = Some(p.parse_opt_string()?);
                Ok(())
            }
            "priority" => {
                priority = Some(p.parse_u16()?);
                Ok(())
            }
            "tags" => {
                tags = Some(p.parse_string_set()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in LocalePrefOverrideEntry"
            )),
        })?;
        Ok(LocalePrefOverrideEntry {
            domain: domain.ok_or("missing field 'domain'")?,
            value: value.ok_or("missing field 'value'")?,
            locale_scope: locale_scope.ok_or("missing field 'locale_scope'")?,
            priority: priority.ok_or("missing field 'priority'")?,
            tags: tags.ok_or("missing field 'tags'")?,
        })
    }

    fn parse_snapshot(&mut self) -> Result<LocalePrefSnapshot, String> {
        let mut schema_version = None;
        let mut profile_id = None;
        let mut revision = None;
        let mut primary_locale = None;
        let mut fallback_chain = None;
        let mut overrides = None;
        let mut locked_keys = None;
        let mut snapshot_digest_blake3 = None;
        self.parse_object(|p, key| match key {
            "schema_version" => {
                schema_version = Some(p.parse_u32()?);
                Ok(())
            }
            "profile_id" => {
                profile_id = Some(p.parse_string()?);
                Ok(())
            }
            "revision" => {
                revision = Some(p.parse_u64()?);
                Ok(())
            }
            "primary_locale" => {
                primary_locale = Some(p.parse_string()?);
                Ok(())
            }
            "fallback_chain" => {
                fallback_chain = Some(p.parse_string_vec()?);
                Ok(())
            }
            "overrides" => {
                let mut map = BTreeMap::new();
                p.parse_object(|p2, k| {
                    let entry = p2.parse_override_entry()?;
                    map.insert(k.to_owned(), entry);
                    Ok(())
                })?;
                overrides = Some(map);
                Ok(())
            }
            "locked_keys" => {
                locked_keys = Some(p.parse_string_set()?);
                Ok(())
            }
            "snapshot_digest_blake3" => {
                snapshot_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in LocalePrefSnapshot")),
        })?;
        Ok(LocalePrefSnapshot {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            profile_id: profile_id.ok_or("missing field 'profile_id'")?,
            revision: revision.ok_or("missing field 'revision'")?,
            primary_locale: primary_locale.ok_or("missing field 'primary_locale'")?,
            fallback_chain: fallback_chain.ok_or("missing field 'fallback_chain'")?,
            overrides: overrides.ok_or("missing field 'overrides'")?,
            locked_keys: locked_keys.ok_or("missing field 'locked_keys'")?,
            snapshot_digest_blake3: snapshot_digest_blake3
                .ok_or("missing field 'snapshot_digest_blake3'")?,
        })
    }

    fn parse_stats(&mut self) -> Result<LocalePrefDeltaStats, String> {
        let mut primary_locale_changed = None;
        let mut fallback_chain_changed = None;
        let mut added_overrides = None;
        let mut updated_overrides = None;
        let mut removed_overrides = None;
        let mut locked_keys_added = None;
        let mut locked_keys_removed = None;
        let mut total_operations = None;
        self.parse_object(|p, key| match key {
            "primary_locale_changed" => {
                primary_locale_changed = Some(p.parse_bool()?);
                Ok(())
            }
            "fallback_chain_changed" => {
                fallback_chain_changed = Some(p.parse_bool()?);
                Ok(())
            }
            "added_overrides" => {
                added_overrides = Some(p.parse_u32()?);
                Ok(())
            }
            "updated_overrides" => {
                updated_overrides = Some(p.parse_u32()?);
                Ok(())
            }
            "removed_overrides" => {
                removed_overrides = Some(p.parse_u32()?);
                Ok(())
            }
            "locked_keys_added" => {
                locked_keys_added = Some(p.parse_u32()?);
                Ok(())
            }
            "locked_keys_removed" => {
                locked_keys_removed = Some(p.parse_u32()?);
                Ok(())
            }
            "total_operations" => {
                total_operations = Some(p.parse_u32()?);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in LocalePrefDeltaStats")),
        })?;
        Ok(LocalePrefDeltaStats {
            primary_locale_changed: primary_locale_changed
                .ok_or("missing field 'primary_locale_changed'")?,
            fallback_chain_changed: fallback_chain_changed
                .ok_or("missing field 'fallback_chain_changed'")?,
            added_overrides: added_overrides.ok_or("missing field 'added_overrides'")?,
            updated_overrides: updated_overrides.ok_or("missing field 'updated_overrides'")?,
            removed_overrides: removed_overrides.ok_or("missing field 'removed_overrides'")?,
            locked_keys_added: locked_keys_added.ok_or("missing field 'locked_keys_added'")?,
            locked_keys_removed: locked_keys_removed
                .ok_or("missing field 'locked_keys_removed'")?,
            total_operations: total_operations.ok_or("missing field 'total_operations'")?,
        })
    }

    fn parse_override_delta_op(&mut self) -> Result<LocalePrefOverrideDeltaOp, String> {
        let mut result = None;
        self.parse_object(|p, variant| {
            if result.is_some() {
                return Err("multiple enum variants in LocalePrefOverrideDeltaOp".to_owned());
            }
            match variant {
                "Add" => {
                    let mut after = None;
                    p.parse_object(|p2, k| match k {
                        "after" => {
                            after = Some(p2.parse_override_entry()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in Add")),
                    })?;
                    result = Some(LocalePrefOverrideDeltaOp::Add {
                        after: after.ok_or("missing field 'after' in Add")?,
                    });
                    Ok(())
                }
                "Update" => {
                    let mut before = None;
                    let mut after = None;
                    p.parse_object(|p2, k| match k {
                        "before" => {
                            before = Some(p2.parse_override_entry()?);
                            Ok(())
                        }
                        "after" => {
                            after = Some(p2.parse_override_entry()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in Update")),
                    })?;
                    result = Some(LocalePrefOverrideDeltaOp::Update {
                        before: before.ok_or("missing field 'before' in Update")?,
                        after: after.ok_or("missing field 'after' in Update")?,
                    });
                    Ok(())
                }
                "Remove" => {
                    let mut before = None;
                    p.parse_object(|p2, k| match k {
                        "before" => {
                            before = Some(p2.parse_override_entry()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in Remove")),
                    })?;
                    result = Some(LocalePrefOverrideDeltaOp::Remove {
                        before: before.ok_or("missing field 'before' in Remove")?,
                    });
                    Ok(())
                }
                other => Err(format!(
                    "unknown LocalePrefOverrideDeltaOp variant '{other}'"
                )),
            }
        })?;
        result.ok_or_else(|| "empty LocalePrefOverrideDeltaOp object".to_owned())
    }

    fn parse_override_delta(&mut self) -> Result<LocalePrefOverrideDelta, String> {
        let mut key = None;
        let mut op = None;
        self.parse_object(|p, field| match field {
            "key" => {
                key = Some(p.parse_string()?);
                Ok(())
            }
            "op" => {
                op = Some(p.parse_override_delta_op()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in LocalePrefOverrideDelta"
            )),
        })?;
        Ok(LocalePrefOverrideDelta {
            key: key.ok_or("missing field 'key'")?,
            op: op.ok_or("missing field 'op'")?,
        })
    }

    fn parse_lock_delta(&mut self) -> Result<LocalePrefLockDelta, String> {
        let mut key = None;
        let mut op = None;
        self.parse_object(|p, field| match field {
            "key" => {
                key = Some(p.parse_string()?);
                Ok(())
            }
            "op" => {
                let s = p.parse_string()?;
                op = Some(LocalePrefLockDeltaOp::from_str_strict(&s)?);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in LocalePrefLockDelta")),
        })?;
        Ok(LocalePrefLockDelta {
            key: key.ok_or("missing field 'key'")?,
            op: op.ok_or("missing field 'op'")?,
        })
    }

    fn parse_patch(&mut self) -> Result<LocalePrefDeltaPatch, String> {
        let mut schema_version = None;
        let mut profile_id = None;
        let mut base_revision = None;
        let mut target_revision = None;
        let mut base_digest_blake3 = None;
        let mut target_digest_blake3 = None;
        let mut primary_locale_delta = None;
        let mut fallback_chain_delta = None;
        let mut override_deltas = None;
        let mut lock_deltas = None;
        let mut stats = None;
        let mut payload_digest_blake3 = None;
        let mut patch_digest_blake3 = None;
        self.parse_object(|p, key| match key {
            "schema_version" => {
                schema_version = Some(p.parse_u32()?);
                Ok(())
            }
            "profile_id" => {
                profile_id = Some(p.parse_string()?);
                Ok(())
            }
            "base_revision" => {
                base_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "target_revision" => {
                target_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "base_digest_blake3" => {
                base_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "target_digest_blake3" => {
                target_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "primary_locale_delta" => {
                if p.parse_null()? {
                    primary_locale_delta = Some(None);
                } else {
                    let mut before = None;
                    let mut after = None;
                    p.parse_object(|p2, k| match k {
                        "before" => {
                            before = Some(p2.parse_string()?);
                            Ok(())
                        }
                        "after" => {
                            after = Some(p2.parse_string()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in LocalePrefScalarDelta")),
                    })?;
                    primary_locale_delta = Some(Some(LocalePrefScalarDelta {
                        before: before.ok_or("missing field 'before'")?,
                        after: after.ok_or("missing field 'after'")?,
                    }));
                }
                Ok(())
            }
            "fallback_chain_delta" => {
                if p.parse_null()? {
                    fallback_chain_delta = Some(None);
                } else {
                    let mut before = None;
                    let mut after = None;
                    p.parse_object(|p2, k| match k {
                        "before" => {
                            before = Some(p2.parse_string_vec()?);
                            Ok(())
                        }
                        "after" => {
                            after = Some(p2.parse_string_vec()?);
                            Ok(())
                        }
                        other => Err(format!(
                            "unknown field '{other}' in LocalePrefFallbackChainDelta"
                        )),
                    })?;
                    fallback_chain_delta = Some(Some(LocalePrefFallbackChainDelta {
                        before: before.ok_or("missing field 'before'")?,
                        after: after.ok_or("missing field 'after'")?,
                    }));
                }
                Ok(())
            }
            "override_deltas" => {
                override_deltas = Some(p.parse_array(Self::parse_override_delta)?);
                Ok(())
            }
            "lock_deltas" => {
                lock_deltas = Some(p.parse_array(Self::parse_lock_delta)?);
                Ok(())
            }
            "stats" => {
                stats = Some(p.parse_stats()?);
                Ok(())
            }
            "payload_digest_blake3" => {
                payload_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "patch_digest_blake3" => {
                patch_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in LocalePrefDeltaPatch")),
        })?;
        Ok(LocalePrefDeltaPatch {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            profile_id: profile_id.ok_or("missing field 'profile_id'")?,
            base_revision: base_revision.ok_or("missing field 'base_revision'")?,
            target_revision: target_revision.ok_or("missing field 'target_revision'")?,
            base_digest_blake3: base_digest_blake3.ok_or("missing field 'base_digest_blake3'")?,
            target_digest_blake3: target_digest_blake3
                .ok_or("missing field 'target_digest_blake3'")?,
            primary_locale_delta: primary_locale_delta
                .ok_or("missing field 'primary_locale_delta'")?,
            fallback_chain_delta: fallback_chain_delta
                .ok_or("missing field 'fallback_chain_delta'")?,
            override_deltas: override_deltas.ok_or("missing field 'override_deltas'")?,
            lock_deltas: lock_deltas.ok_or("missing field 'lock_deltas'")?,
            stats: stats.ok_or("missing field 'stats'")?,
            payload_digest_blake3: payload_digest_blake3
                .ok_or("missing field 'payload_digest_blake3'")?,
            patch_digest_blake3: patch_digest_blake3
                .ok_or("missing field 'patch_digest_blake3'")?,
        })
    }

    fn parse_rollback_plan(&mut self) -> Result<LocalePrefDeltaRollbackPlan, String> {
        let mut schema_version = None;
        let mut profile_id = None;
        let mut from_revision = None;
        let mut to_revision = None;
        let mut expected_current_digest_blake3 = None;
        let mut restored_digest_blake3 = None;
        let mut inverse_patch = None;
        let mut rollback_digest_blake3 = None;
        self.parse_object(|p, key| match key {
            "schema_version" => {
                schema_version = Some(p.parse_u32()?);
                Ok(())
            }
            "profile_id" => {
                profile_id = Some(p.parse_string()?);
                Ok(())
            }
            "from_revision" => {
                from_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "to_revision" => {
                to_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "expected_current_digest_blake3" => {
                expected_current_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "restored_digest_blake3" => {
                restored_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "inverse_patch" => {
                inverse_patch = Some(p.parse_patch()?);
                Ok(())
            }
            "rollback_digest_blake3" => {
                rollback_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in LocalePrefDeltaRollbackPlan"
            )),
        })?;
        Ok(LocalePrefDeltaRollbackPlan {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            profile_id: profile_id.ok_or("missing field 'profile_id'")?,
            from_revision: from_revision.ok_or("missing field 'from_revision'")?,
            to_revision: to_revision.ok_or("missing field 'to_revision'")?,
            expected_current_digest_blake3: expected_current_digest_blake3
                .ok_or("missing field 'expected_current_digest_blake3'")?,
            restored_digest_blake3: restored_digest_blake3
                .ok_or("missing field 'restored_digest_blake3'")?,
            inverse_patch: inverse_patch.ok_or("missing field 'inverse_patch'")?,
            rollback_digest_blake3: rollback_digest_blake3
                .ok_or("missing field 'rollback_digest_blake3'")?,
        })
    }

    fn parse_verification_report(&mut self) -> Result<LocalePrefDeltaVerificationReport, String> {
        let mut schema_version = None;
        let mut profile_id = None;
        let mut base_revision = None;
        let mut target_revision = None;
        let mut base_digest_blake3 = None;
        let mut target_digest_blake3 = None;
        let mut payload_digest_blake3 = None;
        let mut patch_digest_blake3 = None;
        let mut stats = None;
        let mut report_digest_blake3 = None;
        self.parse_object(|p, key| match key {
            "schema_version" => {
                schema_version = Some(p.parse_u32()?);
                Ok(())
            }
            "profile_id" => {
                profile_id = Some(p.parse_string()?);
                Ok(())
            }
            "base_revision" => {
                base_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "target_revision" => {
                target_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "base_digest_blake3" => {
                base_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "target_digest_blake3" => {
                target_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "payload_digest_blake3" => {
                payload_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "patch_digest_blake3" => {
                patch_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "stats" => {
                stats = Some(p.parse_stats()?);
                Ok(())
            }
            "report_digest_blake3" => {
                report_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in LocalePrefDeltaVerificationReport"
            )),
        })?;
        Ok(LocalePrefDeltaVerificationReport {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            profile_id: profile_id.ok_or("missing field 'profile_id'")?,
            base_revision: base_revision.ok_or("missing field 'base_revision'")?,
            target_revision: target_revision.ok_or("missing field 'target_revision'")?,
            base_digest_blake3: base_digest_blake3.ok_or("missing field 'base_digest_blake3'")?,
            target_digest_blake3: target_digest_blake3
                .ok_or("missing field 'target_digest_blake3'")?,
            payload_digest_blake3: payload_digest_blake3
                .ok_or("missing field 'payload_digest_blake3'")?,
            patch_digest_blake3: patch_digest_blake3
                .ok_or("missing field 'patch_digest_blake3'")?,
            stats: stats.ok_or("missing field 'stats'")?,
            report_digest_blake3: report_digest_blake3
                .ok_or("missing field 'report_digest_blake3'")?,
        })
    }

    fn parse_diagnostic(&mut self) -> Result<LocalePrefDeltaDiagnostic, String> {
        let mut severity = None;
        let mut code = None;
        let mut target_key = None;
        let mut message = None;
        self.parse_object(|p, key| match key {
            "severity" => {
                let s = p.parse_string()?;
                severity = Some(LocalePrefDeltaDiagnosticSeverity::from_str_strict(&s)?);
                Ok(())
            }
            "code" => {
                let s = p.parse_string()?;
                code = Some(LocalePrefDeltaDiagnosticCode::from_str_strict(&s)?);
                Ok(())
            }
            "target_key" => {
                target_key = Some(p.parse_opt_string()?);
                Ok(())
            }
            "message" => {
                message = Some(p.parse_string()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in LocalePrefDeltaDiagnostic"
            )),
        })?;
        Ok(LocalePrefDeltaDiagnostic {
            severity: severity.ok_or("missing field 'severity'")?,
            code: code.ok_or("missing field 'code'")?,
            target_key: target_key.ok_or("missing field 'target_key'")?,
            message: message.ok_or("missing field 'message'")?,
        })
    }

    fn parse_diagnostic_summary(&mut self) -> Result<LocalePrefDeltaDiagnosticSummary, String> {
        let mut error_count = None;
        let mut warning_count = None;
        let mut info_count = None;
        self.parse_object(|p, key| match key {
            "error_count" => {
                error_count = Some(p.parse_u32()?);
                Ok(())
            }
            "warning_count" => {
                warning_count = Some(p.parse_u32()?);
                Ok(())
            }
            "info_count" => {
                info_count = Some(p.parse_u32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in LocalePrefDeltaDiagnosticSummary"
            )),
        })?;
        Ok(LocalePrefDeltaDiagnosticSummary {
            error_count: error_count.ok_or("missing field 'error_count'")?,
            warning_count: warning_count.ok_or("missing field 'warning_count'")?,
            info_count: info_count.ok_or("missing field 'info_count'")?,
        })
    }

    fn parse_diagnostic_report(&mut self) -> Result<LocalePrefDeltaDiagnosticReport, String> {
        let mut schema_version = None;
        let mut profile_id = None;
        let mut base_revision = None;
        let mut target_revision = None;
        let mut base_digest_blake3 = None;
        let mut patch_digest_blake3 = None;
        let mut passed = None;
        let mut summary = None;
        let mut diagnostics = None;
        let mut report_digest_blake3 = None;
        self.parse_object(|p, key| match key {
            "schema_version" => {
                schema_version = Some(p.parse_u32()?);
                Ok(())
            }
            "profile_id" => {
                profile_id = Some(p.parse_string()?);
                Ok(())
            }
            "base_revision" => {
                base_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "target_revision" => {
                target_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "base_digest_blake3" => {
                base_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "patch_digest_blake3" => {
                patch_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "passed" => {
                passed = Some(p.parse_bool()?);
                Ok(())
            }
            "summary" => {
                summary = Some(p.parse_diagnostic_summary()?);
                Ok(())
            }
            "diagnostics" => {
                diagnostics = Some(p.parse_array(Self::parse_diagnostic)?);
                Ok(())
            }
            "report_digest_blake3" => {
                report_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in LocalePrefDeltaDiagnosticReport"
            )),
        })?;
        Ok(LocalePrefDeltaDiagnosticReport {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            profile_id: profile_id.ok_or("missing field 'profile_id'")?,
            base_revision: base_revision.ok_or("missing field 'base_revision'")?,
            target_revision: target_revision.ok_or("missing field 'target_revision'")?,
            base_digest_blake3: base_digest_blake3.ok_or("missing field 'base_digest_blake3'")?,
            patch_digest_blake3: patch_digest_blake3
                .ok_or("missing field 'patch_digest_blake3'")?,
            passed: passed.ok_or("missing field 'passed'")?,
            summary: summary.ok_or("missing field 'summary'")?,
            diagnostics: diagnostics.ok_or("missing field 'diagnostics'")?,
            report_digest_blake3: report_digest_blake3
                .ok_or("missing field 'report_digest_blake3'")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_base_snapshot() -> LocalePrefSnapshot {
        LocalePrefSnapshot::builder("user.default", 1)
            .primary_locale("zh-Hans")
            .fallback_chain(["zh-Hant", "en-US", "en"])
            .override_entry(
                "region.calendar",
                LocalePrefOverrideEntry::new(LocalePrefDomain::Region, "gregorian")
                    .with_locale_scope("zh-Hans")
                    .with_priority(10),
            )
            .override_entry(
                "font.ui_family",
                LocalePrefOverrideEntry::new(LocalePrefDomain::Font, "NotoSansCJKsc")
                    .with_tag("cjk"),
            )
            .override_entry(
                "subtitle.language",
                LocalePrefOverrideEntry::new(LocalePrefDomain::Subtitle, "zh-Hans"),
            )
            .override_entry(
                "voiceover.language",
                LocalePrefOverrideEntry::new(LocalePrefDomain::Voiceover, "ja-JP"),
            )
            .override_entry(
                "number.grouping",
                LocalePrefOverrideEntry::new(LocalePrefDomain::NumberFormat, "standard"),
            )
            .lock_key("region.calendar")
            .build()
            .expect("base snapshot should build")
    }

    fn sample_target_snapshot() -> LocalePrefSnapshot {
        LocalePrefSnapshot::builder("user.default", 2)
            .primary_locale("ja-JP")
            .fallback_chain(["zh-Hans", "en"])
            .override_entry(
                "region.calendar",
                LocalePrefOverrideEntry::new(LocalePrefDomain::Region, "gregorian")
                    .with_locale_scope("zh-Hans")
                    .with_priority(10),
            )
            .override_entry(
                "font.ui_family",
                LocalePrefOverrideEntry::new(LocalePrefDomain::Font, "NotoSansCJKjp")
                    .with_tag("cjk")
                    .with_tag("jp"),
            )
            .override_entry(
                "subtitle.language",
                LocalePrefOverrideEntry::new(LocalePrefDomain::Subtitle, "ja-JP"),
            )
            .override_entry(
                "number.grouping",
                LocalePrefOverrideEntry::new(LocalePrefDomain::NumberFormat, "kanji_myriad"),
            )
            .override_entry(
                "subtitle.outline_px",
                LocalePrefOverrideEntry::new(LocalePrefDomain::Subtitle, "2"),
            )
            .lock_key("region.calendar")
            .build()
            .expect("target snapshot should build")
    }

    #[test]
    fn plan_preflight_apply_and_rollback_roundtrip() {
        let base = sample_base_snapshot();
        let target = sample_target_snapshot();

        let patch = plan_i18n_locale_pref_delta(&base, &target).expect("plan should succeed");
        assert!(patch.verify_self_digest());
        assert!(patch.stats.primary_locale_changed);
        assert!(patch.stats.fallback_chain_changed);
        assert_eq!(patch.stats.added_overrides, 1);
        assert_eq!(patch.stats.updated_overrides, 3);
        assert_eq!(patch.stats.removed_overrides, 1);
        assert_eq!(patch.stats.total_operations, 7);

        let diag = preflight_i18n_locale_pref_delta(&base, &patch);
        assert!(
            diag.passed,
            "unexpected diagnostics: {:?}",
            diag.diagnostics
        );
        assert!(diag.verify_self_digest());

        let mut working = base.clone();
        let outcome =
            apply_i18n_locale_pref_delta(&mut working, &patch).expect("apply should succeed");
        assert_eq!(working, target);
        assert_eq!(
            working.snapshot_digest_blake3,
            target.snapshot_digest_blake3
        );
        assert!(outcome.rollback_plan.verify_self_digest());
        assert!(outcome.verification_report.verify_self_digest());

        let rollback_report =
            apply_i18n_locale_pref_delta_rollback(&mut working, &outcome.rollback_plan)
                .expect("rollback should succeed");
        assert!(rollback_report.verify_self_digest());
        assert_eq!(working, base);
        assert_eq!(working.snapshot_digest_blake3, base.snapshot_digest_blake3);
    }

    #[test]
    fn locked_preference_key_mutation_is_intercepted_with_zero_side_effects() {
        let base = sample_base_snapshot();
        let mut target_builder = LocalePrefSnapshot::builder("user.default", 2)
            .primary_locale("zh-Hans")
            .fallback_chain(["zh-Hant", "en-US", "en"])
            .override_entry(
                "region.calendar",
                LocalePrefOverrideEntry::new(LocalePrefDomain::Region, "roc"),
            )
            .lock_key("region.calendar");
        for (k, v) in &base.overrides {
            if k != "region.calendar" {
                target_builder = target_builder.override_entry(k.clone(), v.clone());
            }
        }
        let target = target_builder.build().expect("target should build");
        let patch = plan_i18n_locale_pref_delta(&base, &target).expect("plan should succeed");

        let report = preflight_i18n_locale_pref_delta(&base, &patch);
        assert!(!report.passed);
        assert!(report.has_code(LocalePrefDeltaDiagnosticCode::LockedKeyMutationDenied));

        let mut working = base.clone();
        let err = apply_i18n_locale_pref_delta(&mut working, &patch)
            .expect_err("locked key mutation must fail");
        assert!(matches!(err, LocalePrefDeltaError::PreflightFailed { .. }));
        assert_eq!(working, base, "failed apply must leave base untouched");

        let allowed = apply_i18n_locale_pref_delta_with_options(
            &mut working,
            &patch,
            LocalePrefDeltaPreflightOptions {
                allow_locked_key_mutation: true,
                ..LocalePrefDeltaPreflightOptions::default()
            },
        )
        .expect("explicit override should permit locked mutation");
        assert_eq!(allowed.applied_snapshot, target);
    }

    #[test]
    fn invalid_bcp47_and_fallback_chain_cycle_are_rejected() {
        let err =
            validate_locale_pref_bcp47_tag("zh_CN").expect_err("underscore locale tag must fail");
        assert!(matches!(err, LocalePrefDeltaError::InvalidLocaleTag { .. }));

        let cycle_err = LocalePrefSnapshot::builder("user.default", 1)
            .primary_locale("zh-Hans")
            .fallback_chain(["en-US", "ja-JP", "en-US"])
            .build()
            .expect_err("cycle in fallback chain must fail");
        assert!(matches!(
            cycle_err,
            LocalePrefDeltaError::InvalidFallbackChain {
                code: LocalePrefDeltaDiagnosticCode::FallbackChainCycle,
                ..
            }
        ));

        let self_err = LocalePrefSnapshot::builder("user.default", 1)
            .primary_locale("zh-Hans")
            .fallback_chain(["en", "zh-Hans"])
            .build()
            .expect_err("primary locale inside fallback_chain must fail");
        assert!(matches!(
            self_err,
            LocalePrefDeltaError::InvalidFallbackChain {
                code: LocalePrefDeltaDiagnosticCode::FallbackChainIncludesPrimary,
                ..
            }
        ));
    }

    #[test]
    fn digest_tampering_and_baseline_drift_are_intercepted() {
        let base = sample_base_snapshot();
        let target = sample_target_snapshot();
        let mut tampered =
            plan_i18n_locale_pref_delta(&base, &target).expect("plan should succeed");
        tampered.target_revision += 1;
        assert!(!tampered.verify_self_digest());

        let tamper_report = preflight_i18n_locale_pref_delta(&base, &tampered);
        assert!(!tamper_report.passed);
        assert!(tamper_report.has_code(LocalePrefDeltaDiagnosticCode::PatchDigestMismatch));

        let drifted_base = LocalePrefSnapshot::builder("user.default", 1)
            .primary_locale("en-US")
            .fallback_chain(["en"])
            .build()
            .expect("drifted base should build");
        let clean_patch =
            plan_i18n_locale_pref_delta(&base, &target).expect("clean plan should succeed");
        let drift_report = preflight_i18n_locale_pref_delta(&drifted_base, &clean_patch);
        assert!(!drift_report.passed);
        assert!(drift_report.has_code(LocalePrefDeltaDiagnosticCode::BaseDigestDrift));
    }

    #[test]
    fn missing_key_removal_and_empty_target_locale_are_intercepted() {
        let base = sample_base_snapshot();
        let mut bad_patch = plan_i18n_locale_pref_delta(&base, &base).expect("noop plan");
        bad_patch.target_revision = 2;
        bad_patch.primary_locale_delta = Some(LocalePrefScalarDelta {
            before: base.primary_locale.clone(),
            after: String::new(),
        });
        bad_patch.override_deltas.push(LocalePrefOverrideDelta {
            key: "subtitle.nonexistent".to_owned(),
            op: LocalePrefOverrideDeltaOp::Remove {
                before: LocalePrefOverrideEntry::new(LocalePrefDomain::Subtitle, "en"),
            },
        });
        bad_patch.stats = bad_patch.recompute_stats();
        let mut scratch = Vec::new();
        bad_patch.payload_digest_blake3 =
            bad_patch.compute_payload_digest_blake3_into(&mut scratch);
        bad_patch.patch_digest_blake3 = bad_patch.compute_patch_digest_blake3_into(&mut scratch);

        let report = preflight_i18n_locale_pref_delta(&base, &bad_patch);
        assert!(!report.passed);
        assert!(report.has_code(LocalePrefDeltaDiagnosticCode::EmptyTargetState));
        assert!(report.has_code(LocalePrefDeltaDiagnosticCode::MissingKeyForRemoval));
    }

    #[test]
    fn canonical_ron_and_json_roundtrip_and_buffer_reuse() {
        let base = sample_base_snapshot();
        let target = sample_target_snapshot();
        let (patch, rollback) = plan_i18n_locale_pref_delta_with_rollback(&base, &target)
            .expect("plan with rollback should succeed");
        let verify_report =
            verify_i18n_locale_pref_delta(&base, &patch).expect("verify should succeed");
        let diag_report = preflight_i18n_locale_pref_delta(&base, &patch);

        let mut buf = String::from("stale prefix that must be cleared");
        base.to_canonical_ron_into(&mut buf)
            .expect("snapshot ron_into");
        assert!(!buf.contains('\r'));
        assert!(buf.ends_with('\n'));
        assert_eq!(
            LocalePrefSnapshot::from_ron_str(&buf).expect("snapshot ron roundtrip"),
            base
        );

        patch.to_deterministic_json_into(&mut buf);
        assert!(!buf.contains('\r'));
        assert!(buf.ends_with('\n'));
        assert_eq!(
            LocalePrefDeltaPatch::from_json_str(&buf).expect("patch json roundtrip"),
            patch
        );

        rollback
            .to_canonical_ron_into(&mut buf)
            .expect("rollback ron_into");
        assert_eq!(
            LocalePrefDeltaRollbackPlan::from_ron_str(&buf).expect("rollback ron roundtrip"),
            rollback
        );

        verify_report.to_deterministic_json_into(&mut buf);
        assert_eq!(
            LocalePrefDeltaVerificationReport::from_json_str(&buf)
                .expect("verification json roundtrip"),
            verify_report
        );

        diag_report
            .to_canonical_ron_into(&mut buf)
            .expect("diagnostic ron_into");
        assert_eq!(
            LocalePrefDeltaDiagnosticReport::from_ron_str(&buf).expect("diagnostic ron roundtrip"),
            diag_report
        );
    }
}
