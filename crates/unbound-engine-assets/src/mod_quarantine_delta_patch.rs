use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_manifest::{ModId, ModSemVer, is_valid_mod_id};

pub const MOD_QUARANTINE_DELTA_SCHEMA_VERSION: u32 = 1;
pub const MAX_MOD_QUARANTINE_DELTA_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_MOD_QUARANTINE_WORKSPACE_ID_LEN: usize = 128;
pub const MAX_MOD_QUARANTINE_ENTRY_ID_LEN: usize = 64;
pub const MAX_MOD_BLOCKLIST_RULE_ID_LEN: usize = 64;
pub const MAX_MOD_QUARANTINE_ENTRIES: usize = 512;
pub const MAX_MOD_BLOCKLIST_ENTRIES: usize = 1024;
pub const MAX_MOD_QUARANTINE_REASON_LEN: usize = 512;
pub const MAX_MOD_QUARANTINE_ACTOR_LEN: usize = 128;
pub const MAX_MOD_QUARANTINE_TARGET_VALUE_LEN: usize = 128;
pub const MAX_MOD_QUARANTINE_AFFECTED_VERSIONS: usize = 64;
pub const MAX_MOD_QUARANTINE_TAGS: usize = 32;
pub const MAX_MOD_QUARANTINE_TAG_LEN: usize = 64;
pub const MAX_MOD_QUARANTINE_METADATA_ENTRIES: usize = 32;
pub const MAX_MOD_QUARANTINE_METADATA_KEY_LEN: usize = 64;
pub const MAX_MOD_QUARANTINE_METADATA_VALUE_LEN: usize = 256;

pub const MOD_QUARANTINE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-quarantine-snapshot:v1\0";
pub const MOD_QUARANTINE_DELTA_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-quarantine-delta-payload:v1\0";
pub const MOD_QUARANTINE_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-quarantine-delta-patch:v1\0";
pub const MOD_QUARANTINE_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-quarantine-delta-rollback:v1\0";
pub const MOD_QUARANTINE_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-quarantine-delta-verification:v1\0";
pub const MOD_QUARANTINE_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-quarantine-delta-diagnostic:v1\0";
pub const MOD_QUARANTINE_CONFLICT_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-quarantine-conflict-report:v1\0";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineStatus {
    Active,
    UnderReview,
    Released,
    EscalatedToBlocklist,
}

impl ModQuarantineStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::UnderReview => "UnderReview",
            Self::Released => "Released",
            Self::EscalatedToBlocklist => "EscalatedToBlocklist",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Active" => Ok(Self::Active),
            "UnderReview" => Ok(Self::UnderReview),
            "Released" => Ok(Self::Released),
            "EscalatedToBlocklist" => Ok(Self::EscalatedToBlocklist),
            other => Err(format!("unknown ModQuarantineStatus '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::UnderReview => 2,
            Self::Released => 3,
            Self::EscalatedToBlocklist => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl ModQuarantineSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Low" => Ok(Self::Low),
            "Medium" => Ok(Self::Medium),
            "High" => Ok(Self::High),
            "Critical" => Ok(Self::Critical),
            other => Err(format!("unknown ModQuarantineSeverity '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineReasonKind {
    IntegrityMismatch,
    SandboxViolation,
    CapabilityAbuse,
    DependencyConflict,
    CrashLoop,
    ManualHold,
}

impl ModQuarantineReasonKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IntegrityMismatch => "IntegrityMismatch",
            Self::SandboxViolation => "SandboxViolation",
            Self::CapabilityAbuse => "CapabilityAbuse",
            Self::DependencyConflict => "DependencyConflict",
            Self::CrashLoop => "CrashLoop",
            Self::ManualHold => "ManualHold",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "IntegrityMismatch" => Ok(Self::IntegrityMismatch),
            "SandboxViolation" => Ok(Self::SandboxViolation),
            "CapabilityAbuse" => Ok(Self::CapabilityAbuse),
            "DependencyConflict" => Ok(Self::DependencyConflict),
            "CrashLoop" => Ok(Self::CrashLoop),
            "ManualHold" => Ok(Self::ManualHold),
            other => Err(format!("unknown ModQuarantineReasonKind '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::IntegrityMismatch => 1,
            Self::SandboxViolation => 2,
            Self::CapabilityAbuse => 3,
            Self::DependencyConflict => 4,
            Self::CrashLoop => 5,
            Self::ManualHold => 6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModBlocklistScope {
    ModId,
    ContentDigest,
    PublisherKey,
}

impl ModBlocklistScope {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModId => "ModId",
            Self::ContentDigest => "ContentDigest",
            Self::PublisherKey => "PublisherKey",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "ModId" => Ok(Self::ModId),
            "ContentDigest" => Ok(Self::ContentDigest),
            "PublisherKey" => Ok(Self::PublisherKey),
            other => Err(format!("unknown ModBlocklistScope '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::ModId => 1,
            Self::ContentDigest => 2,
            Self::PublisherKey => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModBlocklistEnforcement {
    WarnOnly,
    BlockLoad,
    HardRevoke,
}

impl ModBlocklistEnforcement {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WarnOnly => "WarnOnly",
            Self::BlockLoad => "BlockLoad",
            Self::HardRevoke => "HardRevoke",
        }
    }

    #[must_use]
    pub const fn strictness_rank(self) -> u8 {
        match self {
            Self::WarnOnly => 1,
            Self::BlockLoad => 2,
            Self::HardRevoke => 3,
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "WarnOnly" => Ok(Self::WarnOnly),
            "BlockLoad" => Ok(Self::BlockLoad),
            "HardRevoke" => Ok(Self::HardRevoke),
            other => Err(format!("unknown ModBlocklistEnforcement '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        self.strictness_rank()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineEntry {
    pub entry_id: String,
    pub mod_id: ModId,
    pub affected_versions: BTreeSet<String>,
    pub status: ModQuarantineStatus,
    pub severity: ModQuarantineSeverity,
    pub reason_kind: ModQuarantineReasonKind,
    pub reason_detail: String,
    pub reported_by: String,
    pub locked: bool,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

impl ModQuarantineEntry {
    pub fn new(
        entry_id: impl Into<String>,
        mod_id: ModId,
        severity: ModQuarantineSeverity,
        reason_kind: ModQuarantineReasonKind,
        reason_detail: impl Into<String>,
        reported_by: impl Into<String>,
    ) -> Self {
        Self {
            entry_id: entry_id.into(),
            mod_id,
            affected_versions: BTreeSet::new(),
            status: ModQuarantineStatus::Active,
            severity,
            reason_kind,
            reason_detail: reason_detail.into(),
            reported_by: reported_by.into(),
            locked: false,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn with_status(mut self, status: ModQuarantineStatus) -> Self {
        self.status = status;
        self
    }

    #[must_use]
    pub const fn with_locked(mut self, locked: bool) -> Self {
        self.locked = locked;
        self
    }

    #[must_use]
    pub fn with_affected_version(mut self, version: impl Into<String>) -> Self {
        self.affected_versions.insert(version.into());
        self
    }

    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.insert(tag.into());
        self
    }

    #[must_use]
    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    pub fn validate(&self) -> Result<(), ModQuarantineDeltaError> {
        validate_mod_quarantine_entry_id(&self.entry_id)?;
        if !is_valid_mod_id(self.mod_id.as_str()) {
            return Err(ModQuarantineDeltaError::InvalidModId {
                mod_id: self.mod_id.as_str().to_owned(),
                detail: "expected `[a-z0-9][a-z0-9._-]{1,63}`".to_owned(),
            });
        }
        if self.affected_versions.len() > MAX_MOD_QUARANTINE_AFFECTED_VERSIONS {
            return Err(ModQuarantineDeltaError::LimitExceeded {
                field: "quarantine.affected_versions",
                actual: self.affected_versions.len(),
                max_allowed: MAX_MOD_QUARANTINE_AFFECTED_VERSIONS,
            });
        }
        for ver in &self.affected_versions {
            if ver.trim() != ver || ModSemVer::parse(ver).is_err() {
                return Err(ModQuarantineDeltaError::InvalidField {
                    field: "quarantine.affected_versions",
                    detail: format!(
                        "invalid SemVer '{ver}' on quarantine entry '{}'",
                        self.entry_id
                    ),
                });
            }
        }
        validate_trimmed_non_empty_text(
            "quarantine.reason_detail",
            &self.reason_detail,
            MAX_MOD_QUARANTINE_REASON_LEN,
        )?;
        validate_trimmed_non_empty_text(
            "quarantine.reported_by",
            &self.reported_by,
            MAX_MOD_QUARANTINE_ACTOR_LEN,
        )?;
        validate_tags("quarantine.tags", &self.tags)?;
        validate_metadata("quarantine.metadata", &self.metadata)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModBlocklistEntry {
    pub rule_id: String,
    pub scope: ModBlocklistScope,
    pub target_value: String,
    pub enforcement: ModBlocklistEnforcement,
    pub reason: String,
    pub issued_by: String,
    pub permanent: bool,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

impl ModBlocklistEntry {
    pub fn new(
        rule_id: impl Into<String>,
        scope: ModBlocklistScope,
        target_value: impl Into<String>,
        enforcement: ModBlocklistEnforcement,
        reason: impl Into<String>,
        issued_by: impl Into<String>,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            scope,
            target_value: target_value.into(),
            enforcement,
            reason: reason.into(),
            issued_by: issued_by.into(),
            permanent: false,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn with_permanent(mut self, permanent: bool) -> Self {
        self.permanent = permanent;
        self
    }

    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.insert(tag.into());
        self
    }

    #[must_use]
    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    pub fn validate(&self) -> Result<(), ModQuarantineDeltaError> {
        validate_mod_blocklist_rule_id(&self.rule_id)?;
        validate_blocklist_target(self.scope, &self.target_value)?;
        validate_trimmed_non_empty_text(
            "blocklist.reason",
            &self.reason,
            MAX_MOD_QUARANTINE_REASON_LEN,
        )?;
        validate_trimmed_non_empty_text(
            "blocklist.issued_by",
            &self.issued_by,
            MAX_MOD_QUARANTINE_ACTOR_LEN,
        )?;
        validate_tags("blocklist.tags", &self.tags)?;
        validate_metadata("blocklist.metadata", &self.metadata)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineAuditSummary {
    pub total_quarantine_entries: u32,
    pub active_quarantine_entries: u32,
    pub critical_quarantine_entries: u32,
    pub locked_quarantine_entries: u32,
    pub total_blocklist_rules: u32,
    pub hard_revoke_rules: u32,
    pub permanent_blocklist_rules: u32,
    pub protected_rule_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineSnapshot {
    pub schema_version: u32,
    pub workspace_id: String,
    pub revision: u64,
    pub policy_epoch: u64,
    pub quarantine_entries: BTreeMap<String, ModQuarantineEntry>,
    pub blocklist_entries: BTreeMap<String, ModBlocklistEntry>,
    pub protected_rule_ids: BTreeSet<String>,
    #[serde(with = "hex32_serde")]
    pub snapshot_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct ModQuarantineSnapshotBuilder {
    workspace_id: String,
    revision: u64,
    policy_epoch: u64,
    quarantine_entries: BTreeMap<String, ModQuarantineEntry>,
    blocklist_entries: BTreeMap<String, ModBlocklistEntry>,
    protected_rule_ids: BTreeSet<String>,
}

impl ModQuarantineSnapshotBuilder {
    pub fn new(workspace_id: impl Into<String>, revision: u64) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            revision,
            policy_epoch: 1,
            quarantine_entries: BTreeMap::new(),
            blocklist_entries: BTreeMap::new(),
            protected_rule_ids: BTreeSet::new(),
        }
    }

    #[must_use]
    pub const fn policy_epoch(mut self, policy_epoch: u64) -> Self {
        self.policy_epoch = policy_epoch;
        self
    }

    #[must_use]
    pub fn quarantine_entry(mut self, entry: ModQuarantineEntry) -> Self {
        self.quarantine_entries
            .insert(entry.entry_id.clone(), entry);
        self
    }

    #[must_use]
    pub fn blocklist_entry(mut self, entry: ModBlocklistEntry) -> Self {
        self.blocklist_entries.insert(entry.rule_id.clone(), entry);
        self
    }

    #[must_use]
    pub fn protected_rule_id(mut self, rule_id: impl Into<String>) -> Self {
        self.protected_rule_ids.insert(rule_id.into());
        self
    }

    pub fn build(self) -> Result<ModQuarantineSnapshot, ModQuarantineDeltaError> {
        let mut snapshot = ModQuarantineSnapshot {
            schema_version: MOD_QUARANTINE_DELTA_SCHEMA_VERSION,
            workspace_id: self.workspace_id,
            revision: self.revision,
            policy_epoch: self.policy_epoch,
            quarantine_entries: self.quarantine_entries,
            blocklist_entries: self.blocklist_entries,
            protected_rule_ids: self.protected_rule_ids,
            snapshot_digest_blake3: [0u8; 32],
        };
        snapshot.validate_fields()?;
        let mut scratch = Vec::with_capacity(512);
        snapshot.snapshot_digest_blake3 = snapshot.compute_digest_blake3_into(&mut scratch);
        Ok(snapshot)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineDeltaOpKind {
    Add,
    Update,
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineEntryDeltaOp {
    Add {
        after: ModQuarantineEntry,
    },
    Update {
        before: ModQuarantineEntry,
        after: ModQuarantineEntry,
    },
    Remove {
        before: ModQuarantineEntry,
    },
}

impl ModQuarantineEntryDeltaOp {
    #[must_use]
    pub const fn kind(&self) -> ModQuarantineDeltaOpKind {
        match self {
            Self::Add { .. } => ModQuarantineDeltaOpKind::Add,
            Self::Update { .. } => ModQuarantineDeltaOpKind::Update,
            Self::Remove { .. } => ModQuarantineDeltaOpKind::Remove,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineEntryDelta {
    pub entry_id: String,
    pub op: ModQuarantineEntryDeltaOp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModBlocklistEntryDeltaOp {
    Add {
        after: ModBlocklistEntry,
    },
    Update {
        before: ModBlocklistEntry,
        after: ModBlocklistEntry,
    },
    Remove {
        before: ModBlocklistEntry,
    },
}

impl ModBlocklistEntryDeltaOp {
    #[must_use]
    pub const fn kind(&self) -> ModQuarantineDeltaOpKind {
        match self {
            Self::Add { .. } => ModQuarantineDeltaOpKind::Add,
            Self::Update { .. } => ModQuarantineDeltaOpKind::Update,
            Self::Remove { .. } => ModQuarantineDeltaOpKind::Remove,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModBlocklistEntryDelta {
    pub rule_id: String,
    pub op: ModBlocklistEntryDeltaOp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineProtectedRuleDeltaOp {
    Add,
    Remove,
}

impl ModQuarantineProtectedRuleDeltaOp {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Remove => "Remove",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Remove" => Ok(Self::Remove),
            other => Err(format!(
                "unknown ModQuarantineProtectedRuleDeltaOp '{other}'"
            )),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Remove => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineProtectedRuleDelta {
    pub rule_id: String,
    pub op: ModQuarantineProtectedRuleDeltaOp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaStats {
    pub policy_epoch_changed: bool,
    pub quarantine_added: u32,
    pub quarantine_updated: u32,
    pub quarantine_removed: u32,
    pub blocklist_added: u32,
    pub blocklist_updated: u32,
    pub blocklist_removed: u32,
    pub protected_rules_added: u32,
    pub protected_rules_removed: u32,
    pub total_operations: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaPatch {
    pub schema_version: u32,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_policy_epoch: u64,
    pub target_policy_epoch: u64,
    #[serde(with = "hex32_serde")]
    pub base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_digest_blake3: [u8; 32],
    pub quarantine_deltas: Vec<ModQuarantineEntryDelta>,
    pub blocklist_deltas: Vec<ModBlocklistEntryDelta>,
    pub protected_rule_deltas: Vec<ModQuarantineProtectedRuleDelta>,
    pub stats: ModQuarantineDeltaStats,
    #[serde(with = "hex32_serde")]
    pub payload_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaRollbackPlan {
    pub schema_version: u32,
    pub workspace_id: String,
    pub from_revision: u64,
    pub to_revision: u64,
    #[serde(with = "hex32_serde")]
    pub expected_current_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub restored_digest_blake3: [u8; 32],
    pub inverse_patch: ModQuarantineDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaPreflightOptions {
    pub allow_locked_quarantine_mutation: bool,
    pub allow_permanent_blocklist_relaxation: bool,
    pub allow_protected_rule_policy_change: bool,
    pub allow_noop_patch: bool,
    pub allow_idempotent_replay: bool,
    pub require_strictly_increasing_revision: bool,
    pub require_non_decreasing_policy_epoch: bool,
    pub approved_locked_entry_ids: BTreeSet<String>,
    pub approved_permanent_rule_ids: BTreeSet<String>,
}

impl Default for ModQuarantineDeltaPreflightOptions {
    fn default() -> Self {
        Self {
            allow_locked_quarantine_mutation: false,
            allow_permanent_blocklist_relaxation: false,
            allow_protected_rule_policy_change: false,
            allow_noop_patch: true,
            allow_idempotent_replay: false,
            require_strictly_increasing_revision: true,
            require_non_decreasing_policy_epoch: true,
            approved_locked_entry_ids: BTreeSet::new(),
            approved_permanent_rule_ids: BTreeSet::new(),
        }
    }
}

impl ModQuarantineDeltaPreflightOptions {
    #[must_use]
    pub fn for_rollback() -> Self {
        Self {
            allow_locked_quarantine_mutation: true,
            allow_permanent_blocklist_relaxation: true,
            allow_protected_rule_policy_change: true,
            allow_noop_patch: true,
            allow_idempotent_replay: false,
            require_strictly_increasing_revision: false,
            require_non_decreasing_policy_epoch: false,
            approved_locked_entry_ids: BTreeSet::new(),
            approved_permanent_rule_ids: BTreeSet::new(),
        }
    }

    fn is_locked_entry_approved(&self, entry_id: &str) -> bool {
        self.allow_locked_quarantine_mutation || self.approved_locked_entry_ids.contains(entry_id)
    }

    fn is_permanent_rule_approved(&self, rule_id: &str) -> bool {
        self.allow_permanent_blocklist_relaxation
            || self.approved_permanent_rule_ids.contains(rule_id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineDeltaDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl ModQuarantineDeltaDiagnosticSeverity {
    #[must_use]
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
                "unknown ModQuarantineDeltaDiagnosticSeverity '{other}'"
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineDeltaDiagnosticCode {
    UnsupportedSchemaVersion,
    InvalidWorkspaceId,
    WorkspaceIdMismatch,
    InvalidEntryId,
    InvalidRuleId,
    InvalidModId,
    InvalidField,
    InvalidRevision,
    RevisionDrift,
    PolicyEpochDrift,
    PolicyEpochRegression,
    SnapshotDigestMismatch,
    BaseDigestDrift,
    PayloadDigestMismatch,
    PatchDigestMismatch,
    TargetDigestMismatch,
    LockedQuarantineMutationDenied,
    PermanentBlocklistRelaxationDenied,
    ProtectedRulePolicyMutationDenied,
    DanglingProtectedRuleReference,
    MissingTargetForRemoval,
    MissingTargetForUpdate,
    DuplicateTargetOnAdd,
    BeforeStateMismatch,
    UnsortedOrDuplicateDelta,
    StatsMismatch,
    NoOpPatchDisallowed,
    AlreadyAppliedIdempotent,
    LimitExceeded,
}

impl ModQuarantineDeltaDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion => "UnsupportedSchemaVersion",
            Self::InvalidWorkspaceId => "InvalidWorkspaceId",
            Self::WorkspaceIdMismatch => "WorkspaceIdMismatch",
            Self::InvalidEntryId => "InvalidEntryId",
            Self::InvalidRuleId => "InvalidRuleId",
            Self::InvalidModId => "InvalidModId",
            Self::InvalidField => "InvalidField",
            Self::InvalidRevision => "InvalidRevision",
            Self::RevisionDrift => "RevisionDrift",
            Self::PolicyEpochDrift => "PolicyEpochDrift",
            Self::PolicyEpochRegression => "PolicyEpochRegression",
            Self::SnapshotDigestMismatch => "SnapshotDigestMismatch",
            Self::BaseDigestDrift => "BaseDigestDrift",
            Self::PayloadDigestMismatch => "PayloadDigestMismatch",
            Self::PatchDigestMismatch => "PatchDigestMismatch",
            Self::TargetDigestMismatch => "TargetDigestMismatch",
            Self::LockedQuarantineMutationDenied => "LockedQuarantineMutationDenied",
            Self::PermanentBlocklistRelaxationDenied => "PermanentBlocklistRelaxationDenied",
            Self::ProtectedRulePolicyMutationDenied => "ProtectedRulePolicyMutationDenied",
            Self::DanglingProtectedRuleReference => "DanglingProtectedRuleReference",
            Self::MissingTargetForRemoval => "MissingTargetForRemoval",
            Self::MissingTargetForUpdate => "MissingTargetForUpdate",
            Self::DuplicateTargetOnAdd => "DuplicateTargetOnAdd",
            Self::BeforeStateMismatch => "BeforeStateMismatch",
            Self::UnsortedOrDuplicateDelta => "UnsortedOrDuplicateDelta",
            Self::StatsMismatch => "StatsMismatch",
            Self::NoOpPatchDisallowed => "NoOpPatchDisallowed",
            Self::AlreadyAppliedIdempotent => "AlreadyAppliedIdempotent",
            Self::LimitExceeded => "LimitExceeded",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "UnsupportedSchemaVersion" => Ok(Self::UnsupportedSchemaVersion),
            "InvalidWorkspaceId" => Ok(Self::InvalidWorkspaceId),
            "WorkspaceIdMismatch" => Ok(Self::WorkspaceIdMismatch),
            "InvalidEntryId" => Ok(Self::InvalidEntryId),
            "InvalidRuleId" => Ok(Self::InvalidRuleId),
            "InvalidModId" => Ok(Self::InvalidModId),
            "InvalidField" => Ok(Self::InvalidField),
            "InvalidRevision" => Ok(Self::InvalidRevision),
            "RevisionDrift" => Ok(Self::RevisionDrift),
            "PolicyEpochDrift" => Ok(Self::PolicyEpochDrift),
            "PolicyEpochRegression" => Ok(Self::PolicyEpochRegression),
            "SnapshotDigestMismatch" => Ok(Self::SnapshotDigestMismatch),
            "BaseDigestDrift" => Ok(Self::BaseDigestDrift),
            "PayloadDigestMismatch" => Ok(Self::PayloadDigestMismatch),
            "PatchDigestMismatch" => Ok(Self::PatchDigestMismatch),
            "TargetDigestMismatch" => Ok(Self::TargetDigestMismatch),
            "LockedQuarantineMutationDenied" => Ok(Self::LockedQuarantineMutationDenied),
            "PermanentBlocklistRelaxationDenied" => Ok(Self::PermanentBlocklistRelaxationDenied),
            "ProtectedRulePolicyMutationDenied" => Ok(Self::ProtectedRulePolicyMutationDenied),
            "DanglingProtectedRuleReference" => Ok(Self::DanglingProtectedRuleReference),
            "MissingTargetForRemoval" => Ok(Self::MissingTargetForRemoval),
            "MissingTargetForUpdate" => Ok(Self::MissingTargetForUpdate),
            "DuplicateTargetOnAdd" => Ok(Self::DuplicateTargetOnAdd),
            "BeforeStateMismatch" => Ok(Self::BeforeStateMismatch),
            "UnsortedOrDuplicateDelta" => Ok(Self::UnsortedOrDuplicateDelta),
            "StatsMismatch" => Ok(Self::StatsMismatch),
            "NoOpPatchDisallowed" => Ok(Self::NoOpPatchDisallowed),
            "AlreadyAppliedIdempotent" => Ok(Self::AlreadyAppliedIdempotent),
            "LimitExceeded" => Ok(Self::LimitExceeded),
            other => Err(format!(
                "unknown ModQuarantineDeltaDiagnosticCode '{other}'"
            )),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::UnsupportedSchemaVersion => 1,
            Self::InvalidWorkspaceId => 2,
            Self::WorkspaceIdMismatch => 3,
            Self::InvalidEntryId => 4,
            Self::InvalidRuleId => 5,
            Self::InvalidModId => 6,
            Self::InvalidField => 7,
            Self::InvalidRevision => 8,
            Self::RevisionDrift => 9,
            Self::PolicyEpochDrift => 10,
            Self::PolicyEpochRegression => 11,
            Self::SnapshotDigestMismatch => 12,
            Self::BaseDigestDrift => 13,
            Self::PayloadDigestMismatch => 14,
            Self::PatchDigestMismatch => 15,
            Self::TargetDigestMismatch => 16,
            Self::LockedQuarantineMutationDenied => 17,
            Self::PermanentBlocklistRelaxationDenied => 18,
            Self::ProtectedRulePolicyMutationDenied => 19,
            Self::DanglingProtectedRuleReference => 20,
            Self::MissingTargetForRemoval => 21,
            Self::MissingTargetForUpdate => 22,
            Self::DuplicateTargetOnAdd => 23,
            Self::BeforeStateMismatch => 24,
            Self::UnsortedOrDuplicateDelta => 25,
            Self::StatsMismatch => 26,
            Self::NoOpPatchDisallowed => 27,
            Self::AlreadyAppliedIdempotent => 28,
            Self::LimitExceeded => 29,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaDiagnostic {
    pub severity: ModQuarantineDeltaDiagnosticSeverity,
    pub code: ModQuarantineDeltaDiagnosticCode,
    pub target_key: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaDiagnosticSummary {
    pub error_count: u32,
    pub warning_count: u32,
    pub info_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaDiagnosticReport {
    pub schema_version: u32,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    pub passed: bool,
    pub idempotent_noop: bool,
    pub summary: ModQuarantineDeltaDiagnosticSummary,
    pub diagnostics: Vec<ModQuarantineDeltaDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaVerificationReport {
    pub schema_version: u32,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_policy_epoch: u64,
    pub target_policy_epoch: u64,
    #[serde(with = "hex32_serde")]
    pub base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub payload_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    pub idempotent_noop: bool,
    pub stats: ModQuarantineDeltaStats,
    pub audit_summary: ModQuarantineAuditSummary,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaApplyOutcome {
    pub applied_snapshot: ModQuarantineSnapshot,
    pub rollback_plan: ModQuarantineDeltaRollbackPlan,
    pub verification_report: ModQuarantineDeltaVerificationReport,
    pub idempotent_noop: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineConflictKind {
    WorkspaceMismatch,
    BaseDigestDivergence,
    PolicyEpochConflict,
    QuarantineEntryConflict,
    BlocklistRuleConflict,
    ProtectedRuleConflict,
}

impl ModQuarantineConflictKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WorkspaceMismatch => "WorkspaceMismatch",
            Self::BaseDigestDivergence => "BaseDigestDivergence",
            Self::PolicyEpochConflict => "PolicyEpochConflict",
            Self::QuarantineEntryConflict => "QuarantineEntryConflict",
            Self::BlocklistRuleConflict => "BlocklistRuleConflict",
            Self::ProtectedRuleConflict => "ProtectedRuleConflict",
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::WorkspaceMismatch => 1,
            Self::BaseDigestDivergence => 2,
            Self::PolicyEpochConflict => 3,
            Self::QuarantineEntryConflict => 4,
            Self::BlocklistRuleConflict => 5,
            Self::ProtectedRuleConflict => 6,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineConflictItem {
    pub kind: ModQuarantineConflictKind,
    pub target_key: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineConflictReport {
    pub schema_version: u32,
    pub workspace_id: String,
    #[serde(with = "hex32_serde")]
    pub left_patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub right_patch_digest_blake3: [u8; 32],
    pub is_conflict_free: bool,
    pub conflicts: Vec<ModQuarantineConflictItem>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModQuarantineDeltaError {
    UnsupportedSchemaVersion {
        kind: &'static str,
        expected: u32,
        found: u32,
    },
    InvalidWorkspaceId {
        workspace_id: String,
        detail: String,
    },
    WorkspaceIdMismatch {
        base: String,
        target: String,
    },
    InvalidEntryId {
        entry_id: String,
        detail: String,
    },
    InvalidRuleId {
        rule_id: String,
        detail: String,
    },
    InvalidModId {
        mod_id: String,
        detail: String,
    },
    InvalidField {
        field: &'static str,
        detail: String,
    },
    InvalidRevision {
        revision: u64,
        detail: String,
    },
    DanglingProtectedRuleReference {
        rule_id: String,
    },
    LimitExceeded {
        field: &'static str,
        actual: usize,
        max_allowed: usize,
    },
    DigestMismatch {
        kind: &'static str,
        expected: String,
        actual: String,
    },
    PreflightFailed {
        report: Box<ModQuarantineDeltaDiagnosticReport>,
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

impl fmt::Display for ModQuarantineDeltaError {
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
            Self::InvalidWorkspaceId {
                workspace_id,
                detail,
            } => write!(f, "invalid workspace_id '{workspace_id}': {detail}"),
            Self::WorkspaceIdMismatch { base, target } => {
                write!(f, "workspace_id mismatch: base='{base}', target='{target}'")
            }
            Self::InvalidEntryId { entry_id, detail } => {
                write!(f, "invalid entry_id '{entry_id}': {detail}")
            }
            Self::InvalidRuleId { rule_id, detail } => {
                write!(f, "invalid rule_id '{rule_id}': {detail}")
            }
            Self::InvalidModId { mod_id, detail } => {
                write!(f, "invalid mod_id '{mod_id}': {detail}")
            }
            Self::InvalidField { field, detail } => {
                write!(f, "invalid field '{field}': {detail}")
            }
            Self::InvalidRevision { revision, detail } => {
                write!(f, "invalid revision {revision}: {detail}")
            }
            Self::DanglingProtectedRuleReference { rule_id } => write!(
                f,
                "dangling protected_rule_ids reference to missing rule '{rule_id}'"
            ),
            Self::LimitExceeded {
                field,
                actual,
                max_allowed,
            } => write!(
                f,
                "limit exceeded for '{field}': actual {actual}, max allowed {max_allowed}"
            ),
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
                "mod quarantine delta preflight failed with {} error(s) for workspace '{}'",
                report.summary.error_count, report.workspace_id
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

impl std::error::Error for ModQuarantineDeltaError {}

impl From<ModQuarantineDeltaError> for AssetError {
    fn from(value: ModQuarantineDeltaError) -> Self {
        AssetError::Serialize {
            message: value.to_string(),
        }
    }
}

pub fn validate_mod_quarantine_workspace_id(
    workspace_id: &str,
) -> Result<(), ModQuarantineDeltaError> {
    if workspace_id.is_empty() || workspace_id.len() > MAX_MOD_QUARANTINE_WORKSPACE_ID_LEN {
        return Err(ModQuarantineDeltaError::InvalidWorkspaceId {
            workspace_id: workspace_id.to_owned(),
            detail: format!("length must be in 1..={MAX_MOD_QUARANTINE_WORKSPACE_ID_LEN}"),
        });
    }
    if workspace_id.starts_with('.') || workspace_id.ends_with('.') || workspace_id.contains("..") {
        return Err(ModQuarantineDeltaError::InvalidWorkspaceId {
            workspace_id: workspace_id.to_owned(),
            detail: "must not start/end with '.' or contain '..'".to_owned(),
        });
    }
    if !workspace_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(ModQuarantineDeltaError::InvalidWorkspaceId {
            workspace_id: workspace_id.to_owned(),
            detail:
                "contains disallowed characters (allowed: ASCII alphanumeric, '.', '_', '-', ':')"
                    .to_owned(),
        });
    }
    Ok(())
}

fn validate_canonical_slug(raw: &str, max_len: usize) -> Result<(), String> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(format!("length must be in 1..={max_len}"));
    }
    if raw.contains("..") || raw.contains('/') || raw.contains('\\') || raw.contains('\0') {
        return Err("must not contain path traversal or separator characters".to_owned());
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err("must start with a lowercase ASCII alphanumeric character".to_owned());
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err("allowed characters are lowercase ASCII [a-z0-9_-]".to_owned());
    }
    Ok(())
}

pub fn validate_mod_quarantine_entry_id(entry_id: &str) -> Result<(), ModQuarantineDeltaError> {
    validate_canonical_slug(entry_id, MAX_MOD_QUARANTINE_ENTRY_ID_LEN).map_err(|detail| {
        ModQuarantineDeltaError::InvalidEntryId {
            entry_id: entry_id.to_owned(),
            detail,
        }
    })
}

pub fn validate_mod_blocklist_rule_id(rule_id: &str) -> Result<(), ModQuarantineDeltaError> {
    validate_canonical_slug(rule_id, MAX_MOD_BLOCKLIST_RULE_ID_LEN).map_err(|detail| {
        ModQuarantineDeltaError::InvalidRuleId {
            rule_id: rule_id.to_owned(),
            detail,
        }
    })
}

fn validate_trimmed_non_empty_text(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), ModQuarantineDeltaError> {
    if value.is_empty()
        || value.len() > max_len
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(ModQuarantineDeltaError::InvalidField {
            field,
            detail: format!(
                "must be non-empty, trimmed, <= {max_len} bytes, and contain no control characters"
            ),
        });
    }
    Ok(())
}

fn validate_blocklist_target(
    scope: ModBlocklistScope,
    target_value: &str,
) -> Result<(), ModQuarantineDeltaError> {
    match scope {
        ModBlocklistScope::ModId => {
            if !is_valid_mod_id(target_value) {
                return Err(ModQuarantineDeltaError::InvalidModId {
                    mod_id: target_value.to_owned(),
                    detail: "blocklist ModId target violates `[a-z0-9][a-z0-9._-]{1,63}`"
                        .to_owned(),
                });
            }
            Ok(())
        }
        ModBlocklistScope::ContentDigest => {
            decode_hex32(target_value).map_err(|detail| ModQuarantineDeltaError::InvalidField {
                field: "blocklist.target_value",
                detail: format!("ContentDigest target must be 64-char lowercase hex: {detail}"),
            })?;
            Ok(())
        }
        ModBlocklistScope::PublisherKey => {
            if target_value.is_empty()
                || target_value.len() > MAX_MOD_QUARANTINE_TARGET_VALUE_LEN
                || target_value.trim() != target_value
                || !target_value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
            {
                return Err(ModQuarantineDeltaError::InvalidField {
                    field: "blocklist.target_value",
                    detail: format!(
                        "PublisherKey target must be 1..={MAX_MOD_QUARANTINE_TARGET_VALUE_LEN} ASCII identifier chars"
                    ),
                });
            }
            Ok(())
        }
    }
}

fn validate_tags(
    field: &'static str,
    tags: &BTreeSet<String>,
) -> Result<(), ModQuarantineDeltaError> {
    if tags.len() > MAX_MOD_QUARANTINE_TAGS {
        return Err(ModQuarantineDeltaError::LimitExceeded {
            field,
            actual: tags.len(),
            max_allowed: MAX_MOD_QUARANTINE_TAGS,
        });
    }
    for tag in tags {
        if tag.is_empty()
            || tag.len() > MAX_MOD_QUARANTINE_TAG_LEN
            || tag.trim() != tag
            || !tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err(ModQuarantineDeltaError::InvalidField {
                field,
                detail: format!("invalid tag '{tag}'"),
            });
        }
    }
    Ok(())
}

fn validate_metadata(
    field: &'static str,
    metadata: &BTreeMap<String, String>,
) -> Result<(), ModQuarantineDeltaError> {
    if metadata.len() > MAX_MOD_QUARANTINE_METADATA_ENTRIES {
        return Err(ModQuarantineDeltaError::LimitExceeded {
            field,
            actual: metadata.len(),
            max_allowed: MAX_MOD_QUARANTINE_METADATA_ENTRIES,
        });
    }
    for (k, v) in metadata {
        validate_trimmed_non_empty_text(field, k, MAX_MOD_QUARANTINE_METADATA_KEY_LEN)?;
        if v.len() > MAX_MOD_QUARANTINE_METADATA_VALUE_LEN
            || v.trim() != v
            || v.chars().any(char::is_control)
        {
            return Err(ModQuarantineDeltaError::InvalidField {
                field,
                detail: format!("invalid metadata value for key '{k}'"),
            });
        }
    }
    Ok(())
}

fn push_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}

fn push_bool(out: &mut Vec<u8>, v: bool) {
    out.push(u8::from(v));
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

fn encode_quarantine_entry(out: &mut Vec<u8>, entry: &ModQuarantineEntry) {
    push_str(out, &entry.entry_id);
    push_str(out, entry.mod_id.as_str());
    push_u32(
        out,
        u32::try_from(entry.affected_versions.len()).unwrap_or(u32::MAX),
    );
    for ver in &entry.affected_versions {
        push_str(out, ver);
    }
    push_u8(out, entry.status.tag_byte());
    push_u8(out, entry.severity.tag_byte());
    push_u8(out, entry.reason_kind.tag_byte());
    push_str(out, &entry.reason_detail);
    push_str(out, &entry.reported_by);
    push_bool(out, entry.locked);
    push_u32(out, u32::try_from(entry.tags.len()).unwrap_or(u32::MAX));
    for tag in &entry.tags {
        push_str(out, tag);
    }
    push_u32(out, u32::try_from(entry.metadata.len()).unwrap_or(u32::MAX));
    for (k, v) in &entry.metadata {
        push_str(out, k);
        push_str(out, v);
    }
}

fn encode_blocklist_entry(out: &mut Vec<u8>, entry: &ModBlocklistEntry) {
    push_str(out, &entry.rule_id);
    push_u8(out, entry.scope.tag_byte());
    push_str(out, &entry.target_value);
    push_u8(out, entry.enforcement.tag_byte());
    push_str(out, &entry.reason);
    push_str(out, &entry.issued_by);
    push_bool(out, entry.permanent);
    push_u32(out, u32::try_from(entry.tags.len()).unwrap_or(u32::MAX));
    for tag in &entry.tags {
        push_str(out, tag);
    }
    push_u32(out, u32::try_from(entry.metadata.len()).unwrap_or(u32::MAX));
    for (k, v) in &entry.metadata {
        push_str(out, k);
        push_str(out, v);
    }
}

fn encode_stats(out: &mut Vec<u8>, stats: &ModQuarantineDeltaStats) {
    push_bool(out, stats.policy_epoch_changed);
    push_u32(out, stats.quarantine_added);
    push_u32(out, stats.quarantine_updated);
    push_u32(out, stats.quarantine_removed);
    push_u32(out, stats.blocklist_added);
    push_u32(out, stats.blocklist_updated);
    push_u32(out, stats.blocklist_removed);
    push_u32(out, stats.protected_rules_added);
    push_u32(out, stats.protected_rules_removed);
    push_u32(out, stats.total_operations);
}

fn encode_audit_summary(out: &mut Vec<u8>, audit: &ModQuarantineAuditSummary) {
    push_u32(out, audit.total_quarantine_entries);
    push_u32(out, audit.active_quarantine_entries);
    push_u32(out, audit.critical_quarantine_entries);
    push_u32(out, audit.locked_quarantine_entries);
    push_u32(out, audit.total_blocklist_rules);
    push_u32(out, audit.hard_revoke_rules);
    push_u32(out, audit.permanent_blocklist_rules);
    push_u32(out, audit.protected_rule_count);
}

fn blake3_domain_digest(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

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
) -> Result<(), ModQuarantineDeltaError> {
    out.clear();
    let rendered = ron::ser::to_string_pretty(value, canonical_ron_config()).map_err(|err| {
        ModQuarantineDeltaError::Serialize {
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

fn check_payload_size(raw: &str) -> Result<(), ModQuarantineDeltaError> {
    if raw.len() > MAX_MOD_QUARANTINE_DELTA_BYTES {
        return Err(ModQuarantineDeltaError::PayloadTooLarge {
            max_bytes: MAX_MOD_QUARANTINE_DELTA_BYTES,
            actual_bytes: raw.len(),
        });
    }
    Ok(())
}

impl ModQuarantineSnapshot {
    #[must_use]
    pub fn builder(workspace_id: impl Into<String>, revision: u64) -> ModQuarantineSnapshotBuilder {
        ModQuarantineSnapshotBuilder::new(workspace_id, revision)
    }

    #[must_use]
    pub fn audit_summary(&self) -> ModQuarantineAuditSummary {
        let mut active_quarantine_entries = 0u32;
        let mut critical_quarantine_entries = 0u32;
        let mut locked_quarantine_entries = 0u32;
        for entry in self.quarantine_entries.values() {
            if entry.status == ModQuarantineStatus::Active {
                active_quarantine_entries = active_quarantine_entries.saturating_add(1);
            }
            if entry.severity == ModQuarantineSeverity::Critical {
                critical_quarantine_entries = critical_quarantine_entries.saturating_add(1);
            }
            if entry.locked {
                locked_quarantine_entries = locked_quarantine_entries.saturating_add(1);
            }
        }
        let mut hard_revoke_rules = 0u32;
        let mut permanent_blocklist_rules = 0u32;
        for rule in self.blocklist_entries.values() {
            if rule.enforcement == ModBlocklistEnforcement::HardRevoke {
                hard_revoke_rules = hard_revoke_rules.saturating_add(1);
            }
            if rule.permanent {
                permanent_blocklist_rules = permanent_blocklist_rules.saturating_add(1);
            }
        }
        ModQuarantineAuditSummary {
            total_quarantine_entries: u32::try_from(self.quarantine_entries.len())
                .unwrap_or(u32::MAX),
            active_quarantine_entries,
            critical_quarantine_entries,
            locked_quarantine_entries,
            total_blocklist_rules: u32::try_from(self.blocklist_entries.len()).unwrap_or(u32::MAX),
            hard_revoke_rules,
            permanent_blocklist_rules,
            protected_rule_count: u32::try_from(self.protected_rule_ids.len()).unwrap_or(u32::MAX),
        }
    }

    #[must_use]
    pub fn is_mod_quarantined(&self, mod_id: &ModId) -> bool {
        self.quarantine_entries.values().any(|entry| {
            &entry.mod_id == mod_id
                && matches!(
                    entry.status,
                    ModQuarantineStatus::Active | ModQuarantineStatus::UnderReview
                )
        })
    }

    #[must_use]
    pub fn is_mod_blocked(&self, mod_id: &ModId) -> bool {
        self.blocklist_entries.values().any(|rule| {
            rule.scope == ModBlocklistScope::ModId
                && rule.target_value == mod_id.as_str()
                && matches!(
                    rule.enforcement,
                    ModBlocklistEnforcement::BlockLoad | ModBlocklistEnforcement::HardRevoke
                )
        })
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.workspace_id);
        push_u64(out, self.revision);
        push_u64(out, self.policy_epoch);
        push_u32(
            out,
            u32::try_from(self.quarantine_entries.len()).unwrap_or(u32::MAX),
        );
        for (id, entry) in &self.quarantine_entries {
            push_str(out, id);
            encode_quarantine_entry(out, entry);
        }
        push_u32(
            out,
            u32::try_from(self.blocklist_entries.len()).unwrap_or(u32::MAX),
        );
        for (id, entry) in &self.blocklist_entries {
            push_str(out, id);
            encode_blocklist_entry(out, entry);
        }
        push_u32(
            out,
            u32::try_from(self.protected_rule_ids.len()).unwrap_or(u32::MAX),
        );
        for rule_id in &self.protected_rule_ids {
            push_str(out, rule_id);
        }
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        blake3_domain_digest(MOD_QUARANTINE_SNAPSHOT_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.snapshot_digest_blake3
    }

    #[must_use]
    pub fn snapshot_digest_hex(&self) -> String {
        encode_hex32(&self.snapshot_digest_blake3)
    }

    fn validate_fields(&self) -> Result<(), ModQuarantineDeltaError> {
        if self.schema_version != MOD_QUARANTINE_DELTA_SCHEMA_VERSION {
            return Err(ModQuarantineDeltaError::UnsupportedSchemaVersion {
                kind: "ModQuarantineSnapshot",
                expected: MOD_QUARANTINE_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        validate_mod_quarantine_workspace_id(&self.workspace_id)?;
        if self.revision == 0 {
            return Err(ModQuarantineDeltaError::InvalidRevision {
                revision: self.revision,
                detail: "snapshot revision must be >= 1".to_owned(),
            });
        }
        if self.policy_epoch == 0 {
            return Err(ModQuarantineDeltaError::InvalidField {
                field: "policy_epoch",
                detail: "policy_epoch must be >= 1".to_owned(),
            });
        }
        if self.quarantine_entries.len() > MAX_MOD_QUARANTINE_ENTRIES {
            return Err(ModQuarantineDeltaError::LimitExceeded {
                field: "quarantine_entries",
                actual: self.quarantine_entries.len(),
                max_allowed: MAX_MOD_QUARANTINE_ENTRIES,
            });
        }
        if self.blocklist_entries.len() > MAX_MOD_BLOCKLIST_ENTRIES {
            return Err(ModQuarantineDeltaError::LimitExceeded {
                field: "blocklist_entries",
                actual: self.blocklist_entries.len(),
                max_allowed: MAX_MOD_BLOCKLIST_ENTRIES,
            });
        }
        for (key, entry) in &self.quarantine_entries {
            validate_mod_quarantine_entry_id(key)?;
            entry.validate()?;
            if key != &entry.entry_id {
                return Err(ModQuarantineDeltaError::InvalidField {
                    field: "quarantine_entries",
                    detail: format!(
                        "map key '{key}' does not match entry.entry_id '{}'",
                        entry.entry_id
                    ),
                });
            }
        }
        for (key, rule) in &self.blocklist_entries {
            validate_mod_blocklist_rule_id(key)?;
            rule.validate()?;
            if key != &rule.rule_id {
                return Err(ModQuarantineDeltaError::InvalidField {
                    field: "blocklist_entries",
                    detail: format!(
                        "map key '{key}' does not match rule.rule_id '{}'",
                        rule.rule_id
                    ),
                });
            }
        }
        for rule_id in &self.protected_rule_ids {
            validate_mod_blocklist_rule_id(rule_id)?;
            if !self.blocklist_entries.contains_key(rule_id) {
                return Err(ModQuarantineDeltaError::DanglingProtectedRuleReference {
                    rule_id: rule_id.clone(),
                });
            }
        }
        Ok(())
    }

    pub fn validate_integrity(&self) -> Result<(), ModQuarantineDeltaError> {
        self.validate_fields()?;
        let mut scratch = Vec::with_capacity(512);
        let actual = self.compute_digest_blake3_into(&mut scratch);
        if actual != self.snapshot_digest_blake3 {
            return Err(ModQuarantineDeltaError::DigestMismatch {
                kind: "ModQuarantineSnapshot",
                expected: encode_hex32(&self.snapshot_digest_blake3),
                actual: encode_hex32(&actual),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), ModQuarantineDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModQuarantineDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModQuarantineDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| ModQuarantineDeltaError::Deserialize {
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

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModQuarantineDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_snapshot()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| ModQuarantineDeltaError::Deserialize { detail })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

impl ModQuarantineDeltaPatch {
    pub fn encode_payload_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(
            out,
            u32::try_from(self.quarantine_deltas.len()).unwrap_or(u32::MAX),
        );
        for delta in &self.quarantine_deltas {
            push_str(out, &delta.entry_id);
            match &delta.op {
                ModQuarantineEntryDeltaOp::Add { after } => {
                    push_u8(out, 1);
                    encode_quarantine_entry(out, after);
                }
                ModQuarantineEntryDeltaOp::Update { before, after } => {
                    push_u8(out, 2);
                    encode_quarantine_entry(out, before);
                    encode_quarantine_entry(out, after);
                }
                ModQuarantineEntryDeltaOp::Remove { before } => {
                    push_u8(out, 3);
                    encode_quarantine_entry(out, before);
                }
            }
        }
        push_u32(
            out,
            u32::try_from(self.blocklist_deltas.len()).unwrap_or(u32::MAX),
        );
        for delta in &self.blocklist_deltas {
            push_str(out, &delta.rule_id);
            match &delta.op {
                ModBlocklistEntryDeltaOp::Add { after } => {
                    push_u8(out, 1);
                    encode_blocklist_entry(out, after);
                }
                ModBlocklistEntryDeltaOp::Update { before, after } => {
                    push_u8(out, 2);
                    encode_blocklist_entry(out, before);
                    encode_blocklist_entry(out, after);
                }
                ModBlocklistEntryDeltaOp::Remove { before } => {
                    push_u8(out, 3);
                    encode_blocklist_entry(out, before);
                }
            }
        }
        push_u32(
            out,
            u32::try_from(self.protected_rule_deltas.len()).unwrap_or(u32::MAX),
        );
        for delta in &self.protected_rule_deltas {
            push_str(out, &delta.rule_id);
            push_u8(out, delta.op.tag_byte());
        }
    }

    pub fn compute_payload_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_payload_canonical_bytes_into(scratch);
        blake3_domain_digest(MOD_QUARANTINE_DELTA_PAYLOAD_DIGEST_DOMAIN, scratch)
    }

    pub fn encode_envelope_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.workspace_id);
        push_u64(out, self.base_revision);
        push_u64(out, self.target_revision);
        push_u64(out, self.base_policy_epoch);
        push_u64(out, self.target_policy_epoch);
        out.extend_from_slice(&self.base_digest_blake3);
        out.extend_from_slice(&self.target_digest_blake3);
        encode_stats(out, &self.stats);
        out.extend_from_slice(&self.payload_digest_blake3);
    }

    pub fn compute_patch_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_envelope_canonical_bytes_into(scratch);
        blake3_domain_digest(MOD_QUARANTINE_DELTA_PATCH_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        let payload_ok =
            self.compute_payload_digest_blake3_into(&mut scratch) == self.payload_digest_blake3;
        let envelope_ok =
            self.compute_patch_digest_blake3_into(&mut scratch) == self.patch_digest_blake3;
        payload_ok && envelope_ok
    }

    #[must_use]
    pub fn payload_digest_hex(&self) -> String {
        encode_hex32(&self.payload_digest_blake3)
    }

    #[must_use]
    pub fn patch_digest_hex(&self) -> String {
        encode_hex32(&self.patch_digest_blake3)
    }

    #[must_use]
    pub fn recompute_stats(&self) -> ModQuarantineDeltaStats {
        let policy_epoch_changed = self.base_policy_epoch != self.target_policy_epoch;
        let mut quarantine_added = 0u32;
        let mut quarantine_updated = 0u32;
        let mut quarantine_removed = 0u32;
        for delta in &self.quarantine_deltas {
            match delta.op {
                ModQuarantineEntryDeltaOp::Add { .. } => quarantine_added += 1,
                ModQuarantineEntryDeltaOp::Update { .. } => quarantine_updated += 1,
                ModQuarantineEntryDeltaOp::Remove { .. } => quarantine_removed += 1,
            }
        }
        let mut blocklist_added = 0u32;
        let mut blocklist_updated = 0u32;
        let mut blocklist_removed = 0u32;
        for delta in &self.blocklist_deltas {
            match delta.op {
                ModBlocklistEntryDeltaOp::Add { .. } => blocklist_added += 1,
                ModBlocklistEntryDeltaOp::Update { .. } => blocklist_updated += 1,
                ModBlocklistEntryDeltaOp::Remove { .. } => blocklist_removed += 1,
            }
        }
        let mut protected_rules_added = 0u32;
        let mut protected_rules_removed = 0u32;
        for delta in &self.protected_rule_deltas {
            match delta.op {
                ModQuarantineProtectedRuleDeltaOp::Add => protected_rules_added += 1,
                ModQuarantineProtectedRuleDeltaOp::Remove => protected_rules_removed += 1,
            }
        }
        let total_operations = u32::from(policy_epoch_changed)
            + quarantine_added
            + quarantine_updated
            + quarantine_removed
            + blocklist_added
            + blocklist_updated
            + blocklist_removed
            + protected_rules_added
            + protected_rules_removed;
        ModQuarantineDeltaStats {
            policy_epoch_changed,
            quarantine_added,
            quarantine_updated,
            quarantine_removed,
            blocklist_added,
            blocklist_updated,
            blocklist_removed,
            protected_rules_added,
            protected_rules_removed,
            total_operations,
        }
    }

    pub fn validate_integrity(&self) -> Result<(), ModQuarantineDeltaError> {
        if self.schema_version != MOD_QUARANTINE_DELTA_SCHEMA_VERSION {
            return Err(ModQuarantineDeltaError::UnsupportedSchemaVersion {
                kind: "ModQuarantineDeltaPatch",
                expected: MOD_QUARANTINE_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        validate_mod_quarantine_workspace_id(&self.workspace_id)?;
        let mut scratch = Vec::with_capacity(512);
        let actual_payload = self.compute_payload_digest_blake3_into(&mut scratch);
        if actual_payload != self.payload_digest_blake3 {
            return Err(ModQuarantineDeltaError::DigestMismatch {
                kind: "ModQuarantineDeltaPatch.payload",
                expected: encode_hex32(&self.payload_digest_blake3),
                actual: encode_hex32(&actual_payload),
            });
        }
        let actual_patch = self.compute_patch_digest_blake3_into(&mut scratch);
        if actual_patch != self.patch_digest_blake3 {
            return Err(ModQuarantineDeltaError::DigestMismatch {
                kind: "ModQuarantineDeltaPatch.envelope",
                expected: encode_hex32(&self.patch_digest_blake3),
                actual: encode_hex32(&actual_patch),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), ModQuarantineDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModQuarantineDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModQuarantineDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| ModQuarantineDeltaError::Deserialize {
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

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModQuarantineDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_patch()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| ModQuarantineDeltaError::Deserialize { detail })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

impl ModQuarantineDeltaRollbackPlan {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.workspace_id);
        push_u64(out, self.from_revision);
        push_u64(out, self.to_revision);
        out.extend_from_slice(&self.expected_current_digest_blake3);
        out.extend_from_slice(&self.restored_digest_blake3);
        out.extend_from_slice(&self.inverse_patch.payload_digest_blake3);
        out.extend_from_slice(&self.inverse_patch.patch_digest_blake3);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        blake3_domain_digest(MOD_QUARANTINE_DELTA_ROLLBACK_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.inverse_patch.verify_self_digest()
            && self.compute_digest_blake3_into(&mut scratch) == self.rollback_digest_blake3
    }

    #[must_use]
    pub fn rollback_digest_hex(&self) -> String {
        encode_hex32(&self.rollback_digest_blake3)
    }

    pub fn validate_integrity(&self) -> Result<(), ModQuarantineDeltaError> {
        if self.schema_version != MOD_QUARANTINE_DELTA_SCHEMA_VERSION {
            return Err(ModQuarantineDeltaError::UnsupportedSchemaVersion {
                kind: "ModQuarantineDeltaRollbackPlan",
                expected: MOD_QUARANTINE_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        validate_mod_quarantine_workspace_id(&self.workspace_id)?;
        self.inverse_patch.validate_integrity()?;
        let mut scratch = Vec::with_capacity(256);
        let actual = self.compute_digest_blake3_into(&mut scratch);
        if actual != self.rollback_digest_blake3 {
            return Err(ModQuarantineDeltaError::DigestMismatch {
                kind: "ModQuarantineDeltaRollbackPlan",
                expected: encode_hex32(&self.rollback_digest_blake3),
                actual: encode_hex32(&actual),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), ModQuarantineDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModQuarantineDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModQuarantineDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| ModQuarantineDeltaError::Deserialize {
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

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModQuarantineDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_rollback_plan()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| ModQuarantineDeltaError::Deserialize { detail })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

impl ModQuarantineDeltaVerificationReport {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.workspace_id);
        push_u64(out, self.base_revision);
        push_u64(out, self.target_revision);
        push_u64(out, self.base_policy_epoch);
        push_u64(out, self.target_policy_epoch);
        out.extend_from_slice(&self.base_digest_blake3);
        out.extend_from_slice(&self.target_digest_blake3);
        out.extend_from_slice(&self.payload_digest_blake3);
        out.extend_from_slice(&self.patch_digest_blake3);
        push_bool(out, self.idempotent_noop);
        encode_stats(out, &self.stats);
        encode_audit_summary(out, &self.audit_summary);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        blake3_domain_digest(MOD_QUARANTINE_DELTA_VERIFICATION_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        encode_hex32(&self.report_digest_blake3)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), ModQuarantineDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModQuarantineDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModQuarantineDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| ModQuarantineDeltaError::Deserialize {
                detail: err.to_string(),
            })?;
        if !parsed.verify_self_digest() {
            return Err(ModQuarantineDeltaError::DigestMismatch {
                kind: "ModQuarantineDeltaVerificationReport",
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

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModQuarantineDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_verification_report()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| ModQuarantineDeltaError::Deserialize { detail })?;
        if !parsed.verify_self_digest() {
            return Err(ModQuarantineDeltaError::DigestMismatch {
                kind: "ModQuarantineDeltaVerificationReport",
                expected: encode_hex32(&parsed.report_digest_blake3),
                actual: encode_hex32(&parsed.compute_digest_blake3_into(&mut Vec::new())),
            });
        }
        Ok(parsed)
    }
}

impl ModQuarantineDeltaDiagnosticReport {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.workspace_id);
        push_u64(out, self.base_revision);
        push_u64(out, self.target_revision);
        out.extend_from_slice(&self.base_digest_blake3);
        out.extend_from_slice(&self.patch_digest_blake3);
        push_bool(out, self.passed);
        push_bool(out, self.idempotent_noop);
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
        blake3_domain_digest(MOD_QUARANTINE_DELTA_DIAGNOSTIC_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        encode_hex32(&self.report_digest_blake3)
    }

    #[must_use]
    pub fn has_code(&self, code: ModQuarantineDeltaDiagnosticCode) -> bool {
        self.diagnostics.iter().any(|d| d.code == code)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), ModQuarantineDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModQuarantineDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModQuarantineDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| ModQuarantineDeltaError::Deserialize {
                detail: err.to_string(),
            })?;
        if !parsed.verify_self_digest() {
            return Err(ModQuarantineDeltaError::DigestMismatch {
                kind: "ModQuarantineDeltaDiagnosticReport",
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

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModQuarantineDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_diagnostic_report()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| ModQuarantineDeltaError::Deserialize { detail })?;
        if !parsed.verify_self_digest() {
            return Err(ModQuarantineDeltaError::DigestMismatch {
                kind: "ModQuarantineDeltaDiagnosticReport",
                expected: encode_hex32(&parsed.report_digest_blake3),
                actual: encode_hex32(&parsed.compute_digest_blake3_into(&mut Vec::new())),
            });
        }
        Ok(parsed)
    }
}

impl ModQuarantineConflictReport {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.workspace_id);
        out.extend_from_slice(&self.left_patch_digest_blake3);
        out.extend_from_slice(&self.right_patch_digest_blake3);
        push_bool(out, self.is_conflict_free);
        push_u32(out, u32::try_from(self.conflicts.len()).unwrap_or(u32::MAX));
        for item in &self.conflicts {
            push_u8(out, item.kind.tag_byte());
            push_opt_str(out, item.target_key.as_deref());
            push_str(out, &item.detail);
        }
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        blake3_domain_digest(MOD_QUARANTINE_CONFLICT_REPORT_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        encode_hex32(&self.report_digest_blake3)
    }

    #[must_use]
    pub fn has_conflict_kind(&self, kind: ModQuarantineConflictKind) -> bool {
        self.conflicts.iter().any(|c| c.kind == kind)
    }
}

pub fn plan_mod_quarantine_delta(
    base: &ModQuarantineSnapshot,
    target: &ModQuarantineSnapshot,
) -> Result<ModQuarantineDeltaPatch, ModQuarantineDeltaError> {
    base.validate_integrity()?;
    target.validate_integrity()?;
    if base.workspace_id != target.workspace_id {
        return Err(ModQuarantineDeltaError::WorkspaceIdMismatch {
            base: base.workspace_id.clone(),
            target: target.workspace_id.clone(),
        });
    }
    Ok(build_patch_unchecked(base, target))
}

pub fn plan_mod_quarantine_delta_with_rollback(
    base: &ModQuarantineSnapshot,
    target: &ModQuarantineSnapshot,
) -> Result<(ModQuarantineDeltaPatch, ModQuarantineDeltaRollbackPlan), ModQuarantineDeltaError> {
    let forward = plan_mod_quarantine_delta(base, target)?;
    let rollback = build_rollback_plan_unchecked(base, target);
    Ok((forward, rollback))
}

pub fn build_mod_quarantine_rollback_plan(
    base: &ModQuarantineSnapshot,
    target: &ModQuarantineSnapshot,
) -> Result<ModQuarantineDeltaRollbackPlan, ModQuarantineDeltaError> {
    base.validate_integrity()?;
    target.validate_integrity()?;
    if base.workspace_id != target.workspace_id {
        return Err(ModQuarantineDeltaError::WorkspaceIdMismatch {
            base: base.workspace_id.clone(),
            target: target.workspace_id.clone(),
        });
    }
    Ok(build_rollback_plan_unchecked(base, target))
}

fn build_patch_unchecked(
    base: &ModQuarantineSnapshot,
    target: &ModQuarantineSnapshot,
) -> ModQuarantineDeltaPatch {
    let mut all_quarantine_ids: BTreeSet<&str> = BTreeSet::new();
    for id in base.quarantine_entries.keys() {
        all_quarantine_ids.insert(id.as_str());
    }
    for id in target.quarantine_entries.keys() {
        all_quarantine_ids.insert(id.as_str());
    }
    let mut quarantine_deltas = Vec::new();
    for entry_id in all_quarantine_ids {
        match (
            base.quarantine_entries.get(entry_id),
            target.quarantine_entries.get(entry_id),
        ) {
            (None, Some(after)) => quarantine_deltas.push(ModQuarantineEntryDelta {
                entry_id: entry_id.to_owned(),
                op: ModQuarantineEntryDeltaOp::Add {
                    after: after.clone(),
                },
            }),
            (Some(before), Some(after)) if before != after => {
                quarantine_deltas.push(ModQuarantineEntryDelta {
                    entry_id: entry_id.to_owned(),
                    op: ModQuarantineEntryDeltaOp::Update {
                        before: before.clone(),
                        after: after.clone(),
                    },
                });
            }
            (Some(before), None) => quarantine_deltas.push(ModQuarantineEntryDelta {
                entry_id: entry_id.to_owned(),
                op: ModQuarantineEntryDeltaOp::Remove {
                    before: before.clone(),
                },
            }),
            _ => {}
        }
    }

    let mut all_rule_ids: BTreeSet<&str> = BTreeSet::new();
    for id in base.blocklist_entries.keys() {
        all_rule_ids.insert(id.as_str());
    }
    for id in target.blocklist_entries.keys() {
        all_rule_ids.insert(id.as_str());
    }
    let mut blocklist_deltas = Vec::new();
    for rule_id in all_rule_ids {
        match (
            base.blocklist_entries.get(rule_id),
            target.blocklist_entries.get(rule_id),
        ) {
            (None, Some(after)) => blocklist_deltas.push(ModBlocklistEntryDelta {
                rule_id: rule_id.to_owned(),
                op: ModBlocklistEntryDeltaOp::Add {
                    after: after.clone(),
                },
            }),
            (Some(before), Some(after)) if before != after => {
                blocklist_deltas.push(ModBlocklistEntryDelta {
                    rule_id: rule_id.to_owned(),
                    op: ModBlocklistEntryDeltaOp::Update {
                        before: before.clone(),
                        after: after.clone(),
                    },
                });
            }
            (Some(before), None) => blocklist_deltas.push(ModBlocklistEntryDelta {
                rule_id: rule_id.to_owned(),
                op: ModBlocklistEntryDeltaOp::Remove {
                    before: before.clone(),
                },
            }),
            _ => {}
        }
    }

    let mut all_protected_ids: BTreeSet<&str> = BTreeSet::new();
    for id in &base.protected_rule_ids {
        all_protected_ids.insert(id.as_str());
    }
    for id in &target.protected_rule_ids {
        all_protected_ids.insert(id.as_str());
    }
    let mut protected_rule_deltas = Vec::new();
    for rule_id in all_protected_ids {
        let in_base = base.protected_rule_ids.contains(rule_id);
        let in_target = target.protected_rule_ids.contains(rule_id);
        if !in_base && in_target {
            protected_rule_deltas.push(ModQuarantineProtectedRuleDelta {
                rule_id: rule_id.to_owned(),
                op: ModQuarantineProtectedRuleDeltaOp::Add,
            });
        } else if in_base && !in_target {
            protected_rule_deltas.push(ModQuarantineProtectedRuleDelta {
                rule_id: rule_id.to_owned(),
                op: ModQuarantineProtectedRuleDeltaOp::Remove,
            });
        }
    }

    let mut patch = ModQuarantineDeltaPatch {
        schema_version: MOD_QUARANTINE_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        base_revision: base.revision,
        target_revision: target.revision,
        base_policy_epoch: base.policy_epoch,
        target_policy_epoch: target.policy_epoch,
        base_digest_blake3: base.snapshot_digest_blake3,
        target_digest_blake3: target.snapshot_digest_blake3,
        quarantine_deltas,
        blocklist_deltas,
        protected_rule_deltas,
        stats: ModQuarantineDeltaStats::default(),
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
    base: &ModQuarantineSnapshot,
    target: &ModQuarantineSnapshot,
) -> ModQuarantineDeltaRollbackPlan {
    let inverse_patch = build_patch_unchecked(target, base);
    let mut plan = ModQuarantineDeltaRollbackPlan {
        schema_version: MOD_QUARANTINE_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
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

#[must_use]
pub fn detect_mod_quarantine_patch_conflicts(
    left: &ModQuarantineDeltaPatch,
    right: &ModQuarantineDeltaPatch,
) -> ModQuarantineConflictReport {
    let mut conflicts = Vec::new();
    if left.workspace_id != right.workspace_id {
        conflicts.push(ModQuarantineConflictItem {
            kind: ModQuarantineConflictKind::WorkspaceMismatch,
            target_key: None,
            detail: format!(
                "workspace mismatch: left='{}', right='{}'",
                left.workspace_id, right.workspace_id
            ),
        });
    }
    if left.base_digest_blake3 != right.base_digest_blake3 {
        conflicts.push(ModQuarantineConflictItem {
            kind: ModQuarantineConflictKind::BaseDigestDivergence,
            target_key: None,
            detail: format!(
                "base digest divergence: left={}, right={}",
                encode_hex32(&left.base_digest_blake3),
                encode_hex32(&right.base_digest_blake3)
            ),
        });
    }
    let left_epoch_changed = left.base_policy_epoch != left.target_policy_epoch;
    let right_epoch_changed = right.base_policy_epoch != right.target_policy_epoch;
    if left_epoch_changed
        && right_epoch_changed
        && left.target_policy_epoch != right.target_policy_epoch
    {
        conflicts.push(ModQuarantineConflictItem {
            kind: ModQuarantineConflictKind::PolicyEpochConflict,
            target_key: Some("policy_epoch".to_owned()),
            detail: format!(
                "conflicting target policy_epoch: left={}, right={}",
                left.target_policy_epoch, right.target_policy_epoch
            ),
        });
    }

    let left_q: BTreeMap<&str, &ModQuarantineEntryDeltaOp> = left
        .quarantine_deltas
        .iter()
        .map(|d| (d.entry_id.as_str(), &d.op))
        .collect();
    for r in &right.quarantine_deltas {
        if let Some(l_op) = left_q.get(r.entry_id.as_str())
            && *l_op != &r.op
        {
            conflicts.push(ModQuarantineConflictItem {
                kind: ModQuarantineConflictKind::QuarantineEntryConflict,
                target_key: Some(r.entry_id.clone()),
                detail: format!(
                    "concurrent conflicting operations ({:?} vs {:?}) on quarantine entry '{}'",
                    l_op.kind(),
                    r.op.kind(),
                    r.entry_id
                ),
            });
        }
    }

    let left_b: BTreeMap<&str, &ModBlocklistEntryDeltaOp> = left
        .blocklist_deltas
        .iter()
        .map(|d| (d.rule_id.as_str(), &d.op))
        .collect();
    for r in &right.blocklist_deltas {
        if let Some(l_op) = left_b.get(r.rule_id.as_str())
            && *l_op != &r.op
        {
            conflicts.push(ModQuarantineConflictItem {
                kind: ModQuarantineConflictKind::BlocklistRuleConflict,
                target_key: Some(r.rule_id.clone()),
                detail: format!(
                    "concurrent conflicting operations ({:?} vs {:?}) on blocklist rule '{}'",
                    l_op.kind(),
                    r.op.kind(),
                    r.rule_id
                ),
            });
        }
    }

    let left_p: BTreeMap<&str, ModQuarantineProtectedRuleDeltaOp> = left
        .protected_rule_deltas
        .iter()
        .map(|d| (d.rule_id.as_str(), d.op))
        .collect();
    for r in &right.protected_rule_deltas {
        if let Some(&l_op) = left_p.get(r.rule_id.as_str())
            && l_op != r.op
        {
            conflicts.push(ModQuarantineConflictItem {
                kind: ModQuarantineConflictKind::ProtectedRuleConflict,
                target_key: Some(r.rule_id.clone()),
                detail: format!(
                    "concurrent conflicting protected_rule_ids ops ({} vs {}) on '{}'",
                    l_op.as_str(),
                    r.op.as_str(),
                    r.rule_id
                ),
            });
        }
    }

    let is_conflict_free = conflicts.is_empty();
    let mut report = ModQuarantineConflictReport {
        schema_version: MOD_QUARANTINE_DELTA_SCHEMA_VERSION,
        workspace_id: left.workspace_id.clone(),
        left_patch_digest_blake3: left.patch_digest_blake3,
        right_patch_digest_blake3: right.patch_digest_blake3,
        is_conflict_free,
        conflicts,
        report_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    report
}

#[must_use]
pub fn preflight_mod_quarantine_delta(
    base: &ModQuarantineSnapshot,
    patch: &ModQuarantineDeltaPatch,
) -> ModQuarantineDeltaDiagnosticReport {
    preflight_mod_quarantine_delta_with_options(
        base,
        patch,
        &ModQuarantineDeltaPreflightOptions::default(),
    )
}

#[must_use]
pub fn preflight_mod_quarantine_delta_with_options(
    base: &ModQuarantineSnapshot,
    patch: &ModQuarantineDeltaPatch,
    options: &ModQuarantineDeltaPreflightOptions,
) -> ModQuarantineDeltaDiagnosticReport {
    let (report, _) = evaluate_preflight(base, patch, options);
    report
}

#[must_use]
pub fn diagnose_mod_quarantine_delta(
    base: &ModQuarantineSnapshot,
    patch: &ModQuarantineDeltaPatch,
) -> ModQuarantineDeltaDiagnosticReport {
    preflight_mod_quarantine_delta(base, patch)
}

#[must_use]
pub fn diagnose_mod_quarantine_delta_with_options(
    base: &ModQuarantineSnapshot,
    patch: &ModQuarantineDeltaPatch,
    options: &ModQuarantineDeltaPreflightOptions,
) -> ModQuarantineDeltaDiagnosticReport {
    preflight_mod_quarantine_delta_with_options(base, patch, options)
}

pub fn verify_mod_quarantine_delta(
    base: &ModQuarantineSnapshot,
    patch: &ModQuarantineDeltaPatch,
) -> Result<ModQuarantineDeltaVerificationReport, ModQuarantineDeltaError> {
    verify_mod_quarantine_delta_with_options(
        base,
        patch,
        &ModQuarantineDeltaPreflightOptions::default(),
    )
}

pub fn verify_mod_quarantine_delta_with_options(
    base: &ModQuarantineSnapshot,
    patch: &ModQuarantineDeltaPatch,
    options: &ModQuarantineDeltaPreflightOptions,
) -> Result<ModQuarantineDeltaVerificationReport, ModQuarantineDeltaError> {
    let (diag_report, candidate) = evaluate_preflight(base, patch, options);
    if !diag_report.passed {
        return Err(ModQuarantineDeltaError::PreflightFailed {
            report: Box::new(diag_report),
        });
    }
    let resolved = candidate.ok_or_else(|| ModQuarantineDeltaError::PreflightFailed {
        report: Box::new(diag_report.clone()),
    })?;
    Ok(build_verification_report(
        base,
        patch,
        &resolved,
        diag_report.idempotent_noop,
    ))
}

pub fn apply_mod_quarantine_delta(
    snapshot: &mut ModQuarantineSnapshot,
    patch: &ModQuarantineDeltaPatch,
) -> Result<ModQuarantineDeltaApplyOutcome, ModQuarantineDeltaError> {
    apply_mod_quarantine_delta_with_options(
        snapshot,
        patch,
        &ModQuarantineDeltaPreflightOptions::default(),
    )
}

pub fn apply_mod_quarantine_delta_with_options(
    snapshot: &mut ModQuarantineSnapshot,
    patch: &ModQuarantineDeltaPatch,
    options: &ModQuarantineDeltaPreflightOptions,
) -> Result<ModQuarantineDeltaApplyOutcome, ModQuarantineDeltaError> {
    let outcome = apply_mod_quarantine_delta_cloned_with_options(snapshot, patch, options)?;
    *snapshot = outcome.applied_snapshot.clone();
    Ok(outcome)
}

pub fn apply_mod_quarantine_delta_cloned(
    base: &ModQuarantineSnapshot,
    patch: &ModQuarantineDeltaPatch,
) -> Result<ModQuarantineDeltaApplyOutcome, ModQuarantineDeltaError> {
    apply_mod_quarantine_delta_cloned_with_options(
        base,
        patch,
        &ModQuarantineDeltaPreflightOptions::default(),
    )
}

pub fn apply_mod_quarantine_delta_cloned_with_options(
    base: &ModQuarantineSnapshot,
    patch: &ModQuarantineDeltaPatch,
    options: &ModQuarantineDeltaPreflightOptions,
) -> Result<ModQuarantineDeltaApplyOutcome, ModQuarantineDeltaError> {
    let (diag_report, candidate) = evaluate_preflight(base, patch, options);
    if !diag_report.passed {
        return Err(ModQuarantineDeltaError::PreflightFailed {
            report: Box::new(diag_report),
        });
    }
    let applied_snapshot = candidate.ok_or_else(|| ModQuarantineDeltaError::PreflightFailed {
        report: Box::new(diag_report.clone()),
    })?;
    let rollback_plan = build_rollback_plan_unchecked(base, &applied_snapshot);
    let verification_report =
        build_verification_report(base, patch, &applied_snapshot, diag_report.idempotent_noop);
    Ok(ModQuarantineDeltaApplyOutcome {
        applied_snapshot,
        rollback_plan,
        verification_report,
        idempotent_noop: diag_report.idempotent_noop,
    })
}

pub fn apply_mod_quarantine_delta_rollback(
    snapshot: &mut ModQuarantineSnapshot,
    rollback: &ModQuarantineDeltaRollbackPlan,
) -> Result<ModQuarantineDeltaVerificationReport, ModQuarantineDeltaError> {
    let (restored, report) = apply_mod_quarantine_delta_rollback_cloned(snapshot, rollback)?;
    *snapshot = restored;
    Ok(report)
}

pub fn apply_mod_quarantine_delta_rollback_cloned(
    current: &ModQuarantineSnapshot,
    rollback: &ModQuarantineDeltaRollbackPlan,
) -> Result<(ModQuarantineSnapshot, ModQuarantineDeltaVerificationReport), ModQuarantineDeltaError>
{
    rollback.validate_integrity()?;
    current.validate_integrity()?;
    if current.workspace_id != rollback.workspace_id {
        return Err(ModQuarantineDeltaError::WorkspaceIdMismatch {
            base: current.workspace_id.clone(),
            target: rollback.workspace_id.clone(),
        });
    }
    if current.snapshot_digest_blake3 != rollback.expected_current_digest_blake3 {
        return Err(ModQuarantineDeltaError::DigestMismatch {
            kind: "ModQuarantineDeltaRollbackPlan.expected_current",
            expected: encode_hex32(&rollback.expected_current_digest_blake3),
            actual: encode_hex32(&current.snapshot_digest_blake3),
        });
    }
    let rollback_options = ModQuarantineDeltaPreflightOptions::for_rollback();
    let outcome = apply_mod_quarantine_delta_cloned_with_options(
        current,
        &rollback.inverse_patch,
        &rollback_options,
    )?;
    if outcome.applied_snapshot.snapshot_digest_blake3 != rollback.restored_digest_blake3 {
        return Err(ModQuarantineDeltaError::DigestMismatch {
            kind: "ModQuarantineDeltaRollbackPlan.restored",
            expected: encode_hex32(&rollback.restored_digest_blake3),
            actual: encode_hex32(&outcome.applied_snapshot.snapshot_digest_blake3),
        });
    }
    Ok((outcome.applied_snapshot, outcome.verification_report))
}

fn build_verification_report(
    base: &ModQuarantineSnapshot,
    patch: &ModQuarantineDeltaPatch,
    target_snapshot: &ModQuarantineSnapshot,
    idempotent_noop: bool,
) -> ModQuarantineDeltaVerificationReport {
    let mut report = ModQuarantineDeltaVerificationReport {
        schema_version: MOD_QUARANTINE_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        base_revision: patch.base_revision,
        target_revision: patch.target_revision,
        base_policy_epoch: patch.base_policy_epoch,
        target_policy_epoch: patch.target_policy_epoch,
        base_digest_blake3: patch.base_digest_blake3,
        target_digest_blake3: patch.target_digest_blake3,
        payload_digest_blake3: patch.payload_digest_blake3,
        patch_digest_blake3: patch.patch_digest_blake3,
        idempotent_noop,
        stats: patch.stats,
        audit_summary: target_snapshot.audit_summary(),
        report_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    report
}

fn push_diag(
    diagnostics: &mut Vec<ModQuarantineDeltaDiagnostic>,
    severity: ModQuarantineDeltaDiagnosticSeverity,
    code: ModQuarantineDeltaDiagnosticCode,
    target_key: Option<&str>,
    message: impl Into<String>,
) {
    diagnostics.push(ModQuarantineDeltaDiagnostic {
        severity,
        code,
        target_key: target_key.map(ToOwned::to_owned),
        message: message.into(),
    });
}

fn push_validation_err_diag(
    diagnostics: &mut Vec<ModQuarantineDeltaDiagnostic>,
    target_key: Option<&str>,
    err: &ModQuarantineDeltaError,
) {
    let code = match err {
        ModQuarantineDeltaError::InvalidEntryId { .. } => {
            ModQuarantineDeltaDiagnosticCode::InvalidEntryId
        }
        ModQuarantineDeltaError::InvalidRuleId { .. } => {
            ModQuarantineDeltaDiagnosticCode::InvalidRuleId
        }
        ModQuarantineDeltaError::InvalidModId { .. } => {
            ModQuarantineDeltaDiagnosticCode::InvalidModId
        }
        ModQuarantineDeltaError::LimitExceeded { .. } => {
            ModQuarantineDeltaDiagnosticCode::LimitExceeded
        }
        _ => ModQuarantineDeltaDiagnosticCode::InvalidField,
    };
    push_diag(
        diagnostics,
        ModQuarantineDeltaDiagnosticSeverity::Error,
        code,
        target_key,
        err.to_string(),
    );
}

fn finalize_diagnostic_report(
    base: &ModQuarantineSnapshot,
    patch: &ModQuarantineDeltaPatch,
    idempotent_noop: bool,
    diagnostics: Vec<ModQuarantineDeltaDiagnostic>,
    candidate: Option<ModQuarantineSnapshot>,
    scratch: &mut Vec<u8>,
) -> (
    ModQuarantineDeltaDiagnosticReport,
    Option<ModQuarantineSnapshot>,
) {
    let mut summary = ModQuarantineDeltaDiagnosticSummary::default();
    for d in &diagnostics {
        match d.severity {
            ModQuarantineDeltaDiagnosticSeverity::Error => summary.error_count += 1,
            ModQuarantineDeltaDiagnosticSeverity::Warning => summary.warning_count += 1,
            ModQuarantineDeltaDiagnosticSeverity::Info => summary.info_count += 1,
        }
    }
    let passed = summary.error_count == 0;
    let mut report = ModQuarantineDeltaDiagnosticReport {
        schema_version: MOD_QUARANTINE_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        base_revision: base.revision,
        target_revision: patch.target_revision,
        base_digest_blake3: base.snapshot_digest_blake3,
        patch_digest_blake3: patch.patch_digest_blake3,
        passed,
        idempotent_noop,
        summary,
        diagnostics,
        report_digest_blake3: [0u8; 32],
    };
    report.report_digest_blake3 = report.compute_digest_blake3_into(scratch);
    let out_candidate = if passed { candidate } else { None };
    (report, out_candidate)
}

fn validate_preflight_envelope(
    base: &ModQuarantineSnapshot,
    patch: &ModQuarantineDeltaPatch,
    options: &ModQuarantineDeltaPreflightOptions,
    recomputed_stats: ModQuarantineDeltaStats,
    diagnostics: &mut Vec<ModQuarantineDeltaDiagnostic>,
    scratch: &mut Vec<u8>,
) {
    if base.schema_version != MOD_QUARANTINE_DELTA_SCHEMA_VERSION {
        push_diag(
            diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::UnsupportedSchemaVersion,
            None,
            format!(
                "base snapshot schema_version {} != expected {}",
                base.schema_version, MOD_QUARANTINE_DELTA_SCHEMA_VERSION
            ),
        );
    }
    if patch.schema_version != MOD_QUARANTINE_DELTA_SCHEMA_VERSION {
        push_diag(
            diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::UnsupportedSchemaVersion,
            None,
            format!(
                "patch schema_version {} != expected {}",
                patch.schema_version, MOD_QUARANTINE_DELTA_SCHEMA_VERSION
            ),
        );
    }
    if let Err(err) = validate_mod_quarantine_workspace_id(&base.workspace_id) {
        push_diag(
            diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::InvalidWorkspaceId,
            None,
            err.to_string(),
        );
    }
    if let Err(err) = validate_mod_quarantine_workspace_id(&patch.workspace_id) {
        push_diag(
            diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::InvalidWorkspaceId,
            None,
            err.to_string(),
        );
    }
    if base.workspace_id != patch.workspace_id {
        push_diag(
            diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::WorkspaceIdMismatch,
            None,
            format!(
                "workspace_id mismatch: base='{}', patch='{}'",
                base.workspace_id, patch.workspace_id
            ),
        );
    }

    let computed_base_digest = base.compute_digest_blake3_into(scratch);
    if computed_base_digest != base.snapshot_digest_blake3 {
        push_diag(
            diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::SnapshotDigestMismatch,
            None,
            format!(
                "base snapshot digest mismatch: recorded={}, computed={}",
                encode_hex32(&base.snapshot_digest_blake3),
                encode_hex32(&computed_base_digest)
            ),
        );
    }
    let computed_payload_digest = patch.compute_payload_digest_blake3_into(scratch);
    if computed_payload_digest != patch.payload_digest_blake3 {
        push_diag(
            diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::PayloadDigestMismatch,
            None,
            format!(
                "patch payload digest mismatch: recorded={}, computed={}",
                encode_hex32(&patch.payload_digest_blake3),
                encode_hex32(&computed_payload_digest)
            ),
        );
    }
    let computed_patch_digest = patch.compute_patch_digest_blake3_into(scratch);
    if computed_patch_digest != patch.patch_digest_blake3 {
        push_diag(
            diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::PatchDigestMismatch,
            None,
            format!(
                "patch envelope digest mismatch: recorded={}, computed={}",
                encode_hex32(&patch.patch_digest_blake3),
                encode_hex32(&computed_patch_digest)
            ),
        );
    }
    if recomputed_stats != patch.stats {
        push_diag(
            diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::StatsMismatch,
            None,
            format!(
                "patch stats mismatch: recorded total_operations={}, recomputed={}",
                patch.stats.total_operations, recomputed_stats.total_operations
            ),
        );
    }
    if !options.allow_noop_patch && recomputed_stats.total_operations == 0 {
        push_diag(
            diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::NoOpPatchDisallowed,
            None,
            "no-op patch rejected by preflight options",
        );
    }
}

fn evaluate_quarantine_deltas(
    patch: &ModQuarantineDeltaPatch,
    options: &ModQuarantineDeltaPreflightOptions,
    candidate_entries: &mut BTreeMap<String, ModQuarantineEntry>,
    diagnostics: &mut Vec<ModQuarantineDeltaDiagnostic>,
) {
    let mut prev_id: Option<&str> = None;
    for delta in &patch.quarantine_deltas {
        if let Some(prev) = prev_id
            && delta.entry_id.as_str() <= prev
        {
            push_diag(
                diagnostics,
                ModQuarantineDeltaDiagnosticSeverity::Error,
                ModQuarantineDeltaDiagnosticCode::UnsortedOrDuplicateDelta,
                Some(&delta.entry_id),
                format!(
                    "quarantine_deltas not strictly sorted/unique at entry_id '{}'",
                    delta.entry_id
                ),
            );
        }
        prev_id = Some(delta.entry_id.as_str());

        if let Err(err) = validate_mod_quarantine_entry_id(&delta.entry_id) {
            push_validation_err_diag(diagnostics, Some(&delta.entry_id), &err);
        }

        match &delta.op {
            ModQuarantineEntryDeltaOp::Add { after } => {
                if candidate_entries.contains_key(&delta.entry_id) {
                    push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::DuplicateTargetOnAdd,
                        Some(&delta.entry_id),
                        format!(
                            "cannot add quarantine entry '{}' because it already exists",
                            delta.entry_id
                        ),
                    );
                }
                if after.entry_id != delta.entry_id {
                    push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::InvalidField,
                        Some(&delta.entry_id),
                        format!(
                            "quarantine entry id '{}' mismatches delta key '{}'",
                            after.entry_id, delta.entry_id
                        ),
                    );
                }
                if let Err(err) = after.validate() {
                    push_validation_err_diag(diagnostics, Some(&delta.entry_id), &err);
                }
                candidate_entries.insert(delta.entry_id.clone(), after.clone());
            }
            ModQuarantineEntryDeltaOp::Update { before, after } => {
                if before == after {
                    push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::InvalidField,
                        Some(&delta.entry_id),
                        format!(
                            "update delta for quarantine entry '{}' is a no-op (before == after)",
                            delta.entry_id
                        ),
                    );
                }
                if before.entry_id != delta.entry_id || after.entry_id != delta.entry_id {
                    push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::InvalidField,
                        Some(&delta.entry_id),
                        format!(
                            "quarantine entry id mismatch inside Update delta for '{}'",
                            delta.entry_id
                        ),
                    );
                }
                match candidate_entries.get(&delta.entry_id) {
                    None => push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::MissingTargetForUpdate,
                        Some(&delta.entry_id),
                        format!(
                            "cannot update quarantine entry '{}' because it does not exist in base",
                            delta.entry_id
                        ),
                    ),
                    Some(existing) if existing != before => push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::BeforeStateMismatch,
                        Some(&delta.entry_id),
                        format!(
                            "quarantine entry '{}' before state does not match base snapshot",
                            delta.entry_id
                        ),
                    ),
                    Some(existing) => {
                        if existing.locked && !options.is_locked_entry_approved(&delta.entry_id) {
                            push_diag(
                                diagnostics,
                                ModQuarantineDeltaDiagnosticSeverity::Error,
                                ModQuarantineDeltaDiagnosticCode::LockedQuarantineMutationDenied,
                                Some(&delta.entry_id),
                                format!(
                                    "locked quarantine entry '{}' cannot be modified without explicit approval",
                                    delta.entry_id
                                ),
                            );
                        }
                    }
                }
                if let Err(err) = after.validate() {
                    push_validation_err_diag(diagnostics, Some(&delta.entry_id), &err);
                }
                candidate_entries.insert(delta.entry_id.clone(), after.clone());
            }
            ModQuarantineEntryDeltaOp::Remove { before } => {
                if before.entry_id != delta.entry_id {
                    push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::InvalidField,
                        Some(&delta.entry_id),
                        format!(
                            "quarantine entry id '{}' mismatches Remove delta key '{}'",
                            before.entry_id, delta.entry_id
                        ),
                    );
                }
                match candidate_entries.get(&delta.entry_id) {
                    None => push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::MissingTargetForRemoval,
                        Some(&delta.entry_id),
                        format!(
                            "cannot remove quarantine entry '{}' because it does not exist in base",
                            delta.entry_id
                        ),
                    ),
                    Some(existing) if existing != before => push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::BeforeStateMismatch,
                        Some(&delta.entry_id),
                        format!(
                            "quarantine entry '{}' remove before state does not match base snapshot",
                            delta.entry_id
                        ),
                    ),
                    Some(existing) => {
                        if existing.locked && !options.is_locked_entry_approved(&delta.entry_id) {
                            push_diag(
                                diagnostics,
                                ModQuarantineDeltaDiagnosticSeverity::Error,
                                ModQuarantineDeltaDiagnosticCode::LockedQuarantineMutationDenied,
                                Some(&delta.entry_id),
                                format!(
                                    "locked quarantine entry '{}' cannot be removed without explicit approval",
                                    delta.entry_id
                                ),
                            );
                        }
                        candidate_entries.remove(&delta.entry_id);
                    }
                }
            }
        }
    }
}

fn evaluate_blocklist_deltas(
    patch: &ModQuarantineDeltaPatch,
    base_protected: &BTreeSet<String>,
    options: &ModQuarantineDeltaPreflightOptions,
    candidate_rules: &mut BTreeMap<String, ModBlocklistEntry>,
    diagnostics: &mut Vec<ModQuarantineDeltaDiagnostic>,
) {
    let mut prev_id: Option<&str> = None;
    for delta in &patch.blocklist_deltas {
        if let Some(prev) = prev_id
            && delta.rule_id.as_str() <= prev
        {
            push_diag(
                diagnostics,
                ModQuarantineDeltaDiagnosticSeverity::Error,
                ModQuarantineDeltaDiagnosticCode::UnsortedOrDuplicateDelta,
                Some(&delta.rule_id),
                format!(
                    "blocklist_deltas not strictly sorted/unique at rule_id '{}'",
                    delta.rule_id
                ),
            );
        }
        prev_id = Some(delta.rule_id.as_str());

        if let Err(err) = validate_mod_blocklist_rule_id(&delta.rule_id) {
            push_validation_err_diag(diagnostics, Some(&delta.rule_id), &err);
        }

        match &delta.op {
            ModBlocklistEntryDeltaOp::Add { after } => {
                if candidate_rules.contains_key(&delta.rule_id) {
                    push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::DuplicateTargetOnAdd,
                        Some(&delta.rule_id),
                        format!(
                            "cannot add blocklist rule '{}' because it already exists",
                            delta.rule_id
                        ),
                    );
                }
                if after.rule_id != delta.rule_id {
                    push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::InvalidField,
                        Some(&delta.rule_id),
                        format!(
                            "blocklist rule id '{}' mismatches delta key '{}'",
                            after.rule_id, delta.rule_id
                        ),
                    );
                }
                if let Err(err) = after.validate() {
                    push_validation_err_diag(diagnostics, Some(&delta.rule_id), &err);
                }
                candidate_rules.insert(delta.rule_id.clone(), after.clone());
            }
            ModBlocklistEntryDeltaOp::Update { before, after } => {
                if before == after {
                    push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::InvalidField,
                        Some(&delta.rule_id),
                        format!(
                            "update delta for blocklist rule '{}' is a no-op (before == after)",
                            delta.rule_id
                        ),
                    );
                }
                if before.rule_id != delta.rule_id || after.rule_id != delta.rule_id {
                    push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::InvalidField,
                        Some(&delta.rule_id),
                        format!(
                            "blocklist rule id mismatch inside Update delta for '{}'",
                            delta.rule_id
                        ),
                    );
                }
                match candidate_rules.get(&delta.rule_id) {
                    None => push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::MissingTargetForUpdate,
                        Some(&delta.rule_id),
                        format!(
                            "cannot update blocklist rule '{}' because it does not exist in base",
                            delta.rule_id
                        ),
                    ),
                    Some(existing) if existing != before => push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::BeforeStateMismatch,
                        Some(&delta.rule_id),
                        format!(
                            "blocklist rule '{}' before state does not match base snapshot",
                            delta.rule_id
                        ),
                    ),
                    Some(existing) => {
                        let is_relaxation = after.enforcement.strictness_rank()
                            < existing.enforcement.strictness_rank()
                            || (existing.permanent && !after.permanent);
                        if (existing.permanent || base_protected.contains(&delta.rule_id))
                            && is_relaxation
                            && !options.is_permanent_rule_approved(&delta.rule_id)
                        {
                            push_diag(
                                diagnostics,
                                ModQuarantineDeltaDiagnosticSeverity::Error,
                                ModQuarantineDeltaDiagnosticCode::PermanentBlocklistRelaxationDenied,
                                Some(&delta.rule_id),
                                format!(
                                    "permanent or protected blocklist rule '{}' cannot be relaxed without explicit approval",
                                    delta.rule_id
                                ),
                            );
                        }
                    }
                }
                if let Err(err) = after.validate() {
                    push_validation_err_diag(diagnostics, Some(&delta.rule_id), &err);
                }
                candidate_rules.insert(delta.rule_id.clone(), after.clone());
            }
            ModBlocklistEntryDeltaOp::Remove { before } => {
                if before.rule_id != delta.rule_id {
                    push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::InvalidField,
                        Some(&delta.rule_id),
                        format!(
                            "blocklist rule id '{}' mismatches Remove delta key '{}'",
                            before.rule_id, delta.rule_id
                        ),
                    );
                }
                match candidate_rules.get(&delta.rule_id) {
                    None => push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::MissingTargetForRemoval,
                        Some(&delta.rule_id),
                        format!(
                            "cannot remove blocklist rule '{}' because it does not exist in base",
                            delta.rule_id
                        ),
                    ),
                    Some(existing) if existing != before => push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::BeforeStateMismatch,
                        Some(&delta.rule_id),
                        format!(
                            "blocklist rule '{}' remove before state does not match base snapshot",
                            delta.rule_id
                        ),
                    ),
                    Some(existing) => {
                        if (existing.permanent || base_protected.contains(&delta.rule_id))
                            && !options.is_permanent_rule_approved(&delta.rule_id)
                        {
                            push_diag(
                                diagnostics,
                                ModQuarantineDeltaDiagnosticSeverity::Error,
                                ModQuarantineDeltaDiagnosticCode::PermanentBlocklistRelaxationDenied,
                                Some(&delta.rule_id),
                                format!(
                                    "permanent or protected blocklist rule '{}' cannot be removed without explicit approval",
                                    delta.rule_id
                                ),
                            );
                        }
                        candidate_rules.remove(&delta.rule_id);
                    }
                }
            }
        }
    }
}

fn evaluate_protected_rule_deltas(
    patch: &ModQuarantineDeltaPatch,
    options: &ModQuarantineDeltaPreflightOptions,
    candidate_protected: &mut BTreeSet<String>,
    diagnostics: &mut Vec<ModQuarantineDeltaDiagnostic>,
) {
    let mut prev_id: Option<&str> = None;
    for delta in &patch.protected_rule_deltas {
        if let Some(prev) = prev_id
            && delta.rule_id.as_str() <= prev
        {
            push_diag(
                diagnostics,
                ModQuarantineDeltaDiagnosticSeverity::Error,
                ModQuarantineDeltaDiagnosticCode::UnsortedOrDuplicateDelta,
                Some(&delta.rule_id),
                format!(
                    "protected_rule_deltas not strictly sorted/unique at rule_id '{}'",
                    delta.rule_id
                ),
            );
        }
        prev_id = Some(delta.rule_id.as_str());

        if let Err(err) = validate_mod_blocklist_rule_id(&delta.rule_id) {
            push_validation_err_diag(diagnostics, Some(&delta.rule_id), &err);
        }
        if !options.allow_protected_rule_policy_change {
            push_diag(
                diagnostics,
                ModQuarantineDeltaDiagnosticSeverity::Error,
                ModQuarantineDeltaDiagnosticCode::ProtectedRulePolicyMutationDenied,
                Some(&delta.rule_id),
                format!(
                    "protected_rule_ids policy change ({}) on '{}' denied by preflight options",
                    delta.op.as_str(),
                    delta.rule_id
                ),
            );
        }
        match delta.op {
            ModQuarantineProtectedRuleDeltaOp::Add => {
                if !candidate_protected.insert(delta.rule_id.clone()) {
                    push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::DuplicateTargetOnAdd,
                        Some(&delta.rule_id),
                        format!(
                            "rule '{}' is already present in protected_rule_ids",
                            delta.rule_id
                        ),
                    );
                }
            }
            ModQuarantineProtectedRuleDeltaOp::Remove => {
                if !candidate_protected.remove(&delta.rule_id) {
                    push_diag(
                        diagnostics,
                        ModQuarantineDeltaDiagnosticSeverity::Error,
                        ModQuarantineDeltaDiagnosticCode::MissingTargetForRemoval,
                        Some(&delta.rule_id),
                        format!(
                            "cannot remove rule '{}' because it is not in protected_rule_ids",
                            delta.rule_id
                        ),
                    );
                }
            }
        }
    }
}

fn evaluate_preflight(
    base: &ModQuarantineSnapshot,
    patch: &ModQuarantineDeltaPatch,
    options: &ModQuarantineDeltaPreflightOptions,
) -> (
    ModQuarantineDeltaDiagnosticReport,
    Option<ModQuarantineSnapshot>,
) {
    let mut diagnostics = Vec::new();
    let mut scratch = Vec::with_capacity(512);
    let recomputed_stats = patch.recompute_stats();

    validate_preflight_envelope(
        base,
        patch,
        options,
        recomputed_stats,
        &mut diagnostics,
        &mut scratch,
    );

    if options.allow_idempotent_replay
        && diagnostics.is_empty()
        && base.revision == patch.target_revision
        && base.policy_epoch == patch.target_policy_epoch
        && base.snapshot_digest_blake3 == patch.target_digest_blake3
    {
        push_diag(
            &mut diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Info,
            ModQuarantineDeltaDiagnosticCode::AlreadyAppliedIdempotent,
            None,
            format!(
                "patch targeting revision {} is already applied to snapshot '{}'",
                patch.target_revision, base.workspace_id
            ),
        );
        return finalize_diagnostic_report(
            base,
            patch,
            true,
            diagnostics,
            Some(base.clone()),
            &mut scratch,
        );
    }

    if base.revision == 0 {
        push_diag(
            &mut diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::InvalidRevision,
            None,
            "base snapshot revision must be >= 1",
        );
    }
    if patch.target_revision == 0 {
        push_diag(
            &mut diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::InvalidRevision,
            None,
            "patch target_revision must be >= 1",
        );
    }
    if base.revision != patch.base_revision {
        push_diag(
            &mut diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::RevisionDrift,
            None,
            format!(
                "base revision drift: snapshot={}, patch.base_revision={}",
                base.revision, patch.base_revision
            ),
        );
    }
    if options.require_strictly_increasing_revision
        && recomputed_stats.total_operations > 0
        && patch.target_revision <= patch.base_revision
    {
        push_diag(
            &mut diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::InvalidRevision,
            None,
            format!(
                "target_revision ({}) must be > base_revision ({}) for non-empty patch",
                patch.target_revision, patch.base_revision
            ),
        );
    }
    if base.policy_epoch != patch.base_policy_epoch {
        push_diag(
            &mut diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::PolicyEpochDrift,
            None,
            format!(
                "base policy_epoch drift: snapshot={}, patch.base_policy_epoch={}",
                base.policy_epoch, patch.base_policy_epoch
            ),
        );
    }
    if patch.target_policy_epoch == 0 {
        push_diag(
            &mut diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::InvalidField,
            Some("policy_epoch"),
            "target_policy_epoch must be >= 1",
        );
    }
    if options.require_non_decreasing_policy_epoch
        && patch.target_policy_epoch < patch.base_policy_epoch
    {
        push_diag(
            &mut diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::PolicyEpochRegression,
            Some("policy_epoch"),
            format!(
                "target_policy_epoch ({}) regresses below base_policy_epoch ({})",
                patch.target_policy_epoch, patch.base_policy_epoch
            ),
        );
    }
    if base.snapshot_digest_blake3 != patch.base_digest_blake3 {
        push_diag(
            &mut diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::BaseDigestDrift,
            None,
            format!(
                "baseline drift: base={}, patch.base_digest={}",
                encode_hex32(&base.snapshot_digest_blake3),
                encode_hex32(&patch.base_digest_blake3)
            ),
        );
    }

    let mut candidate_quarantine = base.quarantine_entries.clone();
    let mut candidate_blocklist = base.blocklist_entries.clone();
    let mut candidate_protected = base.protected_rule_ids.clone();

    evaluate_quarantine_deltas(patch, options, &mut candidate_quarantine, &mut diagnostics);
    evaluate_blocklist_deltas(
        patch,
        &base.protected_rule_ids,
        options,
        &mut candidate_blocklist,
        &mut diagnostics,
    );
    evaluate_protected_rule_deltas(patch, options, &mut candidate_protected, &mut diagnostics);

    if candidate_quarantine.len() > MAX_MOD_QUARANTINE_ENTRIES {
        push_diag(
            &mut diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::LimitExceeded,
            None,
            format!(
                "target quarantine entry count {} exceeds maximum {MAX_MOD_QUARANTINE_ENTRIES}",
                candidate_quarantine.len()
            ),
        );
    }
    if candidate_blocklist.len() > MAX_MOD_BLOCKLIST_ENTRIES {
        push_diag(
            &mut diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::LimitExceeded,
            None,
            format!(
                "target blocklist rule count {} exceeds maximum {MAX_MOD_BLOCKLIST_ENTRIES}",
                candidate_blocklist.len()
            ),
        );
    }
    for rule_id in &candidate_protected {
        if !candidate_blocklist.contains_key(rule_id) {
            push_diag(
                &mut diagnostics,
                ModQuarantineDeltaDiagnosticSeverity::Error,
                ModQuarantineDeltaDiagnosticCode::DanglingProtectedRuleReference,
                Some(rule_id),
                format!("protected_rule_id '{rule_id}' does not exist in target blocklist_entries"),
            );
        }
    }

    let mut candidate_snapshot = ModQuarantineSnapshot {
        schema_version: MOD_QUARANTINE_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        revision: patch.target_revision,
        policy_epoch: patch.target_policy_epoch,
        quarantine_entries: candidate_quarantine,
        blocklist_entries: candidate_blocklist,
        protected_rule_ids: candidate_protected,
        snapshot_digest_blake3: [0u8; 32],
    };
    candidate_snapshot.snapshot_digest_blake3 =
        candidate_snapshot.compute_digest_blake3_into(&mut scratch);

    let has_pre_target_errors = diagnostics
        .iter()
        .any(|d| d.severity == ModQuarantineDeltaDiagnosticSeverity::Error);
    if !has_pre_target_errors
        && candidate_snapshot.snapshot_digest_blake3 != patch.target_digest_blake3
    {
        push_diag(
            &mut diagnostics,
            ModQuarantineDeltaDiagnosticSeverity::Error,
            ModQuarantineDeltaDiagnosticCode::TargetDigestMismatch,
            None,
            format!(
                "computed target snapshot digest {} != patch.target_digest {}",
                encode_hex32(&candidate_snapshot.snapshot_digest_blake3),
                encode_hex32(&patch.target_digest_blake3)
            ),
        );
    }

    finalize_diagnostic_report(
        base,
        patch,
        false,
        diagnostics,
        Some(candidate_snapshot),
        &mut scratch,
    )
}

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

    fn write_str_map(&mut self, map: &BTreeMap<String, String>) {
        self.out.push('{');
        for (i, (k, v)) in map.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(k);
            self.out.push(':');
            self.write_str(v);
        }
        self.out.push('}');
    }

    fn write_quarantine_entry(&mut self, entry: &ModQuarantineEntry) {
        self.out.push_str("{\"affected_versions\":");
        self.write_str_set(&entry.affected_versions);
        self.out.push_str(",\"entry_id\":");
        self.write_str(&entry.entry_id);
        self.out.push_str(",\"locked\":");
        self.write_bool(entry.locked);
        self.out.push_str(",\"metadata\":");
        self.write_str_map(&entry.metadata);
        self.out.push_str(",\"mod_id\":");
        self.write_str(entry.mod_id.as_str());
        self.out.push_str(",\"reason_detail\":");
        self.write_str(&entry.reason_detail);
        self.out.push_str(",\"reason_kind\":");
        self.write_str(entry.reason_kind.as_str());
        self.out.push_str(",\"reported_by\":");
        self.write_str(&entry.reported_by);
        self.out.push_str(",\"severity\":");
        self.write_str(entry.severity.as_str());
        self.out.push_str(",\"status\":");
        self.write_str(entry.status.as_str());
        self.out.push_str(",\"tags\":");
        self.write_str_set(&entry.tags);
        self.out.push('}');
    }

    fn write_blocklist_entry(&mut self, entry: &ModBlocklistEntry) {
        self.out.push_str("{\"enforcement\":");
        self.write_str(entry.enforcement.as_str());
        self.out.push_str(",\"issued_by\":");
        self.write_str(&entry.issued_by);
        self.out.push_str(",\"metadata\":");
        self.write_str_map(&entry.metadata);
        self.out.push_str(",\"permanent\":");
        self.write_bool(entry.permanent);
        self.out.push_str(",\"reason\":");
        self.write_str(&entry.reason);
        self.out.push_str(",\"rule_id\":");
        self.write_str(&entry.rule_id);
        self.out.push_str(",\"scope\":");
        self.write_str(entry.scope.as_str());
        self.out.push_str(",\"tags\":");
        self.write_str_set(&entry.tags);
        self.out.push_str(",\"target_value\":");
        self.write_str(&entry.target_value);
        self.out.push('}');
    }

    fn write_snapshot(&mut self, snap: &ModQuarantineSnapshot) {
        self.out.push_str("{\"blocklist_entries\":{");
        for (i, (id, entry)) in snap.blocklist_entries.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(id);
            self.out.push(':');
            self.write_blocklist_entry(entry);
        }
        self.out.push_str("},\"policy_epoch\":");
        self.write_u64(snap.policy_epoch);
        self.out.push_str(",\"protected_rule_ids\":");
        self.write_str_set(&snap.protected_rule_ids);
        self.out.push_str(",\"quarantine_entries\":{");
        for (i, (id, entry)) in snap.quarantine_entries.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(id);
            self.out.push(':');
            self.write_quarantine_entry(entry);
        }
        self.out.push_str("},\"revision\":");
        self.write_u64(snap.revision);
        self.out.push_str(",\"schema_version\":");
        self.write_u32(snap.schema_version);
        self.out.push_str(",\"snapshot_digest_blake3\":");
        self.write_hex32(&snap.snapshot_digest_blake3);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&snap.workspace_id);
        self.out.push('}');
    }

    fn write_stats(&mut self, stats: &ModQuarantineDeltaStats) {
        self.out.push_str("{\"blocklist_added\":");
        self.write_u32(stats.blocklist_added);
        self.out.push_str(",\"blocklist_removed\":");
        self.write_u32(stats.blocklist_removed);
        self.out.push_str(",\"blocklist_updated\":");
        self.write_u32(stats.blocklist_updated);
        self.out.push_str(",\"policy_epoch_changed\":");
        self.write_bool(stats.policy_epoch_changed);
        self.out.push_str(",\"protected_rules_added\":");
        self.write_u32(stats.protected_rules_added);
        self.out.push_str(",\"protected_rules_removed\":");
        self.write_u32(stats.protected_rules_removed);
        self.out.push_str(",\"quarantine_added\":");
        self.write_u32(stats.quarantine_added);
        self.out.push_str(",\"quarantine_removed\":");
        self.write_u32(stats.quarantine_removed);
        self.out.push_str(",\"quarantine_updated\":");
        self.write_u32(stats.quarantine_updated);
        self.out.push_str(",\"total_operations\":");
        self.write_u32(stats.total_operations);
        self.out.push('}');
    }

    fn write_audit_summary(&mut self, audit: &ModQuarantineAuditSummary) {
        self.out.push_str("{\"active_quarantine_entries\":");
        self.write_u32(audit.active_quarantine_entries);
        self.out.push_str(",\"critical_quarantine_entries\":");
        self.write_u32(audit.critical_quarantine_entries);
        self.out.push_str(",\"hard_revoke_rules\":");
        self.write_u32(audit.hard_revoke_rules);
        self.out.push_str(",\"locked_quarantine_entries\":");
        self.write_u32(audit.locked_quarantine_entries);
        self.out.push_str(",\"permanent_blocklist_rules\":");
        self.write_u32(audit.permanent_blocklist_rules);
        self.out.push_str(",\"protected_rule_count\":");
        self.write_u32(audit.protected_rule_count);
        self.out.push_str(",\"total_blocklist_rules\":");
        self.write_u32(audit.total_blocklist_rules);
        self.out.push_str(",\"total_quarantine_entries\":");
        self.write_u32(audit.total_quarantine_entries);
        self.out.push('}');
    }

    fn write_quarantine_delta(&mut self, delta: &ModQuarantineEntryDelta) {
        self.out.push_str("{\"entry_id\":");
        self.write_str(&delta.entry_id);
        self.out.push_str(",\"op\":");
        match &delta.op {
            ModQuarantineEntryDeltaOp::Add { after } => {
                self.out.push_str("{\"Add\":{\"after\":");
                self.write_quarantine_entry(after);
                self.out.push_str("}}");
            }
            ModQuarantineEntryDeltaOp::Update { before, after } => {
                self.out.push_str("{\"Update\":{\"after\":");
                self.write_quarantine_entry(after);
                self.out.push_str(",\"before\":");
                self.write_quarantine_entry(before);
                self.out.push_str("}}");
            }
            ModQuarantineEntryDeltaOp::Remove { before } => {
                self.out.push_str("{\"Remove\":{\"before\":");
                self.write_quarantine_entry(before);
                self.out.push_str("}}");
            }
        }
        self.out.push('}');
    }

    fn write_blocklist_delta(&mut self, delta: &ModBlocklistEntryDelta) {
        self.out.push_str("{\"op\":");
        match &delta.op {
            ModBlocklistEntryDeltaOp::Add { after } => {
                self.out.push_str("{\"Add\":{\"after\":");
                self.write_blocklist_entry(after);
                self.out.push_str("}}");
            }
            ModBlocklistEntryDeltaOp::Update { before, after } => {
                self.out.push_str("{\"Update\":{\"after\":");
                self.write_blocklist_entry(after);
                self.out.push_str(",\"before\":");
                self.write_blocklist_entry(before);
                self.out.push_str("}}");
            }
            ModBlocklistEntryDeltaOp::Remove { before } => {
                self.out.push_str("{\"Remove\":{\"before\":");
                self.write_blocklist_entry(before);
                self.out.push_str("}}");
            }
        }
        self.out.push_str(",\"rule_id\":");
        self.write_str(&delta.rule_id);
        self.out.push('}');
    }

    fn write_protected_rule_delta(&mut self, delta: &ModQuarantineProtectedRuleDelta) {
        self.out.push_str("{\"op\":");
        self.write_str(delta.op.as_str());
        self.out.push_str(",\"rule_id\":");
        self.write_str(&delta.rule_id);
        self.out.push('}');
    }

    fn write_patch(&mut self, patch: &ModQuarantineDeltaPatch) {
        self.out.push_str("{\"base_digest_blake3\":");
        self.write_hex32(&patch.base_digest_blake3);
        self.out.push_str(",\"base_policy_epoch\":");
        self.write_u64(patch.base_policy_epoch);
        self.out.push_str(",\"base_revision\":");
        self.write_u64(patch.base_revision);
        self.out.push_str(",\"blocklist_deltas\":[");
        for (i, d) in patch.blocklist_deltas.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_blocklist_delta(d);
        }
        self.out.push_str("],\"patch_digest_blake3\":");
        self.write_hex32(&patch.patch_digest_blake3);
        self.out.push_str(",\"payload_digest_blake3\":");
        self.write_hex32(&patch.payload_digest_blake3);
        self.out.push_str(",\"protected_rule_deltas\":[");
        for (i, d) in patch.protected_rule_deltas.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_protected_rule_delta(d);
        }
        self.out.push_str("],\"quarantine_deltas\":[");
        for (i, d) in patch.quarantine_deltas.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_quarantine_delta(d);
        }
        self.out.push_str("],\"schema_version\":");
        self.write_u32(patch.schema_version);
        self.out.push_str(",\"stats\":");
        self.write_stats(&patch.stats);
        self.out.push_str(",\"target_digest_blake3\":");
        self.write_hex32(&patch.target_digest_blake3);
        self.out.push_str(",\"target_policy_epoch\":");
        self.write_u64(patch.target_policy_epoch);
        self.out.push_str(",\"target_revision\":");
        self.write_u64(patch.target_revision);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&patch.workspace_id);
        self.out.push('}');
    }

    fn write_rollback_plan(&mut self, plan: &ModQuarantineDeltaRollbackPlan) {
        self.out.push_str("{\"expected_current_digest_blake3\":");
        self.write_hex32(&plan.expected_current_digest_blake3);
        self.out.push_str(",\"from_revision\":");
        self.write_u64(plan.from_revision);
        self.out.push_str(",\"inverse_patch\":");
        self.write_patch(&plan.inverse_patch);
        self.out.push_str(",\"restored_digest_blake3\":");
        self.write_hex32(&plan.restored_digest_blake3);
        self.out.push_str(",\"rollback_digest_blake3\":");
        self.write_hex32(&plan.rollback_digest_blake3);
        self.out.push_str(",\"schema_version\":");
        self.write_u32(plan.schema_version);
        self.out.push_str(",\"to_revision\":");
        self.write_u64(plan.to_revision);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&plan.workspace_id);
        self.out.push('}');
    }

    fn write_verification_report(&mut self, report: &ModQuarantineDeltaVerificationReport) {
        self.out.push_str("{\"audit_summary\":");
        self.write_audit_summary(&report.audit_summary);
        self.out.push_str(",\"base_digest_blake3\":");
        self.write_hex32(&report.base_digest_blake3);
        self.out.push_str(",\"base_policy_epoch\":");
        self.write_u64(report.base_policy_epoch);
        self.out.push_str(",\"base_revision\":");
        self.write_u64(report.base_revision);
        self.out.push_str(",\"idempotent_noop\":");
        self.write_bool(report.idempotent_noop);
        self.out.push_str(",\"patch_digest_blake3\":");
        self.write_hex32(&report.patch_digest_blake3);
        self.out.push_str(",\"payload_digest_blake3\":");
        self.write_hex32(&report.payload_digest_blake3);
        self.out.push_str(",\"report_digest_blake3\":");
        self.write_hex32(&report.report_digest_blake3);
        self.out.push_str(",\"schema_version\":");
        self.write_u32(report.schema_version);
        self.out.push_str(",\"stats\":");
        self.write_stats(&report.stats);
        self.out.push_str(",\"target_digest_blake3\":");
        self.write_hex32(&report.target_digest_blake3);
        self.out.push_str(",\"target_policy_epoch\":");
        self.write_u64(report.target_policy_epoch);
        self.out.push_str(",\"target_revision\":");
        self.write_u64(report.target_revision);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&report.workspace_id);
        self.out.push('}');
    }

    fn write_diagnostic_report(&mut self, report: &ModQuarantineDeltaDiagnosticReport) {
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
        self.out.push_str("],\"idempotent_noop\":");
        self.write_bool(report.idempotent_noop);
        self.out.push_str(",\"passed\":");
        self.write_bool(report.passed);
        self.out.push_str(",\"patch_digest_blake3\":");
        self.write_hex32(&report.patch_digest_blake3);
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
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&report.workspace_id);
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

    fn parse_null(&mut self) -> bool {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            true
        } else {
            false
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
        if self.parse_null() {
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

    fn parse_string_set(&mut self) -> Result<BTreeSet<String>, String> {
        let items = self.parse_array(Self::parse_string)?;
        let mut set = BTreeSet::new();
        for item in items {
            if !set.insert(item.clone()) {
                return Err(format!("duplicate set item '{item}'"));
            }
        }
        Ok(set)
    }

    fn parse_string_map(&mut self) -> Result<BTreeMap<String, String>, String> {
        let mut map = BTreeMap::new();
        self.parse_object(|p, k| {
            let v = p.parse_string()?;
            map.insert(k.to_owned(), v);
            Ok(())
        })?;
        Ok(map)
    }

    fn parse_quarantine_entry(&mut self) -> Result<ModQuarantineEntry, String> {
        let mut entry_id = None;
        let mut mod_id = None;
        let mut affected_versions = None;
        let mut status = None;
        let mut severity = None;
        let mut reason_kind = None;
        let mut reason_detail = None;
        let mut reported_by = None;
        let mut locked = None;
        let mut tags = None;
        let mut metadata = None;
        self.parse_object(|p, key| match key {
            "entry_id" => {
                entry_id = Some(p.parse_string()?);
                Ok(())
            }
            "mod_id" => {
                mod_id = Some(ModId::parse(p.parse_string()?)?);
                Ok(())
            }
            "affected_versions" => {
                affected_versions = Some(p.parse_string_set()?);
                Ok(())
            }
            "status" => {
                status = Some(ModQuarantineStatus::from_str_strict(&p.parse_string()?)?);
                Ok(())
            }
            "severity" => {
                severity = Some(ModQuarantineSeverity::from_str_strict(&p.parse_string()?)?);
                Ok(())
            }
            "reason_kind" => {
                reason_kind = Some(ModQuarantineReasonKind::from_str_strict(
                    &p.parse_string()?,
                )?);
                Ok(())
            }
            "reason_detail" => {
                reason_detail = Some(p.parse_string()?);
                Ok(())
            }
            "reported_by" => {
                reported_by = Some(p.parse_string()?);
                Ok(())
            }
            "locked" => {
                locked = Some(p.parse_bool()?);
                Ok(())
            }
            "tags" => {
                tags = Some(p.parse_string_set()?);
                Ok(())
            }
            "metadata" => {
                metadata = Some(p.parse_string_map()?);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in ModQuarantineEntry")),
        })?;
        Ok(ModQuarantineEntry {
            entry_id: entry_id.ok_or("missing field 'entry_id'")?,
            mod_id: mod_id.ok_or("missing field 'mod_id'")?,
            affected_versions: affected_versions.ok_or("missing field 'affected_versions'")?,
            status: status.ok_or("missing field 'status'")?,
            severity: severity.ok_or("missing field 'severity'")?,
            reason_kind: reason_kind.ok_or("missing field 'reason_kind'")?,
            reason_detail: reason_detail.ok_or("missing field 'reason_detail'")?,
            reported_by: reported_by.ok_or("missing field 'reported_by'")?,
            locked: locked.ok_or("missing field 'locked'")?,
            tags: tags.ok_or("missing field 'tags'")?,
            metadata: metadata.ok_or("missing field 'metadata'")?,
        })
    }

    fn parse_blocklist_entry(&mut self) -> Result<ModBlocklistEntry, String> {
        let mut rule_id = None;
        let mut scope = None;
        let mut target_value = None;
        let mut enforcement = None;
        let mut reason = None;
        let mut issued_by = None;
        let mut permanent = None;
        let mut tags = None;
        let mut metadata = None;
        self.parse_object(|p, key| match key {
            "rule_id" => {
                rule_id = Some(p.parse_string()?);
                Ok(())
            }
            "scope" => {
                scope = Some(ModBlocklistScope::from_str_strict(&p.parse_string()?)?);
                Ok(())
            }
            "target_value" => {
                target_value = Some(p.parse_string()?);
                Ok(())
            }
            "enforcement" => {
                enforcement = Some(ModBlocklistEnforcement::from_str_strict(
                    &p.parse_string()?,
                )?);
                Ok(())
            }
            "reason" => {
                reason = Some(p.parse_string()?);
                Ok(())
            }
            "issued_by" => {
                issued_by = Some(p.parse_string()?);
                Ok(())
            }
            "permanent" => {
                permanent = Some(p.parse_bool()?);
                Ok(())
            }
            "tags" => {
                tags = Some(p.parse_string_set()?);
                Ok(())
            }
            "metadata" => {
                metadata = Some(p.parse_string_map()?);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in ModBlocklistEntry")),
        })?;
        Ok(ModBlocklistEntry {
            rule_id: rule_id.ok_or("missing field 'rule_id'")?,
            scope: scope.ok_or("missing field 'scope'")?,
            target_value: target_value.ok_or("missing field 'target_value'")?,
            enforcement: enforcement.ok_or("missing field 'enforcement'")?,
            reason: reason.ok_or("missing field 'reason'")?,
            issued_by: issued_by.ok_or("missing field 'issued_by'")?,
            permanent: permanent.ok_or("missing field 'permanent'")?,
            tags: tags.ok_or("missing field 'tags'")?,
            metadata: metadata.ok_or("missing field 'metadata'")?,
        })
    }

    fn parse_snapshot(&mut self) -> Result<ModQuarantineSnapshot, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut revision = None;
        let mut policy_epoch = None;
        let mut quarantine_entries = None;
        let mut blocklist_entries = None;
        let mut protected_rule_ids = None;
        let mut snapshot_digest_blake3 = None;
        self.parse_object(|p, key| match key {
            "schema_version" => {
                schema_version = Some(p.parse_u32()?);
                Ok(())
            }
            "workspace_id" => {
                workspace_id = Some(p.parse_string()?);
                Ok(())
            }
            "revision" => {
                revision = Some(p.parse_u64()?);
                Ok(())
            }
            "policy_epoch" => {
                policy_epoch = Some(p.parse_u64()?);
                Ok(())
            }
            "quarantine_entries" => {
                let mut map = BTreeMap::new();
                p.parse_object(|p2, k| {
                    let entry = p2.parse_quarantine_entry()?;
                    map.insert(k.to_owned(), entry);
                    Ok(())
                })?;
                quarantine_entries = Some(map);
                Ok(())
            }
            "blocklist_entries" => {
                let mut map = BTreeMap::new();
                p.parse_object(|p2, k| {
                    let entry = p2.parse_blocklist_entry()?;
                    map.insert(k.to_owned(), entry);
                    Ok(())
                })?;
                blocklist_entries = Some(map);
                Ok(())
            }
            "protected_rule_ids" => {
                protected_rule_ids = Some(p.parse_string_set()?);
                Ok(())
            }
            "snapshot_digest_blake3" => {
                snapshot_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in ModQuarantineSnapshot")),
        })?;
        Ok(ModQuarantineSnapshot {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            workspace_id: workspace_id.ok_or("missing field 'workspace_id'")?,
            revision: revision.ok_or("missing field 'revision'")?,
            policy_epoch: policy_epoch.ok_or("missing field 'policy_epoch'")?,
            quarantine_entries: quarantine_entries.ok_or("missing field 'quarantine_entries'")?,
            blocklist_entries: blocklist_entries.ok_or("missing field 'blocklist_entries'")?,
            protected_rule_ids: protected_rule_ids.ok_or("missing field 'protected_rule_ids'")?,
            snapshot_digest_blake3: snapshot_digest_blake3
                .ok_or("missing field 'snapshot_digest_blake3'")?,
        })
    }

    fn parse_stats(&mut self) -> Result<ModQuarantineDeltaStats, String> {
        let mut policy_epoch_changed = None;
        let mut quarantine_added = None;
        let mut quarantine_updated = None;
        let mut quarantine_removed = None;
        let mut blocklist_added = None;
        let mut blocklist_updated = None;
        let mut blocklist_removed = None;
        let mut protected_rules_added = None;
        let mut protected_rules_removed = None;
        let mut total_operations = None;
        self.parse_object(|p, key| match key {
            "policy_epoch_changed" => {
                policy_epoch_changed = Some(p.parse_bool()?);
                Ok(())
            }
            "quarantine_added" => {
                quarantine_added = Some(p.parse_u32()?);
                Ok(())
            }
            "quarantine_updated" => {
                quarantine_updated = Some(p.parse_u32()?);
                Ok(())
            }
            "quarantine_removed" => {
                quarantine_removed = Some(p.parse_u32()?);
                Ok(())
            }
            "blocklist_added" => {
                blocklist_added = Some(p.parse_u32()?);
                Ok(())
            }
            "blocklist_updated" => {
                blocklist_updated = Some(p.parse_u32()?);
                Ok(())
            }
            "blocklist_removed" => {
                blocklist_removed = Some(p.parse_u32()?);
                Ok(())
            }
            "protected_rules_added" => {
                protected_rules_added = Some(p.parse_u32()?);
                Ok(())
            }
            "protected_rules_removed" => {
                protected_rules_removed = Some(p.parse_u32()?);
                Ok(())
            }
            "total_operations" => {
                total_operations = Some(p.parse_u32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in ModQuarantineDeltaStats"
            )),
        })?;
        Ok(ModQuarantineDeltaStats {
            policy_epoch_changed: policy_epoch_changed
                .ok_or("missing field 'policy_epoch_changed'")?,
            quarantine_added: quarantine_added.ok_or("missing field 'quarantine_added'")?,
            quarantine_updated: quarantine_updated.ok_or("missing field 'quarantine_updated'")?,
            quarantine_removed: quarantine_removed.ok_or("missing field 'quarantine_removed'")?,
            blocklist_added: blocklist_added.ok_or("missing field 'blocklist_added'")?,
            blocklist_updated: blocklist_updated.ok_or("missing field 'blocklist_updated'")?,
            blocklist_removed: blocklist_removed.ok_or("missing field 'blocklist_removed'")?,
            protected_rules_added: protected_rules_added
                .ok_or("missing field 'protected_rules_added'")?,
            protected_rules_removed: protected_rules_removed
                .ok_or("missing field 'protected_rules_removed'")?,
            total_operations: total_operations.ok_or("missing field 'total_operations'")?,
        })
    }

    fn parse_audit_summary(&mut self) -> Result<ModQuarantineAuditSummary, String> {
        let mut total_quarantine_entries = None;
        let mut active_quarantine_entries = None;
        let mut critical_quarantine_entries = None;
        let mut locked_quarantine_entries = None;
        let mut total_blocklist_rules = None;
        let mut hard_revoke_rules = None;
        let mut permanent_blocklist_rules = None;
        let mut protected_rule_count = None;
        self.parse_object(|p, key| match key {
            "total_quarantine_entries" => {
                total_quarantine_entries = Some(p.parse_u32()?);
                Ok(())
            }
            "active_quarantine_entries" => {
                active_quarantine_entries = Some(p.parse_u32()?);
                Ok(())
            }
            "critical_quarantine_entries" => {
                critical_quarantine_entries = Some(p.parse_u32()?);
                Ok(())
            }
            "locked_quarantine_entries" => {
                locked_quarantine_entries = Some(p.parse_u32()?);
                Ok(())
            }
            "total_blocklist_rules" => {
                total_blocklist_rules = Some(p.parse_u32()?);
                Ok(())
            }
            "hard_revoke_rules" => {
                hard_revoke_rules = Some(p.parse_u32()?);
                Ok(())
            }
            "permanent_blocklist_rules" => {
                permanent_blocklist_rules = Some(p.parse_u32()?);
                Ok(())
            }
            "protected_rule_count" => {
                protected_rule_count = Some(p.parse_u32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in ModQuarantineAuditSummary"
            )),
        })?;
        Ok(ModQuarantineAuditSummary {
            total_quarantine_entries: total_quarantine_entries
                .ok_or("missing field 'total_quarantine_entries'")?,
            active_quarantine_entries: active_quarantine_entries
                .ok_or("missing field 'active_quarantine_entries'")?,
            critical_quarantine_entries: critical_quarantine_entries
                .ok_or("missing field 'critical_quarantine_entries'")?,
            locked_quarantine_entries: locked_quarantine_entries
                .ok_or("missing field 'locked_quarantine_entries'")?,
            total_blocklist_rules: total_blocklist_rules
                .ok_or("missing field 'total_blocklist_rules'")?,
            hard_revoke_rules: hard_revoke_rules.ok_or("missing field 'hard_revoke_rules'")?,
            permanent_blocklist_rules: permanent_blocklist_rules
                .ok_or("missing field 'permanent_blocklist_rules'")?,
            protected_rule_count: protected_rule_count
                .ok_or("missing field 'protected_rule_count'")?,
        })
    }

    fn parse_quarantine_delta_op(&mut self) -> Result<ModQuarantineEntryDeltaOp, String> {
        let mut result = None;
        self.parse_object(|p, variant| {
            if result.is_some() {
                return Err("multiple enum variants in ModQuarantineEntryDeltaOp".to_owned());
            }
            match variant {
                "Add" => {
                    let mut after = None;
                    p.parse_object(|p2, k| match k {
                        "after" => {
                            after = Some(p2.parse_quarantine_entry()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in Add")),
                    })?;
                    result = Some(ModQuarantineEntryDeltaOp::Add {
                        after: after.ok_or("missing field 'after' in Add")?,
                    });
                    Ok(())
                }
                "Update" => {
                    let mut before = None;
                    let mut after = None;
                    p.parse_object(|p2, k| match k {
                        "before" => {
                            before = Some(p2.parse_quarantine_entry()?);
                            Ok(())
                        }
                        "after" => {
                            after = Some(p2.parse_quarantine_entry()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in Update")),
                    })?;
                    result = Some(ModQuarantineEntryDeltaOp::Update {
                        before: before.ok_or("missing field 'before' in Update")?,
                        after: after.ok_or("missing field 'after' in Update")?,
                    });
                    Ok(())
                }
                "Remove" => {
                    let mut before = None;
                    p.parse_object(|p2, k| match k {
                        "before" => {
                            before = Some(p2.parse_quarantine_entry()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in Remove")),
                    })?;
                    result = Some(ModQuarantineEntryDeltaOp::Remove {
                        before: before.ok_or("missing field 'before' in Remove")?,
                    });
                    Ok(())
                }
                other => Err(format!(
                    "unknown ModQuarantineEntryDeltaOp variant '{other}'"
                )),
            }
        })?;
        result.ok_or_else(|| "empty ModQuarantineEntryDeltaOp object".to_owned())
    }

    fn parse_quarantine_delta(&mut self) -> Result<ModQuarantineEntryDelta, String> {
        let mut entry_id = None;
        let mut op = None;
        self.parse_object(|p, field| match field {
            "entry_id" => {
                entry_id = Some(p.parse_string()?);
                Ok(())
            }
            "op" => {
                op = Some(p.parse_quarantine_delta_op()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in ModQuarantineEntryDelta"
            )),
        })?;
        Ok(ModQuarantineEntryDelta {
            entry_id: entry_id.ok_or("missing field 'entry_id'")?,
            op: op.ok_or("missing field 'op'")?,
        })
    }

    fn parse_blocklist_delta_op(&mut self) -> Result<ModBlocklistEntryDeltaOp, String> {
        let mut result = None;
        self.parse_object(|p, variant| {
            if result.is_some() {
                return Err("multiple enum variants in ModBlocklistEntryDeltaOp".to_owned());
            }
            match variant {
                "Add" => {
                    let mut after = None;
                    p.parse_object(|p2, k| match k {
                        "after" => {
                            after = Some(p2.parse_blocklist_entry()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in Add")),
                    })?;
                    result = Some(ModBlocklistEntryDeltaOp::Add {
                        after: after.ok_or("missing field 'after' in Add")?,
                    });
                    Ok(())
                }
                "Update" => {
                    let mut before = None;
                    let mut after = None;
                    p.parse_object(|p2, k| match k {
                        "before" => {
                            before = Some(p2.parse_blocklist_entry()?);
                            Ok(())
                        }
                        "after" => {
                            after = Some(p2.parse_blocklist_entry()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in Update")),
                    })?;
                    result = Some(ModBlocklistEntryDeltaOp::Update {
                        before: before.ok_or("missing field 'before' in Update")?,
                        after: after.ok_or("missing field 'after' in Update")?,
                    });
                    Ok(())
                }
                "Remove" => {
                    let mut before = None;
                    p.parse_object(|p2, k| match k {
                        "before" => {
                            before = Some(p2.parse_blocklist_entry()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in Remove")),
                    })?;
                    result = Some(ModBlocklistEntryDeltaOp::Remove {
                        before: before.ok_or("missing field 'before' in Remove")?,
                    });
                    Ok(())
                }
                other => Err(format!(
                    "unknown ModBlocklistEntryDeltaOp variant '{other}'"
                )),
            }
        })?;
        result.ok_or_else(|| "empty ModBlocklistEntryDeltaOp object".to_owned())
    }

    fn parse_blocklist_delta(&mut self) -> Result<ModBlocklistEntryDelta, String> {
        let mut rule_id = None;
        let mut op = None;
        self.parse_object(|p, field| match field {
            "rule_id" => {
                rule_id = Some(p.parse_string()?);
                Ok(())
            }
            "op" => {
                op = Some(p.parse_blocklist_delta_op()?);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in ModBlocklistEntryDelta")),
        })?;
        Ok(ModBlocklistEntryDelta {
            rule_id: rule_id.ok_or("missing field 'rule_id'")?,
            op: op.ok_or("missing field 'op'")?,
        })
    }

    fn parse_protected_rule_delta(&mut self) -> Result<ModQuarantineProtectedRuleDelta, String> {
        let mut rule_id = None;
        let mut op = None;
        self.parse_object(|p, field| match field {
            "rule_id" => {
                rule_id = Some(p.parse_string()?);
                Ok(())
            }
            "op" => {
                op = Some(ModQuarantineProtectedRuleDeltaOp::from_str_strict(
                    &p.parse_string()?,
                )?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in ModQuarantineProtectedRuleDelta"
            )),
        })?;
        Ok(ModQuarantineProtectedRuleDelta {
            rule_id: rule_id.ok_or("missing field 'rule_id'")?,
            op: op.ok_or("missing field 'op'")?,
        })
    }

    fn parse_patch(&mut self) -> Result<ModQuarantineDeltaPatch, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut base_revision = None;
        let mut target_revision = None;
        let mut base_policy_epoch = None;
        let mut target_policy_epoch = None;
        let mut base_digest_blake3 = None;
        let mut target_digest_blake3 = None;
        let mut quarantine_deltas = None;
        let mut blocklist_deltas = None;
        let mut protected_rule_deltas = None;
        let mut stats = None;
        let mut payload_digest_blake3 = None;
        let mut patch_digest_blake3 = None;
        self.parse_object(|p, key| match key {
            "schema_version" => {
                schema_version = Some(p.parse_u32()?);
                Ok(())
            }
            "workspace_id" => {
                workspace_id = Some(p.parse_string()?);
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
            "base_policy_epoch" => {
                base_policy_epoch = Some(p.parse_u64()?);
                Ok(())
            }
            "target_policy_epoch" => {
                target_policy_epoch = Some(p.parse_u64()?);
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
            "quarantine_deltas" => {
                quarantine_deltas = Some(p.parse_array(Self::parse_quarantine_delta)?);
                Ok(())
            }
            "blocklist_deltas" => {
                blocklist_deltas = Some(p.parse_array(Self::parse_blocklist_delta)?);
                Ok(())
            }
            "protected_rule_deltas" => {
                protected_rule_deltas = Some(p.parse_array(Self::parse_protected_rule_delta)?);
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
            other => Err(format!(
                "unknown field '{other}' in ModQuarantineDeltaPatch"
            )),
        })?;
        Ok(ModQuarantineDeltaPatch {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            workspace_id: workspace_id.ok_or("missing field 'workspace_id'")?,
            base_revision: base_revision.ok_or("missing field 'base_revision'")?,
            target_revision: target_revision.ok_or("missing field 'target_revision'")?,
            base_policy_epoch: base_policy_epoch.ok_or("missing field 'base_policy_epoch'")?,
            target_policy_epoch: target_policy_epoch
                .ok_or("missing field 'target_policy_epoch'")?,
            base_digest_blake3: base_digest_blake3.ok_or("missing field 'base_digest_blake3'")?,
            target_digest_blake3: target_digest_blake3
                .ok_or("missing field 'target_digest_blake3'")?,
            quarantine_deltas: quarantine_deltas.ok_or("missing field 'quarantine_deltas'")?,
            blocklist_deltas: blocklist_deltas.ok_or("missing field 'blocklist_deltas'")?,
            protected_rule_deltas: protected_rule_deltas
                .ok_or("missing field 'protected_rule_deltas'")?,
            stats: stats.ok_or("missing field 'stats'")?,
            payload_digest_blake3: payload_digest_blake3
                .ok_or("missing field 'payload_digest_blake3'")?,
            patch_digest_blake3: patch_digest_blake3
                .ok_or("missing field 'patch_digest_blake3'")?,
        })
    }

    fn parse_rollback_plan(&mut self) -> Result<ModQuarantineDeltaRollbackPlan, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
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
            "workspace_id" => {
                workspace_id = Some(p.parse_string()?);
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
                "unknown field '{other}' in ModQuarantineDeltaRollbackPlan"
            )),
        })?;
        Ok(ModQuarantineDeltaRollbackPlan {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            workspace_id: workspace_id.ok_or("missing field 'workspace_id'")?,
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

    fn parse_verification_report(
        &mut self,
    ) -> Result<ModQuarantineDeltaVerificationReport, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut base_revision = None;
        let mut target_revision = None;
        let mut base_policy_epoch = None;
        let mut target_policy_epoch = None;
        let mut base_digest_blake3 = None;
        let mut target_digest_blake3 = None;
        let mut payload_digest_blake3 = None;
        let mut patch_digest_blake3 = None;
        let mut idempotent_noop = None;
        let mut stats = None;
        let mut audit_summary = None;
        let mut report_digest_blake3 = None;
        self.parse_object(|p, key| match key {
            "schema_version" => {
                schema_version = Some(p.parse_u32()?);
                Ok(())
            }
            "workspace_id" => {
                workspace_id = Some(p.parse_string()?);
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
            "base_policy_epoch" => {
                base_policy_epoch = Some(p.parse_u64()?);
                Ok(())
            }
            "target_policy_epoch" => {
                target_policy_epoch = Some(p.parse_u64()?);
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
            "idempotent_noop" => {
                idempotent_noop = Some(p.parse_bool()?);
                Ok(())
            }
            "stats" => {
                stats = Some(p.parse_stats()?);
                Ok(())
            }
            "audit_summary" => {
                audit_summary = Some(p.parse_audit_summary()?);
                Ok(())
            }
            "report_digest_blake3" => {
                report_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in ModQuarantineDeltaVerificationReport"
            )),
        })?;
        Ok(ModQuarantineDeltaVerificationReport {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            workspace_id: workspace_id.ok_or("missing field 'workspace_id'")?,
            base_revision: base_revision.ok_or("missing field 'base_revision'")?,
            target_revision: target_revision.ok_or("missing field 'target_revision'")?,
            base_policy_epoch: base_policy_epoch.ok_or("missing field 'base_policy_epoch'")?,
            target_policy_epoch: target_policy_epoch
                .ok_or("missing field 'target_policy_epoch'")?,
            base_digest_blake3: base_digest_blake3.ok_or("missing field 'base_digest_blake3'")?,
            target_digest_blake3: target_digest_blake3
                .ok_or("missing field 'target_digest_blake3'")?,
            payload_digest_blake3: payload_digest_blake3
                .ok_or("missing field 'payload_digest_blake3'")?,
            patch_digest_blake3: patch_digest_blake3
                .ok_or("missing field 'patch_digest_blake3'")?,
            idempotent_noop: idempotent_noop.ok_or("missing field 'idempotent_noop'")?,
            stats: stats.ok_or("missing field 'stats'")?,
            audit_summary: audit_summary.ok_or("missing field 'audit_summary'")?,
            report_digest_blake3: report_digest_blake3
                .ok_or("missing field 'report_digest_blake3'")?,
        })
    }

    fn parse_diagnostic(&mut self) -> Result<ModQuarantineDeltaDiagnostic, String> {
        let mut severity = None;
        let mut code = None;
        let mut target_key = None;
        let mut message = None;
        self.parse_object(|p, key| match key {
            "severity" => {
                severity = Some(ModQuarantineDeltaDiagnosticSeverity::from_str_strict(
                    &p.parse_string()?,
                )?);
                Ok(())
            }
            "code" => {
                code = Some(ModQuarantineDeltaDiagnosticCode::from_str_strict(
                    &p.parse_string()?,
                )?);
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
                "unknown field '{other}' in ModQuarantineDeltaDiagnostic"
            )),
        })?;
        Ok(ModQuarantineDeltaDiagnostic {
            severity: severity.ok_or("missing field 'severity'")?,
            code: code.ok_or("missing field 'code'")?,
            target_key: target_key.ok_or("missing field 'target_key'")?,
            message: message.ok_or("missing field 'message'")?,
        })
    }

    fn parse_diagnostic_summary(&mut self) -> Result<ModQuarantineDeltaDiagnosticSummary, String> {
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
                "unknown field '{other}' in ModQuarantineDeltaDiagnosticSummary"
            )),
        })?;
        Ok(ModQuarantineDeltaDiagnosticSummary {
            error_count: error_count.ok_or("missing field 'error_count'")?,
            warning_count: warning_count.ok_or("missing field 'warning_count'")?,
            info_count: info_count.ok_or("missing field 'info_count'")?,
        })
    }

    fn parse_diagnostic_report(&mut self) -> Result<ModQuarantineDeltaDiagnosticReport, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut base_revision = None;
        let mut target_revision = None;
        let mut base_digest_blake3 = None;
        let mut patch_digest_blake3 = None;
        let mut passed = None;
        let mut idempotent_noop = None;
        let mut summary = None;
        let mut diagnostics = None;
        let mut report_digest_blake3 = None;
        self.parse_object(|p, key| match key {
            "schema_version" => {
                schema_version = Some(p.parse_u32()?);
                Ok(())
            }
            "workspace_id" => {
                workspace_id = Some(p.parse_string()?);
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
            "idempotent_noop" => {
                idempotent_noop = Some(p.parse_bool()?);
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
                "unknown field '{other}' in ModQuarantineDeltaDiagnosticReport"
            )),
        })?;
        Ok(ModQuarantineDeltaDiagnosticReport {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            workspace_id: workspace_id.ok_or("missing field 'workspace_id'")?,
            base_revision: base_revision.ok_or("missing field 'base_revision'")?,
            target_revision: target_revision.ok_or("missing field 'target_revision'")?,
            base_digest_blake3: base_digest_blake3.ok_or("missing field 'base_digest_blake3'")?,
            patch_digest_blake3: patch_digest_blake3
                .ok_or("missing field 'patch_digest_blake3'")?,
            passed: passed.ok_or("missing field 'passed'")?,
            idempotent_noop: idempotent_noop.ok_or("missing field 'idempotent_noop'")?,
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

    fn mid(raw: &str) -> ModId {
        ModId::parse(raw).expect("valid mod id")
    }

    fn hex64(byte: u8) -> String {
        encode_hex32(&[byte; 32])
    }

    fn base_snapshot() -> ModQuarantineSnapshot {
        let q_locked = ModQuarantineEntry::new(
            "q_sandbox_01",
            mid("rogue.script_mod"),
            ModQuarantineSeverity::Critical,
            ModQuarantineReasonKind::SandboxViolation,
            "attempted forbidden host filesystem traversal",
            "sec.automaton",
        )
        .with_status(ModQuarantineStatus::Active)
        .with_locked(true)
        .with_affected_version("1.2.0")
        .with_tag("sandbox")
        .with_metadata("ticket", "SEC-101");

        let q_open = ModQuarantineEntry::new(
            "q_crash_02",
            mid("community.shader_tweaks"),
            ModQuarantineSeverity::Medium,
            ModQuarantineReasonKind::CrashLoop,
            "repeated crash on level transition",
            "qa.triage",
        )
        .with_status(ModQuarantineStatus::UnderReview)
        .with_affected_version("0.9.1")
        .with_tag("stability");

        let b_perm = ModBlocklistEntry::new(
            "rule_perm_01",
            ModBlocklistScope::ModId,
            "malware.trojan",
            ModBlocklistEnforcement::HardRevoke,
            "confirmed malicious payload",
            "sec.council",
        )
        .with_permanent(true)
        .with_tag("critical");

        let b_soft = ModBlocklistEntry::new(
            "rule_warn_02",
            ModBlocklistScope::ContentDigest,
            hex64(0xab),
            ModBlocklistEnforcement::WarnOnly,
            "unverified repackaged archive",
            "sec.scanner",
        );

        ModQuarantineSnapshot::builder("game.survivor_security", 1)
            .policy_epoch(1)
            .quarantine_entry(q_locked)
            .quarantine_entry(q_open)
            .blocklist_entry(b_perm)
            .blocklist_entry(b_soft)
            .protected_rule_id("rule_perm_01")
            .build()
            .expect("base snapshot builds")
    }

    fn target_snapshot() -> ModQuarantineSnapshot {
        let q_locked = ModQuarantineEntry::new(
            "q_sandbox_01",
            mid("rogue.script_mod"),
            ModQuarantineSeverity::Critical,
            ModQuarantineReasonKind::SandboxViolation,
            "attempted forbidden host filesystem traversal",
            "sec.automaton",
        )
        .with_status(ModQuarantineStatus::Active)
        .with_locked(true)
        .with_affected_version("1.2.0")
        .with_tag("sandbox")
        .with_metadata("ticket", "SEC-101");

        let q_open_updated = ModQuarantineEntry::new(
            "q_crash_02",
            mid("community.shader_tweaks"),
            ModQuarantineSeverity::Low,
            ModQuarantineReasonKind::CrashLoop,
            "hotfix verified, releasing from hold",
            "qa.triage",
        )
        .with_status(ModQuarantineStatus::Released)
        .with_affected_version("0.9.1")
        .with_tag("stability")
        .with_tag("verified");

        let q_added = ModQuarantineEntry::new(
            "q_cap_03",
            mid("audio.overdrive"),
            ModQuarantineSeverity::High,
            ModQuarantineReasonKind::CapabilityAbuse,
            "undeclared audio device capture request",
            "sec.automaton",
        )
        .with_status(ModQuarantineStatus::Active)
        .with_affected_version("2.0.0");

        let b_perm = ModBlocklistEntry::new(
            "rule_perm_01",
            ModBlocklistScope::ModId,
            "malware.trojan",
            ModBlocklistEnforcement::HardRevoke,
            "confirmed malicious payload",
            "sec.council",
        )
        .with_permanent(true)
        .with_tag("critical");

        let b_added = ModBlocklistEntry::new(
            "rule_pub_03",
            ModBlocklistScope::PublisherKey,
            "pub:revoked-key-2026",
            ModBlocklistEnforcement::BlockLoad,
            "compromised signing key",
            "sec.council",
        )
        .with_tag("revocation");

        ModQuarantineSnapshot::builder("game.survivor_security", 2)
            .policy_epoch(2)
            .quarantine_entry(q_locked)
            .quarantine_entry(q_open_updated)
            .quarantine_entry(q_added)
            .blocklist_entry(b_perm)
            .blocklist_entry(b_added)
            .protected_rule_id("rule_perm_01")
            .build()
            .expect("target snapshot builds")
    }

    #[test]
    fn unit_plan_verify_apply_idempotent_and_rollback_roundtrip() {
        let base = base_snapshot();
        let target = target_snapshot();
        let (patch, planned_rb) =
            plan_mod_quarantine_delta_with_rollback(&base, &target).expect("plan");
        assert!(patch.verify_self_digest());
        assert!(planned_rb.verify_self_digest());
        assert!(patch.stats.policy_epoch_changed);
        assert_eq!(patch.stats.quarantine_added, 1);
        assert_eq!(patch.stats.quarantine_updated, 1);
        assert_eq!(patch.stats.quarantine_removed, 0);
        assert_eq!(patch.stats.blocklist_added, 1);
        assert_eq!(patch.stats.blocklist_removed, 1);
        assert_eq!(patch.stats.total_operations, 5);

        let diag = preflight_mod_quarantine_delta(&base, &patch);
        assert!(diag.passed, "diagnostics: {:?}", diag.diagnostics);
        assert!(!diag.idempotent_noop);
        assert!(diag.verify_self_digest());
        assert_eq!(diag, diagnose_mod_quarantine_delta(&base, &patch));

        let receipt = verify_mod_quarantine_delta(&base, &patch).expect("verify");
        assert!(receipt.verify_self_digest());
        assert_eq!(receipt.audit_summary, target.audit_summary());
        assert_eq!(receipt.audit_summary.active_quarantine_entries, 2);
        assert_eq!(receipt.audit_summary.hard_revoke_rules, 1);

        let mut working = base.clone();
        let outcome = apply_mod_quarantine_delta(&mut working, &patch).expect("apply");
        assert_eq!(working, target);
        assert!(!outcome.idempotent_noop);
        assert_eq!(outcome.rollback_plan, planned_rb);
        assert_eq!(outcome.verification_report, receipt);

        let replay_opts = ModQuarantineDeltaPreflightOptions {
            allow_idempotent_replay: true,
            ..ModQuarantineDeltaPreflightOptions::default()
        };
        let replay_out =
            apply_mod_quarantine_delta_with_options(&mut working, &patch, &replay_opts)
                .expect("idempotent replay");
        assert!(replay_out.idempotent_noop);
        assert_eq!(working, target);

        let rb_receipt = apply_mod_quarantine_delta_rollback(&mut working, &outcome.rollback_plan)
            .expect("rollback");
        assert!(rb_receipt.verify_self_digest());
        assert_eq!(working, base);
    }

    #[test]
    fn unit_locked_entry_and_permanent_rule_guards_are_zero_side_effect() {
        let base = base_snapshot();
        let mut target_builder =
            ModQuarantineSnapshot::builder("game.survivor_security", 2).policy_epoch(2);
        let mut relaxed_rule = base
            .blocklist_entries
            .get("rule_perm_01")
            .expect("perm rule")
            .clone();
        relaxed_rule.enforcement = ModBlocklistEnforcement::WarnOnly;
        relaxed_rule.permanent = false;
        target_builder = target_builder.blocklist_entry(relaxed_rule);
        target_builder = target_builder.protected_rule_id("rule_perm_01");
        let target = target_builder.build().expect("target builds");
        let patch = plan_mod_quarantine_delta(&base, &target).expect("plan");

        let diag = preflight_mod_quarantine_delta(&base, &patch);
        assert!(!diag.passed);
        assert!(diag.has_code(ModQuarantineDeltaDiagnosticCode::LockedQuarantineMutationDenied));
        assert!(
            diag.has_code(ModQuarantineDeltaDiagnosticCode::PermanentBlocklistRelaxationDenied)
        );

        let mut working = base.clone();
        let err = apply_mod_quarantine_delta(&mut working, &patch).expect_err("must fail");
        assert!(matches!(
            err,
            ModQuarantineDeltaError::PreflightFailed { .. }
        ));
        assert_eq!(working, base);

        let mut approved = ModQuarantineDeltaPreflightOptions::default();
        approved
            .approved_locked_entry_ids
            .insert("q_sandbox_01".to_owned());
        approved
            .approved_permanent_rule_ids
            .insert("rule_perm_01".to_owned());
        let outcome =
            apply_mod_quarantine_delta_with_options(&mut working, &patch, &approved).expect("ok");
        assert_eq!(working, target);
        apply_mod_quarantine_delta_rollback(&mut working, &outcome.rollback_plan)
            .expect("rollback");
        assert_eq!(working, base);
    }

    #[test]
    fn unit_conflict_detection_between_concurrent_patches() {
        let base = base_snapshot();
        let target_a = target_snapshot();

        let mut alt_entry = base
            .quarantine_entries
            .get("q_crash_02")
            .expect("q_crash_02")
            .clone();
        alt_entry.status = ModQuarantineStatus::EscalatedToBlocklist;
        let target_b = ModQuarantineSnapshot::builder("game.survivor_security", 2)
            .policy_epoch(3)
            .quarantine_entry(
                base.quarantine_entries
                    .get("q_sandbox_01")
                    .expect("q_sandbox_01")
                    .clone(),
            )
            .quarantine_entry(alt_entry)
            .blocklist_entry(
                base.blocklist_entries
                    .get("rule_perm_01")
                    .expect("rule_perm_01")
                    .clone(),
            )
            .blocklist_entry(
                base.blocklist_entries
                    .get("rule_warn_02")
                    .expect("rule_warn_02")
                    .clone(),
            )
            .protected_rule_id("rule_perm_01")
            .build()
            .expect("target b");

        let patch_a = plan_mod_quarantine_delta(&base, &target_a).expect("patch a");
        let patch_b = plan_mod_quarantine_delta(&base, &target_b).expect("patch b");

        let report = detect_mod_quarantine_patch_conflicts(&patch_a, &patch_b);
        assert!(!report.is_conflict_free);
        assert!(report.verify_self_digest());
        assert!(report.has_conflict_kind(ModQuarantineConflictKind::PolicyEpochConflict));
        assert!(report.has_conflict_kind(ModQuarantineConflictKind::QuarantineEntryConflict));
    }

    #[test]
    fn unit_ron_and_json_roundtrip_with_buffer_reuse() {
        let base = base_snapshot();
        let target = target_snapshot();
        let (patch, rb) = plan_mod_quarantine_delta_with_rollback(&base, &target).expect("plan");
        let diag = preflight_mod_quarantine_delta(&base, &patch);
        let receipt = verify_mod_quarantine_delta(&base, &patch).expect("verify");

        let mut ron_buf = String::from("stale");
        let mut json_buf = String::from("stale");

        base.to_canonical_ron_into(&mut ron_buf).expect("snap ron");
        assert!(!ron_buf.contains('\r'));
        assert_eq!(
            ModQuarantineSnapshot::from_ron_str(&ron_buf).expect("parse"),
            base
        );
        base.to_deterministic_json_into(&mut json_buf);
        assert_eq!(
            ModQuarantineSnapshot::from_json_str(&json_buf).expect("parse"),
            base
        );

        patch
            .to_canonical_ron_into(&mut ron_buf)
            .expect("patch ron");
        assert_eq!(
            ModQuarantineDeltaPatch::from_ron_str(&ron_buf).expect("parse"),
            patch
        );
        patch.to_deterministic_json_into(&mut json_buf);
        assert_eq!(
            ModQuarantineDeltaPatch::from_json_str(&json_buf).expect("parse"),
            patch
        );

        rb.to_canonical_ron_into(&mut ron_buf).expect("rb ron");
        assert_eq!(
            ModQuarantineDeltaRollbackPlan::from_ron_str(&ron_buf).expect("parse"),
            rb
        );
        rb.to_deterministic_json_into(&mut json_buf);
        assert_eq!(
            ModQuarantineDeltaRollbackPlan::from_json_str(&json_buf).expect("parse"),
            rb
        );

        receipt
            .to_canonical_ron_into(&mut ron_buf)
            .expect("receipt ron");
        assert_eq!(
            ModQuarantineDeltaVerificationReport::from_ron_str(&ron_buf).expect("parse"),
            receipt
        );
        receipt.to_deterministic_json_into(&mut json_buf);
        assert_eq!(
            ModQuarantineDeltaVerificationReport::from_json_str(&json_buf).expect("parse"),
            receipt
        );

        diag.to_canonical_ron_into(&mut ron_buf).expect("diag ron");
        assert_eq!(
            ModQuarantineDeltaDiagnosticReport::from_ron_str(&ron_buf).expect("parse"),
            diag
        );
        diag.to_deterministic_json_into(&mut json_buf);
        assert_eq!(
            ModQuarantineDeltaDiagnosticReport::from_json_str(&json_buf).expect("parse"),
            diag
        );
    }
}
