use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::{Builder, NamedTempFile};

use crate::canonical_ron::{canonical_pretty_config, validate_ron_text_safety};
use crate::envelope::{DEFAULT_MAX_NESTING_DEPTH, encode_hex};
use crate::error::PersistError;
use crate::mod_fingerprint::{DIGEST_HEX_LEN, validate_mod_id, validate_mod_version};

pub const MOD_QUARANTINE_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;
pub const MOD_QUARANTINE_DELTA_PATCH_STORE_DIR_NAME: &str = "mod_quarantine_delta_patches";
pub const MOD_QUARANTINE_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_mod_quarantine_delta_patch.ron";
pub const MOD_QUARANTINE_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
pub const MOD_QUARANTINE_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
pub const MOD_QUARANTINE_DELTA_PATCH_FILE_EXTENSION: &str = "ron";
pub const MOD_QUARANTINE_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
pub const MOD_QUARANTINE_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
pub const MOD_QUARANTINE_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";
pub const MOD_QUARANTINE_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;
pub const MOD_QUARANTINE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_QUARANTINE_ENTRIES: usize = 512;
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_BLOCKLIST_ENTRIES: usize = 1024;
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_DELTAS: usize = 2048;
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;
pub const MOD_QUARANTINE_DELTA_PATCH_MIN_ID_LEN: usize = 3;
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_ID_LEN: usize = 64;
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN: usize = 128;
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_TEXT_LEN: usize = 512;
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_ACTOR_LEN: usize = 128;
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_TARGET_VALUE_LEN: usize = 128;
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_AFFECTED_VERSIONS: usize = 64;
pub const MOD_QUARANTINE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_quarantine_baseline.v1\0";
pub const MOD_QUARANTINE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_quarantine_delta_patch.payload.v1\0";
pub const MOD_QUARANTINE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_quarantine_delta_patch.snapshot.v1\0";
pub const MOD_QUARANTINE_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_quarantine_delta_patch.diff.v1\0";

const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_KV_COUNT: usize = 64;
const MAX_KV_KEY_LEN: usize = 64;
const MAX_KV_VALUE_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModQuarantineDeltaStatus {
    Active,
    UnderReview,
    Released,
    EscalatedToBlocklist,
}

impl ModQuarantineDeltaStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::UnderReview => "UnderReview",
            Self::Released => "Released",
            Self::EscalatedToBlocklist => "EscalatedToBlocklist",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Active" => Some(Self::Active),
            "UnderReview" => Some(Self::UnderReview),
            "Released" => Some(Self::Released),
            "EscalatedToBlocklist" => Some(Self::EscalatedToBlocklist),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModQuarantineDeltaSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl ModQuarantineDeltaSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Low" => Some(Self::Low),
            "Medium" => Some(Self::Medium),
            "High" => Some(Self::High),
            "Critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModQuarantineDeltaReasonKind {
    IntegrityMismatch,
    SandboxViolation,
    CapabilityAbuse,
    DependencyConflict,
    CrashLoop,
    ManualHold,
}

impl ModQuarantineDeltaReasonKind {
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

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "IntegrityMismatch" => Some(Self::IntegrityMismatch),
            "SandboxViolation" => Some(Self::SandboxViolation),
            "CapabilityAbuse" => Some(Self::CapabilityAbuse),
            "DependencyConflict" => Some(Self::DependencyConflict),
            "CrashLoop" => Some(Self::CrashLoop),
            "ManualHold" => Some(Self::ManualHold),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModQuarantineDeltaBlocklistScope {
    ModId,
    ContentDigest,
    PublisherKey,
}

impl ModQuarantineDeltaBlocklistScope {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModId => "ModId",
            Self::ContentDigest => "ContentDigest",
            Self::PublisherKey => "PublisherKey",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "ModId" => Some(Self::ModId),
            "ContentDigest" => Some(Self::ContentDigest),
            "PublisherKey" => Some(Self::PublisherKey),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModQuarantineDeltaBlocklistEnforcement {
    WarnOnly,
    BlockLoad,
    HardRevoke,
}

impl ModQuarantineDeltaBlocklistEnforcement {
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

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "WarnOnly" => Some(Self::WarnOnly),
            "BlockLoad" => Some(Self::BlockLoad),
            "HardRevoke" => Some(Self::HardRevoke),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaEntryRecord {
    pub entry_id: String,
    pub mod_id: String,
    pub affected_versions: BTreeSet<String>,
    pub status: ModQuarantineDeltaStatus,
    pub severity: ModQuarantineDeltaSeverity,
    pub reason_kind: ModQuarantineDeltaReasonKind,
    pub reason_detail: String,
    pub reported_by: String,
    pub locked: bool,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

impl ModQuarantineDeltaEntryRecord {
    pub fn new(
        entry_id: impl Into<String>,
        mod_id: impl Into<String>,
        severity: ModQuarantineDeltaSeverity,
        reason_kind: ModQuarantineDeltaReasonKind,
        reason_detail: impl Into<String>,
        reported_by: impl Into<String>,
    ) -> Result<Self, ModQuarantineDeltaPatchStoreError> {
        let record = Self {
            entry_id: entry_id.into(),
            mod_id: mod_id.into(),
            affected_versions: BTreeSet::new(),
            status: ModQuarantineDeltaStatus::Active,
            severity,
            reason_kind,
            reason_detail: reason_detail.into(),
            reported_by: reported_by.into(),
            locked: false,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        };
        record.validate()?;
        Ok(record)
    }

    #[must_use]
    pub const fn with_status(mut self, status: ModQuarantineDeltaStatus) -> Self {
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

    pub fn validate(&self) -> Result<(), ModQuarantineDeltaPatchStoreError> {
        validate_mod_quarantine_entry_id(&self.entry_id)?;
        validate_mod_id(&self.mod_id).map_err(|err| {
            ModQuarantineDeltaPatchStoreError::InvalidField {
                field: "quarantine_entry.mod_id",
                reason: err.to_string(),
            }
        })?;
        if self.affected_versions.len() > MOD_QUARANTINE_DELTA_PATCH_MAX_AFFECTED_VERSIONS {
            return Err(ModQuarantineDeltaPatchStoreError::LimitExceeded {
                field: "quarantine_entry.affected_versions",
                actual: self.affected_versions.len(),
                max_allowed: MOD_QUARANTINE_DELTA_PATCH_MAX_AFFECTED_VERSIONS,
            });
        }
        for ver in &self.affected_versions {
            validate_mod_version(ver).map_err(|err| {
                ModQuarantineDeltaPatchStoreError::InvalidField {
                    field: "quarantine_entry.affected_versions",
                    reason: format!("invalid SemVer {ver:?}: {err}"),
                }
            })?;
        }
        validate_required_text(
            "quarantine_entry.reason_detail",
            &self.reason_detail,
            MOD_QUARANTINE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        validate_required_text(
            "quarantine_entry.reported_by",
            &self.reported_by,
            MOD_QUARANTINE_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_tags("quarantine_entry.tags", &self.tags)?;
        validate_metadata_map("quarantine_entry.metadata", &self.metadata)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaBlocklistRuleRecord {
    pub rule_id: String,
    pub scope: ModQuarantineDeltaBlocklistScope,
    pub target_value: String,
    pub enforcement: ModQuarantineDeltaBlocklistEnforcement,
    pub reason: String,
    pub issued_by: String,
    pub permanent: bool,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

impl ModQuarantineDeltaBlocklistRuleRecord {
    pub fn new(
        rule_id: impl Into<String>,
        scope: ModQuarantineDeltaBlocklistScope,
        target_value: impl Into<String>,
        enforcement: ModQuarantineDeltaBlocklistEnforcement,
        reason: impl Into<String>,
        issued_by: impl Into<String>,
    ) -> Result<Self, ModQuarantineDeltaPatchStoreError> {
        let record = Self {
            rule_id: rule_id.into(),
            scope,
            target_value: target_value.into(),
            enforcement,
            reason: reason.into(),
            issued_by: issued_by.into(),
            permanent: false,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        };
        record.validate()?;
        Ok(record)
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

    pub fn validate(&self) -> Result<(), ModQuarantineDeltaPatchStoreError> {
        validate_mod_quarantine_rule_id(&self.rule_id)?;
        validate_blocklist_target(self.scope, &self.target_value)?;
        validate_required_text(
            "blocklist_rule.reason",
            &self.reason,
            MOD_QUARANTINE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        validate_required_text(
            "blocklist_rule.issued_by",
            &self.issued_by,
            MOD_QUARANTINE_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_tags("blocklist_rule.tags", &self.tags)?;
        validate_metadata_map("blocklist_rule.metadata", &self.metadata)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineBaselineSnapshot {
    pub workspace_id: String,
    pub revision: u64,
    pub policy_epoch: u64,
    pub quarantine_entries: BTreeMap<String, ModQuarantineDeltaEntryRecord>,
    pub blocklist_entries: BTreeMap<String, ModQuarantineDeltaBlocklistRuleRecord>,
    pub protected_rule_ids: BTreeSet<String>,
}

impl ModQuarantineBaselineSnapshot {
    pub fn validate(&self) -> Result<(), ModQuarantineDeltaPatchStoreError> {
        validate_workspace_id(&self.workspace_id)?;
        if self.revision == 0 {
            return Err(ModQuarantineDeltaPatchStoreError::InvalidSequence {
                field: "revision",
                value: self.revision,
            });
        }
        if self.policy_epoch == 0 {
            return Err(ModQuarantineDeltaPatchStoreError::InvalidSequence {
                field: "policy_epoch",
                value: self.policy_epoch,
            });
        }
        if self.quarantine_entries.len() > MOD_QUARANTINE_DELTA_PATCH_MAX_QUARANTINE_ENTRIES {
            return Err(ModQuarantineDeltaPatchStoreError::LimitExceeded {
                field: "quarantine_entries",
                actual: self.quarantine_entries.len(),
                max_allowed: MOD_QUARANTINE_DELTA_PATCH_MAX_QUARANTINE_ENTRIES,
            });
        }
        if self.blocklist_entries.len() > MOD_QUARANTINE_DELTA_PATCH_MAX_BLOCKLIST_ENTRIES {
            return Err(ModQuarantineDeltaPatchStoreError::LimitExceeded {
                field: "blocklist_entries",
                actual: self.blocklist_entries.len(),
                max_allowed: MOD_QUARANTINE_DELTA_PATCH_MAX_BLOCKLIST_ENTRIES,
            });
        }
        for (key, entry) in &self.quarantine_entries {
            if key != &entry.entry_id {
                return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                    field: "quarantine_entries",
                    reason: format!(
                        "map key {key:?} does not match entry.entry_id {:?}",
                        entry.entry_id
                    ),
                });
            }
            entry.validate()?;
        }
        for (key, rule) in &self.blocklist_entries {
            if key != &rule.rule_id {
                return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                    field: "blocklist_entries",
                    reason: format!(
                        "map key {key:?} does not match rule.rule_id {:?}",
                        rule.rule_id
                    ),
                });
            }
            rule.validate()?;
        }
        for rule_id in &self.protected_rule_ids {
            validate_mod_quarantine_rule_id(rule_id)?;
            if !self.blocklist_entries.contains_key(rule_id) {
                return Err(
                    ModQuarantineDeltaPatchStoreError::DanglingProtectedRuleReference {
                        rule_id: rule_id.clone(),
                    },
                );
            }
        }
        Ok(())
    }

    pub fn compute_digest_hex(&self) -> Result<String, ModQuarantineDeltaPatchStoreError> {
        self.validate()?;
        let encoded =
            ron::ser::to_string_pretty(self, canonical_pretty_config()).map_err(|err| {
                ModQuarantineDeltaPatchStoreError::RonCodec {
                    context: String::from("ModQuarantineBaselineSnapshot::compute_digest_hex"),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            MOD_QUARANTINE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    #[must_use]
    pub fn is_mod_quarantined(&self, mod_id: &str) -> bool {
        self.quarantine_entries.values().any(|entry| {
            entry.mod_id == mod_id
                && matches!(
                    entry.status,
                    ModQuarantineDeltaStatus::Active | ModQuarantineDeltaStatus::UnderReview
                )
        })
    }

    #[must_use]
    pub fn is_mod_blocked(&self, mod_id: &str) -> bool {
        self.blocklist_entries.values().any(|rule| {
            rule.scope == ModQuarantineDeltaBlocklistScope::ModId
                && rule.target_value == mod_id
                && matches!(
                    rule.enforcement,
                    ModQuarantineDeltaBlocklistEnforcement::BlockLoad
                        | ModQuarantineDeltaBlocklistEnforcement::HardRevoke
                )
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModQuarantineDeltaOpKind {
    Add,
    Update,
    Remove,
}

impl ModQuarantineDeltaOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Update => "Update",
            Self::Remove => "Remove",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Add" => Some(Self::Add),
            "Update" => Some(Self::Update),
            "Remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaEntryChange {
    pub entry_id: String,
    pub kind: ModQuarantineDeltaOpKind,
    pub before: Option<ModQuarantineDeltaEntryRecord>,
    pub after: Option<ModQuarantineDeltaEntryRecord>,
}

impl ModQuarantineDeltaEntryChange {
    pub fn validate(&self) -> Result<(), ModQuarantineDeltaPatchStoreError> {
        validate_mod_quarantine_entry_id(&self.entry_id)?;
        match self.kind {
            ModQuarantineDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "quarantine_delta.before",
                        reason: String::from("Add quarantine delta must have before = None"),
                    });
                }
                let Some(after) = &self.after else {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "quarantine_delta.after",
                        reason: String::from("Add quarantine delta must have after = Some"),
                    });
                };
                after.validate()?;
                if after.entry_id != self.entry_id {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "quarantine_delta.after",
                        reason: format!(
                            "after.entry_id {:?} does not match {:?}",
                            after.entry_id, self.entry_id
                        ),
                    });
                }
            }
            ModQuarantineDeltaOpKind::Update => {
                let Some(before) = &self.before else {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "quarantine_delta.before",
                        reason: String::from("Update quarantine delta must have before = Some"),
                    });
                };
                let Some(after) = &self.after else {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "quarantine_delta.after",
                        reason: String::from("Update quarantine delta must have after = Some"),
                    });
                };
                before.validate()?;
                after.validate()?;
                if before.entry_id != self.entry_id || after.entry_id != self.entry_id {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "quarantine_delta",
                        reason: format!(
                            "before/after entry_id must match delta key {:?}",
                            self.entry_id
                        ),
                    });
                }
                if before == after {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "quarantine_delta",
                        reason: format!(
                            "Update quarantine delta for {:?} has identical before and after",
                            self.entry_id
                        ),
                    });
                }
            }
            ModQuarantineDeltaOpKind::Remove => {
                let Some(before) = &self.before else {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "quarantine_delta.before",
                        reason: String::from("Remove quarantine delta must have before = Some"),
                    });
                };
                if self.after.is_some() {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "quarantine_delta.after",
                        reason: String::from("Remove quarantine delta must have after = None"),
                    });
                }
                before.validate()?;
                if before.entry_id != self.entry_id {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "quarantine_delta.before",
                        reason: format!(
                            "before.entry_id {:?} does not match {:?}",
                            before.entry_id, self.entry_id
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaBlocklistChange {
    pub rule_id: String,
    pub kind: ModQuarantineDeltaOpKind,
    pub before: Option<ModQuarantineDeltaBlocklistRuleRecord>,
    pub after: Option<ModQuarantineDeltaBlocklistRuleRecord>,
}

impl ModQuarantineDeltaBlocklistChange {
    pub fn validate(&self) -> Result<(), ModQuarantineDeltaPatchStoreError> {
        validate_mod_quarantine_rule_id(&self.rule_id)?;
        match self.kind {
            ModQuarantineDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "blocklist_delta.before",
                        reason: String::from("Add blocklist delta must have before = None"),
                    });
                }
                let Some(after) = &self.after else {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "blocklist_delta.after",
                        reason: String::from("Add blocklist delta must have after = Some"),
                    });
                };
                after.validate()?;
                if after.rule_id != self.rule_id {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "blocklist_delta.after",
                        reason: format!(
                            "after.rule_id {:?} does not match {:?}",
                            after.rule_id, self.rule_id
                        ),
                    });
                }
            }
            ModQuarantineDeltaOpKind::Update => {
                let Some(before) = &self.before else {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "blocklist_delta.before",
                        reason: String::from("Update blocklist delta must have before = Some"),
                    });
                };
                let Some(after) = &self.after else {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "blocklist_delta.after",
                        reason: String::from("Update blocklist delta must have after = Some"),
                    });
                };
                before.validate()?;
                after.validate()?;
                if before.rule_id != self.rule_id || after.rule_id != self.rule_id {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "blocklist_delta",
                        reason: format!(
                            "before/after rule_id must match delta key {:?}",
                            self.rule_id
                        ),
                    });
                }
                if before == after {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "blocklist_delta",
                        reason: format!(
                            "Update blocklist delta for {:?} has identical before and after",
                            self.rule_id
                        ),
                    });
                }
            }
            ModQuarantineDeltaOpKind::Remove => {
                let Some(before) = &self.before else {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "blocklist_delta.before",
                        reason: String::from("Remove blocklist delta must have before = Some"),
                    });
                };
                if self.after.is_some() {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "blocklist_delta.after",
                        reason: String::from("Remove blocklist delta must have after = None"),
                    });
                }
                before.validate()?;
                if before.rule_id != self.rule_id {
                    return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                        field: "blocklist_delta.before",
                        reason: format!(
                            "before.rule_id {:?} does not match {:?}",
                            before.rule_id, self.rule_id
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModQuarantineDeltaProtectedRuleOpKind {
    Add,
    Remove,
}

impl ModQuarantineDeltaProtectedRuleOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Remove => "Remove",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Add" => Some(Self::Add),
            "Remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaProtectedRuleChange {
    pub rule_id: String,
    pub kind: ModQuarantineDeltaProtectedRuleOpKind,
}

impl ModQuarantineDeltaProtectedRuleChange {
    pub fn validate(&self) -> Result<(), ModQuarantineDeltaPatchStoreError> {
        validate_mod_quarantine_rule_id(&self.rule_id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModQuarantineDeltaPreflightVerdict {
    Approved,
    Warning,
    Blocked,
}

impl ModQuarantineDeltaPreflightVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Approved" => Some(Self::Approved),
            "Warning" => Some(Self::Warning),
            "Blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModQuarantineDeltaAuditSeverity {
    Info,
    Warning,
    Blocked,
}

impl ModQuarantineDeltaAuditSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Info" => Some(Self::Info),
            "Warning" => Some(Self::Warning),
            "Blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaAuditFinding {
    pub code: String,
    pub severity: ModQuarantineDeltaAuditSeverity,
    pub target: String,
    pub message: String,
}

impl ModQuarantineDeltaAuditFinding {
    pub fn validate(&self) -> Result<(), ModQuarantineDeltaPatchStoreError> {
        validate_required_text(
            "audit_finding.code",
            &self.code,
            MOD_QUARANTINE_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_required_text(
            "audit_finding.target",
            &self.target,
            MOD_QUARANTINE_DELTA_PATCH_MAX_TARGET_VALUE_LEN,
        )?;
        validate_required_text(
            "audit_finding.message",
            &self.message,
            MOD_QUARANTINE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaPreflightAudit {
    pub verdict: ModQuarantineDeltaPreflightVerdict,
    pub findings: Vec<ModQuarantineDeltaAuditFinding>,
}

impl ModQuarantineDeltaPreflightAudit {
    pub fn validate(&self) -> Result<(), ModQuarantineDeltaPatchStoreError> {
        if self.findings.len() > MOD_QUARANTINE_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(ModQuarantineDeltaPatchStoreError::LimitExceeded {
                field: "preflight_audit.findings",
                actual: self.findings.len(),
                max_allowed: MOD_QUARANTINE_DELTA_PATCH_MAX_AUDIT_FINDINGS,
            });
        }
        for finding in &self.findings {
            finding.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModQuarantineDeltaApprovalOptions {
    pub allow_locked_quarantine_mutation: bool,
    pub approved_locked_entry_ids: BTreeSet<String>,
    pub allow_permanent_blocklist_relaxation: bool,
    pub approved_permanent_rule_ids: BTreeSet<String>,
    pub allow_protected_rule_policy_change: bool,
    pub allow_sequence_regression: bool,
    pub allow_policy_epoch_regression: bool,
    pub allow_noop_patch: bool,
}

impl ModQuarantineDeltaApprovalOptions {
    #[must_use]
    pub fn allow_all() -> Self {
        Self {
            allow_locked_quarantine_mutation: true,
            approved_locked_entry_ids: BTreeSet::new(),
            allow_permanent_blocklist_relaxation: true,
            approved_permanent_rule_ids: BTreeSet::new(),
            allow_protected_rule_policy_change: true,
            allow_sequence_regression: true,
            allow_policy_epoch_regression: true,
            allow_noop_patch: true,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaPatchStats {
    pub policy_epoch_changed: bool,
    pub quarantine_added: usize,
    pub quarantine_updated: usize,
    pub quarantine_removed: usize,
    pub blocklist_added: usize,
    pub blocklist_updated: usize,
    pub blocklist_removed: usize,
    pub protected_rules_added: usize,
    pub protected_rules_removed: usize,
    pub total_changes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchBuildParams {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_policy_epoch: u64,
    pub target_policy_epoch: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub previous_snapshot_blake3_hex: Option<String>,
    pub author: String,
    pub reason: String,
    pub quarantine_deltas: BTreeMap<String, ModQuarantineDeltaEntryChange>,
    pub blocklist_deltas: BTreeMap<String, ModQuarantineDeltaBlocklistChange>,
    pub protected_rule_deltas: BTreeMap<String, ModQuarantineDeltaProtectedRuleChange>,
    pub approval_notes: BTreeMap<String, String>,
}

#[derive(Serialize)]
struct PayloadDigestView<'a> {
    schema_version: u32,
    workspace_id: &'a str,
    base_revision: u64,
    target_revision: u64,
    base_policy_epoch: u64,
    target_policy_epoch: u64,
    base_snapshot_blake3_hex: &'a str,
    target_snapshot_blake3_hex: &'a str,
    quarantine_deltas: &'a BTreeMap<String, ModQuarantineDeltaEntryChange>,
    blocklist_deltas: &'a BTreeMap<String, ModQuarantineDeltaBlocklistChange>,
    protected_rule_deltas: &'a BTreeMap<String, ModQuarantineDeltaProtectedRuleChange>,
}

#[derive(Serialize)]
struct SnapshotDigestView<'a> {
    schema_version: u32,
    patch_id: &'a str,
    sequence: u64,
    workspace_id: &'a str,
    base_revision: u64,
    target_revision: u64,
    base_policy_epoch: u64,
    target_policy_epoch: u64,
    base_snapshot_blake3_hex: &'a str,
    target_snapshot_blake3_hex: &'a str,
    previous_snapshot_blake3_hex: &'a Option<String>,
    author: &'a str,
    reason: &'a str,
    quarantine_deltas: &'a BTreeMap<String, ModQuarantineDeltaEntryChange>,
    blocklist_deltas: &'a BTreeMap<String, ModQuarantineDeltaBlocklistChange>,
    protected_rule_deltas: &'a BTreeMap<String, ModQuarantineDeltaProtectedRuleChange>,
    approval_notes: &'a BTreeMap<String, String>,
    stats: &'a ModQuarantineDeltaPatchStats,
    preflight_audit: &'a ModQuarantineDeltaPreflightAudit,
    payload_blake3_hex: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaPatchSnapshot {
    pub schema_version: u32,
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_policy_epoch: u64,
    pub target_policy_epoch: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub previous_snapshot_blake3_hex: Option<String>,
    pub author: String,
    pub reason: String,
    pub quarantine_deltas: BTreeMap<String, ModQuarantineDeltaEntryChange>,
    pub blocklist_deltas: BTreeMap<String, ModQuarantineDeltaBlocklistChange>,
    pub protected_rule_deltas: BTreeMap<String, ModQuarantineDeltaProtectedRuleChange>,
    pub approval_notes: BTreeMap<String, String>,
    pub stats: ModQuarantineDeltaPatchStats,
    pub preflight_audit: ModQuarantineDeltaPreflightAudit,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
}

impl ModQuarantineDeltaPatchSnapshot {
    pub fn build(
        params: ModQuarantineDeltaPatchBuildParams,
    ) -> Result<Self, ModQuarantineDeltaPatchStoreError> {
        let stats = compute_stats(
            params.base_policy_epoch,
            params.target_policy_epoch,
            &params.quarantine_deltas,
            &params.blocklist_deltas,
            &params.protected_rule_deltas,
        );
        let preflight_audit = compute_preflight_audit(
            params.base_policy_epoch,
            params.target_policy_epoch,
            &params.quarantine_deltas,
            &params.blocklist_deltas,
            &params.protected_rule_deltas,
        );
        let mut snapshot = Self {
            schema_version: MOD_QUARANTINE_DELTA_PATCH_SCHEMA_VERSION,
            patch_id: params.patch_id,
            sequence: params.sequence,
            workspace_id: params.workspace_id,
            base_revision: params.base_revision,
            target_revision: params.target_revision,
            base_policy_epoch: params.base_policy_epoch,
            target_policy_epoch: params.target_policy_epoch,
            base_snapshot_blake3_hex: params.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: params.target_snapshot_blake3_hex,
            previous_snapshot_blake3_hex: params.previous_snapshot_blake3_hex,
            author: params.author,
            reason: params.reason,
            quarantine_deltas: params.quarantine_deltas,
            blocklist_deltas: params.blocklist_deltas,
            protected_rule_deltas: params.protected_rule_deltas,
            approval_notes: params.approval_notes,
            stats,
            preflight_audit,
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.validate_fields()?;
        snapshot.payload_blake3_hex = snapshot.compute_payload_blake3_hex()?;
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex()?;
        Ok(snapshot)
    }

    #[expect(clippy::too_many_arguments)]
    pub fn from_baselines(
        patch_id: impl Into<String>,
        sequence: u64,
        author: impl Into<String>,
        reason: impl Into<String>,
        previous_snapshot_blake3_hex: Option<String>,
        base: &ModQuarantineBaselineSnapshot,
        target: &ModQuarantineBaselineSnapshot,
        approval_notes: BTreeMap<String, String>,
    ) -> Result<Self, ModQuarantineDeltaPatchStoreError> {
        base.validate()?;
        target.validate()?;
        if base.workspace_id != target.workspace_id {
            return Err(ModQuarantineDeltaPatchStoreError::WorkspaceMismatch {
                expected: base.workspace_id.clone(),
                actual: target.workspace_id.clone(),
            });
        }
        let base_digest = base.compute_digest_hex()?;
        let target_digest = target.compute_digest_hex()?;

        let mut quarantine_deltas = BTreeMap::new();
        let mut all_entry_ids = BTreeSet::new();
        for id in base.quarantine_entries.keys() {
            all_entry_ids.insert(id.clone());
        }
        for id in target.quarantine_entries.keys() {
            all_entry_ids.insert(id.clone());
        }
        for entry_id in all_entry_ids {
            match (
                base.quarantine_entries.get(&entry_id),
                target.quarantine_entries.get(&entry_id),
            ) {
                (None, Some(after)) => {
                    quarantine_deltas.insert(
                        entry_id.clone(),
                        ModQuarantineDeltaEntryChange {
                            entry_id,
                            kind: ModQuarantineDeltaOpKind::Add,
                            before: None,
                            after: Some(after.clone()),
                        },
                    );
                }
                (Some(before), None) => {
                    quarantine_deltas.insert(
                        entry_id.clone(),
                        ModQuarantineDeltaEntryChange {
                            entry_id,
                            kind: ModQuarantineDeltaOpKind::Remove,
                            before: Some(before.clone()),
                            after: None,
                        },
                    );
                }
                (Some(before), Some(after)) if before != after => {
                    quarantine_deltas.insert(
                        entry_id.clone(),
                        ModQuarantineDeltaEntryChange {
                            entry_id,
                            kind: ModQuarantineDeltaOpKind::Update,
                            before: Some(before.clone()),
                            after: Some(after.clone()),
                        },
                    );
                }
                _ => {}
            }
        }

        let mut blocklist_deltas = BTreeMap::new();
        let mut all_rule_ids = BTreeSet::new();
        for id in base.blocklist_entries.keys() {
            all_rule_ids.insert(id.clone());
        }
        for id in target.blocklist_entries.keys() {
            all_rule_ids.insert(id.clone());
        }
        for rule_id in all_rule_ids {
            match (
                base.blocklist_entries.get(&rule_id),
                target.blocklist_entries.get(&rule_id),
            ) {
                (None, Some(after)) => {
                    blocklist_deltas.insert(
                        rule_id.clone(),
                        ModQuarantineDeltaBlocklistChange {
                            rule_id,
                            kind: ModQuarantineDeltaOpKind::Add,
                            before: None,
                            after: Some(after.clone()),
                        },
                    );
                }
                (Some(before), None) => {
                    blocklist_deltas.insert(
                        rule_id.clone(),
                        ModQuarantineDeltaBlocklistChange {
                            rule_id,
                            kind: ModQuarantineDeltaOpKind::Remove,
                            before: Some(before.clone()),
                            after: None,
                        },
                    );
                }
                (Some(before), Some(after)) if before != after => {
                    blocklist_deltas.insert(
                        rule_id.clone(),
                        ModQuarantineDeltaBlocklistChange {
                            rule_id,
                            kind: ModQuarantineDeltaOpKind::Update,
                            before: Some(before.clone()),
                            after: Some(after.clone()),
                        },
                    );
                }
                _ => {}
            }
        }

        let mut protected_rule_deltas = BTreeMap::new();
        for rule_id in target
            .protected_rule_ids
            .difference(&base.protected_rule_ids)
        {
            protected_rule_deltas.insert(
                rule_id.clone(),
                ModQuarantineDeltaProtectedRuleChange {
                    rule_id: rule_id.clone(),
                    kind: ModQuarantineDeltaProtectedRuleOpKind::Add,
                },
            );
        }
        for rule_id in base
            .protected_rule_ids
            .difference(&target.protected_rule_ids)
        {
            protected_rule_deltas.insert(
                rule_id.clone(),
                ModQuarantineDeltaProtectedRuleChange {
                    rule_id: rule_id.clone(),
                    kind: ModQuarantineDeltaProtectedRuleOpKind::Remove,
                },
            );
        }

        Self::build(ModQuarantineDeltaPatchBuildParams {
            patch_id: patch_id.into(),
            sequence,
            workspace_id: base.workspace_id.clone(),
            base_revision: base.revision,
            target_revision: target.revision,
            base_policy_epoch: base.policy_epoch,
            target_policy_epoch: target.policy_epoch,
            base_snapshot_blake3_hex: base_digest,
            target_snapshot_blake3_hex: target_digest,
            previous_snapshot_blake3_hex,
            author: author.into(),
            reason: reason.into(),
            quarantine_deltas,
            blocklist_deltas,
            protected_rule_deltas,
            approval_notes,
        })
    }

    pub fn compute_payload_blake3_hex(&self) -> Result<String, ModQuarantineDeltaPatchStoreError> {
        self.validate_fields()?;
        let view = PayloadDigestView {
            schema_version: self.schema_version,
            workspace_id: &self.workspace_id,
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            base_policy_epoch: self.base_policy_epoch,
            target_policy_epoch: self.target_policy_epoch,
            base_snapshot_blake3_hex: &self.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: &self.target_snapshot_blake3_hex,
            quarantine_deltas: &self.quarantine_deltas,
            blocklist_deltas: &self.blocklist_deltas,
            protected_rule_deltas: &self.protected_rule_deltas,
        };
        let encoded =
            ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
                ModQuarantineDeltaPatchStoreError::RonCodec {
                    context: String::from(
                        "ModQuarantineDeltaPatchSnapshot::compute_payload_blake3_hex",
                    ),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            MOD_QUARANTINE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    pub fn compute_content_blake3_hex(&self) -> Result<String, ModQuarantineDeltaPatchStoreError> {
        self.validate_fields()?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        let view = SnapshotDigestView {
            schema_version: self.schema_version,
            patch_id: &self.patch_id,
            sequence: self.sequence,
            workspace_id: &self.workspace_id,
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            base_policy_epoch: self.base_policy_epoch,
            target_policy_epoch: self.target_policy_epoch,
            base_snapshot_blake3_hex: &self.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: &self.target_snapshot_blake3_hex,
            previous_snapshot_blake3_hex: &self.previous_snapshot_blake3_hex,
            author: &self.author,
            reason: &self.reason,
            quarantine_deltas: &self.quarantine_deltas,
            blocklist_deltas: &self.blocklist_deltas,
            protected_rule_deltas: &self.protected_rule_deltas,
            approval_notes: &self.approval_notes,
            stats: &self.stats,
            preflight_audit: &self.preflight_audit,
            payload_blake3_hex: &self.payload_blake3_hex,
        };
        let encoded =
            ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
                ModQuarantineDeltaPatchStoreError::RonCodec {
                    context: String::from(
                        "ModQuarantineDeltaPatchSnapshot::compute_content_blake3_hex",
                    ),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            MOD_QUARANTINE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    pub fn validate(&self) -> Result<(), ModQuarantineDeltaPatchStoreError> {
        self.validate_fields()?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        let expected_stats = compute_stats(
            self.base_policy_epoch,
            self.target_policy_epoch,
            &self.quarantine_deltas,
            &self.blocklist_deltas,
            &self.protected_rule_deltas,
        );
        if self.stats != expected_stats {
            return Err(ModQuarantineDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} stats consistency", self.patch_id),
                expected: format!("{expected_stats:?}"),
                actual: format!("{:?}", self.stats),
            });
        }

        let actual_payload = self.compute_payload_blake3_hex()?;
        if actual_payload != self.payload_blake3_hex {
            return Err(ModQuarantineDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} payload_blake3_hex", self.patch_id),
                expected: self.payload_blake3_hex.clone(),
                actual: actual_payload,
            });
        }

        let actual_content = self.compute_content_blake3_hex()?;
        if actual_content != self.content_blake3_hex {
            return Err(ModQuarantineDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} content_blake3_hex", self.patch_id),
                expected: self.content_blake3_hex.clone(),
                actual: actual_content,
            });
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), ModQuarantineDeltaPatchStoreError> {
        if self.schema_version != MOD_QUARANTINE_DELTA_PATCH_SCHEMA_VERSION {
            return Err(
                ModQuarantineDeltaPatchStoreError::UnsupportedSchemaVersion {
                    found: self.schema_version,
                    expected: MOD_QUARANTINE_DELTA_PATCH_SCHEMA_VERSION,
                },
            );
        }
        validate_mod_quarantine_delta_patch_id(&self.patch_id)?;
        if self.sequence == 0 {
            return Err(ModQuarantineDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: self.sequence,
            });
        }
        validate_workspace_id(&self.workspace_id)?;
        if self.base_revision == 0 {
            return Err(ModQuarantineDeltaPatchStoreError::InvalidSequence {
                field: "base_revision",
                value: self.base_revision,
            });
        }
        if self.target_revision == 0 {
            return Err(ModQuarantineDeltaPatchStoreError::InvalidSequence {
                field: "target_revision",
                value: self.target_revision,
            });
        }
        if self.base_policy_epoch == 0 {
            return Err(ModQuarantineDeltaPatchStoreError::InvalidSequence {
                field: "base_policy_epoch",
                value: self.base_policy_epoch,
            });
        }
        if self.target_policy_epoch == 0 {
            return Err(ModQuarantineDeltaPatchStoreError::InvalidSequence {
                field: "target_policy_epoch",
                value: self.target_policy_epoch,
            });
        }
        validate_digest_hex("base_snapshot_blake3_hex", &self.base_snapshot_blake3_hex)?;
        validate_digest_hex(
            "target_snapshot_blake3_hex",
            &self.target_snapshot_blake3_hex,
        )?;
        if let Some(prev) = &self.previous_snapshot_blake3_hex {
            validate_digest_hex("previous_snapshot_blake3_hex", prev)?;
        }
        validate_required_text(
            "author",
            &self.author,
            MOD_QUARANTINE_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_required_text(
            "reason",
            &self.reason,
            MOD_QUARANTINE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        let total_deltas = self.quarantine_deltas.len()
            + self.blocklist_deltas.len()
            + self.protected_rule_deltas.len()
            + usize::from(self.base_policy_epoch != self.target_policy_epoch);
        if total_deltas > MOD_QUARANTINE_DELTA_PATCH_MAX_DELTAS {
            return Err(ModQuarantineDeltaPatchStoreError::LimitExceeded {
                field: "total_deltas",
                actual: total_deltas,
                max_allowed: MOD_QUARANTINE_DELTA_PATCH_MAX_DELTAS,
            });
        }
        for (key, change) in &self.quarantine_deltas {
            if key != &change.entry_id {
                return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                    field: "quarantine_deltas",
                    reason: format!(
                        "map key {key:?} does not match change.entry_id {:?}",
                        change.entry_id
                    ),
                });
            }
            change.validate()?;
        }
        for (key, change) in &self.blocklist_deltas {
            if key != &change.rule_id {
                return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                    field: "blocklist_deltas",
                    reason: format!(
                        "map key {key:?} does not match change.rule_id {:?}",
                        change.rule_id
                    ),
                });
            }
            change.validate()?;
        }
        for (key, change) in &self.protected_rule_deltas {
            if key != &change.rule_id {
                return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                    field: "protected_rule_deltas",
                    reason: format!(
                        "map key {key:?} does not match change.rule_id {:?}",
                        change.rule_id
                    ),
                });
            }
            change.validate()?;
        }
        validate_metadata_map("approval_notes", &self.approval_notes)?;
        self.preflight_audit.validate()?;
        Ok(())
    }

    pub fn apply_to_baseline(
        &self,
        base: &ModQuarantineBaselineSnapshot,
        options: &ModQuarantineDeltaApprovalOptions,
    ) -> Result<ModQuarantineBaselineSnapshot, ModQuarantineDeltaPatchStoreError> {
        self.validate()?;
        base.validate()?;

        if self.workspace_id != base.workspace_id {
            return Err(ModQuarantineDeltaPatchStoreError::WorkspaceMismatch {
                expected: self.workspace_id.clone(),
                actual: base.workspace_id.clone(),
            });
        }
        if self.base_revision != base.revision {
            return Err(
                ModQuarantineDeltaPatchStoreError::BaselineRevisionMismatch {
                    expected: self.base_revision,
                    actual: base.revision,
                },
            );
        }
        if self.base_policy_epoch != base.policy_epoch {
            return Err(
                ModQuarantineDeltaPatchStoreError::BaselinePolicyEpochMismatch {
                    expected: self.base_policy_epoch,
                    actual: base.policy_epoch,
                },
            );
        }
        if self.target_revision <= self.base_revision && !options.allow_sequence_regression {
            return Err(ModQuarantineDeltaPatchStoreError::ApprovalRejected {
                code: "SEQUENCE_REGRESSION_BLOCKED",
                target: self.patch_id.clone(),
                reason: format!(
                    "target_revision {} is not greater than base_revision {}",
                    self.target_revision, self.base_revision
                ),
            });
        }
        if self.target_policy_epoch < self.base_policy_epoch
            && !options.allow_policy_epoch_regression
        {
            return Err(ModQuarantineDeltaPatchStoreError::ApprovalRejected {
                code: "POLICY_EPOCH_REGRESSION_BLOCKED",
                target: self.patch_id.clone(),
                reason: format!(
                    "target_policy_epoch {} regresses below base_policy_epoch {}",
                    self.target_policy_epoch, self.base_policy_epoch
                ),
            });
        }
        if self.stats.total_changes == 0 && !options.allow_noop_patch {
            return Err(ModQuarantineDeltaPatchStoreError::ApprovalRejected {
                code: "NOOP_PATCH_BLOCKED",
                target: self.patch_id.clone(),
                reason: String::from("patch contains zero delta operations"),
            });
        }
        let actual_base_digest = base.compute_digest_hex()?;
        if actual_base_digest != self.base_snapshot_blake3_hex {
            return Err(ModQuarantineDeltaPatchStoreError::BaselineDigestMismatch {
                expected: self.base_snapshot_blake3_hex.clone(),
                actual: actual_base_digest,
            });
        }

        if !self.protected_rule_deltas.is_empty() && !options.allow_protected_rule_policy_change {
            let target = self
                .protected_rule_deltas
                .keys()
                .next()
                .cloned()
                .unwrap_or_else(|| self.patch_id.clone());
            return Err(ModQuarantineDeltaPatchStoreError::ApprovalRejected {
                code: "PROTECTED_RULE_POLICY_CHANGE_BLOCKED",
                target,
                reason: String::from(
                    "modifying protected_rule_ids requires allow_protected_rule_policy_change",
                ),
            });
        }

        let mut next = base.clone();
        next.revision = self.target_revision;
        next.policy_epoch = self.target_policy_epoch;

        for (entry_id, change) in &self.quarantine_deltas {
            match change.kind {
                ModQuarantineDeltaOpKind::Add => {
                    if next.quarantine_entries.contains_key(entry_id) {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: entry_id.clone(),
                            reason: String::from("cannot Add quarantine entry that already exists"),
                        });
                    }
                    let Some(after) = &change.after else {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: entry_id.clone(),
                            reason: String::from("missing after record in Add quarantine delta"),
                        });
                    };
                    next.quarantine_entries
                        .insert(entry_id.clone(), after.clone());
                }
                ModQuarantineDeltaOpKind::Update => {
                    let Some(existing) = next.quarantine_entries.get(entry_id) else {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: entry_id.clone(),
                            reason: String::from("cannot Update non-existent quarantine entry"),
                        });
                    };
                    let Some(expected_before) = &change.before else {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: entry_id.clone(),
                            reason: String::from(
                                "missing before record in Update quarantine delta",
                            ),
                        });
                    };
                    if existing != expected_before {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: entry_id.clone(),
                            reason: String::from(
                                "existing quarantine entry does not match delta before snapshot",
                            ),
                        });
                    }
                    let Some(after) = &change.after else {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: entry_id.clone(),
                            reason: String::from("missing after record in Update quarantine delta"),
                        });
                    };
                    if existing.locked && !options.is_locked_entry_approved(entry_id) {
                        return Err(ModQuarantineDeltaPatchStoreError::ApprovalRejected {
                            code: "LOCKED_QUARANTINE_MUTATION_BLOCKED",
                            target: entry_id.clone(),
                            reason: format!(
                                "locked quarantine entry {entry_id:?} cannot be updated without approval"
                            ),
                        });
                    }
                    next.quarantine_entries
                        .insert(entry_id.clone(), after.clone());
                }
                ModQuarantineDeltaOpKind::Remove => {
                    let Some(existing) = next.quarantine_entries.get(entry_id) else {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: entry_id.clone(),
                            reason: String::from("cannot Remove non-existent quarantine entry"),
                        });
                    };
                    let Some(expected_before) = &change.before else {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: entry_id.clone(),
                            reason: String::from(
                                "missing before record in Remove quarantine delta",
                            ),
                        });
                    };
                    if existing != expected_before {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: entry_id.clone(),
                            reason: String::from(
                                "existing quarantine entry does not match Remove before snapshot",
                            ),
                        });
                    }
                    if existing.locked && !options.is_locked_entry_approved(entry_id) {
                        return Err(ModQuarantineDeltaPatchStoreError::ApprovalRejected {
                            code: "LOCKED_QUARANTINE_REMOVAL_BLOCKED",
                            target: entry_id.clone(),
                            reason: format!(
                                "locked quarantine entry {entry_id:?} cannot be removed without approval"
                            ),
                        });
                    }
                    next.quarantine_entries.remove(entry_id);
                }
            }
        }

        for (rule_id, change) in &self.blocklist_deltas {
            let is_base_protected = base.protected_rule_ids.contains(rule_id);
            match change.kind {
                ModQuarantineDeltaOpKind::Add => {
                    if next.blocklist_entries.contains_key(rule_id) {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: rule_id.clone(),
                            reason: String::from("cannot Add blocklist rule that already exists"),
                        });
                    }
                    let Some(after) = &change.after else {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: rule_id.clone(),
                            reason: String::from("missing after record in Add blocklist delta"),
                        });
                    };
                    next.blocklist_entries
                        .insert(rule_id.clone(), after.clone());
                }
                ModQuarantineDeltaOpKind::Update => {
                    let Some(existing) = next.blocklist_entries.get(rule_id) else {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: rule_id.clone(),
                            reason: String::from("cannot Update non-existent blocklist rule"),
                        });
                    };
                    let Some(expected_before) = &change.before else {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: rule_id.clone(),
                            reason: String::from("missing before record in Update blocklist delta"),
                        });
                    };
                    if existing != expected_before {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: rule_id.clone(),
                            reason: String::from(
                                "existing blocklist rule does not match delta before snapshot",
                            ),
                        });
                    }
                    let Some(after) = &change.after else {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: rule_id.clone(),
                            reason: String::from("missing after record in Update blocklist delta"),
                        });
                    };
                    let is_relaxation = after.enforcement.strictness_rank()
                        < existing.enforcement.strictness_rank()
                        || (existing.permanent && !after.permanent);
                    if (existing.permanent || is_base_protected)
                        && is_relaxation
                        && !options.is_permanent_rule_approved(rule_id)
                    {
                        return Err(ModQuarantineDeltaPatchStoreError::ApprovalRejected {
                            code: "PERMANENT_BLOCKLIST_RELAXATION_BLOCKED",
                            target: rule_id.clone(),
                            reason: format!(
                                "permanent or protected blocklist rule {rule_id:?} cannot be relaxed without approval"
                            ),
                        });
                    }
                    next.blocklist_entries
                        .insert(rule_id.clone(), after.clone());
                }
                ModQuarantineDeltaOpKind::Remove => {
                    let Some(existing) = next.blocklist_entries.get(rule_id) else {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: rule_id.clone(),
                            reason: String::from("cannot Remove non-existent blocklist rule"),
                        });
                    };
                    let Some(expected_before) = &change.before else {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: rule_id.clone(),
                            reason: String::from("missing before record in Remove blocklist delta"),
                        });
                    };
                    if existing != expected_before {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: rule_id.clone(),
                            reason: String::from(
                                "existing blocklist rule does not match Remove before snapshot",
                            ),
                        });
                    }
                    if (existing.permanent || is_base_protected)
                        && !options.is_permanent_rule_approved(rule_id)
                    {
                        return Err(ModQuarantineDeltaPatchStoreError::ApprovalRejected {
                            code: "PERMANENT_BLOCKLIST_REMOVAL_BLOCKED",
                            target: rule_id.clone(),
                            reason: format!(
                                "permanent or protected blocklist rule {rule_id:?} cannot be removed without approval"
                            ),
                        });
                    }
                    next.blocklist_entries.remove(rule_id);
                }
            }
        }

        for (rule_id, change) in &self.protected_rule_deltas {
            match change.kind {
                ModQuarantineDeltaProtectedRuleOpKind::Add => {
                    if !next.protected_rule_ids.insert(rule_id.clone()) {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: rule_id.clone(),
                            reason: String::from("rule_id already exists in protected_rule_ids"),
                        });
                    }
                }
                ModQuarantineDeltaProtectedRuleOpKind::Remove => {
                    if !next.protected_rule_ids.remove(rule_id) {
                        return Err(ModQuarantineDeltaPatchStoreError::ApplyConflict {
                            target: rule_id.clone(),
                            reason: String::from("rule_id not found in protected_rule_ids"),
                        });
                    }
                }
            }
        }

        next.validate()?;
        let actual_target_digest = next.compute_digest_hex()?;
        if actual_target_digest != self.target_snapshot_blake3_hex {
            return Err(ModQuarantineDeltaPatchStoreError::IntegrityMismatch {
                context: format!("apply patch {:?} target_snapshot_blake3_hex", self.patch_id),
                expected: self.target_snapshot_blake3_hex.clone(),
                actual: actual_target_digest,
            });
        }
        Ok(next)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModQuarantineDeltaPatchStoreError> {
        to_canonical_mod_quarantine_delta_patch_ron(self)
    }

    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModQuarantineDeltaPatchStoreError> {
        to_canonical_mod_quarantine_delta_patch_ron_into(self, out)
    }

    pub fn to_canonical_json(&self) -> Result<String, ModQuarantineDeltaPatchStoreError> {
        to_canonical_mod_quarantine_delta_patch_json(self)
    }

    pub fn to_canonical_json_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModQuarantineDeltaPatchStoreError> {
        to_canonical_mod_quarantine_delta_patch_json_into(self, out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchStoreConfig {
    pub max_history: usize,
    pub max_quarantine: usize,
    pub max_payload_bytes: usize,
}

impl Default for ModQuarantineDeltaPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: MOD_QUARANTINE_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine: MOD_QUARANTINE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
            max_payload_bytes: MOD_QUARANTINE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        }
    }
}

impl ModQuarantineDeltaPatchStoreConfig {
    pub const fn validate(&self) -> Result<(), ModQuarantineDeltaPatchStoreError> {
        if self.max_history > MOD_QUARANTINE_DELTA_PATCH_MAX_HISTORY_LIMIT {
            return Err(ModQuarantineDeltaPatchStoreError::InvalidConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: MOD_QUARANTINE_DELTA_PATCH_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine > MOD_QUARANTINE_DELTA_PATCH_MAX_QUARANTINE_LIMIT {
            return Err(ModQuarantineDeltaPatchStoreError::InvalidConfig {
                field: "max_quarantine",
                value: self.max_quarantine,
                max_allowed: MOD_QUARANTINE_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
            });
        }
        if self.max_payload_bytes == 0
            || self.max_payload_bytes > MOD_QUARANTINE_DELTA_PATCH_MAX_PAYLOAD_BYTES
        {
            return Err(ModQuarantineDeltaPatchStoreError::InvalidConfig {
                field: "max_payload_bytes",
                value: self.max_payload_bytes,
                max_allowed: MOD_QUARANTINE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModQuarantineDeltaPatchFaultInjection {
    #[default]
    None,
    FailBeforeReplace,
    FailDuringReplaceRollback,
    SimulateHalfWriteCrash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModQuarantineDeltaPatchRecoverySource {
    Active,
    Backup,
    History,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchQuarantineRecord {
    pub original_path: String,
    pub quarantined_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchSummary {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_policy_epoch: u64,
    pub target_policy_epoch: u64,
    pub total_changes: usize,
    pub verdict: ModQuarantineDeltaPreflightVerdict,
    pub content_blake3_hex: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModQuarantineDeltaPatchDiffKind {
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaPatchDiffEntry {
    pub scope: String,
    pub key: String,
    pub kind: ModQuarantineDeltaPatchDiffKind,
    pub from_summary: Option<String>,
    pub to_summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaPatchDiff {
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub entries: Vec<ModQuarantineDeltaPatchDiffEntry>,
    pub diff_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchSaveReport {
    pub patch_id: String,
    pub previous_sequence: Option<u64>,
    pub saved_sequence: u64,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
    pub archived_previous: bool,
    pub pruned_sequences: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModQuarantineDeltaPatchRecoveryReport {
    pub removed_temp_files: Vec<String>,
    pub cleaned_backups: Vec<String>,
    pub quarantined_files: Vec<ModQuarantineDeltaPatchQuarantineRecord>,
    pub pruned_quarantine_files: Vec<String>,
    pub restored_from: Option<ModQuarantineDeltaPatchRecoverySource>,
    pub active_sequence: Option<u64>,
}

impl ModQuarantineDeltaPatchRecoveryReport {
    #[must_use]
    pub fn had_recovery_actions(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.quarantined_files.is_empty()
            || !self.pruned_quarantine_files.is_empty()
            || matches!(
                self.restored_from,
                Some(
                    ModQuarantineDeltaPatchRecoverySource::Backup
                        | ModQuarantineDeltaPatchRecoverySource::History
                )
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchSafeLoadOutcome {
    pub snapshot: Option<ModQuarantineDeltaPatchSnapshot>,
    pub source: Option<ModQuarantineDeltaPatchRecoverySource>,
    pub recovery: ModQuarantineDeltaPatchRecoveryReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchRollbackReport {
    pub previous_sequence: u64,
    pub restored_from_sequence: u64,
    pub restored_from_patch_id: String,
    pub new_sequence: u64,
    pub snapshot: ModQuarantineDeltaPatchSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchReplayReport {
    pub initial_revision: u64,
    pub final_revision: u64,
    pub initial_policy_epoch: u64,
    pub final_policy_epoch: u64,
    pub applied_sequences: Vec<u64>,
    pub applied_patch_ids: Vec<String>,
    pub resulting_snapshot: ModQuarantineBaselineSnapshot,
    pub resulting_digest_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModQuarantineDeltaPatchStoreError {
    UnsupportedSchemaVersion {
        found: u32,
        expected: u32,
    },
    InvalidSequence {
        field: &'static str,
        value: u64,
    },
    NonMonotonicSequence {
        current: u64,
        proposed: u64,
    },
    DuplicatePatchId {
        patch_id: String,
    },
    InvalidField {
        field: &'static str,
        reason: String,
    },
    DanglingProtectedRuleReference {
        rule_id: String,
    },
    LimitExceeded {
        field: &'static str,
        actual: usize,
        max_allowed: usize,
    },
    InvalidDigestHex {
        field: &'static str,
        value: String,
    },
    IntegrityMismatch {
        context: String,
        expected: String,
        actual: String,
    },
    WorkspaceMismatch {
        expected: String,
        actual: String,
    },
    BaselineRevisionMismatch {
        expected: u64,
        actual: u64,
    },
    BaselinePolicyEpochMismatch {
        expected: u64,
        actual: u64,
    },
    BaselineDigestMismatch {
        expected: String,
        actual: String,
    },
    ApprovalRejected {
        code: &'static str,
        target: String,
        reason: String,
    },
    ApplyConflict {
        target: String,
        reason: String,
    },
    InvalidConfig {
        field: &'static str,
        value: usize,
        max_allowed: usize,
    },
    NotFound {
        target: String,
    },
    InvalidUtf8 {
        context: String,
        valid_up_to: usize,
        message: String,
    },
    NestingDepthExceeded {
        depth: usize,
        max_depth: usize,
    },
    RonCodec {
        context: String,
        message: String,
    },
    JsonCodec {
        context: String,
        message: String,
    },
    RolledBack {
        operation: &'static str,
        path: String,
        reason: String,
    },
    CrashSimulated {
        operation: &'static str,
        path: String,
        reason: String,
    },
    RecoveryFailed {
        path: String,
        reason: String,
    },
    Io {
        operation: &'static str,
        path: String,
        message: String,
    },
}

impl ModQuarantineDeltaPatchStoreError {
    fn io(operation: &'static str, path: &Path, err: &std::io::Error) -> Self {
        Self::Io {
            operation,
            path: path.display().to_string(),
            message: err.to_string(),
        }
    }

    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion { .. } => "MOD_QUARANTINE_DELTA_UNSUPPORTED_SCHEMA",
            Self::InvalidSequence { .. } => "MOD_QUARANTINE_DELTA_INVALID_SEQUENCE",
            Self::NonMonotonicSequence { .. } => "MOD_QUARANTINE_DELTA_NON_MONOTONIC_SEQUENCE",
            Self::DuplicatePatchId { .. } => "MOD_QUARANTINE_DELTA_DUPLICATE_PATCH_ID",
            Self::InvalidField { .. } => "MOD_QUARANTINE_DELTA_INVALID_FIELD",
            Self::DanglingProtectedRuleReference { .. } => {
                "MOD_QUARANTINE_DELTA_DANGLING_PROTECTED_RULE"
            }
            Self::LimitExceeded { .. } => "MOD_QUARANTINE_DELTA_LIMIT_EXCEEDED",
            Self::InvalidDigestHex { .. } => "MOD_QUARANTINE_DELTA_INVALID_DIGEST_HEX",
            Self::IntegrityMismatch { .. } => "MOD_QUARANTINE_DELTA_INTEGRITY_MISMATCH",
            Self::WorkspaceMismatch { .. } => "MOD_QUARANTINE_DELTA_WORKSPACE_MISMATCH",
            Self::BaselineRevisionMismatch { .. } => {
                "MOD_QUARANTINE_DELTA_BASELINE_REVISION_MISMATCH"
            }
            Self::BaselinePolicyEpochMismatch { .. } => {
                "MOD_QUARANTINE_DELTA_BASELINE_POLICY_EPOCH_MISMATCH"
            }
            Self::BaselineDigestMismatch { .. } => "MOD_QUARANTINE_DELTA_BASELINE_DIGEST_MISMATCH",
            Self::ApprovalRejected { .. } => "MOD_QUARANTINE_DELTA_APPROVAL_REJECTED",
            Self::ApplyConflict { .. } => "MOD_QUARANTINE_DELTA_APPLY_CONFLICT",
            Self::InvalidConfig { .. } => "MOD_QUARANTINE_DELTA_INVALID_CONFIG",
            Self::NotFound { .. } => "MOD_QUARANTINE_DELTA_NOT_FOUND",
            Self::InvalidUtf8 { .. } => "MOD_QUARANTINE_DELTA_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "MOD_QUARANTINE_DELTA_NESTING_DEPTH_EXCEEDED",
            Self::RonCodec { .. } => "MOD_QUARANTINE_DELTA_RON_CODEC_ERROR",
            Self::JsonCodec { .. } => "MOD_QUARANTINE_DELTA_JSON_CODEC_ERROR",
            Self::RolledBack { .. } => "MOD_QUARANTINE_DELTA_ROLLED_BACK",
            Self::CrashSimulated { .. } => "MOD_QUARANTINE_DELTA_CRASH_SIMULATED",
            Self::RecoveryFailed { .. } => "MOD_QUARANTINE_DELTA_RECOVERY_FAILED",
            Self::Io { .. } => "MOD_QUARANTINE_DELTA_IO_ERROR",
        }
    }
}

impl fmt::Display for ModQuarantineDeltaPatchStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { found, expected } => {
                write!(
                    f,
                    "unsupported schema_version {found} (expected {expected})"
                )
            }
            Self::InvalidSequence { field, value } => {
                write!(f, "invalid {field} {value} (must be >= 1)")
            }
            Self::NonMonotonicSequence { current, proposed } => {
                write!(
                    f,
                    "non-monotonic sequence: current={current}, proposed={proposed}"
                )
            }
            Self::DuplicatePatchId { patch_id } => {
                write!(f, "duplicate patch_id {patch_id:?}")
            }
            Self::InvalidField { field, reason } => write!(f, "invalid {field}: {reason}"),
            Self::DanglingProtectedRuleReference { rule_id } => write!(
                f,
                "protected_rule_ids references missing blocklist rule {rule_id:?}"
            ),
            Self::LimitExceeded {
                field,
                actual,
                max_allowed,
            } => write!(f, "{field} count/size {actual} exceeds limit {max_allowed}"),
            Self::InvalidDigestHex { field, value } => write!(
                f,
                "invalid 64-char lowercase BLAKE3 hex in {field}: {value:?}"
            ),
            Self::IntegrityMismatch {
                context,
                expected,
                actual,
            } => write!(
                f,
                "integrity mismatch in {context}: expected {expected}, got {actual}"
            ),
            Self::WorkspaceMismatch { expected, actual } => {
                write!(
                    f,
                    "workspace_id mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::BaselineRevisionMismatch { expected, actual } => write!(
                f,
                "baseline revision mismatch: expected {expected}, got {actual}"
            ),
            Self::BaselinePolicyEpochMismatch { expected, actual } => write!(
                f,
                "baseline policy_epoch mismatch: expected {expected}, got {actual}"
            ),
            Self::BaselineDigestMismatch { expected, actual } => write!(
                f,
                "baseline digest mismatch: expected {expected}, got {actual}"
            ),
            Self::ApprovalRejected {
                code,
                target,
                reason,
            } => write!(f, "approval rejected [{code}] on {target:?}: {reason}"),
            Self::ApplyConflict { target, reason } => {
                write!(f, "delta apply conflict on {target:?}: {reason}")
            }
            Self::InvalidConfig {
                field,
                value,
                max_allowed,
            } => write!(
                f,
                "invalid store config {field}={value} (allowed 0..={max_allowed} / 1..={max_allowed})"
            ),
            Self::NotFound { target } => write!(f, "delta patch snapshot not found: {target}"),
            Self::InvalidUtf8 {
                context,
                valid_up_to,
                message,
            } => write!(
                f,
                "invalid UTF-8 in {context} at byte {valid_up_to}: {message}"
            ),
            Self::NestingDepthExceeded { depth, max_depth } => {
                write!(f, "nesting depth {depth} exceeds limit {max_depth}")
            }
            Self::RonCodec { context, message } => {
                write!(f, "RON codec error in {context}: {message}")
            }
            Self::JsonCodec { context, message } => {
                write!(f, "JSON codec error in {context}: {message}")
            }
            Self::RolledBack {
                operation,
                path,
                reason,
            } => write!(f, "{operation} rolled back on {path}: {reason}"),
            Self::CrashSimulated {
                operation,
                path,
                reason,
            } => write!(f, "simulated crash during {operation} on {path}: {reason}"),
            Self::RecoveryFailed { path, reason } => {
                write!(f, "recovery failed on {path}: {reason}")
            }
            Self::Io {
                operation,
                path,
                message,
            } => write!(f, "I/O error during {operation} on {path}: {message}"),
        }
    }
}

impl std::error::Error for ModQuarantineDeltaPatchStoreError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchStore {
    root_dir: PathBuf,
    config: ModQuarantineDeltaPatchStoreConfig,
}

impl ModQuarantineDeltaPatchStore {
    pub fn open(root_dir: impl Into<PathBuf>) -> Result<Self, ModQuarantineDeltaPatchStoreError> {
        Self::open_with_config(root_dir, ModQuarantineDeltaPatchStoreConfig::default())
    }

    pub fn open_with_config(
        root_dir: impl Into<PathBuf>,
        config: ModQuarantineDeltaPatchStoreConfig,
    ) -> Result<Self, ModQuarantineDeltaPatchStoreError> {
        config.validate()?;
        let store = Self {
            root_dir: root_dir.into(),
            config,
        };
        store.ensure_layout()?;
        Ok(store)
    }

    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    #[must_use]
    pub fn active_path(&self) -> PathBuf {
        self.root_dir
            .join(MOD_QUARANTINE_DELTA_PATCH_ACTIVE_FILE_NAME)
    }

    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_path())
    }

    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root_dir
            .join(MOD_QUARANTINE_DELTA_PATCH_HISTORY_DIR_NAME)
    }

    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root_dir
            .join(MOD_QUARANTINE_DELTA_PATCH_QUARANTINE_DIR_NAME)
    }

    #[must_use]
    pub const fn config(&self) -> ModQuarantineDeltaPatchStoreConfig {
        self.config
    }

    pub fn history_path(
        &self,
        sequence: u64,
    ) -> Result<PathBuf, ModQuarantineDeltaPatchStoreError> {
        if sequence == 0 {
            return Err(ModQuarantineDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: sequence,
            });
        }
        Ok(self.history_dir().join(format!(
            "seq_{sequence:020}.{MOD_QUARANTINE_DELTA_PATCH_FILE_EXTENSION}"
        )))
    }

    pub fn save_snapshot(
        &self,
        snapshot: &ModQuarantineDeltaPatchSnapshot,
    ) -> Result<ModQuarantineDeltaPatchSaveReport, ModQuarantineDeltaPatchStoreError> {
        self.save_snapshot_with_fault(snapshot, ModQuarantineDeltaPatchFaultInjection::None)
    }

    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &ModQuarantineDeltaPatchSnapshot,
        fault: ModQuarantineDeltaPatchFaultInjection,
    ) -> Result<ModQuarantineDeltaPatchSaveReport, ModQuarantineDeltaPatchStoreError> {
        snapshot.validate()?;
        self.ensure_layout()?;

        let active_path = self.active_path();
        let existing = match fs::read(&active_path) {
            Ok(bytes) => {
                self.check_payload_size("active_snapshot", bytes.len())?;
                let ctx = active_path.display().to_string();
                let doc = parse_mod_quarantine_delta_patch_ron_bytes(&bytes, &ctx)?;
                if snapshot.sequence <= doc.sequence {
                    return Err(ModQuarantineDeltaPatchStoreError::NonMonotonicSequence {
                        current: doc.sequence,
                        proposed: snapshot.sequence,
                    });
                }
                if doc.patch_id == snapshot.patch_id {
                    return Err(ModQuarantineDeltaPatchStoreError::DuplicatePatchId {
                        patch_id: snapshot.patch_id.clone(),
                    });
                }
                Some((doc, bytes))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => {
                return Err(ModQuarantineDeltaPatchStoreError::io(
                    "read_existing_active",
                    &active_path,
                    &err,
                ));
            }
        };

        for hist_seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(hist_doc) = self.load_history_sequence(hist_seq)?
                && hist_doc.patch_id == snapshot.patch_id
            {
                return Err(ModQuarantineDeltaPatchStoreError::DuplicatePatchId {
                    patch_id: snapshot.patch_id.clone(),
                });
            }
        }

        let encoded = to_canonical_mod_quarantine_delta_patch_ron(snapshot)?;
        let encoded_bytes = encoded.as_bytes();
        self.check_payload_size("encoded_snapshot", encoded_bytes.len())?;

        atomic_replace_with_backup(
            &active_path,
            encoded_bytes,
            "save_snapshot",
            fault,
            |written_bytes, path| {
                let ctx = path.display().to_string();
                let parsed = parse_mod_quarantine_delta_patch_ron_bytes(written_bytes, &ctx)?;
                if parsed.content_blake3_hex != snapshot.content_blake3_hex
                    || parsed.sequence != snapshot.sequence
                {
                    return Err(ModQuarantineDeltaPatchStoreError::IntegrityMismatch {
                        context: format!("readback verify {}", path.display()),
                        expected: snapshot.content_blake3_hex.clone(),
                        actual: parsed.content_blake3_hex,
                    });
                }
                Ok(())
            },
        )?;

        let mut archived_previous = false;
        let mut pruned_sequences = Vec::new();
        let previous_sequence = existing.as_ref().map(|(doc, _)| doc.sequence);

        if let Some((prev_doc, prev_bytes)) = &existing
            && self.config.max_history > 0
        {
            let hist_path = self.history_path(prev_doc.sequence)?;
            atomic_write_new_file(&hist_path, prev_bytes)?;
            archived_previous = true;
            pruned_sequences = self.prune_history()?;
        }

        Ok(ModQuarantineDeltaPatchSaveReport {
            patch_id: snapshot.patch_id.clone(),
            previous_sequence,
            saved_sequence: snapshot.sequence,
            payload_blake3_hex: snapshot.payload_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
            archived_previous,
            pruned_sequences,
        })
    }

    pub fn load_active(
        &self,
    ) -> Result<Option<ModQuarantineDeltaPatchSnapshot>, ModQuarantineDeltaPatchStoreError> {
        let path = self.active_path();
        match fs::read(&path) {
            Ok(bytes) => {
                self.check_payload_size("active_snapshot", bytes.len())?;
                let ctx = path.display().to_string();
                let doc = parse_mod_quarantine_delta_patch_ron_bytes(&bytes, &ctx)?;
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ModQuarantineDeltaPatchStoreError::io(
                "read_active_snapshot",
                &path,
                &err,
            )),
        }
    }

    pub fn load_active_safe(
        &self,
    ) -> Result<ModQuarantineDeltaPatchSafeLoadOutcome, ModQuarantineDeltaPatchStoreError> {
        let recovery = self.recover()?;
        let snapshot = self.load_active()?;
        let source = if snapshot.is_some() {
            recovery
                .restored_from
                .or(Some(ModQuarantineDeltaPatchRecoverySource::Active))
        } else {
            None
        };
        Ok(ModQuarantineDeltaPatchSafeLoadOutcome {
            snapshot,
            source,
            recovery,
        })
    }

    pub fn recover_from_backup_strict(
        &self,
    ) -> Result<ModQuarantineDeltaPatchSnapshot, ModQuarantineDeltaPatchStoreError> {
        let active_path = self.active_path();
        let bak_path = self.active_backup_path();
        if !bak_path.exists() {
            return Err(ModQuarantineDeltaPatchStoreError::RecoveryFailed {
                path: bak_path.display().to_string(),
                reason: String::from("backup file does not exist"),
            });
        }
        let bak_bytes = fs::read(&bak_path).map_err(|err| {
            ModQuarantineDeltaPatchStoreError::io("read_backup_strict", &bak_path, &err)
        })?;
        self.check_payload_size("backup_snapshot", bak_bytes.len())?;
        let bak_ctx = bak_path.display().to_string();
        let doc =
            parse_mod_quarantine_delta_patch_ron_bytes(&bak_bytes, &bak_ctx).map_err(|err| {
                ModQuarantineDeltaPatchStoreError::RecoveryFailed {
                    path: bak_ctx,
                    reason: format!("backup file is corrupted: {err}"),
                }
            })?;
        atomic_write_new_file(&active_path, &bak_bytes)?;
        fs::remove_file(&bak_path).map_err(|err| {
            ModQuarantineDeltaPatchStoreError::io("remove_restored_backup", &bak_path, &err)
        })?;
        Ok(doc)
    }

    pub fn recover(
        &self,
    ) -> Result<ModQuarantineDeltaPatchRecoveryReport, ModQuarantineDeltaPatchStoreError> {
        let mut report = ModQuarantineDeltaPatchRecoveryReport::default();
        if !self.root_dir.exists() {
            return Ok(report);
        }
        self.ensure_layout()?;

        cleanup_temp_files_in_dir(&self.root_dir, &mut report.removed_temp_files)?;
        cleanup_temp_files_in_dir(&self.history_dir(), &mut report.removed_temp_files)?;
        report.removed_temp_files.sort();

        let active_path = self.active_path();
        let bak_path = self.active_backup_path();

        if active_path.exists() {
            match self.load_active() {
                Ok(Some(doc)) => {
                    if bak_path.exists() {
                        fs::remove_file(&bak_path).map_err(|err| {
                            ModQuarantineDeltaPatchStoreError::io(
                                "remove_stale_backup",
                                &bak_path,
                                &err,
                            )
                        })?;
                        report.cleaned_backups.push(bak_path.display().to_string());
                    }
                    report.restored_from = Some(ModQuarantineDeltaPatchRecoverySource::Active);
                    report.active_sequence = Some(doc.sequence);
                    report.pruned_quarantine_files = self.prune_quarantine()?;
                    return Ok(report);
                }
                Ok(None) => {}
                Err(err) => {
                    let record = self.quarantine_corrupt_file(&active_path, &err.to_string())?;
                    report.quarantined_files.push(record);
                }
            }
        }

        if bak_path.exists() {
            match fs::read(&bak_path) {
                Ok(bak_bytes) => {
                    let bak_ctx = bak_path.display().to_string();
                    match self
                        .check_payload_size("backup_snapshot", bak_bytes.len())
                        .and_then(|()| {
                            parse_mod_quarantine_delta_patch_ron_bytes(&bak_bytes, &bak_ctx)
                        }) {
                        Ok(doc) => {
                            atomic_write_new_file(&active_path, &bak_bytes)?;
                            fs::remove_file(&bak_path).map_err(|err| {
                                ModQuarantineDeltaPatchStoreError::io(
                                    "remove_restored_backup",
                                    &bak_path,
                                    &err,
                                )
                            })?;
                            report.restored_from =
                                Some(ModQuarantineDeltaPatchRecoverySource::Backup);
                            report.active_sequence = Some(doc.sequence);
                            report.pruned_quarantine_files = self.prune_quarantine()?;
                            return Ok(report);
                        }
                        Err(err) => {
                            let record =
                                self.quarantine_corrupt_file(&bak_path, &err.to_string())?;
                            report.quarantined_files.push(record);
                        }
                    }
                }
                Err(err) => {
                    return Err(ModQuarantineDeltaPatchStoreError::io(
                        "read_backup_during_recover",
                        &bak_path,
                        &err,
                    ));
                }
            }
        }

        let sequences = list_history_sequences_in_dir(&self.history_dir())?;
        for &seq in sequences.iter().rev() {
            let hist_path = self.history_path(seq)?;
            let Ok(bytes) = fs::read(&hist_path) else {
                continue;
            };
            let ctx = hist_path.display().to_string();
            if self
                .check_payload_size("history_snapshot", bytes.len())
                .and_then(|()| parse_mod_quarantine_delta_patch_ron_bytes(&bytes, &ctx))
                .is_ok_and(|doc| doc.sequence == seq)
            {
                atomic_write_new_file(&active_path, &bytes)?;
                report.restored_from = Some(ModQuarantineDeltaPatchRecoverySource::History);
                report.active_sequence = Some(seq);
                break;
            }
        }

        report.pruned_quarantine_files = self.prune_quarantine()?;
        report.cleaned_backups.sort();
        Ok(report)
    }

    pub fn list_history(
        &self,
    ) -> Result<Vec<ModQuarantineDeltaPatchSummary>, ModQuarantineDeltaPatchStoreError> {
        let sequences = list_history_sequences_in_dir(&self.history_dir())?;
        let mut summaries = Vec::with_capacity(sequences.len());
        for seq in sequences {
            if let Some(doc) = self.load_history_sequence(seq)? {
                summaries.push(summary_from_snapshot(&doc));
            }
        }
        Ok(summaries)
    }

    pub fn load_history_sequence(
        &self,
        sequence: u64,
    ) -> Result<Option<ModQuarantineDeltaPatchSnapshot>, ModQuarantineDeltaPatchStoreError> {
        let path = self.history_path(sequence)?;
        match fs::read(&path) {
            Ok(bytes) => {
                self.check_payload_size("history_snapshot", bytes.len())?;
                let ctx = path.display().to_string();
                let doc = parse_mod_quarantine_delta_patch_ron_bytes(&bytes, &ctx)?;
                if doc.sequence != sequence {
                    return Err(ModQuarantineDeltaPatchStoreError::IntegrityMismatch {
                        context: format!("history sequence binding {}", path.display()),
                        expected: sequence.to_string(),
                        actual: doc.sequence.to_string(),
                    });
                }
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ModQuarantineDeltaPatchStoreError::io(
                "read_history_sequence",
                &path,
                &err,
            )),
        }
    }

    pub fn load_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<Option<ModQuarantineDeltaPatchSnapshot>, ModQuarantineDeltaPatchStoreError> {
        validate_mod_quarantine_delta_patch_id(patch_id)?;
        if let Some(active) = self.load_active()?
            && active.patch_id == patch_id
        {
            return Ok(Some(active));
        }
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(hist) = self.load_history_sequence(seq)?
                && hist.patch_id == patch_id
            {
                return Ok(Some(hist));
            }
        }
        Ok(None)
    }

    pub fn list_quarantine(&self) -> Result<Vec<String>, ModQuarantineDeltaPatchStoreError> {
        let dir = self.quarantine_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        let entries = fs::read_dir(&dir).map_err(|err| {
            ModQuarantineDeltaPatchStoreError::io("read_quarantine_dir", &dir, &err)
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                ModQuarantineDeltaPatchStoreError::io("read_quarantine_entry", &dir, &err)
            })?;
            if let Some(name) = entry.file_name().to_str()
                && name.ends_with(MOD_QUARANTINE_DELTA_PATCH_QUARANTINE_SUFFIX)
            {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    pub fn rollback_to_sequence(
        &self,
        target_sequence: u64,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<ModQuarantineDeltaPatchRollbackReport, ModQuarantineDeltaPatchStoreError> {
        if target_sequence == 0 {
            return Err(ModQuarantineDeltaPatchStoreError::InvalidSequence {
                field: "target_sequence",
                value: target_sequence,
            });
        }
        let Some(current) = self.load_active()? else {
            return Err(ModQuarantineDeltaPatchStoreError::NotFound {
                target: String::from("active_snapshot"),
            });
        };
        let Some(historical) = self.load_history_sequence(target_sequence)? else {
            return Err(ModQuarantineDeltaPatchStoreError::NotFound {
                target: format!("history sequence {target_sequence}"),
            });
        };
        let next_sequence = current.sequence.checked_add(1).ok_or(
            ModQuarantineDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: current.sequence,
            },
        )?;
        let mut notes = historical.approval_notes.clone();
        notes.insert(
            String::from("rollback_from_sequence"),
            target_sequence.to_string(),
        );
        notes.insert(
            String::from("rollback_from_patch_id"),
            historical.patch_id.clone(),
        );

        let restored =
            ModQuarantineDeltaPatchSnapshot::build(ModQuarantineDeltaPatchBuildParams {
                patch_id: rollback_patch_id.into(),
                sequence: next_sequence,
                workspace_id: historical.workspace_id,
                base_revision: historical.base_revision,
                target_revision: historical.target_revision,
                base_policy_epoch: historical.base_policy_epoch,
                target_policy_epoch: historical.target_policy_epoch,
                base_snapshot_blake3_hex: historical.base_snapshot_blake3_hex,
                target_snapshot_blake3_hex: historical.target_snapshot_blake3_hex,
                previous_snapshot_blake3_hex: Some(current.content_blake3_hex.clone()),
                author: author.into(),
                reason: reason.into(),
                quarantine_deltas: historical.quarantine_deltas,
                blocklist_deltas: historical.blocklist_deltas,
                protected_rule_deltas: historical.protected_rule_deltas,
                approval_notes: notes,
            })?;

        self.save_snapshot(&restored)?;
        Ok(ModQuarantineDeltaPatchRollbackReport {
            previous_sequence: current.sequence,
            restored_from_sequence: target_sequence,
            restored_from_patch_id: historical.patch_id,
            new_sequence: next_sequence,
            snapshot: restored,
        })
    }

    pub fn rollback_to_patch_id(
        &self,
        target_patch_id: &str,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<ModQuarantineDeltaPatchRollbackReport, ModQuarantineDeltaPatchStoreError> {
        validate_mod_quarantine_delta_patch_id(target_patch_id)?;
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(hist) = self.load_history_sequence(seq)?
                && hist.patch_id == target_patch_id
            {
                return self.rollback_to_sequence(seq, rollback_patch_id, author, reason);
            }
        }
        Err(ModQuarantineDeltaPatchStoreError::NotFound {
            target: format!("history patch_id {target_patch_id:?}"),
        })
    }

    pub fn diff_sequences(
        &self,
        from_sequence: u64,
        to_sequence: u64,
    ) -> Result<ModQuarantineDeltaPatchDiff, ModQuarantineDeltaPatchStoreError> {
        let from_doc = self.load_sequence_any(from_sequence)?.ok_or_else(|| {
            ModQuarantineDeltaPatchStoreError::NotFound {
                target: format!("sequence {from_sequence}"),
            }
        })?;
        let to_doc = self.load_sequence_any(to_sequence)?.ok_or_else(|| {
            ModQuarantineDeltaPatchStoreError::NotFound {
                target: format!("sequence {to_sequence}"),
            }
        })?;
        diff_mod_quarantine_delta_patch_snapshots(&from_doc, &to_doc)
    }

    pub fn apply_active_to_baseline(
        &self,
        base: &ModQuarantineBaselineSnapshot,
    ) -> Result<ModQuarantineBaselineSnapshot, ModQuarantineDeltaPatchStoreError> {
        self.apply_active_to_baseline_with_options(
            base,
            &ModQuarantineDeltaApprovalOptions::default(),
        )
    }

    pub fn apply_active_to_baseline_with_options(
        &self,
        base: &ModQuarantineBaselineSnapshot,
        options: &ModQuarantineDeltaApprovalOptions,
    ) -> Result<ModQuarantineBaselineSnapshot, ModQuarantineDeltaPatchStoreError> {
        let Some(active) = self.load_active()? else {
            return Err(ModQuarantineDeltaPatchStoreError::NotFound {
                target: String::from("active_snapshot"),
            });
        };
        active.apply_to_baseline(base, options)
    }

    pub fn replay_history_onto_baseline(
        &self,
        initial_base: &ModQuarantineBaselineSnapshot,
        up_to_sequence: Option<u64>,
        options: &ModQuarantineDeltaApprovalOptions,
    ) -> Result<ModQuarantineDeltaPatchReplayReport, ModQuarantineDeltaPatchStoreError> {
        initial_base.validate()?;
        if let Some(limit) = up_to_sequence
            && limit == 0
        {
            return Err(ModQuarantineDeltaPatchStoreError::InvalidSequence {
                field: "up_to_sequence",
                value: limit,
            });
        }

        let mut ordered = BTreeMap::new();
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if up_to_sequence.is_some_and(|limit| seq > limit) {
                continue;
            }
            if let Some(doc) = self.load_history_sequence(seq)? {
                ordered.insert(doc.sequence, doc);
            }
        }
        if let Some(active) = self.load_active()?
            && up_to_sequence.is_none_or(|limit| active.sequence <= limit)
        {
            ordered.insert(active.sequence, active);
        }

        if ordered.is_empty() {
            return Err(ModQuarantineDeltaPatchStoreError::NotFound {
                target: String::from("replay patch chain"),
            });
        }

        let mut current = initial_base.clone();
        let mut applied_sequences = Vec::with_capacity(ordered.len());
        let mut applied_patch_ids = Vec::with_capacity(ordered.len());
        for (seq, patch) in ordered {
            current = patch.apply_to_baseline(&current, options)?;
            applied_sequences.push(seq);
            applied_patch_ids.push(patch.patch_id);
        }
        let resulting_digest_hex = current.compute_digest_hex()?;
        Ok(ModQuarantineDeltaPatchReplayReport {
            initial_revision: initial_base.revision,
            final_revision: current.revision,
            initial_policy_epoch: initial_base.policy_epoch,
            final_policy_epoch: current.policy_epoch,
            applied_sequences,
            applied_patch_ids,
            resulting_snapshot: current,
            resulting_digest_hex,
        })
    }

    fn load_sequence_any(
        &self,
        sequence: u64,
    ) -> Result<Option<ModQuarantineDeltaPatchSnapshot>, ModQuarantineDeltaPatchStoreError> {
        if sequence == 0 {
            return Err(ModQuarantineDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: sequence,
            });
        }
        if let Some(active) = self.load_active()?
            && active.sequence == sequence
        {
            return Ok(Some(active));
        }
        self.load_history_sequence(sequence)
    }

    fn ensure_layout(&self) -> Result<(), ModQuarantineDeltaPatchStoreError> {
        fs::create_dir_all(&self.root_dir).map_err(|err| {
            ModQuarantineDeltaPatchStoreError::io("create_root_dir", &self.root_dir, &err)
        })?;
        fs::create_dir_all(self.history_dir()).map_err(|err| {
            ModQuarantineDeltaPatchStoreError::io("create_history_dir", &self.history_dir(), &err)
        })?;
        fs::create_dir_all(self.quarantine_dir()).map_err(|err| {
            ModQuarantineDeltaPatchStoreError::io(
                "create_quarantine_dir",
                &self.quarantine_dir(),
                &err,
            )
        })?;
        Ok(())
    }

    fn check_payload_size(
        &self,
        field: &'static str,
        size: usize,
    ) -> Result<(), ModQuarantineDeltaPatchStoreError> {
        if size > self.config.max_payload_bytes {
            return Err(ModQuarantineDeltaPatchStoreError::LimitExceeded {
                field,
                actual: size,
                max_allowed: self.config.max_payload_bytes,
            });
        }
        Ok(())
    }

    fn prune_history(&self) -> Result<Vec<u64>, ModQuarantineDeltaPatchStoreError> {
        let sequences = list_history_sequences_in_dir(&self.history_dir())?;
        if sequences.len() <= self.config.max_history {
            return Ok(Vec::new());
        }
        let remove_count = sequences.len() - self.config.max_history;
        let mut pruned = Vec::with_capacity(remove_count);
        for &seq in sequences.iter().take(remove_count) {
            let path = self.history_path(seq)?;
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    ModQuarantineDeltaPatchStoreError::io("prune_history_file", &path, &err)
                })?;
                pruned.push(seq);
            }
        }
        Ok(pruned)
    }

    fn quarantine_corrupt_file(
        &self,
        path: &Path,
        reason: &str,
    ) -> Result<ModQuarantineDeltaPatchQuarantineRecord, ModQuarantineDeltaPatchStoreError> {
        let q_dir = self.quarantine_dir();
        fs::create_dir_all(&q_dir).map_err(|err| {
            ModQuarantineDeltaPatchStoreError::io("create_quarantine_dir", &q_dir, &err)
        })?;

        let existing = self.list_quarantine()?;
        let next_idx = existing.len() + 1;
        let raw_bytes = fs::read(path).unwrap_or_default();
        let digest = blake3::hash(&raw_bytes);
        let short_hex = &encode_hex(digest.as_bytes())[..12];
        let base_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let target_name = format!(
            "q_{next_idx:06}_{base_name}_{short_hex}{MOD_QUARANTINE_DELTA_PATCH_QUARANTINE_SUFFIX}"
        );
        let target_path = q_dir.join(target_name);
        if self.config.max_quarantine > 0 {
            fs::rename(path, &target_path).or_else(|_| {
                atomic_write_new_file(&target_path, &raw_bytes)?;
                fs::remove_file(path).map_err(|err| {
                    ModQuarantineDeltaPatchStoreError::io("remove_quarantined_source", path, &err)
                })
            })?;
        } else {
            fs::remove_file(path).map_err(|err| {
                ModQuarantineDeltaPatchStoreError::io("remove_corrupt_no_quarantine", path, &err)
            })?;
        }
        Ok(ModQuarantineDeltaPatchQuarantineRecord {
            original_path: path.display().to_string(),
            quarantined_path: target_path.display().to_string(),
            reason: reason.to_owned(),
        })
    }

    fn prune_quarantine(&self) -> Result<Vec<String>, ModQuarantineDeltaPatchStoreError> {
        let names = self.list_quarantine()?;
        if names.len() <= self.config.max_quarantine {
            return Ok(Vec::new());
        }
        let remove_count = names.len() - self.config.max_quarantine;
        let mut pruned = Vec::with_capacity(remove_count);
        for name in names.iter().take(remove_count) {
            let path = self.quarantine_dir().join(name);
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    ModQuarantineDeltaPatchStoreError::io("prune_quarantine_file", &path, &err)
                })?;
                pruned.push(path.display().to_string());
            }
        }
        pruned.sort();
        Ok(pruned)
    }
}

pub fn apply_mod_quarantine_delta_patch_to_baseline(
    base: &ModQuarantineBaselineSnapshot,
    patch: &ModQuarantineDeltaPatchSnapshot,
) -> Result<ModQuarantineBaselineSnapshot, ModQuarantineDeltaPatchStoreError> {
    patch.apply_to_baseline(base, &ModQuarantineDeltaApprovalOptions::default())
}

pub fn apply_mod_quarantine_delta_patch_to_baseline_with_options(
    base: &ModQuarantineBaselineSnapshot,
    patch: &ModQuarantineDeltaPatchSnapshot,
    options: &ModQuarantineDeltaApprovalOptions,
) -> Result<ModQuarantineBaselineSnapshot, ModQuarantineDeltaPatchStoreError> {
    patch.apply_to_baseline(base, options)
}

pub fn diff_mod_quarantine_delta_patch_snapshots(
    from: &ModQuarantineDeltaPatchSnapshot,
    to: &ModQuarantineDeltaPatchSnapshot,
) -> Result<ModQuarantineDeltaPatchDiff, ModQuarantineDeltaPatchStoreError> {
    let mut entries = Vec::new();

    if from.base_policy_epoch != to.base_policy_epoch
        || from.target_policy_epoch != to.target_policy_epoch
    {
        entries.push(ModQuarantineDeltaPatchDiffEntry {
            scope: String::from("policy_epoch"),
            key: String::from("transition"),
            kind: ModQuarantineDeltaPatchDiffKind::Modified,
            from_summary: Some(format!(
                "{}->{}",
                from.base_policy_epoch, from.target_policy_epoch
            )),
            to_summary: Some(format!(
                "{}->{}",
                to.base_policy_epoch, to.target_policy_epoch
            )),
        });
    }

    let mut all_quarantine = BTreeSet::new();
    for k in from.quarantine_deltas.keys() {
        all_quarantine.insert(k.clone());
    }
    for k in to.quarantine_deltas.keys() {
        all_quarantine.insert(k.clone());
    }
    for key in all_quarantine {
        match (
            from.quarantine_deltas.get(&key),
            to.quarantine_deltas.get(&key),
        ) {
            (None, Some(after)) => entries.push(ModQuarantineDeltaPatchDiffEntry {
                scope: String::from("quarantine_delta"),
                key,
                kind: ModQuarantineDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(ModQuarantineDeltaPatchDiffEntry {
                scope: String::from("quarantine_delta"),
                key,
                kind: ModQuarantineDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(ModQuarantineDeltaPatchDiffEntry {
                    scope: String::from("quarantine_delta"),
                    key,
                    kind: ModQuarantineDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    let mut all_blocklist = BTreeSet::new();
    for k in from.blocklist_deltas.keys() {
        all_blocklist.insert(k.clone());
    }
    for k in to.blocklist_deltas.keys() {
        all_blocklist.insert(k.clone());
    }
    for key in all_blocklist {
        match (
            from.blocklist_deltas.get(&key),
            to.blocklist_deltas.get(&key),
        ) {
            (None, Some(after)) => entries.push(ModQuarantineDeltaPatchDiffEntry {
                scope: String::from("blocklist_delta"),
                key,
                kind: ModQuarantineDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(ModQuarantineDeltaPatchDiffEntry {
                scope: String::from("blocklist_delta"),
                key,
                kind: ModQuarantineDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(ModQuarantineDeltaPatchDiffEntry {
                    scope: String::from("blocklist_delta"),
                    key,
                    kind: ModQuarantineDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    let mut all_protected = BTreeSet::new();
    for k in from.protected_rule_deltas.keys() {
        all_protected.insert(k.clone());
    }
    for k in to.protected_rule_deltas.keys() {
        all_protected.insert(k.clone());
    }
    for key in all_protected {
        match (
            from.protected_rule_deltas.get(&key),
            to.protected_rule_deltas.get(&key),
        ) {
            (None, Some(after)) => entries.push(ModQuarantineDeltaPatchDiffEntry {
                scope: String::from("protected_rule_delta"),
                key,
                kind: ModQuarantineDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(ModQuarantineDeltaPatchDiffEntry {
                scope: String::from("protected_rule_delta"),
                key,
                kind: ModQuarantineDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(ModQuarantineDeltaPatchDiffEntry {
                    scope: String::from("protected_rule_delta"),
                    key,
                    kind: ModQuarantineDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    entries.sort();

    #[derive(Serialize)]
    struct DiffHashView<'a> {
        from_sequence: u64,
        to_sequence: u64,
        from_patch_id: &'a str,
        to_patch_id: &'a str,
        entries: &'a [ModQuarantineDeltaPatchDiffEntry],
    }
    let view = DiffHashView {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: &from.patch_id,
        to_patch_id: &to.patch_id,
        entries: &entries,
    };
    let encoded = ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
        ModQuarantineDeltaPatchStoreError::RonCodec {
            context: String::from("diff_mod_quarantine_delta_patch_snapshots"),
            message: err.to_string(),
        }
    })?;
    let digest = compute_domain_digest(
        MOD_QUARANTINE_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
        encoded.as_bytes(),
    );

    Ok(ModQuarantineDeltaPatchDiff {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        entries,
        diff_blake3_hex: encode_hex(&digest),
    })
}

pub fn to_canonical_mod_quarantine_delta_patch_ron(
    snapshot: &ModQuarantineDeltaPatchSnapshot,
) -> Result<String, ModQuarantineDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_mod_quarantine_delta_patch_ron_into(snapshot, &mut out)?;
    Ok(out)
}

pub fn to_canonical_mod_quarantine_delta_patch_ron_into(
    snapshot: &ModQuarantineDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), ModQuarantineDeltaPatchStoreError> {
    snapshot.validate()?;
    let encoded =
        ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
            ModQuarantineDeltaPatchStoreError::RonCodec {
                context: String::from("ModQuarantineDeltaPatchSnapshot::to_canonical_ron"),
                message: err.to_string(),
            }
        })?;
    out.clear();
    out.push_str(&encoded);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

pub fn parse_mod_quarantine_delta_patch_ron_str(
    input: &str,
    context: &str,
) -> Result<ModQuarantineDeltaPatchSnapshot, ModQuarantineDeltaPatchStoreError> {
    validate_ron_safety(input, context)?;
    let normalized = if input.contains("\r\n") {
        std::borrow::Cow::Owned(input.replace("\r\n", "\n"))
    } else {
        std::borrow::Cow::Borrowed(input)
    };
    let doc: ModQuarantineDeltaPatchSnapshot = ron::Options::default()
        .from_str(&normalized)
        .map_err(|err| ModQuarantineDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: err.to_string(),
        })?;
    doc.validate()?;
    Ok(doc)
}

pub fn parse_mod_quarantine_delta_patch_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModQuarantineDeltaPatchSnapshot, ModQuarantineDeltaPatchStoreError> {
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ModQuarantineDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_mod_quarantine_delta_patch_ron_str(text, context)
}

pub fn to_canonical_mod_quarantine_delta_patch_json(
    snapshot: &ModQuarantineDeltaPatchSnapshot,
) -> Result<String, ModQuarantineDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_mod_quarantine_delta_patch_json_into(snapshot, &mut out)?;
    Ok(out)
}

pub fn to_canonical_mod_quarantine_delta_patch_json_into(
    snapshot: &ModQuarantineDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), ModQuarantineDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", snapshot.schema_version);
    out.push_str("  \"patch_id\": ");
    write_json_string(out, &snapshot.patch_id);
    out.push_str(",\n");
    let _ = writeln!(out, "  \"sequence\": {},", snapshot.sequence);
    out.push_str("  \"workspace_id\": ");
    write_json_string(out, &snapshot.workspace_id);
    out.push_str(",\n");
    let _ = writeln!(out, "  \"base_revision\": {},", snapshot.base_revision);
    let _ = writeln!(out, "  \"target_revision\": {},", snapshot.target_revision);
    let _ = writeln!(
        out,
        "  \"base_policy_epoch\": {},",
        snapshot.base_policy_epoch
    );
    let _ = writeln!(
        out,
        "  \"target_policy_epoch\": {},",
        snapshot.target_policy_epoch
    );
    out.push_str("  \"base_snapshot_blake3_hex\": ");
    write_json_string(out, &snapshot.base_snapshot_blake3_hex);
    out.push_str(",\n");
    out.push_str("  \"target_snapshot_blake3_hex\": ");
    write_json_string(out, &snapshot.target_snapshot_blake3_hex);
    out.push_str(",\n");
    out.push_str("  \"previous_snapshot_blake3_hex\": ");
    match &snapshot.previous_snapshot_blake3_hex {
        Some(hex) => write_json_string(out, hex),
        None => out.push_str("null"),
    }
    out.push_str(",\n");
    out.push_str("  \"author\": ");
    write_json_string(out, &snapshot.author);
    out.push_str(",\n");
    out.push_str("  \"reason\": ");
    write_json_string(out, &snapshot.reason);
    out.push_str(",\n");
    out.push_str("  \"quarantine_deltas\": ");
    write_quarantine_deltas_json(out, &snapshot.quarantine_deltas, 2);
    out.push_str(",\n");
    out.push_str("  \"blocklist_deltas\": ");
    write_blocklist_deltas_json(out, &snapshot.blocklist_deltas, 2);
    out.push_str(",\n");
    out.push_str("  \"protected_rule_deltas\": ");
    write_protected_rule_deltas_json(out, &snapshot.protected_rule_deltas, 2);
    out.push_str(",\n");
    out.push_str("  \"approval_notes\": ");
    write_string_map_json(out, &snapshot.approval_notes, 2);
    out.push_str(",\n");
    out.push_str("  \"stats\": ");
    write_stats_json(out, &snapshot.stats, 2);
    out.push_str(",\n");
    out.push_str("  \"preflight_audit\": ");
    write_preflight_audit_json(out, &snapshot.preflight_audit, 2);
    out.push_str(",\n");
    out.push_str("  \"payload_blake3_hex\": ");
    write_json_string(out, &snapshot.payload_blake3_hex);
    out.push_str(",\n");
    out.push_str("  \"content_blake3_hex\": ");
    write_json_string(out, &snapshot.content_blake3_hex);
    out.push_str("\n}\n");
    Ok(())
}

pub fn parse_mod_quarantine_delta_patch_json_str(
    input: &str,
    context: &str,
) -> Result<ModQuarantineDeltaPatchSnapshot, ModQuarantineDeltaPatchStoreError> {
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let value = parser.parse_root()?;
    let doc = decode_snapshot_from_json(&value, context)?;
    doc.validate()?;
    Ok(doc)
}

pub fn parse_mod_quarantine_delta_patch_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModQuarantineDeltaPatchSnapshot, ModQuarantineDeltaPatchStoreError> {
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ModQuarantineDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_mod_quarantine_delta_patch_json_str(text, context)
}

pub fn validate_mod_quarantine_delta_patch_id(
    patch_id: &str,
) -> Result<(), ModQuarantineDeltaPatchStoreError> {
    let bytes = patch_id.as_bytes();
    if bytes.len() < MOD_QUARANTINE_DELTA_PATCH_MIN_ID_LEN
        || bytes.len() > MOD_QUARANTINE_DELTA_PATCH_MAX_ID_LEN
    {
        return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            reason: format!(
                "length {} must be within {MOD_QUARANTINE_DELTA_PATCH_MIN_ID_LEN}..={MOD_QUARANTINE_DELTA_PATCH_MAX_ID_LEN}",
                bytes.len()
            ),
        });
    }
    if patch_id.contains("..")
        || patch_id.contains('/')
        || patch_id.contains('\\')
        || patch_id.contains('\0')
    {
        return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            reason: String::from("must not contain path separators or '..'"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            reason: String::from("must start with lowercase ASCII alphanumeric"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            reason: String::from("allowed characters are [a-z0-9._-]"),
        });
    }
    Ok(())
}

pub fn validate_mod_quarantine_entry_id(
    entry_id: &str,
) -> Result<(), ModQuarantineDeltaPatchStoreError> {
    validate_canonical_slug("entry_id", entry_id, MOD_QUARANTINE_DELTA_PATCH_MAX_ID_LEN)
}

pub fn validate_mod_quarantine_rule_id(
    rule_id: &str,
) -> Result<(), ModQuarantineDeltaPatchStoreError> {
    validate_canonical_slug("rule_id", rule_id, MOD_QUARANTINE_DELTA_PATCH_MAX_ID_LEN)
}

fn validate_canonical_slug(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), ModQuarantineDeltaPatchStoreError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
            field,
            reason: format!("length {} must be within 1..={max_len}", bytes.len()),
        });
    }
    if value.contains("..") || value.contains('/') || value.contains('\\') || value.contains('\0') {
        return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must not contain path separators or '..'"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must start with lowercase ASCII alphanumeric"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("allowed characters are [a-z0-9_-]"),
        });
    }
    Ok(())
}

fn validate_workspace_id(workspace_id: &str) -> Result<(), ModQuarantineDeltaPatchStoreError> {
    if workspace_id.is_empty()
        || workspace_id.len() > MOD_QUARANTINE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN
    {
        return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
            field: "workspace_id",
            reason: format!(
                "length {} must be within 1..={MOD_QUARANTINE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN}",
                workspace_id.len()
            ),
        });
    }
    if workspace_id.starts_with('.')
        || workspace_id.ends_with('.')
        || workspace_id.contains("..")
        || workspace_id.contains('/')
        || workspace_id.contains('\\')
        || workspace_id.contains('\0')
    {
        return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
            field: "workspace_id",
            reason: String::from("must not start/end with '.', contain '..', or path separators"),
        });
    }
    if !workspace_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
            field: "workspace_id",
            reason: String::from("allowed characters are ASCII alphanumeric, '.', '_', '-', ':'"),
        });
    }
    Ok(())
}

fn validate_blocklist_target(
    scope: ModQuarantineDeltaBlocklistScope,
    target_value: &str,
) -> Result<(), ModQuarantineDeltaPatchStoreError> {
    match scope {
        ModQuarantineDeltaBlocklistScope::ModId => validate_mod_id(target_value).map_err(|err| {
            ModQuarantineDeltaPatchStoreError::InvalidField {
                field: "blocklist_rule.target_value",
                reason: format!("invalid ModId target {target_value:?}: {err}"),
            }
        }),
        ModQuarantineDeltaBlocklistScope::ContentDigest => {
            validate_digest_hex("blocklist_rule.target_value", target_value)
        }
        ModQuarantineDeltaBlocklistScope::PublisherKey => {
            if target_value.is_empty()
                || target_value.len() > MOD_QUARANTINE_DELTA_PATCH_MAX_TARGET_VALUE_LEN
                || target_value.trim() != target_value
                || !target_value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
            {
                return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                    field: "blocklist_rule.target_value",
                    reason: format!(
                        "PublisherKey target must be 1..={MOD_QUARANTINE_DELTA_PATCH_MAX_TARGET_VALUE_LEN} ASCII [A-Za-z0-9._:-]"
                    ),
                });
            }
            Ok(())
        }
    }
}

fn summary_from_snapshot(doc: &ModQuarantineDeltaPatchSnapshot) -> ModQuarantineDeltaPatchSummary {
    ModQuarantineDeltaPatchSummary {
        patch_id: doc.patch_id.clone(),
        sequence: doc.sequence,
        workspace_id: doc.workspace_id.clone(),
        base_revision: doc.base_revision,
        target_revision: doc.target_revision,
        base_policy_epoch: doc.base_policy_epoch,
        target_policy_epoch: doc.target_policy_epoch,
        total_changes: doc.stats.total_changes,
        verdict: doc.preflight_audit.verdict,
        content_blake3_hex: doc.content_blake3_hex.clone(),
    }
}

fn compute_stats(
    base_policy_epoch: u64,
    target_policy_epoch: u64,
    quarantine_deltas: &BTreeMap<String, ModQuarantineDeltaEntryChange>,
    blocklist_deltas: &BTreeMap<String, ModQuarantineDeltaBlocklistChange>,
    protected_rule_deltas: &BTreeMap<String, ModQuarantineDeltaProtectedRuleChange>,
) -> ModQuarantineDeltaPatchStats {
    let policy_epoch_changed = base_policy_epoch != target_policy_epoch;
    let mut quarantine_added = 0usize;
    let mut quarantine_updated = 0usize;
    let mut quarantine_removed = 0usize;
    for change in quarantine_deltas.values() {
        match change.kind {
            ModQuarantineDeltaOpKind::Add => quarantine_added += 1,
            ModQuarantineDeltaOpKind::Update => quarantine_updated += 1,
            ModQuarantineDeltaOpKind::Remove => quarantine_removed += 1,
        }
    }
    let mut blocklist_added = 0usize;
    let mut blocklist_updated = 0usize;
    let mut blocklist_removed = 0usize;
    for change in blocklist_deltas.values() {
        match change.kind {
            ModQuarantineDeltaOpKind::Add => blocklist_added += 1,
            ModQuarantineDeltaOpKind::Update => blocklist_updated += 1,
            ModQuarantineDeltaOpKind::Remove => blocklist_removed += 1,
        }
    }
    let mut protected_rules_added = 0usize;
    let mut protected_rules_removed = 0usize;
    for change in protected_rule_deltas.values() {
        match change.kind {
            ModQuarantineDeltaProtectedRuleOpKind::Add => protected_rules_added += 1,
            ModQuarantineDeltaProtectedRuleOpKind::Remove => protected_rules_removed += 1,
        }
    }
    let total_changes = usize::from(policy_epoch_changed)
        + quarantine_added
        + quarantine_updated
        + quarantine_removed
        + blocklist_added
        + blocklist_updated
        + blocklist_removed
        + protected_rules_added
        + protected_rules_removed;
    ModQuarantineDeltaPatchStats {
        policy_epoch_changed,
        quarantine_added,
        quarantine_updated,
        quarantine_removed,
        blocklist_added,
        blocklist_updated,
        blocklist_removed,
        protected_rules_added,
        protected_rules_removed,
        total_changes,
    }
}

fn compute_preflight_audit(
    base_policy_epoch: u64,
    target_policy_epoch: u64,
    quarantine_deltas: &BTreeMap<String, ModQuarantineDeltaEntryChange>,
    blocklist_deltas: &BTreeMap<String, ModQuarantineDeltaBlocklistChange>,
    protected_rule_deltas: &BTreeMap<String, ModQuarantineDeltaProtectedRuleChange>,
) -> ModQuarantineDeltaPreflightAudit {
    let mut findings = Vec::new();
    let mut has_blocked = false;
    let mut has_warning = false;

    if target_policy_epoch < base_policy_epoch {
        has_blocked = true;
        findings.push(ModQuarantineDeltaAuditFinding {
            code: String::from("POLICY_EPOCH_REGRESSION"),
            severity: ModQuarantineDeltaAuditSeverity::Blocked,
            target: String::from("policy_epoch"),
            message: format!(
                "target_policy_epoch {target_policy_epoch} regresses below base_policy_epoch {base_policy_epoch}"
            ),
        });
    } else if target_policy_epoch > base_policy_epoch {
        has_warning = true;
        findings.push(ModQuarantineDeltaAuditFinding {
            code: String::from("POLICY_EPOCH_ADVANCED"),
            severity: ModQuarantineDeltaAuditSeverity::Warning,
            target: String::from("policy_epoch"),
            message: format!(
                "policy_epoch advanced from {base_policy_epoch} to {target_policy_epoch}"
            ),
        });
    }

    for (entry_id, change) in quarantine_deltas {
        if let Some(before) = &change.before
            && before.locked
        {
            has_blocked = true;
            findings.push(ModQuarantineDeltaAuditFinding {
                code: String::from("LOCKED_QUARANTINE_MUTATION"),
                severity: ModQuarantineDeltaAuditSeverity::Blocked,
                target: entry_id.clone(),
                message: format!(
                    "{} targets locked quarantine entry {entry_id:?}",
                    change.kind.as_str()
                ),
            });
        }
    }

    for (rule_id, change) in blocklist_deltas {
        if let Some(before) = &change.before
            && before.permanent
        {
            let relaxed = match (&change.kind, &change.after) {
                (ModQuarantineDeltaOpKind::Remove, _) => true,
                (ModQuarantineDeltaOpKind::Update, Some(after)) => {
                    after.enforcement.strictness_rank() < before.enforcement.strictness_rank()
                        || !after.permanent
                }
                _ => false,
            };
            if relaxed {
                has_blocked = true;
                findings.push(ModQuarantineDeltaAuditFinding {
                    code: String::from("PERMANENT_BLOCKLIST_RELAXATION"),
                    severity: ModQuarantineDeltaAuditSeverity::Blocked,
                    target: rule_id.clone(),
                    message: format!(
                        "{} relaxes or removes permanent blocklist rule {rule_id:?}",
                        change.kind.as_str()
                    ),
                });
            }
        }
    }

    for (rule_id, change) in protected_rule_deltas {
        has_blocked = true;
        findings.push(ModQuarantineDeltaAuditFinding {
            code: String::from("PROTECTED_RULE_POLICY_CHANGE"),
            severity: ModQuarantineDeltaAuditSeverity::Blocked,
            target: rule_id.clone(),
            message: format!(
                "{} protected_rule_ids entry for {rule_id:?}",
                change.kind.as_str()
            ),
        });
    }

    findings.sort();
    findings.truncate(MOD_QUARANTINE_DELTA_PATCH_MAX_AUDIT_FINDINGS);
    let verdict = if has_blocked {
        ModQuarantineDeltaPreflightVerdict::Blocked
    } else if has_warning {
        ModQuarantineDeltaPreflightVerdict::Warning
    } else {
        ModQuarantineDeltaPreflightVerdict::Approved
    };
    ModQuarantineDeltaPreflightAudit { verdict, findings }
}

fn validate_required_text(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), ModQuarantineDeltaPatchStoreError> {
    if value.is_empty() {
        return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must not be empty"),
        });
    }
    if value.len() > max_len {
        return Err(ModQuarantineDeltaPatchStoreError::LimitExceeded {
            field,
            actual: value.len(),
            max_allowed: max_len,
        });
    }
    if value.trim() != value || value.chars().any(char::is_control) {
        return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must not have leading/trailing whitespace or control chars"),
        });
    }
    Ok(())
}

fn validate_tags(
    field: &'static str,
    tags: &BTreeSet<String>,
) -> Result<(), ModQuarantineDeltaPatchStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(ModQuarantineDeltaPatchStoreError::LimitExceeded {
            field,
            actual: tags.len(),
            max_allowed: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.trim() != tag {
            return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("invalid tag {tag:?}"),
            });
        }
        if !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("tag {tag:?} contains unsupported character"),
            });
        }
    }
    Ok(())
}

fn validate_metadata_map(
    field: &'static str,
    map: &BTreeMap<String, String>,
) -> Result<(), ModQuarantineDeltaPatchStoreError> {
    if map.len() > MAX_KV_COUNT {
        return Err(ModQuarantineDeltaPatchStoreError::LimitExceeded {
            field,
            actual: map.len(),
            max_allowed: MAX_KV_COUNT,
        });
    }
    for (key, value) in map {
        if key.is_empty()
            || key.len() > MAX_KV_KEY_LEN
            || key.trim() != key
            || key.chars().any(char::is_control)
        {
            return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("invalid map key {key:?}"),
            });
        }
        if value.len() > MAX_KV_VALUE_LEN
            || value.trim() != value
            || value.chars().any(char::is_control)
        {
            return Err(ModQuarantineDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("invalid map value for key {key:?}"),
            });
        }
    }
    Ok(())
}

fn validate_digest_hex(
    field: &'static str,
    value: &str,
) -> Result<(), ModQuarantineDeltaPatchStoreError> {
    let valid = value.len() == DIGEST_HEX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if valid {
        Ok(())
    } else {
        Err(ModQuarantineDeltaPatchStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        })
    }
}

fn compute_domain_digest(domain: &[u8], canonical_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    let len_u64 = u64::try_from(canonical_bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&len_u64.to_le_bytes());
    hasher.update(canonical_bytes);
    *hasher.finalize().as_bytes()
}

fn validate_ron_safety(
    input: &str,
    context: &str,
) -> Result<(), ModQuarantineDeltaPatchStoreError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            ModQuarantineDeltaPatchStoreError::NestingDepthExceeded { depth, max_depth }
        }
        PersistError::InvalidUtf8 {
            context: ctx,
            valid_up_to,
            message,
        } => ModQuarantineDeltaPatchStoreError::InvalidUtf8 {
            context: ctx,
            valid_up_to,
            message,
        },
        other => ModQuarantineDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: other.to_string(),
        },
    })
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_QUARANTINE_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), ModQuarantineDeltaPatchStoreError> {
    if !dir.exists() {
        return Ok(());
    }
    let mut tmp_paths = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| ModQuarantineDeltaPatchStoreError::io("read_dir_for_tmp", dir, &err))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| ModQuarantineDeltaPatchStoreError::io("read_dir_entry", dir, &err))?;
        let path = entry.path();
        if path.is_file()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.ends_with(MOD_QUARANTINE_DELTA_PATCH_TEMP_SUFFIX))
        {
            tmp_paths.push(path);
        }
    }
    tmp_paths.sort();
    for path in tmp_paths {
        fs::remove_file(&path).map_err(|err| {
            ModQuarantineDeltaPatchStoreError::io("remove_stale_tmp", &path, &err)
        })?;
        removed.push(path.display().to_string());
    }
    Ok(())
}

fn list_history_sequences_in_dir(
    dir: &Path,
) -> Result<Vec<u64>, ModQuarantineDeltaPatchStoreError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let suffix = format!(".{MOD_QUARANTINE_DELTA_PATCH_FILE_EXTENSION}");
    let mut sequences = BTreeSet::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| ModQuarantineDeltaPatchStoreError::io("read_history_dir", dir, &err))?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            ModQuarantineDeltaPatchStoreError::io("read_history_entry", dir, &err)
        })?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if let Some(stem) = name
            .strip_prefix("seq_")
            .and_then(|s| s.strip_suffix(&suffix))
            && let Ok(seq) = stem.parse::<u64>()
            && seq >= 1
        {
            sequences.insert(seq);
        }
    }
    Ok(sequences.into_iter().collect())
}

fn create_temp_file_with_bytes(
    parent: &Path,
    bytes: &[u8],
) -> Result<NamedTempFile, ModQuarantineDeltaPatchStoreError> {
    let mut temp = Builder::new()
        .prefix(".mod-quarantine-delta-")
        .suffix(MOD_QUARANTINE_DELTA_PATCH_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| ModQuarantineDeltaPatchStoreError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes).map_err(|err| {
        ModQuarantineDeltaPatchStoreError::io("write_temp_file", temp.path(), &err)
    })?;
    temp.as_file().sync_all().map_err(|err| {
        ModQuarantineDeltaPatchStoreError::io("sync_temp_file", temp.path(), &err)
    })?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), ModQuarantineDeltaPatchStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(file) => {
                file.sync_all().map_err(|err| {
                    ModQuarantineDeltaPatchStoreError::io("sync_target_file", target, &err)
                })?;
                return Ok(());
            }
            Err(err) => {
                if attempt + 1 < ATOMIC_PERSIST_MAX_ATTEMPTS
                    && matches!(
                        err.error.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
                    )
                {
                    temp = err.file;
                    continue;
                }
                return Err(ModQuarantineDeltaPatchStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(ModQuarantineDeltaPatchStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn atomic_write_new_file(
    target: &Path,
    bytes: &[u8],
) -> Result<(), ModQuarantineDeltaPatchStoreError> {
    let parent = target
        .parent()
        .ok_or_else(|| ModQuarantineDeltaPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModQuarantineDeltaPatchStoreError::io("create_parent_dir", parent, &err))?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    fault: ModQuarantineDeltaPatchFaultInjection,
    verify_readback: F,
) -> Result<(), ModQuarantineDeltaPatchStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), ModQuarantineDeltaPatchStoreError>,
{
    let parent = target
        .parent()
        .ok_or_else(|| ModQuarantineDeltaPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModQuarantineDeltaPatchStoreError::io("create_parent_dir", parent, &err))?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == ModQuarantineDeltaPatchFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(ModQuarantineDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure before atomic replace"),
        });
    }

    let bak_path = backup_path_for(target);
    let previous_bytes = match fs::read(target) {
        Ok(bytes) => {
            atomic_write_new_file(&bak_path, &bytes)?;
            Some(bytes)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(ModQuarantineDeltaPatchStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == ModQuarantineDeltaPatchFaultInjection::SimulateHalfWriteCrash {
        let (_file, _kept_tmp) = temp.keep().map_err(|err| {
            ModQuarantineDeltaPatchStoreError::io("keep_simulated_tmp", parent, &err.error)
        })?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len]).map_err(|err| {
            ModQuarantineDeltaPatchStoreError::io("write_simulated_half_write", target, &err)
        })?;
        return Err(ModQuarantineDeltaPatchStoreError::CrashSimulated {
            operation,
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == ModQuarantineDeltaPatchFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModQuarantineDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure during replace; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModQuarantineDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    let readback = fs::read(target)
        .map_err(|err| ModQuarantineDeltaPatchStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModQuarantineDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path).map_err(|err| {
            ModQuarantineDeltaPatchStoreError::io("remove_committed_backup", &bak_path, &err)
        })?;
    }
    Ok(())
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), ModQuarantineDeltaPatchStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
    } else if target.exists() {
        fs::remove_file(target).map_err(|err| {
            ModQuarantineDeltaPatchStoreError::io("remove_partial_new_target", target, &err)
        })?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            ModQuarantineDeltaPatchStoreError::io("remove_rolled_back_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

fn write_indent(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn write_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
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

fn write_string_set_json(out: &mut String, values: &BTreeSet<String>, indent: usize) {
    if values.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let total = values.len();
    for (idx, item) in values.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, item);
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_string_map_json(out: &mut String, map: &BTreeMap<String, String>, indent: usize) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let total = map.len();
    for (idx, (key, value)) in map.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": ");
        write_json_string(out, value);
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_quarantine_entry_json(
    out: &mut String,
    entry: &ModQuarantineDeltaEntryRecord,
    indent: usize,
) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"entry_id\": ");
    write_json_string(out, &entry.entry_id);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"mod_id\": ");
    write_json_string(out, &entry.mod_id);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"affected_versions\": ");
    write_string_set_json(out, &entry.affected_versions, indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"status\": ");
    write_json_string(out, entry.status.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"severity\": ");
    write_json_string(out, entry.severity.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"reason_kind\": ");
    write_json_string(out, entry.reason_kind.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"reason_detail\": ");
    write_json_string(out, &entry.reason_detail);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"reported_by\": ");
    write_json_string(out, &entry.reported_by);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"locked\": {},", entry.locked);
    write_indent(out, indent + 2);
    out.push_str("\"tags\": ");
    write_string_set_json(out, &entry.tags, indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"metadata\": ");
    write_string_map_json(out, &entry.metadata, indent + 2);
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

fn write_blocklist_rule_json(
    out: &mut String,
    rule: &ModQuarantineDeltaBlocklistRuleRecord,
    indent: usize,
) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"rule_id\": ");
    write_json_string(out, &rule.rule_id);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"scope\": ");
    write_json_string(out, rule.scope.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"target_value\": ");
    write_json_string(out, &rule.target_value);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"enforcement\": ");
    write_json_string(out, rule.enforcement.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"reason\": ");
    write_json_string(out, &rule.reason);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"issued_by\": ");
    write_json_string(out, &rule.issued_by);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"permanent\": {},", rule.permanent);
    write_indent(out, indent + 2);
    out.push_str("\"tags\": ");
    write_string_set_json(out, &rule.tags, indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"metadata\": ");
    write_string_map_json(out, &rule.metadata, indent + 2);
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

fn write_quarantine_deltas_json(
    out: &mut String,
    deltas: &BTreeMap<String, ModQuarantineDeltaEntryChange>,
    indent: usize,
) {
    if deltas.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let total = deltas.len();
    for (idx, (key, change)) in deltas.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": {\n");
        write_indent(out, indent + 4);
        out.push_str("\"entry_id\": ");
        write_json_string(out, &change.entry_id);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"kind\": ");
        write_json_string(out, change.kind.as_str());
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"before\": ");
        match &change.before {
            Some(rec) => write_quarantine_entry_json(out, rec, indent + 4),
            None => out.push_str("null"),
        }
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"after\": ");
        match &change.after {
            Some(rec) => write_quarantine_entry_json(out, rec, indent + 4),
            None => out.push_str("null"),
        }
        out.push('\n');
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_blocklist_deltas_json(
    out: &mut String,
    deltas: &BTreeMap<String, ModQuarantineDeltaBlocklistChange>,
    indent: usize,
) {
    if deltas.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let total = deltas.len();
    for (idx, (key, change)) in deltas.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": {\n");
        write_indent(out, indent + 4);
        out.push_str("\"rule_id\": ");
        write_json_string(out, &change.rule_id);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"kind\": ");
        write_json_string(out, change.kind.as_str());
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"before\": ");
        match &change.before {
            Some(rec) => write_blocklist_rule_json(out, rec, indent + 4),
            None => out.push_str("null"),
        }
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"after\": ");
        match &change.after {
            Some(rec) => write_blocklist_rule_json(out, rec, indent + 4),
            None => out.push_str("null"),
        }
        out.push('\n');
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_protected_rule_deltas_json(
    out: &mut String,
    deltas: &BTreeMap<String, ModQuarantineDeltaProtectedRuleChange>,
    indent: usize,
) {
    if deltas.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let total = deltas.len();
    for (idx, (key, change)) in deltas.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": {\n");
        write_indent(out, indent + 4);
        out.push_str("\"rule_id\": ");
        write_json_string(out, &change.rule_id);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"kind\": ");
        write_json_string(out, change.kind.as_str());
        out.push('\n');
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_stats_json(out: &mut String, stats: &ModQuarantineDeltaPatchStats, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"policy_epoch_changed\": {},",
        stats.policy_epoch_changed
    );
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"quarantine_added\": {},", stats.quarantine_added);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"quarantine_updated\": {},", stats.quarantine_updated);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"quarantine_removed\": {},", stats.quarantine_removed);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"blocklist_added\": {},", stats.blocklist_added);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"blocklist_updated\": {},", stats.blocklist_updated);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"blocklist_removed\": {},", stats.blocklist_removed);
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"protected_rules_added\": {},",
        stats.protected_rules_added
    );
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"protected_rules_removed\": {},",
        stats.protected_rules_removed
    );
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"total_changes\": {}", stats.total_changes);
    write_indent(out, indent);
    out.push('}');
}

fn write_preflight_audit_json(
    out: &mut String,
    audit: &ModQuarantineDeltaPreflightAudit,
    indent: usize,
) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"verdict\": ");
    write_json_string(out, audit.verdict.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"findings\": ");
    if audit.findings.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        let total = audit.findings.len();
        for (idx, item) in audit.findings.iter().enumerate() {
            write_indent(out, indent + 4);
            out.push_str("{\n");
            write_indent(out, indent + 6);
            out.push_str("\"code\": ");
            write_json_string(out, &item.code);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"severity\": ");
            write_json_string(out, item.severity.as_str());
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"target\": ");
            write_json_string(out, &item.target);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"message\": ");
            write_json_string(out, &item.message);
            out.push('\n');
            write_indent(out, indent + 4);
            out.push('}');
            if idx + 1 < total {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, indent + 2);
        out.push(']');
    }
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool(bool),
    U64(u64),
    String(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    context: &'a str,
    max_depth: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(input: &'a str, context: &'a str, max_depth: usize) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            context,
            max_depth,
        }
    }

    fn err(&self, message: impl Into<String>) -> ModQuarantineDeltaPatchStoreError {
        ModQuarantineDeltaPatchStoreError::JsonCodec {
            context: self.context.to_owned(),
            message: format!("at byte {}: {}", self.pos, message.into()),
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_root(&mut self) -> Result<JsonValue, ModQuarantineDeltaPatchStoreError> {
        self.skip_ws();
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing characters after JSON document"));
        }
        Ok(value)
    }

    fn parse_value(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, ModQuarantineDeltaPatchStoreError> {
        if depth > self.max_depth {
            return Err(ModQuarantineDeltaPatchStoreError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(self.err("unexpected end of JSON input"));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'0'..=b'9' => self.parse_unsigned_integer(),
            _ => Err(self.err(format!("unexpected JSON token byte 0x{b:02x}"))),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        value: JsonValue,
    ) -> Result<JsonValue, ModQuarantineDeltaPatchStoreError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_unsigned_integer(&mut self) -> Result<JsonValue, ModQuarantineDeltaPatchStoreError> {
        let start = self.pos;
        let Some(&first) = self.bytes.get(self.pos) else {
            return Err(self.err("expected digit in JSON integer"));
        };
        if first == b'0' {
            self.pos += 1;
            if self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return Err(self.err("leading zeros are not allowed in JSON numbers"));
            }
        } else {
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'.' | b'e' | b'E')) {
            return Err(self.err("floating-point numbers are not allowed in deterministic JSON"));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in JSON integer"))?;
        slice
            .parse::<u64>()
            .map(JsonValue::U64)
            .map_err(|err| self.err(format!("invalid u64 JSON number: {err}")))
    }

    fn parse_string(&mut self) -> Result<String, ModQuarantineDeltaPatchStoreError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(self.err("expected '\"' to start JSON string"));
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
                    return Err(self.err("unterminated escape sequence in JSON string"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code_unit = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code_unit) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(self.err("missing low surrogate in JSON \\u escape"));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(self.err("invalid low surrogate in JSON \\u escape"));
                            }
                            let combined = 0x10000
                                + ((u32::from(code_unit) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            let Some(ch) = char::from_u32(combined) else {
                                return Err(self.err("invalid Unicode scalar from surrogate pair"));
                            };
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code_unit) {
                            return Err(self.err("unpaired low surrogate in JSON \\u escape"));
                        } else {
                            let Some(ch) = char::from_u32(u32::from(code_unit)) else {
                                return Err(self.err("invalid Unicode scalar in JSON \\u escape"));
                            };
                            out.push(ch);
                        }
                    }
                    _ => return Err(self.err(format!("invalid JSON escape byte 0x{esc:02x}"))),
                }
                continue;
            }
            if b < 0x20 {
                return Err(self.err("unescaped control character in JSON string"));
            }
            let remaining = std::str::from_utf8(&self.bytes[self.pos..])
                .map_err(|_| self.err("invalid UTF-8 inside JSON string"))?;
            let Some(ch) = remaining.chars().next() else {
                return Err(self.err("unexpected end of JSON string"));
            };
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, ModQuarantineDeltaPatchStoreError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(self.err("truncated \\uXXXX escape in JSON string"));
        };
        let text = std::str::from_utf8(slice)
            .map_err(|_| self.err("non-UTF-8 hex digits in \\uXXXX escape"))?;
        let parsed = u16::from_str_radix(text, 16)
            .map_err(|_| self.err("invalid hex digits in \\uXXXX escape"))?;
        self.pos += 4;
        Ok(parsed)
    }

    fn parse_array(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, ModQuarantineDeltaPatchStoreError> {
        if depth > self.max_depth {
            return Err(ModQuarantineDeltaPatchStoreError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let item = self.parse_value(depth)?;
            items.push(item);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn parse_object(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, ModQuarantineDeltaPatchStoreError> {
        if depth > self.max_depth {
            return Err(ModQuarantineDeltaPatchStoreError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(self.err("expected ':' after JSON object key"));
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(self.err(format!("duplicate JSON object key {key:?}")));
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(self.err("expected ',' or '}' in JSON object")),
            }
        }
    }
}

fn json_err(context: &str, message: impl Into<String>) -> ModQuarantineDeltaPatchStoreError {
    ModQuarantineDeltaPatchStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
    field: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, ModQuarantineDeltaPatchStoreError> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(json_err(
            context,
            format!("expected JSON object for {field}"),
        )),
    }
}

fn reject_unknown_keys(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
    object_name: &str,
) -> Result<(), ModQuarantineDeltaPatchStoreError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(
                context,
                format!("unknown field {key:?} in {object_name}"),
            ));
        }
    }
    Ok(())
}

fn expect_u64(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<u64, ModQuarantineDeltaPatchStoreError> {
    match map.get(key) {
        Some(JsonValue::U64(v)) => Ok(*v),
        Some(_) => Err(json_err(
            context,
            format!("expected unsigned integer for {key}"),
        )),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn expect_u32(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<u32, ModQuarantineDeltaPatchStoreError> {
    let raw = expect_u64(map, key, context)?;
    u32::try_from(raw).map_err(|_| json_err(context, format!("field {key} overflows u32")))
}

fn expect_usize(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<usize, ModQuarantineDeltaPatchStoreError> {
    let raw = expect_u64(map, key, context)?;
    usize::try_from(raw).map_err(|_| json_err(context, format!("field {key} overflows usize")))
}

fn expect_bool(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<bool, ModQuarantineDeltaPatchStoreError> {
    match map.get(key) {
        Some(JsonValue::Bool(v)) => Ok(*v),
        Some(_) => Err(json_err(context, format!("expected boolean for {key}"))),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn expect_string(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<String, ModQuarantineDeltaPatchStoreError> {
    match map.get(key) {
        Some(JsonValue::String(s)) => Ok(s.clone()),
        Some(_) => Err(json_err(context, format!("expected string for {key}"))),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn expect_optional_string(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<Option<String>, ModQuarantineDeltaPatchStoreError> {
    match map.get(key) {
        Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(json_err(
            context,
            format!("expected string or null for {key}"),
        )),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn decode_string_set(
    value: &JsonValue,
    context: &str,
    field: &str,
) -> Result<BTreeSet<String>, ModQuarantineDeltaPatchStoreError> {
    let JsonValue::Array(items) = value else {
        return Err(json_err(context, format!("expected array for {field}")));
    };
    let mut out = BTreeSet::new();
    for item in items {
        let JsonValue::String(s) = item else {
            return Err(json_err(
                context,
                format!("expected string element in {field}"),
            ));
        };
        if !out.insert(s.clone()) {
            return Err(json_err(
                context,
                format!("duplicate element {s:?} in {field}"),
            ));
        }
    }
    Ok(out)
}

fn decode_string_map(
    value: &JsonValue,
    context: &str,
    field: &str,
) -> Result<BTreeMap<String, String>, ModQuarantineDeltaPatchStoreError> {
    let obj = expect_object(value, context, field)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let JsonValue::String(s) = v else {
            return Err(json_err(
                context,
                format!("expected string value for {field}.{k}"),
            ));
        };
        out.insert(k.clone(), s.clone());
    }
    Ok(out)
}

fn decode_quarantine_entry(
    value: &JsonValue,
    context: &str,
) -> Result<ModQuarantineDeltaEntryRecord, ModQuarantineDeltaPatchStoreError> {
    let obj = expect_object(value, context, "ModQuarantineDeltaEntryRecord")?;
    reject_unknown_keys(
        obj,
        &[
            "entry_id",
            "mod_id",
            "affected_versions",
            "status",
            "severity",
            "reason_kind",
            "reason_detail",
            "reported_by",
            "locked",
            "tags",
            "metadata",
        ],
        context,
        "ModQuarantineDeltaEntryRecord",
    )?;
    let status_str = expect_string(obj, "status", context)?;
    let status = ModQuarantineDeltaStatus::from_exact_str(&status_str)
        .ok_or_else(|| json_err(context, format!("invalid status {status_str:?}")))?;
    let severity_str = expect_string(obj, "severity", context)?;
    let severity = ModQuarantineDeltaSeverity::from_exact_str(&severity_str)
        .ok_or_else(|| json_err(context, format!("invalid severity {severity_str:?}")))?;
    let reason_kind_str = expect_string(obj, "reason_kind", context)?;
    let reason_kind = ModQuarantineDeltaReasonKind::from_exact_str(&reason_kind_str)
        .ok_or_else(|| json_err(context, format!("invalid reason_kind {reason_kind_str:?}")))?;
    let versions_val = obj
        .get("affected_versions")
        .ok_or_else(|| json_err(context, "missing required field affected_versions"))?;
    let tags_val = obj
        .get("tags")
        .ok_or_else(|| json_err(context, "missing required field tags"))?;
    let meta_val = obj
        .get("metadata")
        .ok_or_else(|| json_err(context, "missing required field metadata"))?;
    Ok(ModQuarantineDeltaEntryRecord {
        entry_id: expect_string(obj, "entry_id", context)?,
        mod_id: expect_string(obj, "mod_id", context)?,
        affected_versions: decode_string_set(versions_val, context, "affected_versions")?,
        status,
        severity,
        reason_kind,
        reason_detail: expect_string(obj, "reason_detail", context)?,
        reported_by: expect_string(obj, "reported_by", context)?,
        locked: expect_bool(obj, "locked", context)?,
        tags: decode_string_set(tags_val, context, "tags")?,
        metadata: decode_string_map(meta_val, context, "metadata")?,
    })
}

fn decode_blocklist_rule(
    value: &JsonValue,
    context: &str,
) -> Result<ModQuarantineDeltaBlocklistRuleRecord, ModQuarantineDeltaPatchStoreError> {
    let obj = expect_object(value, context, "ModQuarantineDeltaBlocklistRuleRecord")?;
    reject_unknown_keys(
        obj,
        &[
            "rule_id",
            "scope",
            "target_value",
            "enforcement",
            "reason",
            "issued_by",
            "permanent",
            "tags",
            "metadata",
        ],
        context,
        "ModQuarantineDeltaBlocklistRuleRecord",
    )?;
    let scope_str = expect_string(obj, "scope", context)?;
    let scope = ModQuarantineDeltaBlocklistScope::from_exact_str(&scope_str)
        .ok_or_else(|| json_err(context, format!("invalid scope {scope_str:?}")))?;
    let enforcement_str = expect_string(obj, "enforcement", context)?;
    let enforcement = ModQuarantineDeltaBlocklistEnforcement::from_exact_str(&enforcement_str)
        .ok_or_else(|| json_err(context, format!("invalid enforcement {enforcement_str:?}")))?;
    let tags_val = obj
        .get("tags")
        .ok_or_else(|| json_err(context, "missing required field tags"))?;
    let meta_val = obj
        .get("metadata")
        .ok_or_else(|| json_err(context, "missing required field metadata"))?;
    Ok(ModQuarantineDeltaBlocklistRuleRecord {
        rule_id: expect_string(obj, "rule_id", context)?,
        scope,
        target_value: expect_string(obj, "target_value", context)?,
        enforcement,
        reason: expect_string(obj, "reason", context)?,
        issued_by: expect_string(obj, "issued_by", context)?,
        permanent: expect_bool(obj, "permanent", context)?,
        tags: decode_string_set(tags_val, context, "tags")?,
        metadata: decode_string_map(meta_val, context, "metadata")?,
    })
}

fn decode_snapshot_from_json(
    value: &JsonValue,
    context: &str,
) -> Result<ModQuarantineDeltaPatchSnapshot, ModQuarantineDeltaPatchStoreError> {
    let map = expect_object(value, context, "ModQuarantineDeltaPatchSnapshot")?;
    reject_unknown_keys(
        map,
        &[
            "schema_version",
            "patch_id",
            "sequence",
            "workspace_id",
            "base_revision",
            "target_revision",
            "base_policy_epoch",
            "target_policy_epoch",
            "base_snapshot_blake3_hex",
            "target_snapshot_blake3_hex",
            "previous_snapshot_blake3_hex",
            "author",
            "reason",
            "quarantine_deltas",
            "blocklist_deltas",
            "protected_rule_deltas",
            "approval_notes",
            "stats",
            "preflight_audit",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        context,
        "ModQuarantineDeltaPatchSnapshot",
    )?;

    let qd_val = map
        .get("quarantine_deltas")
        .ok_or_else(|| json_err(context, "missing required field quarantine_deltas"))?;
    let qd_obj = expect_object(qd_val, context, "quarantine_deltas")?;
    let mut quarantine_deltas = BTreeMap::new();
    for (k, v) in qd_obj {
        let obj = expect_object(v, context, "ModQuarantineDeltaEntryChange")?;
        reject_unknown_keys(
            obj,
            &["entry_id", "kind", "before", "after"],
            context,
            "ModQuarantineDeltaEntryChange",
        )?;
        let kind_str = expect_string(obj, "kind", context)?;
        let kind = ModQuarantineDeltaOpKind::from_exact_str(&kind_str).ok_or_else(|| {
            json_err(
                context,
                format!("invalid quarantine delta kind {kind_str:?}"),
            )
        })?;
        let before = match obj.get("before") {
            Some(JsonValue::Null) => None,
            Some(b) => Some(decode_quarantine_entry(b, context)?),
            None => return Err(json_err(context, "missing required field before")),
        };
        let after = match obj.get("after") {
            Some(JsonValue::Null) => None,
            Some(a) => Some(decode_quarantine_entry(a, context)?),
            None => return Err(json_err(context, "missing required field after")),
        };
        quarantine_deltas.insert(
            k.clone(),
            ModQuarantineDeltaEntryChange {
                entry_id: expect_string(obj, "entry_id", context)?,
                kind,
                before,
                after,
            },
        );
    }

    let bd_val = map
        .get("blocklist_deltas")
        .ok_or_else(|| json_err(context, "missing required field blocklist_deltas"))?;
    let bd_obj = expect_object(bd_val, context, "blocklist_deltas")?;
    let mut blocklist_deltas = BTreeMap::new();
    for (k, v) in bd_obj {
        let obj = expect_object(v, context, "ModQuarantineDeltaBlocklistChange")?;
        reject_unknown_keys(
            obj,
            &["rule_id", "kind", "before", "after"],
            context,
            "ModQuarantineDeltaBlocklistChange",
        )?;
        let kind_str = expect_string(obj, "kind", context)?;
        let kind = ModQuarantineDeltaOpKind::from_exact_str(&kind_str).ok_or_else(|| {
            json_err(
                context,
                format!("invalid blocklist delta kind {kind_str:?}"),
            )
        })?;
        let before = match obj.get("before") {
            Some(JsonValue::Null) => None,
            Some(b) => Some(decode_blocklist_rule(b, context)?),
            None => return Err(json_err(context, "missing required field before")),
        };
        let after = match obj.get("after") {
            Some(JsonValue::Null) => None,
            Some(a) => Some(decode_blocklist_rule(a, context)?),
            None => return Err(json_err(context, "missing required field after")),
        };
        blocklist_deltas.insert(
            k.clone(),
            ModQuarantineDeltaBlocklistChange {
                rule_id: expect_string(obj, "rule_id", context)?,
                kind,
                before,
                after,
            },
        );
    }

    let prd_val = map
        .get("protected_rule_deltas")
        .ok_or_else(|| json_err(context, "missing required field protected_rule_deltas"))?;
    let prd_obj = expect_object(prd_val, context, "protected_rule_deltas")?;
    let mut protected_rule_deltas = BTreeMap::new();
    for (k, v) in prd_obj {
        let obj = expect_object(v, context, "ModQuarantineDeltaProtectedRuleChange")?;
        reject_unknown_keys(
            obj,
            &["rule_id", "kind"],
            context,
            "ModQuarantineDeltaProtectedRuleChange",
        )?;
        let kind_str = expect_string(obj, "kind", context)?;
        let kind =
            ModQuarantineDeltaProtectedRuleOpKind::from_exact_str(&kind_str).ok_or_else(|| {
                json_err(
                    context,
                    format!("invalid protected rule delta kind {kind_str:?}"),
                )
            })?;
        protected_rule_deltas.insert(
            k.clone(),
            ModQuarantineDeltaProtectedRuleChange {
                rule_id: expect_string(obj, "rule_id", context)?,
                kind,
            },
        );
    }

    let notes_val = map
        .get("approval_notes")
        .ok_or_else(|| json_err(context, "missing required field approval_notes"))?;
    let approval_notes = decode_string_map(notes_val, context, "approval_notes")?;

    let stats_val = map
        .get("stats")
        .ok_or_else(|| json_err(context, "missing required field stats"))?;
    let stats_obj = expect_object(stats_val, context, "stats")?;
    reject_unknown_keys(
        stats_obj,
        &[
            "policy_epoch_changed",
            "quarantine_added",
            "quarantine_updated",
            "quarantine_removed",
            "blocklist_added",
            "blocklist_updated",
            "blocklist_removed",
            "protected_rules_added",
            "protected_rules_removed",
            "total_changes",
        ],
        context,
        "ModQuarantineDeltaPatchStats",
    )?;
    let stats = ModQuarantineDeltaPatchStats {
        policy_epoch_changed: expect_bool(stats_obj, "policy_epoch_changed", context)?,
        quarantine_added: expect_usize(stats_obj, "quarantine_added", context)?,
        quarantine_updated: expect_usize(stats_obj, "quarantine_updated", context)?,
        quarantine_removed: expect_usize(stats_obj, "quarantine_removed", context)?,
        blocklist_added: expect_usize(stats_obj, "blocklist_added", context)?,
        blocklist_updated: expect_usize(stats_obj, "blocklist_updated", context)?,
        blocklist_removed: expect_usize(stats_obj, "blocklist_removed", context)?,
        protected_rules_added: expect_usize(stats_obj, "protected_rules_added", context)?,
        protected_rules_removed: expect_usize(stats_obj, "protected_rules_removed", context)?,
        total_changes: expect_usize(stats_obj, "total_changes", context)?,
    };

    let audit_val = map
        .get("preflight_audit")
        .ok_or_else(|| json_err(context, "missing required field preflight_audit"))?;
    let audit_obj = expect_object(audit_val, context, "preflight_audit")?;
    reject_unknown_keys(
        audit_obj,
        &["verdict", "findings"],
        context,
        "ModQuarantineDeltaPreflightAudit",
    )?;
    let verdict_str = expect_string(audit_obj, "verdict", context)?;
    let verdict = ModQuarantineDeltaPreflightVerdict::from_exact_str(&verdict_str)
        .ok_or_else(|| json_err(context, format!("invalid verdict {verdict_str:?}")))?;
    let findings_val = audit_obj
        .get("findings")
        .ok_or_else(|| json_err(context, "missing required field findings"))?;
    let JsonValue::Array(raw_findings) = findings_val else {
        return Err(json_err(context, "expected array for findings"));
    };
    let mut findings = Vec::with_capacity(raw_findings.len());
    for item in raw_findings {
        let f_obj = expect_object(item, context, "ModQuarantineDeltaAuditFinding")?;
        reject_unknown_keys(
            f_obj,
            &["code", "severity", "target", "message"],
            context,
            "ModQuarantineDeltaAuditFinding",
        )?;
        let sev_str = expect_string(f_obj, "severity", context)?;
        let severity = ModQuarantineDeltaAuditSeverity::from_exact_str(&sev_str)
            .ok_or_else(|| json_err(context, format!("invalid severity {sev_str:?}")))?;
        findings.push(ModQuarantineDeltaAuditFinding {
            code: expect_string(f_obj, "code", context)?,
            severity,
            target: expect_string(f_obj, "target", context)?,
            message: expect_string(f_obj, "message", context)?,
        });
    }

    Ok(ModQuarantineDeltaPatchSnapshot {
        schema_version: expect_u32(map, "schema_version", context)?,
        patch_id: expect_string(map, "patch_id", context)?,
        sequence: expect_u64(map, "sequence", context)?,
        workspace_id: expect_string(map, "workspace_id", context)?,
        base_revision: expect_u64(map, "base_revision", context)?,
        target_revision: expect_u64(map, "target_revision", context)?,
        base_policy_epoch: expect_u64(map, "base_policy_epoch", context)?,
        target_policy_epoch: expect_u64(map, "target_policy_epoch", context)?,
        base_snapshot_blake3_hex: expect_string(map, "base_snapshot_blake3_hex", context)?,
        target_snapshot_blake3_hex: expect_string(map, "target_snapshot_blake3_hex", context)?,
        previous_snapshot_blake3_hex: expect_optional_string(
            map,
            "previous_snapshot_blake3_hex",
            context,
        )?,
        author: expect_string(map, "author", context)?,
        reason: expect_string(map, "reason", context)?,
        quarantine_deltas,
        blocklist_deltas,
        protected_rule_deltas,
        approval_notes,
        stats,
        preflight_audit: ModQuarantineDeltaPreflightAudit { verdict, findings },
        payload_blake3_hex: expect_string(map, "payload_blake3_hex", context)?,
        content_blake3_hex: expect_string(map, "content_blake3_hex", context)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_baseline(revision: u64, policy_epoch: u64) -> ModQuarantineBaselineSnapshot {
        let q_locked = ModQuarantineDeltaEntryRecord::new(
            "q_sandbox_01",
            "rogue.script_mod",
            ModQuarantineDeltaSeverity::Critical,
            ModQuarantineDeltaReasonKind::SandboxViolation,
            "attempted forbidden host filesystem traversal",
            "sec.automaton",
        )
        .expect("q_locked")
        .with_status(ModQuarantineDeltaStatus::Active)
        .with_locked(true)
        .with_affected_version("1.2.0")
        .with_tag("sandbox")
        .with_metadata("ticket", "SEC-101");

        let q_open = ModQuarantineDeltaEntryRecord::new(
            "q_crash_02",
            "community.shader_tweaks",
            ModQuarantineDeltaSeverity::Medium,
            ModQuarantineDeltaReasonKind::CrashLoop,
            "repeated crash on level transition",
            "qa.triage",
        )
        .expect("q_open")
        .with_status(ModQuarantineDeltaStatus::UnderReview)
        .with_affected_version("0.9.1")
        .with_tag("stability");

        let b_perm = ModQuarantineDeltaBlocklistRuleRecord::new(
            "rule_perm_01",
            ModQuarantineDeltaBlocklistScope::ModId,
            "malware.trojan",
            ModQuarantineDeltaBlocklistEnforcement::HardRevoke,
            "confirmed malicious payload",
            "sec.council",
        )
        .expect("b_perm")
        .with_permanent(true)
        .with_tag("critical");

        let b_soft = ModQuarantineDeltaBlocklistRuleRecord::new(
            "rule_warn_02",
            ModQuarantineDeltaBlocklistScope::ContentDigest,
            "a".repeat(64),
            ModQuarantineDeltaBlocklistEnforcement::WarnOnly,
            "unverified repackaged archive",
            "sec.scanner",
        )
        .expect("b_soft");

        ModQuarantineBaselineSnapshot {
            workspace_id: String::from("game.survivor_security"),
            revision,
            policy_epoch,
            quarantine_entries: BTreeMap::from([
                (String::from("q_sandbox_01"), q_locked),
                (String::from("q_crash_02"), q_open),
            ]),
            blocklist_entries: BTreeMap::from([
                (String::from("rule_perm_01"), b_perm),
                (String::from("rule_warn_02"), b_soft),
            ]),
            protected_rule_ids: BTreeSet::from([String::from("rule_perm_01")]),
        }
    }

    #[test]
    fn canonical_ron_json_roundtrip_and_buffer_reuse() {
        let base = sample_baseline(1, 1);
        assert!(base.is_mod_quarantined("rogue.script_mod"));
        assert!(base.is_mod_blocked("malware.trojan"));

        let mut target = base.clone();
        target.revision = 2;
        target.policy_epoch = 2;
        if let Some(open) = target.quarantine_entries.get_mut("q_crash_02") {
            open.status = ModQuarantineDeltaStatus::Released;
            open.severity = ModQuarantineDeltaSeverity::Low;
        }
        target.blocklist_entries.insert(
            String::from("rule_pub_03"),
            ModQuarantineDeltaBlocklistRuleRecord::new(
                "rule_pub_03",
                ModQuarantineDeltaBlocklistScope::PublisherKey,
                "pub:revoked-key-2026",
                ModQuarantineDeltaBlocklistEnforcement::BlockLoad,
                "compromised signing key",
                "sec.council",
            )
            .expect("rule_pub_03"),
        );

        let snap = ModQuarantineDeltaPatchSnapshot::from_baselines(
            "qpatch-001",
            1,
            "sec-bot",
            "release shader_tweaks and add pub revocation",
            None,
            &base,
            &target,
            BTreeMap::from([(String::from("ticket"), String::from("spec-293"))]),
        )
        .expect("build patch");
        assert!(snap.stats.policy_epoch_changed);
        assert_eq!(snap.stats.quarantine_updated, 1);
        assert_eq!(snap.stats.blocklist_added, 1);
        assert_eq!(snap.stats.total_changes, 3);
        assert_eq!(
            snap.preflight_audit.verdict,
            ModQuarantineDeltaPreflightVerdict::Warning
        );

        let ron_a = snap.to_canonical_ron().expect("ron");
        let mut ron_buf = String::from("dirty-prefix");
        snap.to_canonical_ron_into(&mut ron_buf).expect("ron into");
        assert_eq!(ron_a, ron_buf);
        let crlf_ron = ron_a.replace('\n', "\r\n");
        let parsed_ron =
            parse_mod_quarantine_delta_patch_ron_str(&crlf_ron, "crlf_ron").expect("parse ron");
        assert_eq!(parsed_ron, snap);

        let json_a = snap.to_canonical_json().expect("json");
        let mut json_buf = String::from("dirty-json");
        snap.to_canonical_json_into(&mut json_buf)
            .expect("json into");
        assert_eq!(json_a, json_buf);
        let parsed_json =
            parse_mod_quarantine_delta_patch_json_str(&json_a, "json_rt").expect("parse json");
        assert_eq!(parsed_json, snap);
    }

    #[test]
    fn rejects_tampering_unknown_fields_and_json_floats() {
        let base = sample_baseline(1, 1);
        let mut target = base.clone();
        target.revision = 2;
        target.blocklist_entries.remove("rule_warn_02");
        let snap = ModQuarantineDeltaPatchSnapshot::from_baselines(
            "qpatch-tamper",
            1,
            "tester",
            "remove warn rule",
            None,
            &base,
            &target,
            BTreeMap::new(),
        )
        .expect("build");

        let mut tampered = snap.clone();
        tampered.reason = String::from("mutated reason");
        assert!(matches!(
            tampered.validate(),
            Err(ModQuarantineDeltaPatchStoreError::IntegrityMismatch { .. })
        ));

        let ron_text = snap.to_canonical_ron().expect("ron");
        let unknown_ron = ron_text.replacen(
            "schema_version: 1,",
            "schema_version: 1,\n    extra_field: true,",
            1,
        );
        assert!(matches!(
            parse_mod_quarantine_delta_patch_ron_str(&unknown_ron, "unknown_ron"),
            Err(ModQuarantineDeltaPatchStoreError::RonCodec { .. })
        ));

        let json_text = snap.to_canonical_json().expect("json");
        let float_json = json_text.replacen("\"sequence\": 1,", "\"sequence\": 1.5,", 1);
        assert!(matches!(
            parse_mod_quarantine_delta_patch_json_str(&float_json, "float_json"),
            Err(ModQuarantineDeltaPatchStoreError::JsonCodec { .. })
        ));
    }

    #[test]
    fn enforces_locked_entry_permanent_rule_and_epoch_guards() {
        let base = sample_baseline(1, 2);
        let mut target = base.clone();
        target.revision = 2;
        target.policy_epoch = 2;
        if let Some(locked) = target.quarantine_entries.get_mut("q_sandbox_01") {
            locked.status = ModQuarantineDeltaStatus::Released;
        }
        if let Some(perm) = target.blocklist_entries.get_mut("rule_perm_01") {
            perm.enforcement = ModQuarantineDeltaBlocklistEnforcement::WarnOnly;
            perm.permanent = false;
        }
        let snap = ModQuarantineDeltaPatchSnapshot::from_baselines(
            "qpatch-guarded",
            1,
            "tester",
            "mutate locked entry and relax permanent rule",
            None,
            &base,
            &target,
            BTreeMap::new(),
        )
        .expect("build");
        assert_eq!(
            snap.preflight_audit.verdict,
            ModQuarantineDeltaPreflightVerdict::Blocked
        );

        let err1 = snap.apply_to_baseline(&base, &ModQuarantineDeltaApprovalOptions::default());
        assert!(matches!(
            err1,
            Err(ModQuarantineDeltaPatchStoreError::ApprovalRejected {
                code: "LOCKED_QUARANTINE_MUTATION_BLOCKED",
                ..
            })
        ));

        let mut partial_opts = ModQuarantineDeltaApprovalOptions::default();
        partial_opts
            .approved_locked_entry_ids
            .insert(String::from("q_sandbox_01"));
        let err2 = snap.apply_to_baseline(&base, &partial_opts);
        assert!(matches!(
            err2,
            Err(ModQuarantineDeltaPatchStoreError::ApprovalRejected {
                code: "PERMANENT_BLOCKLIST_RELAXATION_BLOCKED",
                ..
            })
        ));

        partial_opts
            .approved_permanent_rule_ids
            .insert(String::from("rule_perm_01"));
        let applied = snap
            .apply_to_baseline(&base, &partial_opts)
            .expect("approved apply");
        assert_eq!(applied, target);

        let mut drifted_epoch_base = base.clone();
        drifted_epoch_base.policy_epoch = 3;
        assert!(matches!(
            snap.apply_to_baseline(&drifted_epoch_base, &partial_opts),
            Err(
                ModQuarantineDeltaPatchStoreError::BaselinePolicyEpochMismatch {
                    expected: 2,
                    actual: 3
                }
            )
        ));
    }

    #[test]
    fn fault_injection_quarantine_recovery_and_replay() {
        let dir = TempDir::new().expect("tempdir");
        let store = ModQuarantineDeltaPatchStore::open_with_config(
            dir.path(),
            ModQuarantineDeltaPatchStoreConfig {
                max_history: 4,
                max_quarantine: 2,
                max_payload_bytes: MOD_QUARANTINE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
            },
        )
        .expect("open");

        let b1 = sample_baseline(1, 1);
        let mut b2 = b1.clone();
        b2.revision = 2;
        b2.policy_epoch = 2;
        if let Some(open) = b2.quarantine_entries.get_mut("q_crash_02") {
            open.status = ModQuarantineDeltaStatus::Released;
        }
        let mut b3 = b2.clone();
        b3.revision = 3;
        b3.blocklist_entries.remove("rule_warn_02");

        let p1 = ModQuarantineDeltaPatchSnapshot::from_baselines(
            "qpatch-seq-1",
            1,
            "tester",
            "release crash entry",
            None,
            &b1,
            &b2,
            BTreeMap::new(),
        )
        .expect("p1");
        let r1 = store.save_snapshot(&p1).expect("save p1");
        assert_eq!(r1.saved_sequence, 1);

        let p2 = ModQuarantineDeltaPatchSnapshot::from_baselines(
            "qpatch-seq-2",
            2,
            "tester",
            "remove warn rule",
            Some(p1.content_blake3_hex.clone()),
            &b2,
            &b3,
            BTreeMap::new(),
        )
        .expect("p2");

        assert!(matches!(
            store.save_snapshot_with_fault(
                &p2,
                ModQuarantineDeltaPatchFaultInjection::FailBeforeReplace
            ),
            Err(ModQuarantineDeltaPatchStoreError::RolledBack { .. })
        ));
        assert_eq!(store.load_active().expect("load").as_ref(), Some(&p1));

        assert!(matches!(
            store.save_snapshot_with_fault(
                &p2,
                ModQuarantineDeltaPatchFaultInjection::FailDuringReplaceRollback
            ),
            Err(ModQuarantineDeltaPatchStoreError::RolledBack { .. })
        ));
        assert_eq!(store.load_active().expect("load").as_ref(), Some(&p1));

        assert!(matches!(
            store.save_snapshot_with_fault(
                &p2,
                ModQuarantineDeltaPatchFaultInjection::SimulateHalfWriteCrash
            ),
            Err(ModQuarantineDeltaPatchStoreError::CrashSimulated { .. })
        ));
        assert!(store.load_active().is_err());

        let safe = store.load_active_safe().expect("safe load");
        assert_eq!(safe.snapshot.as_ref(), Some(&p1));
        assert_eq!(
            safe.source,
            Some(ModQuarantineDeltaPatchRecoverySource::Backup)
        );
        assert_eq!(safe.recovery.quarantined_files.len(), 1);
        assert!(!safe.recovery.removed_temp_files.is_empty());

        let rec2 = store.recover().expect("recover 2");
        assert!(!rec2.had_recovery_actions());

        store.save_snapshot(&p2).expect("save p2");
        let replay = store
            .replay_history_onto_baseline(&b1, None, &ModQuarantineDeltaApprovalOptions::default())
            .expect("replay");
        assert_eq!(replay.applied_sequences, vec![1, 2]);
        assert_eq!(replay.final_policy_epoch, 2);
        assert_eq!(replay.resulting_snapshot, b3);
    }
}
