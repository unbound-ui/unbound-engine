use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::ParsedJson;
use crate::{
    EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED, EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_FAILED,
    EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_NOT_FOUND, EXIT_OK, HubError,
};

pub const MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const MOD_LOAD_ORDER_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;
pub const MOD_LOAD_ORDER_DELTA_PATCH_STORE_DIR_NAME: &str = "mod_load_order_delta_patches";
pub const MOD_LOAD_ORDER_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_load_order_delta_patch_snapshot.ron";
pub const MOD_LOAD_ORDER_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
pub const MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
pub const MOD_LOAD_ORDER_DELTA_PATCH_FILE_EXTENSION: &str = ".load_order_patch.ron";
pub const MOD_LOAD_ORDER_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
pub const MOD_LOAD_ORDER_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
pub const MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".quarantine";

pub const MOD_LOAD_ORDER_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-load-order-delta-patch-payload:v1\0";
pub const MOD_LOAD_ORDER_DELTA_PATCH_ENVELOPE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-load-order-delta-patch-envelope:v1\0";
pub const MOD_LOAD_ORDER_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-load-order-delta-patch-diff:v1\0";
pub const MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:mod-load-order-delta-patch-store-cli:v1\0";

pub const MOD_LOAD_ORDER_DELTA_PATCH_MAX_BASELINE_ENTRIES: usize = 2048;
pub const MOD_LOAD_ORDER_DELTA_PATCH_MAX_OPERATIONS: usize = 2048;
pub const MOD_LOAD_ORDER_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 16;
pub const MOD_LOAD_ORDER_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 256;
pub const MOD_LOAD_ORDER_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
pub const MOD_LOAD_ORDER_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
pub const MOD_LOAD_ORDER_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_MOD_LOAD_ORDER_DELTA_PATCH_RON_DEPTH: usize = 64;

const PATCH_ID_MIN_LEN: usize = 2;
const PATCH_ID_MAX_LEN: usize = 64;
const MOD_ID_MIN_LEN: usize = 2;
const MOD_ID_MAX_LEN: usize = 64;
const MAX_AUDITOR_ID_LEN: usize = 128;
const MAX_RATIONALE_LEN: usize = 512;
const MAX_FINDINGS_COUNT: usize = 256;
const MAX_FINDING_LEN: usize = 512;
const MAX_DOMAIN_TAG_LEN: usize = 128;
const MAX_CONSTRAINTS_PER_MOD: usize = 256;
const MAX_DOMAINS_PER_MOD: usize = 128;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const DIGEST_HEX_LEN: usize = 64;

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModLoadOrderDeltaPatchStoreOutputFormat {
    Text,
    Json,
    Ron,
}

impl ModLoadOrderDeltaPatchStoreOutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "ron" => Ok(Self::Ron),
            other => Err(format!(
                "unsupported output format `{other}` (expected `text`, `json`, or `ron`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModLoadOrderDeltaPatchStoreIntegrityStatus {
    Healthy,
    Empty,
    Corrupted,
}

impl ModLoadOrderDeltaPatchStoreIntegrityStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Empty => "empty",
            Self::Corrupted => "corrupted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderEntry {
    pub mod_id: String,
    pub priority_slot: u32,
    pub load_after: BTreeSet<String>,
    pub load_before: BTreeSet<String>,
    pub override_domains: BTreeSet<String>,
    pub enabled: bool,
    pub locked: bool,
}

impl ModLoadOrderEntry {
    #[must_use]
    pub fn new(mod_id: impl Into<String>, priority_slot: u32, enabled: bool, locked: bool) -> Self {
        Self {
            mod_id: mod_id.into(),
            priority_slot,
            load_after: BTreeSet::new(),
            load_before: BTreeSet::new(),
            override_domains: BTreeSet::new(),
            enabled,
            locked,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_mod_id_local(&self.mod_id)?;
        if self.load_after.len() > MAX_CONSTRAINTS_PER_MOD {
            return Err(format!(
                "limit exceeded for `load_after`: actual={}, max_allowed={MAX_CONSTRAINTS_PER_MOD}",
                self.load_after.len()
            ));
        }
        if self.load_before.len() > MAX_CONSTRAINTS_PER_MOD {
            return Err(format!(
                "limit exceeded for `load_before`: actual={}, max_allowed={MAX_CONSTRAINTS_PER_MOD}",
                self.load_before.len()
            ));
        }
        if self.override_domains.len() > MAX_DOMAINS_PER_MOD {
            return Err(format!(
                "limit exceeded for `override_domains`: actual={}, max_allowed={MAX_DOMAINS_PER_MOD}",
                self.override_domains.len()
            ));
        }
        for dep in &self.load_after {
            validate_mod_id_local(dep)?;
            if dep == &self.mod_id {
                return Err(format!(
                    "invalid baseline entry `{}`: load_after cannot reference self",
                    self.mod_id
                ));
            }
        }
        for dep in &self.load_before {
            validate_mod_id_local(dep)?;
            if dep == &self.mod_id {
                return Err(format!(
                    "invalid baseline entry `{}`: load_before cannot reference self",
                    self.mod_id
                ));
            }
            if self.load_after.contains(dep) {
                return Err(format!(
                    "invalid baseline entry `{}`: mod `{dep}` cannot appear in both load_after and load_before",
                    self.mod_id
                ));
            }
        }
        for domain in &self.override_domains {
            validate_load_order_override_domain(domain)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderDeltaOpKind {
    Insert,
    Reorder,
    PinTop,
    Disable,
    Remove,
    ConflictOverride,
}

impl ModLoadOrderDeltaOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Insert => "Insert",
            Self::Reorder => "Reorder",
            Self::PinTop => "PinTop",
            Self::Disable => "Disable",
            Self::Remove => "Remove",
            Self::ConflictOverride => "ConflictOverride",
        }
    }

    pub fn parse_exact(raw: &str) -> Result<Self, String> {
        match raw {
            "Insert" => Ok(Self::Insert),
            "Reorder" => Ok(Self::Reorder),
            "PinTop" => Ok(Self::PinTop),
            "Disable" => Ok(Self::Disable),
            "Remove" => Ok(Self::Remove),
            "ConflictOverride" => Ok(Self::ConflictOverride),
            other => Err(format!("unknown ModLoadOrderDeltaOpKind `{other}`")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaOp {
    pub mod_id: String,
    pub op_kind: ModLoadOrderDeltaOpKind,
    pub inserted_entry: Option<ModLoadOrderEntry>,
    pub removed_entry: Option<ModLoadOrderEntry>,
    pub previous_priority_slot: Option<u32>,
    pub next_priority_slot: Option<u32>,
    pub added_load_after: BTreeSet<String>,
    pub removed_load_after: BTreeSet<String>,
    pub added_load_before: BTreeSet<String>,
    pub removed_load_before: BTreeSet<String>,
    pub added_override_domains: BTreeSet<String>,
    pub removed_override_domains: BTreeSet<String>,
    pub previous_enabled: Option<bool>,
    pub next_enabled: Option<bool>,
    pub previous_locked: Option<bool>,
    pub next_locked: Option<bool>,
    pub conflict_resolution_domain: Option<String>,
    pub rationale: String,
}

impl ModLoadOrderDeltaOp {
    #[must_use]
    pub fn insert(entry: ModLoadOrderEntry, rationale: impl Into<String>) -> Self {
        let mod_id = entry.mod_id.clone();
        Self {
            mod_id,
            op_kind: ModLoadOrderDeltaOpKind::Insert,
            inserted_entry: Some(entry),
            removed_entry: None,
            previous_priority_slot: None,
            next_priority_slot: None,
            added_load_after: BTreeSet::new(),
            removed_load_after: BTreeSet::new(),
            added_load_before: BTreeSet::new(),
            removed_load_before: BTreeSet::new(),
            added_override_domains: BTreeSet::new(),
            removed_override_domains: BTreeSet::new(),
            previous_enabled: None,
            next_enabled: None,
            previous_locked: None,
            next_locked: None,
            conflict_resolution_domain: None,
            rationale: rationale.into(),
        }
    }

    #[must_use]
    pub fn remove(entry: ModLoadOrderEntry, rationale: impl Into<String>) -> Self {
        let mod_id = entry.mod_id.clone();
        Self {
            mod_id,
            op_kind: ModLoadOrderDeltaOpKind::Remove,
            inserted_entry: None,
            removed_entry: Some(entry),
            previous_priority_slot: None,
            next_priority_slot: None,
            added_load_after: BTreeSet::new(),
            removed_load_after: BTreeSet::new(),
            added_load_before: BTreeSet::new(),
            removed_load_before: BTreeSet::new(),
            added_override_domains: BTreeSet::new(),
            removed_override_domains: BTreeSet::new(),
            previous_enabled: None,
            next_enabled: None,
            previous_locked: None,
            next_locked: None,
            conflict_resolution_domain: None,
            rationale: rationale.into(),
        }
    }

    #[must_use]
    pub fn reorder(
        mod_id: impl Into<String>,
        previous_priority_slot: u32,
        next_priority_slot: u32,
        rationale: impl Into<String>,
    ) -> Self {
        Self {
            mod_id: mod_id.into(),
            op_kind: ModLoadOrderDeltaOpKind::Reorder,
            inserted_entry: None,
            removed_entry: None,
            previous_priority_slot: Some(previous_priority_slot),
            next_priority_slot: Some(next_priority_slot),
            added_load_after: BTreeSet::new(),
            removed_load_after: BTreeSet::new(),
            added_load_before: BTreeSet::new(),
            removed_load_before: BTreeSet::new(),
            added_override_domains: BTreeSet::new(),
            removed_override_domains: BTreeSet::new(),
            previous_enabled: None,
            next_enabled: None,
            previous_locked: None,
            next_locked: None,
            conflict_resolution_domain: None,
            rationale: rationale.into(),
        }
    }

    #[must_use]
    pub fn pin_top(
        mod_id: impl Into<String>,
        previous_priority_slot: u32,
        next_priority_slot: u32,
        previous_locked: bool,
        next_locked: bool,
        rationale: impl Into<String>,
    ) -> Self {
        Self {
            mod_id: mod_id.into(),
            op_kind: ModLoadOrderDeltaOpKind::PinTop,
            inserted_entry: None,
            removed_entry: None,
            previous_priority_slot: Some(previous_priority_slot),
            next_priority_slot: Some(next_priority_slot),
            added_load_after: BTreeSet::new(),
            removed_load_after: BTreeSet::new(),
            added_load_before: BTreeSet::new(),
            removed_load_before: BTreeSet::new(),
            added_override_domains: BTreeSet::new(),
            removed_override_domains: BTreeSet::new(),
            previous_enabled: None,
            next_enabled: None,
            previous_locked: Some(previous_locked),
            next_locked: Some(next_locked),
            conflict_resolution_domain: None,
            rationale: rationale.into(),
        }
    }

    #[must_use]
    pub fn disable(mod_id: impl Into<String>, rationale: impl Into<String>) -> Self {
        Self {
            mod_id: mod_id.into(),
            op_kind: ModLoadOrderDeltaOpKind::Disable,
            inserted_entry: None,
            removed_entry: None,
            previous_priority_slot: None,
            next_priority_slot: None,
            added_load_after: BTreeSet::new(),
            removed_load_after: BTreeSet::new(),
            added_load_before: BTreeSet::new(),
            removed_load_before: BTreeSet::new(),
            added_override_domains: BTreeSet::new(),
            removed_override_domains: BTreeSet::new(),
            previous_enabled: Some(true),
            next_enabled: Some(false),
            previous_locked: None,
            next_locked: None,
            conflict_resolution_domain: None,
            rationale: rationale.into(),
        }
    }

    #[must_use]
    pub fn conflict_override(
        mod_id: impl Into<String>,
        conflict_resolution_domain: impl Into<String>,
        rationale: impl Into<String>,
    ) -> Self {
        Self {
            mod_id: mod_id.into(),
            op_kind: ModLoadOrderDeltaOpKind::ConflictOverride,
            inserted_entry: None,
            removed_entry: None,
            previous_priority_slot: None,
            next_priority_slot: None,
            added_load_after: BTreeSet::new(),
            removed_load_after: BTreeSet::new(),
            added_load_before: BTreeSet::new(),
            removed_load_before: BTreeSet::new(),
            added_override_domains: BTreeSet::new(),
            removed_override_domains: BTreeSet::new(),
            previous_enabled: None,
            next_enabled: None,
            previous_locked: None,
            next_locked: None,
            conflict_resolution_domain: Some(conflict_resolution_domain.into()),
            rationale: rationale.into(),
        }
    }

    fn has_field_mutations(&self) -> bool {
        self.previous_priority_slot.is_some()
            || self.next_priority_slot.is_some()
            || !self.added_load_after.is_empty()
            || !self.removed_load_after.is_empty()
            || !self.added_load_before.is_empty()
            || !self.removed_load_before.is_empty()
            || !self.added_override_domains.is_empty()
            || !self.removed_override_domains.is_empty()
            || self.previous_enabled.is_some()
            || self.next_enabled.is_some()
            || self.previous_locked.is_some()
            || self.next_locked.is_some()
            || self.conflict_resolution_domain.is_some()
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_mod_id_local(&self.mod_id)?;
        validate_bounded_text("operation.rationale", &self.rationale, 1, MAX_RATIONALE_LEN)?;

        for dep in self
            .added_load_after
            .iter()
            .chain(self.removed_load_after.iter())
            .chain(self.added_load_before.iter())
            .chain(self.removed_load_before.iter())
        {
            validate_mod_id_local(dep)?;
            if dep == &self.mod_id {
                return Err(format!(
                    "invalid patch operation `{}`: constraint delta cannot reference self",
                    self.mod_id
                ));
            }
        }
        if !self.added_load_after.is_disjoint(&self.removed_load_after) {
            return Err(format!(
                "invalid patch operation `{}`: added_load_after and removed_load_after must be disjoint",
                self.mod_id
            ));
        }
        if !self
            .added_load_before
            .is_disjoint(&self.removed_load_before)
        {
            return Err(format!(
                "invalid patch operation `{}`: added_load_before and removed_load_before must be disjoint",
                self.mod_id
            ));
        }
        for domain in self
            .added_override_domains
            .iter()
            .chain(self.removed_override_domains.iter())
        {
            validate_load_order_override_domain(domain)?;
        }
        if !self
            .added_override_domains
            .is_disjoint(&self.removed_override_domains)
        {
            return Err(format!(
                "invalid patch operation `{}`: added_override_domains and removed_override_domains must be disjoint",
                self.mod_id
            ));
        }
        if self.previous_priority_slot.is_some() != self.next_priority_slot.is_some() {
            return Err(format!(
                "invalid patch operation `{}`: previous_priority_slot and next_priority_slot must both be set or both None",
                self.mod_id
            ));
        }
        if self.previous_enabled.is_some() != self.next_enabled.is_some() {
            return Err(format!(
                "invalid patch operation `{}`: previous_enabled and next_enabled must both be set or both None",
                self.mod_id
            ));
        }
        if self.previous_locked.is_some() != self.next_locked.is_some() {
            return Err(format!(
                "invalid patch operation `{}`: previous_locked and next_locked must both be set or both None",
                self.mod_id
            ));
        }

        match self.op_kind {
            ModLoadOrderDeltaOpKind::Insert => {
                let Some(entry) = &self.inserted_entry else {
                    return Err(format!(
                        "invalid patch operation `{}`: Insert operation requires inserted_entry",
                        self.mod_id
                    ));
                };
                if self.removed_entry.is_some() || self.has_field_mutations() {
                    return Err(format!(
                        "invalid patch operation `{}`: Insert operation cannot carry other mutation fields",
                        self.mod_id
                    ));
                }
                if entry.mod_id != self.mod_id {
                    return Err(format!(
                        "invalid patch operation `{}`: inserted_entry.mod_id `{}` mismatches operation mod_id",
                        self.mod_id, entry.mod_id
                    ));
                }
                entry.validate()?;
            }
            ModLoadOrderDeltaOpKind::Remove => {
                let Some(entry) = &self.removed_entry else {
                    return Err(format!(
                        "invalid patch operation `{}`: Remove operation requires removed_entry",
                        self.mod_id
                    ));
                };
                if self.inserted_entry.is_some() || self.has_field_mutations() {
                    return Err(format!(
                        "invalid patch operation `{}`: Remove operation cannot carry other mutation fields",
                        self.mod_id
                    ));
                }
                if entry.mod_id != self.mod_id {
                    return Err(format!(
                        "invalid patch operation `{}`: removed_entry.mod_id `{}` mismatches operation mod_id",
                        self.mod_id, entry.mod_id
                    ));
                }
                entry.validate()?;
            }
            ModLoadOrderDeltaOpKind::Reorder => {
                if self.inserted_entry.is_some()
                    || self.removed_entry.is_some()
                    || self.conflict_resolution_domain.is_some()
                {
                    return Err(format!(
                        "invalid patch operation `{}`: Reorder cannot carry inserted_entry, removed_entry, or conflict_resolution_domain",
                        self.mod_id
                    ));
                }
                let has_slot_change = matches!(
                    (self.previous_priority_slot, self.next_priority_slot),
                    (Some(prev), Some(next)) if prev != next
                );
                let has_constraint_change = !self.added_load_after.is_empty()
                    || !self.removed_load_after.is_empty()
                    || !self.added_load_before.is_empty()
                    || !self.removed_load_before.is_empty();
                if !has_slot_change && !has_constraint_change {
                    return Err(format!(
                        "invalid patch operation `{}`: Reorder must change priority_slot or load_after/load_before constraints",
                        self.mod_id
                    ));
                }
            }
            ModLoadOrderDeltaOpKind::PinTop => {
                if self.inserted_entry.is_some()
                    || self.removed_entry.is_some()
                    || self.conflict_resolution_domain.is_some()
                {
                    return Err(format!(
                        "invalid patch operation `{}`: PinTop cannot carry inserted_entry, removed_entry, or conflict_resolution_domain",
                        self.mod_id
                    ));
                }
                let (Some(prev), Some(next)) =
                    (self.previous_priority_slot, self.next_priority_slot)
                else {
                    return Err(format!(
                        "invalid patch operation `{}`: PinTop requires previous_priority_slot and next_priority_slot",
                        self.mod_id
                    ));
                };
                if next > prev {
                    return Err(format!(
                        "invalid patch operation `{}`: PinTop next_priority_slot ({next}) must be <= previous_priority_slot ({prev})",
                        self.mod_id
                    ));
                }
            }
            ModLoadOrderDeltaOpKind::Disable => {
                if self.inserted_entry.is_some()
                    || self.removed_entry.is_some()
                    || self.conflict_resolution_domain.is_some()
                {
                    return Err(format!(
                        "invalid patch operation `{}`: Disable cannot carry inserted_entry, removed_entry, or conflict_resolution_domain",
                        self.mod_id
                    ));
                }
                if self.previous_enabled != Some(true) || self.next_enabled != Some(false) {
                    return Err(format!(
                        "invalid patch operation `{}`: Disable requires previous_enabled=Some(true) and next_enabled=Some(false)",
                        self.mod_id
                    ));
                }
            }
            ModLoadOrderDeltaOpKind::ConflictOverride => {
                if self.inserted_entry.is_some() || self.removed_entry.is_some() {
                    return Err(format!(
                        "invalid patch operation `{}`: ConflictOverride cannot carry inserted_entry or removed_entry",
                        self.mod_id
                    ));
                }
                let Some(domain) = &self.conflict_resolution_domain else {
                    return Err(format!(
                        "invalid patch operation `{}`: ConflictOverride requires conflict_resolution_domain",
                        self.mod_id
                    ));
                };
                validate_load_order_override_domain(domain)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderConflictKind {
    CircularDependency,
    MissingPrerequisite,
    LockedSlotTampered,
    OverrideDomainConflict,
}

impl ModLoadOrderConflictKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CircularDependency => "CircularDependency",
            Self::MissingPrerequisite => "MissingPrerequisite",
            Self::LockedSlotTampered => "LockedSlotTampered",
            Self::OverrideDomainConflict => "OverrideDomainConflict",
        }
    }

    pub fn parse_exact(raw: &str) -> Result<Self, String> {
        match raw {
            "CircularDependency" => Ok(Self::CircularDependency),
            "MissingPrerequisite" => Ok(Self::MissingPrerequisite),
            "LockedSlotTampered" => Ok(Self::LockedSlotTampered),
            "OverrideDomainConflict" => Ok(Self::OverrideDomainConflict),
            other => Err(format!("unknown ModLoadOrderConflictKind `{other}`")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModLoadOrderConflictFinding {
    pub kind: ModLoadOrderConflictKind,
    pub code: String,
    pub mod_id: String,
    pub related_mod_id: Option<String>,
    pub domain: Option<String>,
    pub detail: String,
    pub blocking: bool,
}

impl ModLoadOrderConflictFinding {
    pub fn validate(&self) -> Result<(), String> {
        validate_bounded_text("finding.code", &self.code, 1, 128)?;
        validate_mod_id_local(&self.mod_id)?;
        if let Some(related) = &self.related_mod_id {
            validate_mod_id_local(related)?;
        }
        if let Some(domain) = &self.domain {
            validate_load_order_override_domain(domain)?;
        }
        validate_bounded_text("finding.detail", &self.detail, 1, MAX_FINDING_LEN)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderRiskLevel {
    Clean,
    Advisory,
    ConflictResolved,
    Blocked,
}

impl ModLoadOrderRiskLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Advisory => "Advisory",
            Self::ConflictResolved => "ConflictResolved",
            Self::Blocked => "Blocked",
        }
    }

    pub fn parse_exact(raw: &str) -> Result<Self, String> {
        match raw {
            "Clean" => Ok(Self::Clean),
            "Advisory" => Ok(Self::Advisory),
            "ConflictResolved" => Ok(Self::ConflictResolved),
            "Blocked" => Ok(Self::Blocked),
            other => Err(format!("unknown ModLoadOrderRiskLevel `{other}`")),
        }
    }

    pub fn parse_cli(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "clean" => Ok(Self::Clean),
            "advisory" => Ok(Self::Advisory),
            "conflict-resolved" | "conflict_resolved" | "conflictresolved" => {
                Ok(Self::ConflictResolved)
            }
            "blocked" => Ok(Self::Blocked),
            other => Err(format!(
                "unsupported risk level `{other}` (expected `clean`, `advisory`, `conflict-resolved`, or `blocked`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderApprovalVerdict {
    Approved,
    ApprovedWithConflictOverride,
    PendingReview,
    Rejected,
}

impl ModLoadOrderApprovalVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::ApprovedWithConflictOverride => "ApprovedWithConflictOverride",
            Self::PendingReview => "PendingReview",
            Self::Rejected => "Rejected",
        }
    }

    #[must_use]
    pub const fn is_approved(self) -> bool {
        matches!(self, Self::Approved | Self::ApprovedWithConflictOverride)
    }

    pub fn parse_exact(raw: &str) -> Result<Self, String> {
        match raw {
            "Approved" => Ok(Self::Approved),
            "ApprovedWithConflictOverride" => Ok(Self::ApprovedWithConflictOverride),
            "PendingReview" => Ok(Self::PendingReview),
            "Rejected" => Ok(Self::Rejected),
            other => Err(format!("unknown ModLoadOrderApprovalVerdict `{other}`")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderPreflightAudit {
    pub auditor_id: String,
    pub audit_epoch: u64,
    pub risk_level: ModLoadOrderRiskLevel,
    pub approval_verdict: ModLoadOrderApprovalVerdict,
    pub approved_override_domains: BTreeSet<String>,
    pub findings: Vec<ModLoadOrderConflictFinding>,
    pub warnings: Vec<String>,
    pub inserted_count: u32,
    pub reordered_count: u32,
    pub pinned_top_count: u32,
    pub disabled_count: u32,
    pub removed_count: u32,
    pub conflict_override_count: u32,
    pub blocking_count: u32,
}

impl ModLoadOrderPreflightAudit {
    #[allow(clippy::too_many_arguments)]
    pub fn from_operations(
        auditor_id: impl Into<String>,
        audit_epoch: u64,
        operations: &[ModLoadOrderDeltaOp],
        approved_override_domains: BTreeSet<String>,
        mut findings: Vec<ModLoadOrderConflictFinding>,
        warnings: Vec<String>,
        approval_verdict: ModLoadOrderApprovalVerdict,
    ) -> Result<Self, String> {
        let mut inserted_count = 0_u32;
        let mut reordered_count = 0_u32;
        let mut pinned_top_count = 0_u32;
        let mut disabled_count = 0_u32;
        let mut removed_count = 0_u32;
        let mut conflict_override_count = 0_u32;

        for op in operations {
            match op.op_kind {
                ModLoadOrderDeltaOpKind::Insert => inserted_count += 1,
                ModLoadOrderDeltaOpKind::Reorder => reordered_count += 1,
                ModLoadOrderDeltaOpKind::PinTop => pinned_top_count += 1,
                ModLoadOrderDeltaOpKind::Disable => disabled_count += 1,
                ModLoadOrderDeltaOpKind::Remove => removed_count += 1,
                ModLoadOrderDeltaOpKind::ConflictOverride => conflict_override_count += 1,
            }
        }

        findings.sort();
        let blocking_count = findings.iter().filter(|f| f.blocking).count() as u32;
        let risk_level = if blocking_count > 0 {
            ModLoadOrderRiskLevel::Blocked
        } else if conflict_override_count > 0 {
            ModLoadOrderRiskLevel::ConflictResolved
        } else if !findings.is_empty() || !warnings.is_empty() {
            ModLoadOrderRiskLevel::Advisory
        } else {
            ModLoadOrderRiskLevel::Clean
        };

        let audit = Self {
            auditor_id: auditor_id.into(),
            audit_epoch,
            risk_level,
            approval_verdict,
            approved_override_domains,
            findings,
            warnings,
            inserted_count,
            reordered_count,
            pinned_top_count,
            disabled_count,
            removed_count,
            conflict_override_count,
            blocking_count,
        };
        audit.validate_against_operations(operations)?;
        Ok(audit)
    }

    pub fn validate_against_operations(
        &self,
        operations: &[ModLoadOrderDeltaOp],
    ) -> Result<(), String> {
        validate_bounded_text(
            "preflight_audit.auditor_id",
            &self.auditor_id,
            1,
            MAX_AUDITOR_ID_LEN,
        )?;
        if self.findings.len() > MAX_FINDINGS_COUNT {
            return Err(format!(
                "limit exceeded for `preflight_audit.findings`: actual={}, max_allowed={MAX_FINDINGS_COUNT}",
                self.findings.len()
            ));
        }
        if self.warnings.len() > MAX_FINDINGS_COUNT {
            return Err(format!(
                "limit exceeded for `preflight_audit.warnings`: actual={}, max_allowed={MAX_FINDINGS_COUNT}",
                self.warnings.len()
            ));
        }
        for domain in &self.approved_override_domains {
            validate_load_order_override_domain(domain)?;
        }
        let mut prev_finding: Option<&ModLoadOrderConflictFinding> = None;
        for finding in &self.findings {
            finding.validate()?;
            if let Some(prev) = prev_finding
                && prev > finding
            {
                return Err(String::from(
                    "preflight_audit.findings must be sorted in canonical ascending order",
                ));
            }
            prev_finding = Some(finding);
        }
        for warning in &self.warnings {
            validate_bounded_text("preflight_audit.warnings", warning, 1, MAX_FINDING_LEN)?;
        }

        let mut expected_inserted = 0_u32;
        let mut expected_reordered = 0_u32;
        let mut expected_pinned = 0_u32;
        let mut expected_disabled = 0_u32;
        let mut expected_removed = 0_u32;
        let mut expected_overrides = 0_u32;
        for op in operations {
            match op.op_kind {
                ModLoadOrderDeltaOpKind::Insert => expected_inserted += 1,
                ModLoadOrderDeltaOpKind::Reorder => expected_reordered += 1,
                ModLoadOrderDeltaOpKind::PinTop => expected_pinned += 1,
                ModLoadOrderDeltaOpKind::Disable => expected_disabled += 1,
                ModLoadOrderDeltaOpKind::Remove => expected_removed += 1,
                ModLoadOrderDeltaOpKind::ConflictOverride => expected_overrides += 1,
            }
        }
        let expected_blocking = self.findings.iter().filter(|f| f.blocking).count() as u32;

        if self.inserted_count != expected_inserted
            || self.reordered_count != expected_reordered
            || self.pinned_top_count != expected_pinned
            || self.disabled_count != expected_disabled
            || self.removed_count != expected_removed
            || self.conflict_override_count != expected_overrides
            || self.blocking_count != expected_blocking
        {
            return Err(format!(
                "audit stats mismatch: expected ins={expected_inserted}, reord={expected_reordered}, pin={expected_pinned}, dis={expected_disabled}, rem={expected_removed}, ovr={expected_overrides}, blk={expected_blocking}; found ins={}, reord={}, pin={}, dis={}, rem={}, ovr={}, blk={}",
                self.inserted_count,
                self.reordered_count,
                self.pinned_top_count,
                self.disabled_count,
                self.removed_count,
                self.conflict_override_count,
                self.blocking_count
            ));
        }

        if self.blocking_count > 0 {
            if self.risk_level != ModLoadOrderRiskLevel::Blocked {
                return Err(String::from(
                    "risk_level must be Blocked when blocking findings are present",
                ));
            }
            if self.approval_verdict.is_approved() {
                return Err(String::from(
                    "patch with blocking findings cannot have an Approved verdict",
                ));
            }
        }

        if self.approval_verdict == ModLoadOrderApprovalVerdict::Approved
            && self.conflict_override_count > 0
        {
            return Err(String::from(
                "patch with ConflictOverride operations requires ApprovedWithConflictOverride, PendingReview, or Rejected",
            ));
        }

        if self.approval_verdict == ModLoadOrderApprovalVerdict::ApprovedWithConflictOverride {
            for op in operations {
                if op.op_kind == ModLoadOrderDeltaOpKind::ConflictOverride
                    && let Some(domain) = &op.conflict_resolution_domain
                    && !self.approved_override_domains.contains(domain)
                {
                    return Err(format!(
                        "conflict override domain `{domain}` for mod `{}` is missing from approved_override_domains",
                        op.mod_id
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchSnapshot {
    pub schema_version: u32,
    pub snapshot_seq: u64,
    pub logical_patch_version: u64,
    pub patch_id: String,
    pub base_order_blake3_hex: String,
    pub target_order_blake3_hex: String,
    pub baseline_entries: BTreeMap<String, ModLoadOrderEntry>,
    pub operations: Vec<ModLoadOrderDeltaOp>,
    pub preflight_audit: ModLoadOrderPreflightAudit,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
}

impl ModLoadOrderDeltaPatchSnapshot {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        snapshot_seq: u64,
        logical_patch_version: u64,
        patch_id: impl Into<String>,
        base_order_blake3_hex: impl Into<String>,
        target_order_blake3_hex: impl Into<String>,
        baseline_entries: BTreeMap<String, ModLoadOrderEntry>,
        operations: Vec<ModLoadOrderDeltaOp>,
        preflight_audit: ModLoadOrderPreflightAudit,
    ) -> Result<Self, String> {
        Self::with_metadata(
            snapshot_seq,
            logical_patch_version,
            patch_id,
            base_order_blake3_hex,
            target_order_blake3_hex,
            baseline_entries,
            operations,
            preflight_audit,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_metadata(
        snapshot_seq: u64,
        logical_patch_version: u64,
        patch_id: impl Into<String>,
        base_order_blake3_hex: impl Into<String>,
        target_order_blake3_hex: impl Into<String>,
        baseline_entries: BTreeMap<String, ModLoadOrderEntry>,
        mut operations: Vec<ModLoadOrderDeltaOp>,
        mut preflight_audit: ModLoadOrderPreflightAudit,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        operations.sort_by(|a, b| a.mod_id.cmp(&b.mod_id));
        preflight_audit.findings.sort();

        let mut snapshot = Self {
            schema_version: MOD_LOAD_ORDER_DELTA_PATCH_SCHEMA_VERSION,
            snapshot_seq,
            logical_patch_version,
            patch_id: patch_id.into(),
            base_order_blake3_hex: base_order_blake3_hex.into(),
            target_order_blake3_hex: target_order_blake3_hex.into(),
            baseline_entries,
            operations,
            preflight_audit,
            tags,
            metadata,
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.payload_blake3_hex = snapshot.compute_payload_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        snapshot.validate()?;
        Ok(snapshot)
    }

    #[must_use]
    pub fn compute_payload_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_LOAD_ORDER_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.base_order_blake3_hex);
        hash_str(&mut hasher, &self.target_order_blake3_hex);
        hash_usize(&mut hasher, self.baseline_entries.len());
        for (key, entry) in &self.baseline_entries {
            hash_str(&mut hasher, key);
            hash_load_order_entry(&mut hasher, entry);
        }
        hash_usize(&mut hasher, self.operations.len());
        for op in &self.operations {
            hash_delta_op(&mut hasher, op);
        }
        hash_preflight_audit(&mut hasher, &self.preflight_audit);
        hasher.finalize()
    }

    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        hash_to_hex(&self.compute_payload_digest())
    }

    #[must_use]
    pub fn compute_content_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_LOAD_ORDER_DELTA_PATCH_ENVELOPE_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_u64(&mut hasher, self.snapshot_seq);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.patch_id);
        hash_usize(&mut hasher, self.tags.len());
        for tag in &self.tags {
            hash_str(&mut hasher, tag);
        }
        hash_usize(&mut hasher, self.metadata.len());
        for (key, value) in &self.metadata {
            hash_str(&mut hasher, key);
            hash_str(&mut hasher, value);
        }
        hash_str(&mut hasher, &self.payload_blake3_hex);
        hasher.finalize()
    }

    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        hash_to_hex(&self.compute_content_digest())
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != MOD_LOAD_ORDER_DELTA_PATCH_SCHEMA_VERSION {
            return Err(format!(
                "unsupported mod_load_order_delta_patch_snapshot schema_version {} (expected {MOD_LOAD_ORDER_DELTA_PATCH_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if self.snapshot_seq == 0 {
            return Err(String::from("invalid snapshot_seq 0 (must be >= 1)"));
        }
        if self.logical_patch_version == 0 {
            return Err(String::from(
                "invalid logical_patch_version 0 (must be >= 1)",
            ));
        }
        validate_load_order_patch_id(&self.patch_id)?;
        validate_digest_hex("base_order_blake3_hex", &self.base_order_blake3_hex)?;
        validate_digest_hex("target_order_blake3_hex", &self.target_order_blake3_hex)?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        if self.baseline_entries.len() > MOD_LOAD_ORDER_DELTA_PATCH_MAX_BASELINE_ENTRIES {
            return Err(format!(
                "limit exceeded for `baseline_entries`: actual={}, max_allowed={MOD_LOAD_ORDER_DELTA_PATCH_MAX_BASELINE_ENTRIES}",
                self.baseline_entries.len()
            ));
        }
        if self.operations.len() > MOD_LOAD_ORDER_DELTA_PATCH_MAX_OPERATIONS {
            return Err(format!(
                "limit exceeded for `operations`: actual={}, max_allowed={MOD_LOAD_ORDER_DELTA_PATCH_MAX_OPERATIONS}",
                self.operations.len()
            ));
        }

        for (key, entry) in &self.baseline_entries {
            if key != &entry.mod_id {
                return Err(format!(
                    "baseline map key `{key}` does not match entry.mod_id `{}`",
                    entry.mod_id
                ));
            }
            entry.validate()?;
        }

        let mut seen_mods = BTreeSet::new();
        let mut prev_mod: Option<&str> = None;
        for op in &self.operations {
            if !seen_mods.insert(op.mod_id.as_str()) {
                return Err(format!("duplicate patch operation for mod `{}`", op.mod_id));
            }
            if let Some(prev) = prev_mod
                && prev >= op.mod_id.as_str()
            {
                return Err(format!(
                    "operations not in strict canonical order: `{prev}` followed by `{}`",
                    op.mod_id
                ));
            }
            prev_mod = Some(op.mod_id.as_str());
            op.validate()?;
        }

        self.preflight_audit
            .validate_against_operations(&self.operations)?;

        if self.tags.len() > MAX_TAG_COUNT {
            return Err(format!(
                "limit exceeded for `tags`: actual={}, max_allowed={MAX_TAG_COUNT}",
                self.tags.len()
            ));
        }
        for tag in &self.tags {
            validate_bounded_text("tags", tag, 1, MAX_TAG_LEN)?;
        }
        if self.metadata.len() > MAX_METADATA_COUNT {
            return Err(format!(
                "limit exceeded for `metadata`: actual={}, max_allowed={MAX_METADATA_COUNT}",
                self.metadata.len()
            ));
        }
        for (key, value) in &self.metadata {
            validate_bounded_text("metadata.key", key, 1, MAX_METADATA_KEY_LEN)?;
            validate_bounded_text("metadata.value", value, 0, MAX_METADATA_VALUE_LEN)?;
        }

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(format!(
                "payload integrity mismatch in snapshot seq {}: expected={expected_payload}, actual={}",
                self.snapshot_seq, self.payload_blake3_hex
            ));
        }

        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(format!(
                "envelope integrity mismatch in snapshot seq {}: expected={expected_content}, actual={}",
                self.snapshot_seq, self.content_blake3_hex
            ));
        }
        Ok(())
    }

    pub fn to_canonical_ron(&self) -> Result<String, String> {
        self.validate()?;
        let mut out = String::with_capacity(1024);
        write_snapshot_ron(&mut out, self, 0);
        out.push('\n');
        Ok(out)
    }

    pub fn to_canonical_json(&self) -> Result<String, String> {
        self.validate()?;
        let mut out = String::with_capacity(1024);
        write_snapshot_json(&mut out, self, 0);
        out.push('\n');
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchSummary {
    pub snapshot_seq: u64,
    pub logical_patch_version: u64,
    pub patch_id: String,
    pub risk_level: ModLoadOrderRiskLevel,
    pub approval_verdict: ModLoadOrderApprovalVerdict,
    pub baseline_count: usize,
    pub operation_count: usize,
    pub inserted_count: u32,
    pub reordered_count: u32,
    pub pinned_top_count: u32,
    pub disabled_count: u32,
    pub removed_count: u32,
    pub conflict_override_count: u32,
    pub blocking_count: u32,
    pub finding_count: usize,
    pub warning_count: usize,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
}

impl ModLoadOrderDeltaPatchSummary {
    #[must_use]
    pub fn from_snapshot(snapshot: &ModLoadOrderDeltaPatchSnapshot) -> Self {
        Self {
            snapshot_seq: snapshot.snapshot_seq,
            logical_patch_version: snapshot.logical_patch_version,
            patch_id: snapshot.patch_id.clone(),
            risk_level: snapshot.preflight_audit.risk_level,
            approval_verdict: snapshot.preflight_audit.approval_verdict,
            baseline_count: snapshot.baseline_entries.len(),
            operation_count: snapshot.operations.len(),
            inserted_count: snapshot.preflight_audit.inserted_count,
            reordered_count: snapshot.preflight_audit.reordered_count,
            pinned_top_count: snapshot.preflight_audit.pinned_top_count,
            disabled_count: snapshot.preflight_audit.disabled_count,
            removed_count: snapshot.preflight_audit.removed_count,
            conflict_override_count: snapshot.preflight_audit.conflict_override_count,
            blocking_count: snapshot.preflight_audit.blocking_count,
            finding_count: snapshot.preflight_audit.findings.len(),
            warning_count: snapshot.preflight_audit.warnings.len(),
            payload_blake3_hex: snapshot.payload_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderDeltaPatchDiffKind {
    Added,
    Removed,
    Modified,
}

impl ModLoadOrderDeltaPatchDiffKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Modified => "Modified",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderOpDiff {
    pub mod_id: String,
    pub kind: ModLoadOrderDeltaPatchDiffKind,
    pub before_op: Option<ModLoadOrderDeltaOpKind>,
    pub after_op: Option<ModLoadOrderDeltaOpKind>,
    pub before_next_slot: Option<u32>,
    pub after_next_slot: Option<u32>,
    pub conflict_domain_changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchDiff {
    pub from_seq: u64,
    pub to_seq: u64,
    pub from_logical_patch_version: u64,
    pub to_logical_patch_version: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub from_content_blake3_hex: String,
    pub to_content_blake3_hex: String,
    pub approval_verdict_changed: bool,
    pub before_verdict: ModLoadOrderApprovalVerdict,
    pub after_verdict: ModLoadOrderApprovalVerdict,
    pub risk_level_changed: bool,
    pub before_risk: ModLoadOrderRiskLevel,
    pub after_risk: ModLoadOrderRiskLevel,
    pub blocking_count_delta: i64,
    pub conflict_override_delta: i64,
    pub operation_diffs: Vec<ModLoadOrderOpDiff>,
    pub added_tags: BTreeSet<String>,
    pub removed_tags: BTreeSet<String>,
    pub changed_metadata_keys: BTreeSet<String>,
    pub diff_blake3_hex: String,
}

impl ModLoadOrderDeltaPatchDiff {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.approval_verdict_changed
            && !self.risk_level_changed
            && self.blocking_count_delta == 0
            && self.conflict_override_delta == 0
            && self.operation_diffs.is_empty()
            && self.added_tags.is_empty()
            && self.removed_tags.is_empty()
            && self.changed_metadata_keys.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchStoreHistoryItem {
    pub file_name: String,
    pub file_seq: u64,
    pub valid: bool,
    pub summary: Option<ModLoadOrderDeltaPatchSummary>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchStoreInspectOptions {
    pub store_dir: PathBuf,
    pub format: ModLoadOrderDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchStoreInspectReport {
    pub store_dir: String,
    pub integrity_status: ModLoadOrderDeltaPatchStoreIntegrityStatus,
    pub active_present: bool,
    pub active_valid: bool,
    pub active_summary: Option<ModLoadOrderDeltaPatchSummary>,
    pub active_error: Option<String>,
    pub backup_present: bool,
    pub backup_valid: bool,
    pub backup_error: Option<String>,
    pub history_items: Vec<ModLoadOrderDeltaPatchStoreHistoryItem>,
    pub valid_history_count: usize,
    pub corrupted_history_count: usize,
    pub quarantine_files: Vec<String>,
    pub residual_tmp_files: Vec<String>,
    pub issues: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchStoreVerifyOptions {
    pub store_dir: PathBuf,
    pub strict: bool,
    pub target_seq: Option<u64>,
    pub format: ModLoadOrderDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchStoreVerifyReport {
    pub store_dir: String,
    pub strict: bool,
    pub target_seq: Option<u64>,
    pub verified: bool,
    pub checked_file_count: usize,
    pub valid_file_count: usize,
    pub failed_file_count: usize,
    pub quarantine_file_count: usize,
    pub residual_tmp_count: usize,
    pub issues: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchStoreDiffOptions {
    pub store_dir: PathBuf,
    pub from_seq: u64,
    pub to_seq: u64,
    pub fail_on_change: bool,
    pub fail_on_risk_escalation: bool,
    pub fail_on_conflict_override: bool,
    pub format: ModLoadOrderDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchStoreDiffReport {
    pub store_dir: String,
    pub fail_on_change: bool,
    pub fail_on_risk_escalation: bool,
    pub fail_on_conflict_override: bool,
    pub changed: bool,
    pub risk_escalated: bool,
    pub conflict_override_increased: bool,
    pub diff: ModLoadOrderDeltaPatchDiff,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchStoreAuditTransition {
    pub from_seq: u64,
    pub to_seq: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub from_risk_level: ModLoadOrderRiskLevel,
    pub to_risk_level: ModLoadOrderRiskLevel,
    pub from_approval_verdict: ModLoadOrderApprovalVerdict,
    pub to_approval_verdict: ModLoadOrderApprovalVerdict,
    pub added_operation_count: usize,
    pub removed_operation_count: usize,
    pub modified_operation_count: usize,
    pub conflict_override_delta: i64,
    pub blocking_count_delta: i64,
    pub risk_escalated: bool,
    pub diff_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchStoreAuditOptions {
    pub store_dir: PathBuf,
    pub max_risk: Option<ModLoadOrderRiskLevel>,
    pub require_approved: bool,
    pub fail_on_blocked: bool,
    pub fail_on_conflict_override: bool,
    pub fail_on_warnings: bool,
    pub format: ModLoadOrderDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchStoreAuditReport {
    pub store_dir: String,
    pub integrity_status: ModLoadOrderDeltaPatchStoreIntegrityStatus,
    pub max_risk: Option<ModLoadOrderRiskLevel>,
    pub require_approved: bool,
    pub fail_on_blocked: bool,
    pub fail_on_conflict_override: bool,
    pub fail_on_warnings: bool,
    pub policy_gate_passed: bool,
    pub active_summary: Option<ModLoadOrderDeltaPatchSummary>,
    pub total_history_count: usize,
    pub valid_history_count: usize,
    pub corrupted_history_count: usize,
    pub quarantine_file_count: usize,
    pub transitions: Vec<ModLoadOrderDeltaPatchStoreAuditTransition>,
    pub gate_violations: Vec<String>,
    pub issues: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchStorePruneOptions {
    pub store_dir: PathBuf,
    pub max_history: usize,
    pub max_quarantine: usize,
    pub clean_tmp: bool,
    pub dry_run: bool,
    pub format: ModLoadOrderDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchStorePruneReport {
    pub store_dir: String,
    pub dry_run: bool,
    pub max_history: usize,
    pub max_quarantine: usize,
    pub clean_tmp: bool,
    pub protected_active_seq: Option<u64>,
    pub pruned_history_files: Vec<String>,
    pub retained_history_count: usize,
    pub pruned_quarantine_files: Vec<String>,
    pub retained_quarantine_count: usize,
    pub cleaned_tmp_files: Vec<String>,
    pub report_blake3_hex: String,
}

#[must_use]
pub fn mod_load_order_delta_patch_store_usage_text() -> String {
    [
        "unbound-engine-hub mod-load-order-delta-patch-store - offline verification, diff, conflict policy audit, and retention pruning for atomic Mod load-order delta patch stores",
        "",
        "USAGE:",
        "  unbound-engine-hub mod-load-order-delta-patch-store inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-load-order-delta-patch-store verify (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-load-order-delta-patch-store diff (<store_dir> | --store <store_dir>) --from <seq> --to <seq> [--fail-on-change] [--fail-on-risk-escalation] [--fail-on-conflict-override] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-load-order-delta-patch-store audit (<store_dir> | --store <store_dir>) [--max-risk clean|advisory|conflict-resolved|blocked] [--require-approved] [--fail-on-blocked] [--fail-on-conflict-override] [--fail-on-warnings] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-load-order-delta-patch-store prune (<store_dir> | --store <store_dir>) [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
    ]
    .join("\n")
}

#[must_use]
pub fn mod_load_order_delta_patch_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}{MOD_LOAD_ORDER_DELTA_PATCH_FILE_EXTENSION}")
}

#[must_use]
pub fn parse_mod_load_order_delta_patch_history_sequence(file_name: &str) -> Option<u64> {
    let rest = file_name.strip_prefix("seq_")?;
    let digits = rest.strip_suffix(MOD_LOAD_ORDER_DELTA_PATCH_FILE_EXTENSION)?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seq = digits.parse::<u64>().ok()?;
    if seq == 0 { None } else { Some(seq) }
}

pub fn save_mod_load_order_delta_patch_snapshot(
    store_dir: &Path,
    snapshot: &ModLoadOrderDeltaPatchSnapshot,
) -> Result<(), String> {
    snapshot.validate()?;
    let history_dir = store_dir.join(MOD_LOAD_ORDER_DELTA_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&history_dir).map_err(|err| {
        format!(
            "failed to create history directory `{}`: {err}",
            normalize_display_path(&history_dir)
        )
    })?;
    fs::create_dir_all(&quarantine_dir).map_err(|err| {
        format!(
            "failed to create quarantine directory `{}`: {err}",
            normalize_display_path(&quarantine_dir)
        )
    })?;

    let active_path = store_dir.join(MOD_LOAD_ORDER_DELTA_PATCH_ACTIVE_FILE_NAME);
    let backup_path = backup_path_for(&active_path);
    if active_path.exists() {
        let existing_bytes = fs::read(&active_path).map_err(|err| {
            format!(
                "failed to read existing active snapshot `{}`: {err}",
                normalize_display_path(&active_path)
            )
        })?;
        let existing_text = std::str::from_utf8(&existing_bytes)
            .map_err(|err| format!("existing active snapshot is not valid UTF-8: {err}"))?;
        let existing = parse_mod_load_order_delta_patch_snapshot_str(existing_text)?;
        if snapshot.snapshot_seq <= existing.snapshot_seq {
            return Err(format!(
                "non-monotonic snapshot_seq: current={}, proposed={}",
                existing.snapshot_seq, snapshot.snapshot_seq
            ));
        }
        write_report_file_atomic(&backup_path, existing_text)?;
    }

    let canonical = snapshot.to_canonical_ron()?;
    let history_path = history_dir.join(mod_load_order_delta_patch_history_file_name(
        snapshot.snapshot_seq,
    ));
    write_report_file_atomic(&history_path, &canonical)?;
    write_report_file_atomic(&active_path, &canonical)?;
    Ok(())
}

pub fn run_mod_load_order_delta_patch_store_subcommand(
    args: &[String],
) -> Result<String, HubError> {
    let Some((action, rest)) = args.split_first() else {
        return Err(store_failed_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_MISSING_SUBCOMMAND",
            ModLoadOrderDeltaPatchStoreOutputFormat::Text,
            &format!(
                "missing mod-load-order-delta-patch-store action\n\n{}",
                mod_load_order_delta_patch_store_usage_text()
            ),
        ));
    };

    match action.as_str() {
        "help" | "-h" | "--help" => Ok(mod_load_order_delta_patch_store_usage_text()),
        "inspect" => run_inspect_cli(rest),
        "verify" => run_verify_cli(rest),
        "diff" => run_diff_cli(rest),
        "audit" => run_audit_cli(rest),
        "prune" => run_prune_cli(rest),
        other => Err(store_failed_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_UNKNOWN_ACTION",
            detect_requested_format(rest),
            &format!(
                "unknown mod-load-order-delta-patch-store action `{other}` (expected `inspect`, `verify`, `diff`, `audit`, or `prune`)"
            ),
        )),
    }
}

pub fn inspect_mod_load_order_delta_patch_store_cli(
    options: &ModLoadOrderDeltaPatchStoreInspectOptions,
) -> Result<(ModLoadOrderDeltaPatchStoreInspectReport, String), HubError> {
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let report = build_inspect_report(&store_dir).map_err(|msg| {
        store_failed_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_IO_ERROR",
            options.format,
            &msg,
        )
    })?;
    let rendered = render_inspect_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "MOD_LOAD_ORDER_DELTA_PATCH_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if report.integrity_status == ModLoadOrderDeltaPatchStoreIntegrityStatus::Corrupted {
        return Err(HubError::ModLoadOrderDeltaPatchStoreCorrupted {
            code: "MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn verify_mod_load_order_delta_patch_store_cli(
    options: &ModLoadOrderDeltaPatchStoreVerifyOptions,
) -> Result<(ModLoadOrderDeltaPatchStoreVerifyReport, String), HubError> {
    if options.target_seq == Some(0) {
        return Err(store_failed_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_SEQUENCE",
            options.format,
            "`--seq` must be >= 1",
        ));
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let (report, missing_target) =
        build_verify_report(&store_dir, options.strict, options.target_seq).map_err(|msg| {
            store_failed_error(
                "MOD_LOAD_ORDER_DELTA_PATCH_STORE_IO_ERROR",
                options.format,
                &msg,
            )
        })?;
    let rendered = render_verify_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "MOD_LOAD_ORDER_DELTA_PATCH_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if missing_target {
        return Err(HubError::ModLoadOrderDeltaPatchStoreNotFound {
            code: "MOD_LOAD_ORDER_DELTA_PATCH_STORE_SEQ_NOT_FOUND",
            report: rendered,
        });
    }
    if !report.verified {
        return Err(HubError::ModLoadOrderDeltaPatchStoreCorrupted {
            code: "MOD_LOAD_ORDER_DELTA_PATCH_STORE_VERIFY_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn diff_mod_load_order_delta_patch_store_cli(
    options: &ModLoadOrderDeltaPatchStoreDiffOptions,
) -> Result<(ModLoadOrderDeltaPatchStoreDiffReport, String), HubError> {
    if options.from_seq == 0 || options.to_seq == 0 {
        return Err(store_failed_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_SEQUENCE",
            options.format,
            "`--from` and `--to` must both be >= 1",
        ));
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }

    let before = load_snapshot_for_seq(&store_dir, options.from_seq, options.format)?;
    let after = load_snapshot_for_seq(&store_dir, options.to_seq, options.format)?;
    let diff = compute_mod_load_order_delta_patch_diff(&before, &after).map_err(|msg| {
        store_corrupted_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_DIFF_INVALID_SNAPSHOT",
            options.format,
            &msg,
        )
    })?;

    let changed = !diff.is_empty();
    let risk_escalated = diff.after_risk > diff.before_risk;
    let conflict_override_increased = diff.conflict_override_delta > 0;
    let mut report = ModLoadOrderDeltaPatchStoreDiffReport {
        store_dir: normalize_display_path(&store_dir),
        fail_on_change: options.fail_on_change,
        fail_on_risk_escalation: options.fail_on_risk_escalation,
        fail_on_conflict_override: options.fail_on_conflict_override,
        changed,
        risk_escalated,
        conflict_override_increased,
        diff,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_diff_report_digest(&report);
    let rendered = render_diff_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "MOD_LOAD_ORDER_DELTA_PATCH_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }

    let failed_change = options.fail_on_change && changed;
    let failed_risk = options.fail_on_risk_escalation && risk_escalated;
    let failed_override = options.fail_on_conflict_override && conflict_override_increased;
    if failed_change || failed_risk || failed_override {
        return Err(HubError::ModLoadOrderDeltaPatchStoreCorrupted {
            code: "MOD_LOAD_ORDER_DELTA_PATCH_STORE_DIFF_GATE_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn audit_mod_load_order_delta_patch_store_cli(
    options: &ModLoadOrderDeltaPatchStoreAuditOptions,
) -> Result<(ModLoadOrderDeltaPatchStoreAuditReport, String), HubError> {
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let report = build_audit_report(&store_dir, options).map_err(|msg| {
        store_failed_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_IO_ERROR",
            options.format,
            &msg,
        )
    })?;
    let rendered = render_audit_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "MOD_LOAD_ORDER_DELTA_PATCH_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if !report.policy_gate_passed {
        return Err(HubError::ModLoadOrderDeltaPatchStoreCorrupted {
            code: "MOD_LOAD_ORDER_DELTA_PATCH_STORE_AUDIT_GATE_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn prune_mod_load_order_delta_patch_store_cli(
    options: &ModLoadOrderDeltaPatchStorePruneOptions,
) -> Result<(ModLoadOrderDeltaPatchStorePruneReport, String), HubError> {
    if options.max_history == 0
        || options.max_history > MOD_LOAD_ORDER_DELTA_PATCH_MAX_HISTORY_LIMIT
    {
        return Err(store_failed_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_CONFIG",
            options.format,
            &format!(
                "--max-history must be in 1..={MOD_LOAD_ORDER_DELTA_PATCH_MAX_HISTORY_LIMIT}, got {}",
                options.max_history
            ),
        ));
    }
    if options.max_quarantine == 0
        || options.max_quarantine > MOD_LOAD_ORDER_DELTA_PATCH_MAX_QUARANTINE_LIMIT
    {
        return Err(store_failed_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_CONFIG",
            options.format,
            &format!(
                "--max-quarantine must be in 1..={MOD_LOAD_ORDER_DELTA_PATCH_MAX_QUARANTINE_LIMIT}, got {}",
                options.max_quarantine
            ),
        ));
    }

    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }

    let report = execute_prune(&store_dir, options).map_err(|msg| {
        store_failed_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_PRUNE_FAILED",
            options.format,
            &msg,
        )
    })?;
    let rendered = render_prune_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "MOD_LOAD_ORDER_DELTA_PATCH_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    Ok((report, rendered))
}

pub fn compute_mod_load_order_delta_patch_diff(
    before: &ModLoadOrderDeltaPatchSnapshot,
    after: &ModLoadOrderDeltaPatchSnapshot,
) -> Result<ModLoadOrderDeltaPatchDiff, String> {
    before.validate()?;
    after.validate()?;

    let before_ops: BTreeMap<&str, &ModLoadOrderDeltaOp> = before
        .operations
        .iter()
        .map(|op| (op.mod_id.as_str(), op))
        .collect();
    let after_ops: BTreeMap<&str, &ModLoadOrderDeltaOp> = after
        .operations
        .iter()
        .map(|op| (op.mod_id.as_str(), op))
        .collect();

    let mut all_mods = BTreeSet::new();
    for &mod_id in before_ops.keys() {
        all_mods.insert(mod_id);
    }
    for &mod_id in after_ops.keys() {
        all_mods.insert(mod_id);
    }

    let mut operation_diffs = Vec::new();
    for mod_id in all_mods {
        match (before_ops.get(mod_id), after_ops.get(mod_id)) {
            (None, Some(after_op)) => {
                operation_diffs.push(ModLoadOrderOpDiff {
                    mod_id: mod_id.to_owned(),
                    kind: ModLoadOrderDeltaPatchDiffKind::Added,
                    before_op: None,
                    after_op: Some(after_op.op_kind),
                    before_next_slot: None,
                    after_next_slot: after_op.next_priority_slot,
                    conflict_domain_changed: after_op.conflict_resolution_domain.is_some(),
                });
            }
            (Some(before_op), None) => {
                operation_diffs.push(ModLoadOrderOpDiff {
                    mod_id: mod_id.to_owned(),
                    kind: ModLoadOrderDeltaPatchDiffKind::Removed,
                    before_op: Some(before_op.op_kind),
                    after_op: None,
                    before_next_slot: before_op.next_priority_slot,
                    after_next_slot: None,
                    conflict_domain_changed: before_op.conflict_resolution_domain.is_some(),
                });
            }
            (Some(before_op), Some(after_op)) if before_op != after_op => {
                operation_diffs.push(ModLoadOrderOpDiff {
                    mod_id: mod_id.to_owned(),
                    kind: ModLoadOrderDeltaPatchDiffKind::Modified,
                    before_op: Some(before_op.op_kind),
                    after_op: Some(after_op.op_kind),
                    before_next_slot: before_op.next_priority_slot,
                    after_next_slot: after_op.next_priority_slot,
                    conflict_domain_changed: before_op.conflict_resolution_domain
                        != after_op.conflict_resolution_domain,
                });
            }
            _ => {}
        }
    }

    let added_tags: BTreeSet<String> = after.tags.difference(&before.tags).cloned().collect();
    let removed_tags: BTreeSet<String> = before.tags.difference(&after.tags).cloned().collect();

    let mut all_meta_keys: BTreeSet<&str> = BTreeSet::new();
    all_meta_keys.extend(before.metadata.keys().map(String::as_str));
    all_meta_keys.extend(after.metadata.keys().map(String::as_str));
    let mut changed_metadata_keys = BTreeSet::new();
    for key in all_meta_keys {
        if before.metadata.get(key) != after.metadata.get(key) {
            changed_metadata_keys.insert(key.to_owned());
        }
    }

    let approval_verdict_changed =
        before.preflight_audit.approval_verdict != after.preflight_audit.approval_verdict;
    let risk_level_changed = before.preflight_audit.risk_level != after.preflight_audit.risk_level;
    let blocking_count_delta = i64::from(after.preflight_audit.blocking_count)
        - i64::from(before.preflight_audit.blocking_count);
    let conflict_override_delta = i64::from(after.preflight_audit.conflict_override_count)
        - i64::from(before.preflight_audit.conflict_override_count);

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_LOAD_ORDER_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hash_u64(&mut hasher, before.snapshot_seq);
    hash_u64(&mut hasher, after.snapshot_seq);
    hash_u64(&mut hasher, before.logical_patch_version);
    hash_u64(&mut hasher, after.logical_patch_version);
    hash_str(&mut hasher, &before.patch_id);
    hash_str(&mut hasher, &after.patch_id);
    hash_str(&mut hasher, &before.content_blake3_hex);
    hash_str(&mut hasher, &after.content_blake3_hex);
    hash_bool(&mut hasher, approval_verdict_changed);
    hash_str(
        &mut hasher,
        before.preflight_audit.approval_verdict.as_str(),
    );
    hash_str(&mut hasher, after.preflight_audit.approval_verdict.as_str());
    hash_bool(&mut hasher, risk_level_changed);
    hash_str(&mut hasher, before.preflight_audit.risk_level.as_str());
    hash_str(&mut hasher, after.preflight_audit.risk_level.as_str());
    hasher.write_bytes(&blocking_count_delta.to_le_bytes());
    hasher.write_bytes(&conflict_override_delta.to_le_bytes());
    hash_usize(&mut hasher, operation_diffs.len());
    for item in &operation_diffs {
        hash_str(&mut hasher, &item.mod_id);
        hash_str(&mut hasher, item.kind.as_str());
        hash_opt_str(
            &mut hasher,
            item.before_op.map(ModLoadOrderDeltaOpKind::as_str),
        );
        hash_opt_str(
            &mut hasher,
            item.after_op.map(ModLoadOrderDeltaOpKind::as_str),
        );
        hash_opt_u32(&mut hasher, item.before_next_slot);
        hash_opt_u32(&mut hasher, item.after_next_slot);
        hash_bool(&mut hasher, item.conflict_domain_changed);
    }
    hash_usize(&mut hasher, added_tags.len());
    for tag in &added_tags {
        hash_str(&mut hasher, tag);
    }
    hash_usize(&mut hasher, removed_tags.len());
    for tag in &removed_tags {
        hash_str(&mut hasher, tag);
    }
    hash_usize(&mut hasher, changed_metadata_keys.len());
    for key in &changed_metadata_keys {
        hash_str(&mut hasher, key);
    }
    let diff_blake3_hex = hash_to_hex(&hasher.finalize());

    Ok(ModLoadOrderDeltaPatchDiff {
        from_seq: before.snapshot_seq,
        to_seq: after.snapshot_seq,
        from_logical_patch_version: before.logical_patch_version,
        to_logical_patch_version: after.logical_patch_version,
        from_patch_id: before.patch_id.clone(),
        to_patch_id: after.patch_id.clone(),
        from_content_blake3_hex: before.content_blake3_hex.clone(),
        to_content_blake3_hex: after.content_blake3_hex.clone(),
        approval_verdict_changed,
        before_verdict: before.preflight_audit.approval_verdict,
        after_verdict: after.preflight_audit.approval_verdict,
        risk_level_changed,
        before_risk: before.preflight_audit.risk_level,
        after_risk: after.preflight_audit.risk_level,
        blocking_count_delta,
        conflict_override_delta,
        operation_diffs,
        added_tags,
        removed_tags,
        changed_metadata_keys,
        diff_blake3_hex,
    })
}

pub fn parse_mod_load_order_delta_patch_snapshot_str(
    input: &str,
) -> Result<ModLoadOrderDeltaPatchSnapshot, String> {
    if input.len() > MOD_LOAD_ORDER_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "snapshot payload size {} exceeds maximum allowed {MOD_LOAD_ORDER_DELTA_PATCH_MAX_PAYLOAD_BYTES} bytes",
            input.len()
        ));
    }
    let trimmed = input.trim_start();
    let snapshot = if trimmed.starts_with('{') {
        let parsed =
            ParsedJson::parse(input).map_err(|err| format!("invalid JSON snapshot: {err}"))?;
        decode_snapshot_from_json(&parsed)?
    } else {
        let mut parser = RonParser::new(input, MAX_MOD_LOAD_ORDER_DELTA_PATCH_RON_DEPTH);
        let root = parser.parse_root()?;
        decode_snapshot_from_ron(&root)?
    };
    snapshot.validate()?;
    Ok(snapshot)
}

pub fn validate_load_order_patch_id(patch_id: &str) -> Result<(), String> {
    let bytes = patch_id.as_bytes();
    if bytes.len() < PATCH_ID_MIN_LEN || bytes.len() > PATCH_ID_MAX_LEN {
        return Err(format!(
            "patch_id `{patch_id}` length must be within {PATCH_ID_MIN_LEN}..={PATCH_ID_MAX_LEN}"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "patch_id `{patch_id}` must start with lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "patch_id `{patch_id}` contains unsupported character (allowed: [a-z0-9._-])"
        ));
    }
    Ok(())
}

pub fn validate_load_order_override_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty() || domain.trim() != domain || domain.len() > MAX_DOMAIN_TAG_LEN {
        return Err(format!(
            "override domain `{domain}` must be 1..={MAX_DOMAIN_TAG_LEN} bytes without surrounding whitespace"
        ));
    }
    if domain.contains('\\')
        || domain.starts_with('/')
        || domain.ends_with('/')
        || domain.contains("//")
        || domain.contains('*')
        || domain.contains('?')
        || domain.contains(':')
        || domain
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b.is_ascii_uppercase())
    {
        return Err(format!(
            "override domain `{domain}` must be canonical lowercase slash-separated segments without wildcards or whitespace"
        ));
    }
    for segment in domain.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(format!(
                "prohibited override domain segment `{segment}` in `{domain}`"
            ));
        }
        if !segment
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
        {
            return Err(format!(
                "override domain segment `{segment}` in `{domain}` contains invalid characters"
            ));
        }
    }
    if domain == "engine/internal" || domain.starts_with("engine/internal/") {
        return Err(format!(
            "override domain `{domain}` targets reserved engine/internal namespace"
        ));
    }
    Ok(())
}

// ============================================================================
// CLI Argument Parsing
// ============================================================================

fn detect_requested_format(args: &[String]) -> ModLoadOrderDeltaPatchStoreOutputFormat {
    let mut format = ModLoadOrderDeltaPatchStoreOutputFormat::Text;
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            format = ModLoadOrderDeltaPatchStoreOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = ModLoadOrderDeltaPatchStoreOutputFormat::Ron;
            idx += 1;
        } else if arg == "--format" {
            if let Some(val) = args.get(idx + 1)
                && let Ok(parsed) = ModLoadOrderDeltaPatchStoreOutputFormat::parse(val)
            {
                format = parsed;
            }
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            if let Ok(parsed) = ModLoadOrderDeltaPatchStoreOutputFormat::parse(val) {
                format = parsed;
            }
            idx += 1;
        } else {
            idx += 1;
        }
    }
    format
}

fn take_arg_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    format: ModLoadOrderDeltaPatchStoreOutputFormat,
) -> Result<&'a str, HubError> {
    let Some(val) = args.get(*idx + 1).map(String::as_str) else {
        return Err(store_failed_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
            format,
            &format!("missing value for `{flag}`"),
        ));
    };
    *idx += 2;
    Ok(val)
}

fn run_inspect_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut format = ModLoadOrderDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let detected = detect_requested_format(args);

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_load_order_delta_patch_store_usage_text());
        } else if arg == "--store" {
            let val = take_arg_value(args, &mut idx, "--store", detected)?;
            store_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--format" {
            let val = take_arg_value(args, &mut idx, "--format", detected)?;
            format = ModLoadOrderDeltaPatchStoreOutputFormat::parse(val).map_err(|msg| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &msg,
                )
            })?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = ModLoadOrderDeltaPatchStoreOutputFormat::parse(val).map_err(|msg| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &msg,
                )
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = ModLoadOrderDeltaPatchStoreOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = ModLoadOrderDeltaPatchStoreOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let val = take_arg_value(args, &mut idx, "--out", detected)?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(store_failed_error(
                "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                detected,
                &format!("unknown flag `{arg}` for `mod-load-order-delta-patch-store inspect`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(store_failed_error(
                "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                detected,
                &format!(
                    "unexpected positional argument `{arg}` for `mod-load-order-delta-patch-store inspect`"
                ),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
            format,
            "missing `<store_dir>` or `--store <store_dir>` for `inspect`",
        ));
    };

    let (_, rendered) =
        inspect_mod_load_order_delta_patch_store_cli(&ModLoadOrderDeltaPatchStoreInspectOptions {
            store_dir,
            format,
            out_path,
        })?;
    Ok(rendered)
}

fn run_verify_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut strict = false;
    let mut target_seq: Option<u64> = None;
    let mut format = ModLoadOrderDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let detected = detect_requested_format(args);

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_load_order_delta_patch_store_usage_text());
        } else if arg == "--store" {
            let val = take_arg_value(args, &mut idx, "--store", detected)?;
            store_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--strict" {
            strict = true;
            idx += 1;
        } else if arg == "--seq" {
            let val = take_arg_value(args, &mut idx, "--seq", detected)?;
            let parsed = val.parse::<u64>().map_err(|_| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--seq` integer `{val}`"),
                )
            })?;
            target_seq = Some(parsed);
        } else if let Some(val) = arg.strip_prefix("--seq=") {
            let parsed = val.parse::<u64>().map_err(|_| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--seq` integer `{val}`"),
                )
            })?;
            target_seq = Some(parsed);
            idx += 1;
        } else if arg == "--format" {
            let val = take_arg_value(args, &mut idx, "--format", detected)?;
            format = ModLoadOrderDeltaPatchStoreOutputFormat::parse(val).map_err(|msg| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &msg,
                )
            })?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = ModLoadOrderDeltaPatchStoreOutputFormat::parse(val).map_err(|msg| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &msg,
                )
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = ModLoadOrderDeltaPatchStoreOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = ModLoadOrderDeltaPatchStoreOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let val = take_arg_value(args, &mut idx, "--out", detected)?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(store_failed_error(
                "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                detected,
                &format!("unknown flag `{arg}` for `mod-load-order-delta-patch-store verify`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(store_failed_error(
                "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                detected,
                &format!(
                    "unexpected positional argument `{arg}` for `mod-load-order-delta-patch-store verify`"
                ),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
            format,
            "missing `<store_dir>` or `--store <store_dir>` for `verify`",
        ));
    };

    let (_, rendered) =
        verify_mod_load_order_delta_patch_store_cli(&ModLoadOrderDeltaPatchStoreVerifyOptions {
            store_dir,
            strict,
            target_seq,
            format,
            out_path,
        })?;
    Ok(rendered)
}

fn run_diff_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut from_seq: Option<u64> = None;
    let mut to_seq: Option<u64> = None;
    let mut fail_on_change = false;
    let mut fail_on_risk_escalation = false;
    let mut fail_on_conflict_override = false;
    let mut format = ModLoadOrderDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let detected = detect_requested_format(args);

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_load_order_delta_patch_store_usage_text());
        } else if arg == "--store" {
            let val = take_arg_value(args, &mut idx, "--store", detected)?;
            store_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--from" {
            let val = take_arg_value(args, &mut idx, "--from", detected)?;
            from_seq = Some(val.parse::<u64>().map_err(|_| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--from` integer `{val}`"),
                )
            })?);
        } else if let Some(val) = arg.strip_prefix("--from=") {
            from_seq = Some(val.parse::<u64>().map_err(|_| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--from` integer `{val}`"),
                )
            })?);
            idx += 1;
        } else if arg == "--to" {
            let val = take_arg_value(args, &mut idx, "--to", detected)?;
            to_seq = Some(val.parse::<u64>().map_err(|_| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--to` integer `{val}`"),
                )
            })?);
        } else if let Some(val) = arg.strip_prefix("--to=") {
            to_seq = Some(val.parse::<u64>().map_err(|_| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--to` integer `{val}`"),
                )
            })?);
            idx += 1;
        } else if arg == "--fail-on-change" {
            fail_on_change = true;
            idx += 1;
        } else if arg == "--fail-on-risk-escalation" {
            fail_on_risk_escalation = true;
            idx += 1;
        } else if arg == "--fail-on-conflict-override" {
            fail_on_conflict_override = true;
            idx += 1;
        } else if arg == "--format" {
            let val = take_arg_value(args, &mut idx, "--format", detected)?;
            format = ModLoadOrderDeltaPatchStoreOutputFormat::parse(val).map_err(|msg| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &msg,
                )
            })?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = ModLoadOrderDeltaPatchStoreOutputFormat::parse(val).map_err(|msg| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &msg,
                )
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = ModLoadOrderDeltaPatchStoreOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = ModLoadOrderDeltaPatchStoreOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let val = take_arg_value(args, &mut idx, "--out", detected)?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(store_failed_error(
                "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                detected,
                &format!("unknown flag `{arg}` for `mod-load-order-delta-patch-store diff`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(store_failed_error(
                "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                detected,
                &format!(
                    "unexpected positional argument `{arg}` for `mod-load-order-delta-patch-store diff`"
                ),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
            format,
            "missing `<store_dir>` or `--store <store_dir>` for `diff`",
        ));
    };
    let (Some(from_seq), Some(to_seq)) = (from_seq, to_seq) else {
        return Err(store_failed_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
            format,
            "`diff` requires both `--from <seq>` and `--to <seq>`",
        ));
    };

    let (_, rendered) =
        diff_mod_load_order_delta_patch_store_cli(&ModLoadOrderDeltaPatchStoreDiffOptions {
            store_dir,
            from_seq,
            to_seq,
            fail_on_change,
            fail_on_risk_escalation,
            fail_on_conflict_override,
            format,
            out_path,
        })?;
    Ok(rendered)
}

fn run_audit_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut max_risk: Option<ModLoadOrderRiskLevel> = None;
    let mut require_approved = false;
    let mut fail_on_blocked = false;
    let mut fail_on_conflict_override = false;
    let mut fail_on_warnings = false;
    let mut format = ModLoadOrderDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let detected = detect_requested_format(args);

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_load_order_delta_patch_store_usage_text());
        } else if arg == "--store" {
            let val = take_arg_value(args, &mut idx, "--store", detected)?;
            store_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--max-risk" {
            let val = take_arg_value(args, &mut idx, "--max-risk", detected)?;
            max_risk = Some(ModLoadOrderRiskLevel::parse_cli(val).map_err(|msg| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &msg,
                )
            })?);
        } else if let Some(val) = arg.strip_prefix("--max-risk=") {
            max_risk = Some(ModLoadOrderRiskLevel::parse_cli(val).map_err(|msg| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &msg,
                )
            })?);
            idx += 1;
        } else if arg == "--require-approved" {
            require_approved = true;
            idx += 1;
        } else if arg == "--fail-on-blocked" {
            fail_on_blocked = true;
            idx += 1;
        } else if arg == "--fail-on-conflict-override" {
            fail_on_conflict_override = true;
            idx += 1;
        } else if arg == "--fail-on-warnings" {
            fail_on_warnings = true;
            idx += 1;
        } else if arg == "--format" {
            let val = take_arg_value(args, &mut idx, "--format", detected)?;
            format = ModLoadOrderDeltaPatchStoreOutputFormat::parse(val).map_err(|msg| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &msg,
                )
            })?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = ModLoadOrderDeltaPatchStoreOutputFormat::parse(val).map_err(|msg| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &msg,
                )
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = ModLoadOrderDeltaPatchStoreOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = ModLoadOrderDeltaPatchStoreOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let val = take_arg_value(args, &mut idx, "--out", detected)?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(store_failed_error(
                "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                detected,
                &format!("unknown flag `{arg}` for `mod-load-order-delta-patch-store audit`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(store_failed_error(
                "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                detected,
                &format!(
                    "unexpected positional argument `{arg}` for `mod-load-order-delta-patch-store audit`"
                ),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
            format,
            "missing `<store_dir>` or `--store <store_dir>` for `audit`",
        ));
    };

    let (_, rendered) =
        audit_mod_load_order_delta_patch_store_cli(&ModLoadOrderDeltaPatchStoreAuditOptions {
            store_dir,
            max_risk,
            require_approved,
            fail_on_blocked,
            fail_on_conflict_override,
            fail_on_warnings,
            format,
            out_path,
        })?;
    Ok(rendered)
}

fn run_prune_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut max_history = MOD_LOAD_ORDER_DELTA_PATCH_DEFAULT_MAX_HISTORY;
    let mut max_quarantine = MOD_LOAD_ORDER_DELTA_PATCH_DEFAULT_MAX_QUARANTINE;
    let mut clean_tmp = false;
    let mut dry_run = false;
    let mut format = ModLoadOrderDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let detected = detect_requested_format(args);

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_load_order_delta_patch_store_usage_text());
        } else if arg == "--store" {
            let val = take_arg_value(args, &mut idx, "--store", detected)?;
            store_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--max-history" {
            let val = take_arg_value(args, &mut idx, "--max-history", detected)?;
            max_history = val.parse::<usize>().map_err(|_| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--max-history` integer `{val}`"),
                )
            })?;
        } else if let Some(val) = arg.strip_prefix("--max-history=") {
            max_history = val.parse::<usize>().map_err(|_| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--max-history` integer `{val}`"),
                )
            })?;
            idx += 1;
        } else if arg == "--max-quarantine" {
            let val = take_arg_value(args, &mut idx, "--max-quarantine", detected)?;
            max_quarantine = val.parse::<usize>().map_err(|_| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--max-quarantine` integer `{val}`"),
                )
            })?;
        } else if let Some(val) = arg.strip_prefix("--max-quarantine=") {
            max_quarantine = val.parse::<usize>().map_err(|_| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--max-quarantine` integer `{val}`"),
                )
            })?;
            idx += 1;
        } else if arg == "--clean-tmp" {
            clean_tmp = true;
            idx += 1;
        } else if arg == "--dry-run" {
            dry_run = true;
            idx += 1;
        } else if arg == "--format" {
            let val = take_arg_value(args, &mut idx, "--format", detected)?;
            format = ModLoadOrderDeltaPatchStoreOutputFormat::parse(val).map_err(|msg| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &msg,
                )
            })?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = ModLoadOrderDeltaPatchStoreOutputFormat::parse(val).map_err(|msg| {
                store_failed_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                    detected,
                    &msg,
                )
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = ModLoadOrderDeltaPatchStoreOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = ModLoadOrderDeltaPatchStoreOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let val = take_arg_value(args, &mut idx, "--out", detected)?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(store_failed_error(
                "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                detected,
                &format!("unknown flag `{arg}` for `mod-load-order-delta-patch-store prune`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(store_failed_error(
                "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
                detected,
                &format!(
                    "unexpected positional argument `{arg}` for `mod-load-order-delta-patch-store prune`"
                ),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "MOD_LOAD_ORDER_DELTA_PATCH_STORE_INVALID_ARGS",
            format,
            "missing `<store_dir>` or `--store <store_dir>` for `prune`",
        ));
    };

    let (_, rendered) =
        prune_mod_load_order_delta_patch_store_cli(&ModLoadOrderDeltaPatchStorePruneOptions {
            store_dir,
            max_history,
            max_quarantine,
            clean_tmp,
            dry_run,
            format,
            out_path,
        })?;
    Ok(rendered)
}

// ============================================================================
// Core Store Inspection, Verification, Audit & Pruning Engine
// ============================================================================

fn resolve_store_dir(dir: &Path) -> PathBuf {
    if dir
        .join(MOD_LOAD_ORDER_DELTA_PATCH_ACTIVE_FILE_NAME)
        .exists()
        || dir
            .join(MOD_LOAD_ORDER_DELTA_PATCH_HISTORY_DIR_NAME)
            .exists()
        || dir
            .join(MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_DIR_NAME)
            .exists()
    {
        return dir.to_path_buf();
    }
    let nested = dir.join(MOD_LOAD_ORDER_DELTA_PATCH_STORE_DIR_NAME);
    if nested.exists() {
        return nested;
    }
    dir.to_path_buf()
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_LOAD_ORDER_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn read_and_validate_snapshot_file(
    path: &Path,
    expected_seq: Option<u64>,
) -> Result<ModLoadOrderDeltaPatchSnapshot, String> {
    let bytes = fs::read(path)
        .map_err(|err| format!("failed to read `{}`: {err}", normalize_display_path(path)))?;
    if bytes.len() > MOD_LOAD_ORDER_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "snapshot `{}` size {} exceeds maximum allowed {MOD_LOAD_ORDER_DELTA_PATCH_MAX_PAYLOAD_BYTES} bytes",
            normalize_display_path(path),
            bytes.len()
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|err| {
        format!(
            "snapshot `{}` is not valid UTF-8 (valid_up_to={}): {err}",
            normalize_display_path(path),
            err.valid_up_to()
        )
    })?;
    let snapshot = parse_mod_load_order_delta_patch_snapshot_str(text)?;
    if let Some(seq) = expected_seq
        && snapshot.snapshot_seq != seq
    {
        return Err(format!(
            "sequence mismatch in `{}`: filename expects seq={seq}, payload has seq={}",
            normalize_display_path(path),
            snapshot.snapshot_seq
        ));
    }
    Ok(snapshot)
}

fn collect_sorted_history_entries(
    history_dir: &Path,
) -> Result<Vec<(u64, String, PathBuf)>, String> {
    if !history_dir.exists() {
        return Ok(Vec::new());
    }
    let entries = fs::read_dir(history_dir).map_err(|err| {
        format!(
            "failed to read history directory `{}`: {err}",
            normalize_display_path(history_dir)
        )
    })?;
    let mut items = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            format!(
                "failed to read history entry in `{}`: {err}",
                normalize_display_path(history_dir)
            )
        })?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str()
            && let Some(seq) = parse_mod_load_order_delta_patch_history_sequence(name)
        {
            items.push((seq, name.to_owned(), path));
        }
    }
    items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(items)
}

fn collect_sorted_quarantine_files(quarantine_dir: &Path) -> Result<Vec<String>, String> {
    if !quarantine_dir.exists() {
        return Ok(Vec::new());
    }
    let entries = fs::read_dir(quarantine_dir).map_err(|err| {
        format!(
            "failed to read quarantine directory `{}`: {err}",
            normalize_display_path(quarantine_dir)
        )
    })?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            format!(
                "failed to read quarantine entry in `{}`: {err}",
                normalize_display_path(quarantine_dir)
            )
        })?;
        if entry.path().is_file()
            && let Some(name) = entry.file_name().to_str()
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

fn collect_residual_tmp_files(store_dir: &Path) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    let dirs = [
        ("", store_dir.to_path_buf()),
        (
            MOD_LOAD_ORDER_DELTA_PATCH_HISTORY_DIR_NAME,
            store_dir.join(MOD_LOAD_ORDER_DELTA_PATCH_HISTORY_DIR_NAME),
        ),
        (
            MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_DIR_NAME,
            store_dir.join(MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_DIR_NAME),
        ),
    ];
    for (prefix, dir) in dirs {
        if !dir.exists() {
            continue;
        }
        let entries = fs::read_dir(&dir).map_err(|err| {
            format!(
                "failed to scan `{}` for temp files: {err}",
                normalize_display_path(&dir)
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                format!(
                    "failed to read entry in `{}`: {err}",
                    normalize_display_path(&dir)
                )
            })?;
            if entry.path().is_file()
                && let Some(name) = entry.file_name().to_str()
                && name.ends_with(MOD_LOAD_ORDER_DELTA_PATCH_TEMP_SUFFIX)
            {
                if prefix.is_empty() {
                    found.push(name.to_owned());
                } else {
                    found.push(format!("{prefix}/{name}"));
                }
            }
        }
    }
    found.sort();
    Ok(found)
}

fn load_snapshot_for_seq(
    store_dir: &Path,
    seq: u64,
    format: ModLoadOrderDeltaPatchStoreOutputFormat,
) -> Result<ModLoadOrderDeltaPatchSnapshot, HubError> {
    let history_path = store_dir
        .join(MOD_LOAD_ORDER_DELTA_PATCH_HISTORY_DIR_NAME)
        .join(mod_load_order_delta_patch_history_file_name(seq));
    if history_path.exists() {
        return read_and_validate_snapshot_file(&history_path, Some(seq)).map_err(|msg| {
            store_corrupted_error("MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED", format, &msg)
        });
    }
    let active_path = store_dir.join(MOD_LOAD_ORDER_DELTA_PATCH_ACTIVE_FILE_NAME);
    if active_path.exists() {
        match read_and_validate_snapshot_file(&active_path, None) {
            Ok(snap) if snap.snapshot_seq == seq => return Ok(snap),
            Ok(_) => {}
            Err(msg) => {
                return Err(store_corrupted_error(
                    "MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED",
                    format,
                    &msg,
                ));
            }
        }
    }
    Err(store_not_found_error(
        "MOD_LOAD_ORDER_DELTA_PATCH_STORE_SEQ_NOT_FOUND",
        format,
        &format!(
            "snapshot seq {seq} not found in store `{}`",
            normalize_display_path(store_dir)
        ),
    ))
}

fn build_inspect_report(
    store_dir: &Path,
) -> Result<ModLoadOrderDeltaPatchStoreInspectReport, String> {
    let active_path = store_dir.join(MOD_LOAD_ORDER_DELTA_PATCH_ACTIVE_FILE_NAME);
    let backup_path = backup_path_for(&active_path);
    let history_dir = store_dir.join(MOD_LOAD_ORDER_DELTA_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_DIR_NAME);

    let mut issues = Vec::new();
    let active_present = active_path.exists();
    let (active_valid, active_summary, active_error) = if active_present {
        match read_and_validate_snapshot_file(&active_path, None) {
            Ok(snap) => (
                true,
                Some(ModLoadOrderDeltaPatchSummary::from_snapshot(&snap)),
                None,
            ),
            Err(err) => {
                issues.push(format!("active snapshot corrupted: {err}"));
                (false, None, Some(err))
            }
        }
    } else {
        (false, None, None)
    };

    let backup_present = backup_path.exists();
    let (backup_valid, backup_error) = if backup_present {
        match read_and_validate_snapshot_file(&backup_path, None) {
            Ok(_) => (true, None),
            Err(err) => {
                issues.push(format!("backup snapshot corrupted: {err}"));
                (false, Some(err))
            }
        }
    } else {
        (false, None)
    };

    let history_entries = collect_sorted_history_entries(&history_dir)?;
    let mut history_items = Vec::with_capacity(history_entries.len());
    let mut valid_history_count = 0_usize;
    let mut corrupted_history_count = 0_usize;
    for (seq, file_name, path) in history_entries {
        match read_and_validate_snapshot_file(&path, Some(seq)) {
            Ok(snap) => {
                valid_history_count += 1;
                history_items.push(ModLoadOrderDeltaPatchStoreHistoryItem {
                    file_name,
                    file_seq: seq,
                    valid: true,
                    summary: Some(ModLoadOrderDeltaPatchSummary::from_snapshot(&snap)),
                    error: None,
                });
            }
            Err(err) => {
                corrupted_history_count += 1;
                issues.push(format!("history `{file_name}` corrupted: {err}"));
                history_items.push(ModLoadOrderDeltaPatchStoreHistoryItem {
                    file_name,
                    file_seq: seq,
                    valid: false,
                    summary: None,
                    error: Some(err),
                });
            }
        }
    }

    let quarantine_files = collect_sorted_quarantine_files(&quarantine_dir)?;
    let residual_tmp_files = collect_residual_tmp_files(store_dir)?;

    let has_corruption = (active_present && !active_valid)
        || (backup_present && !backup_valid)
        || corrupted_history_count > 0;
    let integrity_status = if has_corruption {
        ModLoadOrderDeltaPatchStoreIntegrityStatus::Corrupted
    } else if !active_present && valid_history_count == 0 {
        ModLoadOrderDeltaPatchStoreIntegrityStatus::Empty
    } else {
        ModLoadOrderDeltaPatchStoreIntegrityStatus::Healthy
    };

    let mut report = ModLoadOrderDeltaPatchStoreInspectReport {
        store_dir: normalize_display_path(store_dir),
        integrity_status,
        active_present,
        active_valid,
        active_summary,
        active_error,
        backup_present,
        backup_valid,
        backup_error,
        history_items,
        valid_history_count,
        corrupted_history_count,
        quarantine_files,
        residual_tmp_files,
        issues,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_inspect_report_digest(&report);
    Ok(report)
}

fn build_verify_report(
    store_dir: &Path,
    strict: bool,
    target_seq: Option<u64>,
) -> Result<(ModLoadOrderDeltaPatchStoreVerifyReport, bool), String> {
    let active_path = store_dir.join(MOD_LOAD_ORDER_DELTA_PATCH_ACTIVE_FILE_NAME);
    let backup_path = backup_path_for(&active_path);
    let history_dir = store_dir.join(MOD_LOAD_ORDER_DELTA_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_DIR_NAME);

    let quarantine_files = collect_sorted_quarantine_files(&quarantine_dir)?;
    let residual_tmp_files = collect_residual_tmp_files(store_dir)?;

    let mut checked_file_count = 0_usize;
    let mut valid_file_count = 0_usize;
    let mut failed_file_count = 0_usize;
    let mut issues = Vec::new();
    let mut missing_target = false;

    if let Some(seq) = target_seq {
        let hist_path = history_dir.join(mod_load_order_delta_patch_history_file_name(seq));
        if hist_path.exists() {
            checked_file_count += 1;
            match read_and_validate_snapshot_file(&hist_path, Some(seq)) {
                Ok(_) => valid_file_count += 1,
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("history seq {seq} failed verification: {err}"));
                }
            }
        } else if active_path.exists() {
            checked_file_count += 1;
            match read_and_validate_snapshot_file(&active_path, None) {
                Ok(snap) if snap.snapshot_seq == seq => valid_file_count += 1,
                Ok(_) => {
                    missing_target = true;
                    issues.push(format!("target snapshot seq {seq} not found"));
                }
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("active snapshot failed verification: {err}"));
                }
            }
        } else {
            missing_target = true;
            issues.push(format!("target snapshot seq {seq} not found"));
        }
    } else {
        if active_path.exists() {
            checked_file_count += 1;
            match read_and_validate_snapshot_file(&active_path, None) {
                Ok(_) => valid_file_count += 1,
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("active snapshot failed verification: {err}"));
                }
            }
        }
        if backup_path.exists() {
            checked_file_count += 1;
            match read_and_validate_snapshot_file(&backup_path, None) {
                Ok(_) => valid_file_count += 1,
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("backup snapshot failed verification: {err}"));
                }
            }
        }
        for (seq, file_name, path) in collect_sorted_history_entries(&history_dir)? {
            checked_file_count += 1;
            match read_and_validate_snapshot_file(&path, Some(seq)) {
                Ok(_) => valid_file_count += 1,
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("history `{file_name}` failed verification: {err}"));
                }
            }
        }
    }

    if strict {
        if !quarantine_files.is_empty() {
            issues.push(format!(
                "strict verify failed: {} quarantine file(s) present",
                quarantine_files.len()
            ));
        }
        if !residual_tmp_files.is_empty() {
            issues.push(format!(
                "strict verify failed: {} residual .tmp file(s) present",
                residual_tmp_files.len()
            ));
        }
        if target_seq.is_none() && checked_file_count == 0 {
            issues.push(String::from("strict verify failed: store is empty"));
        }
    }

    let verified = !missing_target && failed_file_count == 0 && issues.is_empty();
    let mut report = ModLoadOrderDeltaPatchStoreVerifyReport {
        store_dir: normalize_display_path(store_dir),
        strict,
        target_seq,
        verified,
        checked_file_count,
        valid_file_count,
        failed_file_count,
        quarantine_file_count: quarantine_files.len(),
        residual_tmp_count: residual_tmp_files.len(),
        issues,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_verify_report_digest(&report);
    Ok((report, missing_target))
}

fn build_audit_report(
    store_dir: &Path,
    options: &ModLoadOrderDeltaPatchStoreAuditOptions,
) -> Result<ModLoadOrderDeltaPatchStoreAuditReport, String> {
    let inspect = build_inspect_report(store_dir)?;
    let history_dir = store_dir.join(MOD_LOAD_ORDER_DELTA_PATCH_HISTORY_DIR_NAME);

    let mut valid_snapshots = Vec::new();
    for (seq, _, path) in collect_sorted_history_entries(&history_dir)? {
        if let Ok(snap) = read_and_validate_snapshot_file(&path, Some(seq)) {
            valid_snapshots.push(snap);
        }
    }

    let mut transitions = Vec::new();
    for pair in valid_snapshots.windows(2) {
        let diff = compute_mod_load_order_delta_patch_diff(&pair[0], &pair[1])?;
        let added_operation_count = diff
            .operation_diffs
            .iter()
            .filter(|d| d.kind == ModLoadOrderDeltaPatchDiffKind::Added)
            .count();
        let removed_operation_count = diff
            .operation_diffs
            .iter()
            .filter(|d| d.kind == ModLoadOrderDeltaPatchDiffKind::Removed)
            .count();
        let modified_operation_count = diff
            .operation_diffs
            .iter()
            .filter(|d| d.kind == ModLoadOrderDeltaPatchDiffKind::Modified)
            .count();
        transitions.push(ModLoadOrderDeltaPatchStoreAuditTransition {
            from_seq: diff.from_seq,
            to_seq: diff.to_seq,
            from_patch_id: diff.from_patch_id,
            to_patch_id: diff.to_patch_id,
            from_risk_level: diff.before_risk,
            to_risk_level: diff.after_risk,
            from_approval_verdict: diff.before_verdict,
            to_approval_verdict: diff.after_verdict,
            added_operation_count,
            removed_operation_count,
            modified_operation_count,
            conflict_override_delta: diff.conflict_override_delta,
            blocking_count_delta: diff.blocking_count_delta,
            risk_escalated: diff.after_risk > diff.before_risk,
            diff_blake3_hex: diff.diff_blake3_hex,
        });
    }

    let mut gate_violations = Vec::new();
    if inspect.integrity_status == ModLoadOrderDeltaPatchStoreIntegrityStatus::Corrupted {
        gate_violations.push(String::from("store integrity status is corrupted"));
    }

    if let Some(active) = &inspect.active_summary {
        if let Some(max_risk) = options.max_risk
            && active.risk_level > max_risk
        {
            gate_violations.push(format!(
                "active snapshot seq {} risk_level `{}` exceeds --max-risk `{}`",
                active.snapshot_seq,
                active.risk_level.as_str(),
                max_risk.as_str()
            ));
        }
        if options.require_approved && !active.approval_verdict.is_approved() {
            gate_violations.push(format!(
                "active snapshot seq {} approval_verdict `{}` is not approved",
                active.snapshot_seq,
                active.approval_verdict.as_str()
            ));
        }
        if options.fail_on_blocked
            && (active.risk_level == ModLoadOrderRiskLevel::Blocked || active.blocking_count > 0)
        {
            gate_violations.push(format!(
                "active snapshot seq {} has blocking findings (blocking_count={})",
                active.snapshot_seq, active.blocking_count
            ));
        }
        if options.fail_on_conflict_override && active.conflict_override_count > 0 {
            gate_violations.push(format!(
                "active snapshot seq {} contains {} ConflictOverride operation(s)",
                active.snapshot_seq, active.conflict_override_count
            ));
        }
        if options.fail_on_warnings && active.warning_count > 0 {
            gate_violations.push(format!(
                "active snapshot seq {} contains {} preflight warning(s)",
                active.snapshot_seq, active.warning_count
            ));
        }
    } else if options.require_approved {
        gate_violations.push(String::from(
            "--require-approved specified but store has no valid active snapshot",
        ));
    }

    let policy_gate_passed = gate_violations.is_empty();
    let mut report = ModLoadOrderDeltaPatchStoreAuditReport {
        store_dir: inspect.store_dir,
        integrity_status: inspect.integrity_status,
        max_risk: options.max_risk,
        require_approved: options.require_approved,
        fail_on_blocked: options.fail_on_blocked,
        fail_on_conflict_override: options.fail_on_conflict_override,
        fail_on_warnings: options.fail_on_warnings,
        policy_gate_passed,
        active_summary: inspect.active_summary,
        total_history_count: inspect.history_items.len(),
        valid_history_count: inspect.valid_history_count,
        corrupted_history_count: inspect.corrupted_history_count,
        quarantine_file_count: inspect.quarantine_files.len(),
        transitions,
        gate_violations,
        issues: inspect.issues,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_audit_report_digest(&report);
    Ok(report)
}

fn execute_prune(
    store_dir: &Path,
    options: &ModLoadOrderDeltaPatchStorePruneOptions,
) -> Result<ModLoadOrderDeltaPatchStorePruneReport, String> {
    let active_path = store_dir.join(MOD_LOAD_ORDER_DELTA_PATCH_ACTIVE_FILE_NAME);
    let history_dir = store_dir.join(MOD_LOAD_ORDER_DELTA_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_DIR_NAME);

    let protected_active_seq = if active_path.exists() {
        read_and_validate_snapshot_file(&active_path, None)
            .ok()
            .map(|snap| snap.snapshot_seq)
    } else {
        None
    };

    let history_entries = collect_sorted_history_entries(&history_dir)?;
    let mut pruned_history_files = Vec::new();
    let excess_history = history_entries.len().saturating_sub(options.max_history);
    for (seq, file_name, path) in &history_entries {
        if pruned_history_files.len() >= excess_history {
            break;
        }
        if protected_active_seq == Some(*seq) {
            continue;
        }
        if !options.dry_run {
            fs::remove_file(path).map_err(|err| {
                format!(
                    "failed to prune history file `{}`: {err}",
                    normalize_display_path(path)
                )
            })?;
            let bak = backup_path_for(path);
            if bak.exists() {
                let _ = fs::remove_file(&bak);
            }
        }
        pruned_history_files.push(file_name.clone());
    }
    let retained_history_count = history_entries
        .len()
        .saturating_sub(pruned_history_files.len());

    let quarantine_files = collect_sorted_quarantine_files(&quarantine_dir)?;
    let mut pruned_quarantine_files = Vec::new();
    let excess_quarantine = quarantine_files
        .len()
        .saturating_sub(options.max_quarantine);
    for name in quarantine_files.iter().take(excess_quarantine) {
        if !options.dry_run {
            let path = quarantine_dir.join(name);
            fs::remove_file(&path).map_err(|err| {
                format!(
                    "failed to prune quarantine file `{}`: {err}",
                    normalize_display_path(&path)
                )
            })?;
        }
        pruned_quarantine_files.push(name.clone());
    }
    let retained_quarantine_count = quarantine_files
        .len()
        .saturating_sub(pruned_quarantine_files.len());

    let mut cleaned_tmp_files = Vec::new();
    if options.clean_tmp {
        let tmp_files = collect_residual_tmp_files(store_dir)?;
        for rel in tmp_files {
            if !options.dry_run {
                let full_path = store_dir.join(&rel);
                fs::remove_file(&full_path).map_err(|err| {
                    format!(
                        "failed to remove residual temp file `{}`: {err}",
                        normalize_display_path(&full_path)
                    )
                })?;
            }
            cleaned_tmp_files.push(rel);
        }
    }

    let mut report = ModLoadOrderDeltaPatchStorePruneReport {
        store_dir: normalize_display_path(store_dir),
        dry_run: options.dry_run,
        max_history: options.max_history,
        max_quarantine: options.max_quarantine,
        clean_tmp: options.clean_tmp,
        protected_active_seq,
        pruned_history_files,
        retained_history_count,
        pruned_quarantine_files,
        retained_quarantine_count,
        cleaned_tmp_files,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_prune_report_digest(&report);
    Ok(report)
}

// ============================================================================
// Validation, Atomic Write & Hashing Helpers
// ============================================================================

fn validate_mod_id_local(id: &str) -> Result<(), String> {
    let bytes = id.as_bytes();
    if bytes.len() < MOD_ID_MIN_LEN || bytes.len() > MOD_ID_MAX_LEN {
        return Err(format!(
            "mod id `{id}` length must be within {MOD_ID_MIN_LEN}..={MOD_ID_MAX_LEN}"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "mod id `{id}` must start with lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "mod id `{id}` contains unsupported character (allowed: [a-z0-9._-])"
        ));
    }
    Ok(())
}

fn validate_digest_hex(field: &'static str, value: &str) -> Result<(), String> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "invalid 64-char lowercase hex digest in `{field}`: `{value}`"
        ));
    }
    Ok(())
}

fn validate_bounded_text(
    field: &'static str,
    value: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), String> {
    if value.len() < min_len || value.len() > max_len {
        return Err(format!(
            "{field} length {} must be within {min_len}..={max_len}",
            value.len()
        ));
    }
    if value
        .bytes()
        .any(|b| b == 0 || (b.is_ascii_control() && b != b'\n' && b != b'\t'))
    {
        return Err(format!("{field} contains prohibited control characters"));
    }
    if min_len > 0 && value.trim().is_empty() {
        return Err(format!("{field} must not be blank"));
    }
    Ok(())
}

fn write_report_file_atomic(target: &Path, content: &str) -> Result<(), String> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|err| {
        format!(
            "failed to create output parent directory `{}`: {err}",
            normalize_display_path(parent)
        )
    })?;
    let seq = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("report");
    let tmp_path = parent.join(format!(
        ".{file_name}.{}.{seq}{MOD_LOAD_ORDER_DELTA_PATCH_TEMP_SUFFIX}",
        std::process::id()
    ));

    {
        let mut file = fs::File::create(&tmp_path).map_err(|err| {
            format!(
                "failed to create temp file `{}`: {err}",
                normalize_display_path(&tmp_path)
            )
        })?;
        file.write_all(content.as_bytes()).map_err(|err| {
            let _ = fs::remove_file(&tmp_path);
            format!(
                "failed to write temp file `{}`: {err}",
                normalize_display_path(&tmp_path)
            )
        })?;
        file.sync_all().map_err(|err| {
            let _ = fs::remove_file(&tmp_path);
            format!(
                "failed to sync temp file `{}`: {err}",
                normalize_display_path(&tmp_path)
            )
        })?;
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to atomically persist `{}`: {err}",
            normalize_display_path(target)
        ));
    }
    Ok(())
}

fn hash_u32(hasher: &mut Blake3Hasher, value: u32) {
    hasher.write_bytes(&value.to_le_bytes());
}

fn hash_u64(hasher: &mut Blake3Hasher, value: u64) {
    hasher.write_bytes(&value.to_le_bytes());
}

fn hash_usize(hasher: &mut Blake3Hasher, value: usize) {
    hash_u64(hasher, value as u64);
}

fn hash_bool(hasher: &mut Blake3Hasher, value: bool) {
    hasher.write_bytes(&[u8::from(value)]);
}

fn hash_str(hasher: &mut Blake3Hasher, value: &str) {
    hash_usize(hasher, value.len());
    hasher.write_bytes(value.as_bytes());
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.write_bytes(&[1]);
            hash_str(hasher, v);
        }
        None => hasher.write_bytes(&[0]),
    }
}

fn hash_opt_u32(hasher: &mut Blake3Hasher, value: Option<u32>) {
    match value {
        Some(v) => {
            hasher.write_bytes(&[1]);
            hash_u32(hasher, v);
        }
        None => hasher.write_bytes(&[0]),
    }
}

fn hash_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.write_bytes(&[1]);
            hash_u64(hasher, v);
        }
        None => hasher.write_bytes(&[0]),
    }
}

fn hash_opt_bool(hasher: &mut Blake3Hasher, value: Option<bool>) {
    match value {
        Some(v) => {
            hasher.write_bytes(&[1]);
            hash_bool(hasher, v);
        }
        None => hasher.write_bytes(&[0]),
    }
}

fn hash_string_set(hasher: &mut Blake3Hasher, set: &BTreeSet<String>) {
    hash_usize(hasher, set.len());
    for item in set {
        hash_str(hasher, item);
    }
}

fn hash_string_slice(hasher: &mut Blake3Hasher, items: &[String]) {
    hash_usize(hasher, items.len());
    for item in items {
        hash_str(hasher, item);
    }
}

fn hash_load_order_entry(hasher: &mut Blake3Hasher, entry: &ModLoadOrderEntry) {
    hash_str(hasher, &entry.mod_id);
    hash_u32(hasher, entry.priority_slot);
    hash_string_set(hasher, &entry.load_after);
    hash_string_set(hasher, &entry.load_before);
    hash_string_set(hasher, &entry.override_domains);
    hash_bool(hasher, entry.enabled);
    hash_bool(hasher, entry.locked);
}

fn hash_delta_op(hasher: &mut Blake3Hasher, op: &ModLoadOrderDeltaOp) {
    hash_str(hasher, &op.mod_id);
    hash_str(hasher, op.op_kind.as_str());
    match &op.inserted_entry {
        Some(entry) => {
            hasher.write_bytes(&[1]);
            hash_load_order_entry(hasher, entry);
        }
        None => hasher.write_bytes(&[0]),
    }
    match &op.removed_entry {
        Some(entry) => {
            hasher.write_bytes(&[1]);
            hash_load_order_entry(hasher, entry);
        }
        None => hasher.write_bytes(&[0]),
    }
    hash_opt_u32(hasher, op.previous_priority_slot);
    hash_opt_u32(hasher, op.next_priority_slot);
    hash_string_set(hasher, &op.added_load_after);
    hash_string_set(hasher, &op.removed_load_after);
    hash_string_set(hasher, &op.added_load_before);
    hash_string_set(hasher, &op.removed_load_before);
    hash_string_set(hasher, &op.added_override_domains);
    hash_string_set(hasher, &op.removed_override_domains);
    hash_opt_bool(hasher, op.previous_enabled);
    hash_opt_bool(hasher, op.next_enabled);
    hash_opt_bool(hasher, op.previous_locked);
    hash_opt_bool(hasher, op.next_locked);
    hash_opt_str(hasher, op.conflict_resolution_domain.as_deref());
    hash_str(hasher, &op.rationale);
}

fn hash_preflight_audit(hasher: &mut Blake3Hasher, audit: &ModLoadOrderPreflightAudit) {
    hash_str(hasher, &audit.auditor_id);
    hash_u64(hasher, audit.audit_epoch);
    hash_str(hasher, audit.risk_level.as_str());
    hash_str(hasher, audit.approval_verdict.as_str());
    hash_string_set(hasher, &audit.approved_override_domains);
    hash_usize(hasher, audit.findings.len());
    for finding in &audit.findings {
        hash_str(hasher, finding.kind.as_str());
        hash_str(hasher, &finding.code);
        hash_str(hasher, &finding.mod_id);
        hash_opt_str(hasher, finding.related_mod_id.as_deref());
        hash_opt_str(hasher, finding.domain.as_deref());
        hash_str(hasher, &finding.detail);
        hash_bool(hasher, finding.blocking);
    }
    hash_usize(hasher, audit.warnings.len());
    for warning in &audit.warnings {
        hash_str(hasher, warning);
    }
    hash_u32(hasher, audit.inserted_count);
    hash_u32(hasher, audit.reordered_count);
    hash_u32(hasher, audit.pinned_top_count);
    hash_u32(hasher, audit.disabled_count);
    hash_u32(hasher, audit.removed_count);
    hash_u32(hasher, audit.conflict_override_count);
    hash_u32(hasher, audit.blocking_count);
}

fn hash_summary(hasher: &mut Blake3Hasher, summary: &ModLoadOrderDeltaPatchSummary) {
    hash_u64(hasher, summary.snapshot_seq);
    hash_u64(hasher, summary.logical_patch_version);
    hash_str(hasher, &summary.patch_id);
    hash_str(hasher, summary.risk_level.as_str());
    hash_str(hasher, summary.approval_verdict.as_str());
    hash_usize(hasher, summary.baseline_count);
    hash_usize(hasher, summary.operation_count);
    hash_u32(hasher, summary.inserted_count);
    hash_u32(hasher, summary.reordered_count);
    hash_u32(hasher, summary.pinned_top_count);
    hash_u32(hasher, summary.disabled_count);
    hash_u32(hasher, summary.removed_count);
    hash_u32(hasher, summary.conflict_override_count);
    hash_u32(hasher, summary.blocking_count);
    hash_usize(hasher, summary.finding_count);
    hash_usize(hasher, summary.warning_count);
    hash_str(hasher, &summary.payload_blake3_hex);
    hash_str(hasher, &summary.content_blake3_hex);
}

fn compute_inspect_report_digest(report: &ModLoadOrderDeltaPatchStoreInspectReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "inspect");
    hash_str(&mut hasher, &report.store_dir);
    hash_str(&mut hasher, report.integrity_status.as_str());
    hash_bool(&mut hasher, report.active_present);
    hash_bool(&mut hasher, report.active_valid);
    match &report.active_summary {
        Some(summary) => {
            hasher.write_bytes(&[1]);
            hash_summary(&mut hasher, summary);
        }
        None => hasher.write_bytes(&[0]),
    }
    hash_opt_str(&mut hasher, report.active_error.as_deref());
    hash_bool(&mut hasher, report.backup_present);
    hash_bool(&mut hasher, report.backup_valid);
    hash_opt_str(&mut hasher, report.backup_error.as_deref());
    hash_usize(&mut hasher, report.history_items.len());
    for item in &report.history_items {
        hash_str(&mut hasher, &item.file_name);
        hash_u64(&mut hasher, item.file_seq);
        hash_bool(&mut hasher, item.valid);
        match &item.summary {
            Some(summary) => {
                hasher.write_bytes(&[1]);
                hash_summary(&mut hasher, summary);
            }
            None => hasher.write_bytes(&[0]),
        }
        hash_opt_str(&mut hasher, item.error.as_deref());
    }
    hash_usize(&mut hasher, report.valid_history_count);
    hash_usize(&mut hasher, report.corrupted_history_count);
    hash_string_slice(&mut hasher, &report.quarantine_files);
    hash_string_slice(&mut hasher, &report.residual_tmp_files);
    hash_string_slice(&mut hasher, &report.issues);
    hash_to_hex(&hasher.finalize())
}

fn compute_verify_report_digest(report: &ModLoadOrderDeltaPatchStoreVerifyReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "verify");
    hash_str(&mut hasher, &report.store_dir);
    hash_bool(&mut hasher, report.strict);
    hash_opt_u64(&mut hasher, report.target_seq);
    hash_bool(&mut hasher, report.verified);
    hash_usize(&mut hasher, report.checked_file_count);
    hash_usize(&mut hasher, report.valid_file_count);
    hash_usize(&mut hasher, report.failed_file_count);
    hash_usize(&mut hasher, report.quarantine_file_count);
    hash_usize(&mut hasher, report.residual_tmp_count);
    hash_string_slice(&mut hasher, &report.issues);
    hash_to_hex(&hasher.finalize())
}

fn compute_diff_report_digest(report: &ModLoadOrderDeltaPatchStoreDiffReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "diff");
    hash_str(&mut hasher, &report.store_dir);
    hash_bool(&mut hasher, report.fail_on_change);
    hash_bool(&mut hasher, report.fail_on_risk_escalation);
    hash_bool(&mut hasher, report.fail_on_conflict_override);
    hash_bool(&mut hasher, report.changed);
    hash_bool(&mut hasher, report.risk_escalated);
    hash_bool(&mut hasher, report.conflict_override_increased);
    hash_str(&mut hasher, &report.diff.diff_blake3_hex);
    hash_to_hex(&hasher.finalize())
}

fn compute_audit_report_digest(report: &ModLoadOrderDeltaPatchStoreAuditReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "audit");
    hash_str(&mut hasher, &report.store_dir);
    hash_str(&mut hasher, report.integrity_status.as_str());
    hash_opt_str(
        &mut hasher,
        report.max_risk.map(ModLoadOrderRiskLevel::as_str),
    );
    hash_bool(&mut hasher, report.require_approved);
    hash_bool(&mut hasher, report.fail_on_blocked);
    hash_bool(&mut hasher, report.fail_on_conflict_override);
    hash_bool(&mut hasher, report.fail_on_warnings);
    hash_bool(&mut hasher, report.policy_gate_passed);
    match &report.active_summary {
        Some(summary) => {
            hasher.write_bytes(&[1]);
            hash_summary(&mut hasher, summary);
        }
        None => hasher.write_bytes(&[0]),
    }
    hash_usize(&mut hasher, report.total_history_count);
    hash_usize(&mut hasher, report.valid_history_count);
    hash_usize(&mut hasher, report.corrupted_history_count);
    hash_usize(&mut hasher, report.quarantine_file_count);
    hash_usize(&mut hasher, report.transitions.len());
    for tr in &report.transitions {
        hash_u64(&mut hasher, tr.from_seq);
        hash_u64(&mut hasher, tr.to_seq);
        hash_str(&mut hasher, &tr.from_patch_id);
        hash_str(&mut hasher, &tr.to_patch_id);
        hash_str(&mut hasher, tr.from_risk_level.as_str());
        hash_str(&mut hasher, tr.to_risk_level.as_str());
        hash_str(&mut hasher, tr.from_approval_verdict.as_str());
        hash_str(&mut hasher, tr.to_approval_verdict.as_str());
        hash_usize(&mut hasher, tr.added_operation_count);
        hash_usize(&mut hasher, tr.removed_operation_count);
        hash_usize(&mut hasher, tr.modified_operation_count);
        hasher.write_bytes(&tr.conflict_override_delta.to_le_bytes());
        hasher.write_bytes(&tr.blocking_count_delta.to_le_bytes());
        hash_bool(&mut hasher, tr.risk_escalated);
        hash_str(&mut hasher, &tr.diff_blake3_hex);
    }
    hash_string_slice(&mut hasher, &report.gate_violations);
    hash_string_slice(&mut hasher, &report.issues);
    hash_to_hex(&hasher.finalize())
}

fn compute_prune_report_digest(report: &ModLoadOrderDeltaPatchStorePruneReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "prune");
    hash_str(&mut hasher, &report.store_dir);
    hash_bool(&mut hasher, report.dry_run);
    hash_usize(&mut hasher, report.max_history);
    hash_usize(&mut hasher, report.max_quarantine);
    hash_bool(&mut hasher, report.clean_tmp);
    hash_opt_u64(&mut hasher, report.protected_active_seq);
    hash_string_slice(&mut hasher, &report.pruned_history_files);
    hash_usize(&mut hasher, report.retained_history_count);
    hash_string_slice(&mut hasher, &report.pruned_quarantine_files);
    hash_usize(&mut hasher, report.retained_quarantine_count);
    hash_string_slice(&mut hasher, &report.cleaned_tmp_files);
    hash_to_hex(&hasher.finalize())
}

// ============================================================================
// Structured Error Formatting
// ============================================================================

fn render_error_payload(
    code: &'static str,
    exit_code: u8,
    format: ModLoadOrderDeltaPatchStoreOutputFormat,
    message: &str,
) -> String {
    match format {
        ModLoadOrderDeltaPatchStoreOutputFormat::Text => {
            format!(
                "mod-load-order-delta-patch-store: status=error code={code} exit_code={exit_code}\nmessage: {message}"
            )
        }
        ModLoadOrderDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::with_capacity(256);
            out.push_str("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("  \"command\": \"mod-load-order-delta-patch-store\",\n");
            out.push_str("  \"ok\": false,\n");
            let _ = writeln!(out, "  \"exit_code\": {exit_code},");
            out.push_str("  \"error_code\": ");
            write_escaped_str(&mut out, code);
            out.push_str(",\n  \"message\": ");
            write_escaped_str(&mut out, message);
            out.push_str("\n}\n");
            out
        }
        ModLoadOrderDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(256);
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "  schema_version: {MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("  command: \"mod-load-order-delta-patch-store\",\n");
            out.push_str("  ok: false,\n");
            let _ = writeln!(out, "  exit_code: {exit_code},");
            out.push_str("  error_code: ");
            write_escaped_str(&mut out, code);
            out.push_str(",\n  message: ");
            write_escaped_str(&mut out, message);
            out.push_str(",\n)\n");
            out
        }
    }
}

fn store_corrupted_error(
    code: &'static str,
    format: ModLoadOrderDeltaPatchStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::ModLoadOrderDeltaPatchStoreCorrupted {
        code,
        report: render_error_payload(
            code,
            EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED,
            format,
            message,
        ),
    }
}

fn store_not_found_error(
    code: &'static str,
    format: ModLoadOrderDeltaPatchStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::ModLoadOrderDeltaPatchStoreNotFound {
        code,
        report: render_error_payload(
            code,
            EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_NOT_FOUND,
            format,
            message,
        ),
    }
}

fn store_failed_error(
    code: &'static str,
    format: ModLoadOrderDeltaPatchStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::ModLoadOrderDeltaPatchStoreFailed {
        code,
        report: render_error_payload(
            code,
            EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_FAILED,
            format,
            message,
        ),
    }
}

// ============================================================================
// Report Renderers (text / json / ron)
// ============================================================================

fn write_indent(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn write_escaped_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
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

fn write_opt_str_json(out: &mut String, value: Option<&str>) {
    match value {
        Some(v) => write_escaped_str(out, v),
        None => out.push_str("null"),
    }
}

fn write_opt_str_ron(out: &mut String, value: Option<&str>) {
    match value {
        Some(v) => {
            out.push_str("Some(");
            write_escaped_str(out, v);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn write_opt_u32_json(out: &mut String, value: Option<u32>) {
    match value {
        Some(v) => {
            let _ = write!(out, "{v}");
        }
        None => out.push_str("null"),
    }
}

fn write_opt_u32_ron(out: &mut String, value: Option<u32>) {
    match value {
        Some(v) => {
            let _ = write!(out, "Some({v})");
        }
        None => out.push_str("None"),
    }
}

fn write_opt_u64_json(out: &mut String, value: Option<u64>) {
    match value {
        Some(v) => {
            let _ = write!(out, "{v}");
        }
        None => out.push_str("null"),
    }
}

fn write_opt_u64_ron(out: &mut String, value: Option<u64>) {
    match value {
        Some(v) => {
            let _ = write!(out, "Some({v})");
        }
        None => out.push_str("None"),
    }
}

fn write_opt_bool_json(out: &mut String, value: Option<bool>) {
    match value {
        Some(true) => out.push_str("true"),
        Some(false) => out.push_str("false"),
        None => out.push_str("null"),
    }
}

fn write_opt_bool_ron(out: &mut String, value: Option<bool>) {
    match value {
        Some(true) => out.push_str("Some(true)"),
        Some(false) => out.push_str("Some(false)"),
        None => out.push_str("None"),
    }
}

fn write_str_list_json<'a, I>(out: &mut String, items: I, indent: usize)
where
    I: IntoIterator<Item = &'a str>,
{
    let collected: Vec<&str> = items.into_iter().collect();
    if collected.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (idx, item) in collected.iter().enumerate() {
        write_indent(out, indent + 2);
        write_escaped_str(out, item);
        if idx + 1 < collected.len() {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_str_list_ron<'a, I>(out: &mut String, items: I, indent: usize)
where
    I: IntoIterator<Item = &'a str>,
{
    let collected: Vec<&str> = items.into_iter().collect();
    if collected.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for item in collected {
        write_indent(out, indent + 2);
        write_escaped_str(out, item);
        out.push_str(",\n");
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_summary_json(out: &mut String, s: &ModLoadOrderDeltaPatchSummary, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"snapshot_seq\": {},", s.snapshot_seq);
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"logical_patch_version\": {},",
        s.logical_patch_version
    );
    write_indent(out, indent + 2);
    out.push_str("\"patch_id\": ");
    write_escaped_str(out, &s.patch_id);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"risk_level\": ");
    write_escaped_str(out, s.risk_level.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"approval_verdict\": ");
    write_escaped_str(out, s.approval_verdict.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"baseline_count\": {},", s.baseline_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"operation_count\": {},", s.operation_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"inserted_count\": {},", s.inserted_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"reordered_count\": {},", s.reordered_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"pinned_top_count\": {},", s.pinned_top_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"disabled_count\": {},", s.disabled_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"removed_count\": {},", s.removed_count);
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"conflict_override_count\": {},",
        s.conflict_override_count
    );
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"blocking_count\": {},", s.blocking_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"finding_count\": {},", s.finding_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"warning_count\": {},", s.warning_count);
    write_indent(out, indent + 2);
    out.push_str("\"payload_blake3_hex\": ");
    write_escaped_str(out, &s.payload_blake3_hex);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"content_blake3_hex\": ");
    write_escaped_str(out, &s.content_blake3_hex);
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

fn write_summary_ron(out: &mut String, s: &ModLoadOrderDeltaPatchSummary, indent: usize) {
    out.push_str("(\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "snapshot_seq: {},", s.snapshot_seq);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "logical_patch_version: {},", s.logical_patch_version);
    write_indent(out, indent + 2);
    out.push_str("patch_id: ");
    write_escaped_str(out, &s.patch_id);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "risk_level: {},", s.risk_level.as_str());
    write_indent(out, indent + 2);
    let _ = writeln!(out, "approval_verdict: {},", s.approval_verdict.as_str());
    write_indent(out, indent + 2);
    let _ = writeln!(out, "baseline_count: {},", s.baseline_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "operation_count: {},", s.operation_count);
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "conflict_override_count: {},",
        s.conflict_override_count
    );
    write_indent(out, indent + 2);
    let _ = writeln!(out, "blocking_count: {},", s.blocking_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "finding_count: {},", s.finding_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "warning_count: {},", s.warning_count);
    write_indent(out, indent + 2);
    out.push_str("payload_blake3_hex: ");
    write_escaped_str(out, &s.payload_blake3_hex);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("content_blake3_hex: ");
    write_escaped_str(out, &s.content_blake3_hex);
    out.push_str(",\n");
    write_indent(out, indent);
    out.push(')');
}

fn render_inspect_report(
    report: &ModLoadOrderDeltaPatchStoreInspectReport,
    format: ModLoadOrderDeltaPatchStoreOutputFormat,
) -> String {
    let ok = report.integrity_status != ModLoadOrderDeltaPatchStoreIntegrityStatus::Corrupted;
    let exit_code = if ok {
        EXIT_OK
    } else {
        EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED
    };
    match format {
        ModLoadOrderDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::with_capacity(512);
            let _ = writeln!(
                out,
                "mod-load-order-delta-patch-store inspect: status={} store_dir={}",
                report.integrity_status.as_str(),
                report.store_dir
            );
            let _ = writeln!(
                out,
                "active: present={} valid={}",
                report.active_present, report.active_valid
            );
            if let Some(active) = &report.active_summary {
                let _ = writeln!(
                    out,
                    "active_summary: seq={} ver={} patch_id={} risk={} verdict={} ops={} overrides={} blocking={}",
                    active.snapshot_seq,
                    active.logical_patch_version,
                    active.patch_id,
                    active.risk_level.as_str(),
                    active.approval_verdict.as_str(),
                    active.operation_count,
                    active.conflict_override_count,
                    active.blocking_count
                );
            }
            let _ = writeln!(
                out,
                "history: total={} valid={} corrupted={}",
                report.history_items.len(),
                report.valid_history_count,
                report.corrupted_history_count
            );
            let _ = writeln!(
                out,
                "quarantine_files: {} residual_tmp_files: {}",
                report.quarantine_files.len(),
                report.residual_tmp_files.len()
            );
            for issue in &report.issues {
                let _ = writeln!(out, "issue: {issue}");
            }
            let _ = write!(out, "report_blake3: {}", report.report_blake3_hex);
            out
        }
        ModLoadOrderDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::with_capacity(1024);
            out.push_str("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("  \"command\": \"mod-load-order-delta-patch-store inspect\",\n");
            let _ = writeln!(out, "  \"ok\": {ok},");
            let _ = writeln!(out, "  \"exit_code\": {exit_code},");
            out.push_str("  \"store_dir\": ");
            write_escaped_str(&mut out, &report.store_dir);
            out.push_str(",\n  \"integrity_status\": ");
            write_escaped_str(&mut out, report.integrity_status.as_str());
            out.push_str(",\n");
            let _ = writeln!(out, "  \"active_present\": {},", report.active_present);
            let _ = writeln!(out, "  \"active_valid\": {},", report.active_valid);
            out.push_str("  \"active_summary\": ");
            match &report.active_summary {
                Some(s) => write_summary_json(&mut out, s, 2),
                None => out.push_str("null"),
            }
            out.push_str(",\n  \"active_error\": ");
            write_opt_str_json(&mut out, report.active_error.as_deref());
            out.push_str(",\n");
            let _ = writeln!(out, "  \"backup_present\": {},", report.backup_present);
            let _ = writeln!(out, "  \"backup_valid\": {},", report.backup_valid);
            out.push_str("  \"backup_error\": ");
            write_opt_str_json(&mut out, report.backup_error.as_deref());
            out.push_str(",\n  \"history_items\": ");
            if report.history_items.is_empty() {
                out.push_str("[]");
            } else {
                out.push_str("[\n");
                for (idx, item) in report.history_items.iter().enumerate() {
                    out.push_str("    {\n      \"file_name\": ");
                    write_escaped_str(&mut out, &item.file_name);
                    out.push_str(",\n");
                    let _ = writeln!(out, "      \"file_seq\": {},", item.file_seq);
                    let _ = writeln!(out, "      \"valid\": {},", item.valid);
                    out.push_str("      \"summary\": ");
                    match &item.summary {
                        Some(s) => write_summary_json(&mut out, s, 6),
                        None => out.push_str("null"),
                    }
                    out.push_str(",\n      \"error\": ");
                    write_opt_str_json(&mut out, item.error.as_deref());
                    out.push_str("\n    }");
                    if idx + 1 < report.history_items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str("  ]");
            }
            out.push_str(",\n");
            let _ = writeln!(
                out,
                "  \"valid_history_count\": {},",
                report.valid_history_count
            );
            let _ = writeln!(
                out,
                "  \"corrupted_history_count\": {},",
                report.corrupted_history_count
            );
            out.push_str("  \"quarantine_files\": ");
            write_str_list_json(
                &mut out,
                report.quarantine_files.iter().map(String::as_str),
                2,
            );
            out.push_str(",\n  \"residual_tmp_files\": ");
            write_str_list_json(
                &mut out,
                report.residual_tmp_files.iter().map(String::as_str),
                2,
            );
            out.push_str(",\n  \"issues\": ");
            write_str_list_json(&mut out, report.issues.iter().map(String::as_str), 2);
            out.push_str(",\n  \"report_blake3_hex\": ");
            write_escaped_str(&mut out, &report.report_blake3_hex);
            out.push_str("\n}\n");
            out
        }
        ModLoadOrderDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(1024);
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "  schema_version: {MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("  command: \"mod-load-order-delta-patch-store inspect\",\n");
            let _ = writeln!(out, "  ok: {ok},");
            let _ = writeln!(out, "  exit_code: {exit_code},");
            out.push_str("  store_dir: ");
            write_escaped_str(&mut out, &report.store_dir);
            out.push_str(",\n  integrity_status: ");
            write_escaped_str(&mut out, report.integrity_status.as_str());
            out.push_str(",\n");
            let _ = writeln!(out, "  active_present: {},", report.active_present);
            let _ = writeln!(out, "  active_valid: {},", report.active_valid);
            out.push_str("  active_summary: ");
            match &report.active_summary {
                Some(s) => {
                    out.push_str("Some(");
                    write_summary_ron(&mut out, s, 2);
                    out.push(')');
                }
                None => out.push_str("None"),
            }
            out.push_str(",\n");
            let _ = writeln!(
                out,
                "  valid_history_count: {},",
                report.valid_history_count
            );
            let _ = writeln!(
                out,
                "  corrupted_history_count: {},",
                report.corrupted_history_count
            );
            out.push_str("  quarantine_files: ");
            write_str_list_ron(
                &mut out,
                report.quarantine_files.iter().map(String::as_str),
                2,
            );
            out.push_str(",\n  residual_tmp_files: ");
            write_str_list_ron(
                &mut out,
                report.residual_tmp_files.iter().map(String::as_str),
                2,
            );
            out.push_str(",\n  issues: ");
            write_str_list_ron(&mut out, report.issues.iter().map(String::as_str), 2);
            out.push_str(",\n  report_blake3_hex: ");
            write_escaped_str(&mut out, &report.report_blake3_hex);
            out.push_str(",\n)\n");
            out
        }
    }
}

fn render_verify_report(
    report: &ModLoadOrderDeltaPatchStoreVerifyReport,
    format: ModLoadOrderDeltaPatchStoreOutputFormat,
) -> String {
    let exit_code = if report.verified {
        EXIT_OK
    } else {
        EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED
    };
    match format {
        ModLoadOrderDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::with_capacity(512);
            let _ = writeln!(
                out,
                "mod-load-order-delta-patch-store verify: verified={} strict={} store_dir={}",
                report.verified, report.strict, report.store_dir
            );
            let _ = writeln!(
                out,
                "files: checked={} valid={} failed={} quarantine={} residual_tmp={}",
                report.checked_file_count,
                report.valid_file_count,
                report.failed_file_count,
                report.quarantine_file_count,
                report.residual_tmp_count
            );
            for issue in &report.issues {
                let _ = writeln!(out, "issue: {issue}");
            }
            let _ = write!(out, "report_blake3: {}", report.report_blake3_hex);
            out
        }
        ModLoadOrderDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::with_capacity(512);
            out.push_str("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("  \"command\": \"mod-load-order-delta-patch-store verify\",\n");
            let _ = writeln!(out, "  \"ok\": {},", report.verified);
            let _ = writeln!(out, "  \"exit_code\": {exit_code},");
            out.push_str("  \"store_dir\": ");
            write_escaped_str(&mut out, &report.store_dir);
            out.push_str(",\n");
            let _ = writeln!(out, "  \"strict\": {},", report.strict);
            out.push_str("  \"target_seq\": ");
            write_opt_u64_json(&mut out, report.target_seq);
            out.push_str(",\n");
            let _ = writeln!(out, "  \"verified\": {},", report.verified);
            let _ = writeln!(
                out,
                "  \"checked_file_count\": {},",
                report.checked_file_count
            );
            let _ = writeln!(out, "  \"valid_file_count\": {},", report.valid_file_count);
            let _ = writeln!(
                out,
                "  \"failed_file_count\": {},",
                report.failed_file_count
            );
            let _ = writeln!(
                out,
                "  \"quarantine_file_count\": {},",
                report.quarantine_file_count
            );
            let _ = writeln!(
                out,
                "  \"residual_tmp_count\": {},",
                report.residual_tmp_count
            );
            out.push_str("  \"issues\": ");
            write_str_list_json(&mut out, report.issues.iter().map(String::as_str), 2);
            out.push_str(",\n  \"report_blake3_hex\": ");
            write_escaped_str(&mut out, &report.report_blake3_hex);
            out.push_str("\n}\n");
            out
        }
        ModLoadOrderDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(512);
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "  schema_version: {MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("  command: \"mod-load-order-delta-patch-store verify\",\n");
            let _ = writeln!(out, "  ok: {},", report.verified);
            let _ = writeln!(out, "  exit_code: {exit_code},");
            out.push_str("  store_dir: ");
            write_escaped_str(&mut out, &report.store_dir);
            out.push_str(",\n");
            let _ = writeln!(out, "  strict: {},", report.strict);
            out.push_str("  target_seq: ");
            write_opt_u64_ron(&mut out, report.target_seq);
            out.push_str(",\n");
            let _ = writeln!(out, "  verified: {},", report.verified);
            let _ = writeln!(out, "  checked_file_count: {},", report.checked_file_count);
            let _ = writeln!(out, "  valid_file_count: {},", report.valid_file_count);
            let _ = writeln!(out, "  failed_file_count: {},", report.failed_file_count);
            let _ = writeln!(
                out,
                "  quarantine_file_count: {},",
                report.quarantine_file_count
            );
            let _ = writeln!(out, "  residual_tmp_count: {},", report.residual_tmp_count);
            out.push_str("  issues: ");
            write_str_list_ron(&mut out, report.issues.iter().map(String::as_str), 2);
            out.push_str(",\n  report_blake3_hex: ");
            write_escaped_str(&mut out, &report.report_blake3_hex);
            out.push_str(",\n)\n");
            out
        }
    }
}

fn render_diff_report(
    report: &ModLoadOrderDeltaPatchStoreDiffReport,
    format: ModLoadOrderDeltaPatchStoreOutputFormat,
) -> String {
    let gate_failed = (report.fail_on_change && report.changed)
        || (report.fail_on_risk_escalation && report.risk_escalated)
        || (report.fail_on_conflict_override && report.conflict_override_increased);
    let ok = !gate_failed;
    let exit_code = if ok {
        EXIT_OK
    } else {
        EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED
    };
    let d = &report.diff;
    match format {
        ModLoadOrderDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::with_capacity(512);
            let _ = writeln!(
                out,
                "mod-load-order-delta-patch-store diff: from_seq={} to_seq={} changed={} risk_escalated={} conflict_override_increased={}",
                d.from_seq,
                d.to_seq,
                report.changed,
                report.risk_escalated,
                report.conflict_override_increased
            );
            let _ = writeln!(
                out,
                "verdict: {} -> {} risk: {} -> {} blocking_delta={} conflict_override_delta={}",
                d.before_verdict.as_str(),
                d.after_verdict.as_str(),
                d.before_risk.as_str(),
                d.after_risk.as_str(),
                d.blocking_count_delta,
                d.conflict_override_delta
            );
            let _ = writeln!(out, "operation_diffs: {}", d.operation_diffs.len());
            for item in &d.operation_diffs {
                let _ = writeln!(
                    out,
                    "  - mod={} kind={} before={:?} after={:?} conflict_domain_changed={}",
                    item.mod_id,
                    item.kind.as_str(),
                    item.before_op,
                    item.after_op,
                    item.conflict_domain_changed
                );
            }
            let _ = writeln!(out, "diff_blake3: {}", d.diff_blake3_hex);
            let _ = write!(out, "report_blake3: {}", report.report_blake3_hex);
            out
        }
        ModLoadOrderDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::with_capacity(1024);
            out.push_str("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("  \"command\": \"mod-load-order-delta-patch-store diff\",\n");
            let _ = writeln!(out, "  \"ok\": {ok},");
            let _ = writeln!(out, "  \"exit_code\": {exit_code},");
            out.push_str("  \"store_dir\": ");
            write_escaped_str(&mut out, &report.store_dir);
            out.push_str(",\n");
            let _ = writeln!(out, "  \"changed\": {},", report.changed);
            let _ = writeln!(out, "  \"risk_escalated\": {},", report.risk_escalated);
            let _ = writeln!(
                out,
                "  \"conflict_override_increased\": {},",
                report.conflict_override_increased
            );
            let _ = writeln!(out, "  \"from_seq\": {},", d.from_seq);
            let _ = writeln!(out, "  \"to_seq\": {},", d.to_seq);
            out.push_str("  \"from_patch_id\": ");
            write_escaped_str(&mut out, &d.from_patch_id);
            out.push_str(",\n  \"to_patch_id\": ");
            write_escaped_str(&mut out, &d.to_patch_id);
            out.push_str(",\n  \"before_verdict\": ");
            write_escaped_str(&mut out, d.before_verdict.as_str());
            out.push_str(",\n  \"after_verdict\": ");
            write_escaped_str(&mut out, d.after_verdict.as_str());
            out.push_str(",\n  \"before_risk\": ");
            write_escaped_str(&mut out, d.before_risk.as_str());
            out.push_str(",\n  \"after_risk\": ");
            write_escaped_str(&mut out, d.after_risk.as_str());
            out.push_str(",\n");
            let _ = writeln!(
                out,
                "  \"blocking_count_delta\": {},",
                d.blocking_count_delta
            );
            let _ = writeln!(
                out,
                "  \"conflict_override_delta\": {},",
                d.conflict_override_delta
            );
            out.push_str("  \"operation_diffs\": ");
            if d.operation_diffs.is_empty() {
                out.push_str("[]");
            } else {
                out.push_str("[\n");
                for (idx, item) in d.operation_diffs.iter().enumerate() {
                    out.push_str("    {\n      \"mod_id\": ");
                    write_escaped_str(&mut out, &item.mod_id);
                    out.push_str(",\n      \"kind\": ");
                    write_escaped_str(&mut out, item.kind.as_str());
                    out.push_str(",\n      \"before_op\": ");
                    write_opt_str_json(
                        &mut out,
                        item.before_op.map(ModLoadOrderDeltaOpKind::as_str),
                    );
                    out.push_str(",\n      \"after_op\": ");
                    write_opt_str_json(
                        &mut out,
                        item.after_op.map(ModLoadOrderDeltaOpKind::as_str),
                    );
                    out.push_str(",\n      \"before_next_slot\": ");
                    write_opt_u32_json(&mut out, item.before_next_slot);
                    out.push_str(",\n      \"after_next_slot\": ");
                    write_opt_u32_json(&mut out, item.after_next_slot);
                    out.push_str(",\n");
                    let _ = writeln!(
                        out,
                        "      \"conflict_domain_changed\": {}",
                        item.conflict_domain_changed
                    );
                    out.push_str("    }");
                    if idx + 1 < d.operation_diffs.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str("  ]");
            }
            out.push_str(",\n  \"added_tags\": ");
            write_str_list_json(&mut out, d.added_tags.iter().map(String::as_str), 2);
            out.push_str(",\n  \"removed_tags\": ");
            write_str_list_json(&mut out, d.removed_tags.iter().map(String::as_str), 2);
            out.push_str(",\n  \"changed_metadata_keys\": ");
            write_str_list_json(
                &mut out,
                d.changed_metadata_keys.iter().map(String::as_str),
                2,
            );
            out.push_str(",\n  \"diff_blake3_hex\": ");
            write_escaped_str(&mut out, &d.diff_blake3_hex);
            out.push_str(",\n  \"report_blake3_hex\": ");
            write_escaped_str(&mut out, &report.report_blake3_hex);
            out.push_str("\n}\n");
            out
        }
        ModLoadOrderDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(1024);
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "  schema_version: {MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("  command: \"mod-load-order-delta-patch-store diff\",\n");
            let _ = writeln!(out, "  ok: {ok},");
            let _ = writeln!(out, "  exit_code: {exit_code},");
            out.push_str("  store_dir: ");
            write_escaped_str(&mut out, &report.store_dir);
            out.push_str(",\n");
            let _ = writeln!(out, "  changed: {},", report.changed);
            let _ = writeln!(out, "  risk_escalated: {},", report.risk_escalated);
            let _ = writeln!(
                out,
                "  conflict_override_increased: {},",
                report.conflict_override_increased
            );
            let _ = writeln!(out, "  from_seq: {},", d.from_seq);
            let _ = writeln!(out, "  to_seq: {},", d.to_seq);
            out.push_str("  diff_blake3_hex: ");
            write_escaped_str(&mut out, &d.diff_blake3_hex);
            out.push_str(",\n  report_blake3_hex: ");
            write_escaped_str(&mut out, &report.report_blake3_hex);
            out.push_str(",\n)\n");
            out
        }
    }
}

fn render_audit_report(
    report: &ModLoadOrderDeltaPatchStoreAuditReport,
    format: ModLoadOrderDeltaPatchStoreOutputFormat,
) -> String {
    let ok = report.policy_gate_passed;
    let exit_code = if ok {
        EXIT_OK
    } else {
        EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED
    };
    match format {
        ModLoadOrderDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::with_capacity(512);
            let _ = writeln!(
                out,
                "mod-load-order-delta-patch-store audit: policy_gate_passed={} integrity={} store_dir={}",
                report.policy_gate_passed,
                report.integrity_status.as_str(),
                report.store_dir
            );
            let _ = writeln!(
                out,
                "history: total={} valid={} corrupted={} quarantine={} transitions={}",
                report.total_history_count,
                report.valid_history_count,
                report.corrupted_history_count,
                report.quarantine_file_count,
                report.transitions.len()
            );
            for v in &report.gate_violations {
                let _ = writeln!(out, "violation: {v}");
            }
            for issue in &report.issues {
                let _ = writeln!(out, "issue: {issue}");
            }
            let _ = write!(out, "report_blake3: {}", report.report_blake3_hex);
            out
        }
        ModLoadOrderDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::with_capacity(1024);
            out.push_str("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("  \"command\": \"mod-load-order-delta-patch-store audit\",\n");
            let _ = writeln!(out, "  \"ok\": {ok},");
            let _ = writeln!(out, "  \"exit_code\": {exit_code},");
            out.push_str("  \"store_dir\": ");
            write_escaped_str(&mut out, &report.store_dir);
            out.push_str(",\n  \"integrity_status\": ");
            write_escaped_str(&mut out, report.integrity_status.as_str());
            out.push_str(",\n  \"max_risk\": ");
            write_opt_str_json(&mut out, report.max_risk.map(ModLoadOrderRiskLevel::as_str));
            out.push_str(",\n");
            let _ = writeln!(out, "  \"require_approved\": {},", report.require_approved);
            let _ = writeln!(out, "  \"fail_on_blocked\": {},", report.fail_on_blocked);
            let _ = writeln!(
                out,
                "  \"fail_on_conflict_override\": {},",
                report.fail_on_conflict_override
            );
            let _ = writeln!(out, "  \"fail_on_warnings\": {},", report.fail_on_warnings);
            let _ = writeln!(
                out,
                "  \"policy_gate_passed\": {},",
                report.policy_gate_passed
            );
            out.push_str("  \"active_summary\": ");
            match &report.active_summary {
                Some(s) => write_summary_json(&mut out, s, 2),
                None => out.push_str("null"),
            }
            out.push_str(",\n");
            let _ = writeln!(
                out,
                "  \"total_history_count\": {},",
                report.total_history_count
            );
            let _ = writeln!(
                out,
                "  \"valid_history_count\": {},",
                report.valid_history_count
            );
            let _ = writeln!(
                out,
                "  \"corrupted_history_count\": {},",
                report.corrupted_history_count
            );
            let _ = writeln!(
                out,
                "  \"quarantine_file_count\": {},",
                report.quarantine_file_count
            );
            out.push_str("  \"transitions\": ");
            if report.transitions.is_empty() {
                out.push_str("[]");
            } else {
                out.push_str("[\n");
                for (idx, tr) in report.transitions.iter().enumerate() {
                    out.push_str("    {\n");
                    let _ = writeln!(out, "      \"from_seq\": {},", tr.from_seq);
                    let _ = writeln!(out, "      \"to_seq\": {},", tr.to_seq);
                    out.push_str("      \"from_patch_id\": ");
                    write_escaped_str(&mut out, &tr.from_patch_id);
                    out.push_str(",\n      \"to_patch_id\": ");
                    write_escaped_str(&mut out, &tr.to_patch_id);
                    out.push_str(",\n      \"from_risk_level\": ");
                    write_escaped_str(&mut out, tr.from_risk_level.as_str());
                    out.push_str(",\n      \"to_risk_level\": ");
                    write_escaped_str(&mut out, tr.to_risk_level.as_str());
                    out.push_str(",\n      \"from_approval_verdict\": ");
                    write_escaped_str(&mut out, tr.from_approval_verdict.as_str());
                    out.push_str(",\n      \"to_approval_verdict\": ");
                    write_escaped_str(&mut out, tr.to_approval_verdict.as_str());
                    out.push_str(",\n");
                    let _ = writeln!(
                        out,
                        "      \"conflict_override_delta\": {},",
                        tr.conflict_override_delta
                    );
                    let _ = writeln!(
                        out,
                        "      \"blocking_count_delta\": {},",
                        tr.blocking_count_delta
                    );
                    let _ = writeln!(out, "      \"risk_escalated\": {},", tr.risk_escalated);
                    out.push_str("      \"diff_blake3_hex\": ");
                    write_escaped_str(&mut out, &tr.diff_blake3_hex);
                    out.push_str("\n    }");
                    if idx + 1 < report.transitions.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str("  ]");
            }
            out.push_str(",\n  \"gate_violations\": ");
            write_str_list_json(
                &mut out,
                report.gate_violations.iter().map(String::as_str),
                2,
            );
            out.push_str(",\n  \"issues\": ");
            write_str_list_json(&mut out, report.issues.iter().map(String::as_str), 2);
            out.push_str(",\n  \"report_blake3_hex\": ");
            write_escaped_str(&mut out, &report.report_blake3_hex);
            out.push_str("\n}\n");
            out
        }
        ModLoadOrderDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(1024);
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "  schema_version: {MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("  command: \"mod-load-order-delta-patch-store audit\",\n");
            let _ = writeln!(out, "  ok: {ok},");
            let _ = writeln!(out, "  exit_code: {exit_code},");
            out.push_str("  store_dir: ");
            write_escaped_str(&mut out, &report.store_dir);
            out.push_str(",\n");
            let _ = writeln!(out, "  policy_gate_passed: {},", report.policy_gate_passed);
            out.push_str("  gate_violations: ");
            write_str_list_ron(
                &mut out,
                report.gate_violations.iter().map(String::as_str),
                2,
            );
            out.push_str(",\n  issues: ");
            write_str_list_ron(&mut out, report.issues.iter().map(String::as_str), 2);
            out.push_str(",\n  report_blake3_hex: ");
            write_escaped_str(&mut out, &report.report_blake3_hex);
            out.push_str(",\n)\n");
            out
        }
    }
}

fn render_prune_report(
    report: &ModLoadOrderDeltaPatchStorePruneReport,
    format: ModLoadOrderDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModLoadOrderDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::with_capacity(512);
            let _ = writeln!(
                out,
                "mod-load-order-delta-patch-store prune: dry_run={} store_dir={}",
                report.dry_run, report.store_dir
            );
            let _ = writeln!(
                out,
                "protected_active_seq={:?} pruned_history={} retained_history={} pruned_quarantine={} retained_quarantine={} cleaned_tmp={}",
                report.protected_active_seq,
                report.pruned_history_files.len(),
                report.retained_history_count,
                report.pruned_quarantine_files.len(),
                report.retained_quarantine_count,
                report.cleaned_tmp_files.len()
            );
            let _ = write!(out, "report_blake3: {}", report.report_blake3_hex);
            out
        }
        ModLoadOrderDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::with_capacity(512);
            out.push_str("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("  \"command\": \"mod-load-order-delta-patch-store prune\",\n");
            out.push_str("  \"ok\": true,\n");
            let _ = writeln!(out, "  \"exit_code\": {EXIT_OK},");
            out.push_str("  \"store_dir\": ");
            write_escaped_str(&mut out, &report.store_dir);
            out.push_str(",\n");
            let _ = writeln!(out, "  \"dry_run\": {},", report.dry_run);
            let _ = writeln!(out, "  \"max_history\": {},", report.max_history);
            let _ = writeln!(out, "  \"max_quarantine\": {},", report.max_quarantine);
            let _ = writeln!(out, "  \"clean_tmp\": {},", report.clean_tmp);
            out.push_str("  \"protected_active_seq\": ");
            write_opt_u64_json(&mut out, report.protected_active_seq);
            out.push_str(",\n  \"pruned_history_files\": ");
            write_str_list_json(
                &mut out,
                report.pruned_history_files.iter().map(String::as_str),
                2,
            );
            out.push_str(",\n");
            let _ = writeln!(
                out,
                "  \"retained_history_count\": {},",
                report.retained_history_count
            );
            out.push_str("  \"pruned_quarantine_files\": ");
            write_str_list_json(
                &mut out,
                report.pruned_quarantine_files.iter().map(String::as_str),
                2,
            );
            out.push_str(",\n");
            let _ = writeln!(
                out,
                "  \"retained_quarantine_count\": {},",
                report.retained_quarantine_count
            );
            out.push_str("  \"cleaned_tmp_files\": ");
            write_str_list_json(
                &mut out,
                report.cleaned_tmp_files.iter().map(String::as_str),
                2,
            );
            out.push_str(",\n  \"report_blake3_hex\": ");
            write_escaped_str(&mut out, &report.report_blake3_hex);
            out.push_str("\n}\n");
            out
        }
        ModLoadOrderDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(512);
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "  schema_version: {MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("  command: \"mod-load-order-delta-patch-store prune\",\n");
            out.push_str("  ok: true,\n");
            let _ = writeln!(out, "  exit_code: {EXIT_OK},");
            out.push_str("  store_dir: ");
            write_escaped_str(&mut out, &report.store_dir);
            out.push_str(",\n");
            let _ = writeln!(out, "  dry_run: {},", report.dry_run);
            let _ = writeln!(out, "  max_history: {},", report.max_history);
            let _ = writeln!(out, "  max_quarantine: {},", report.max_quarantine);
            let _ = writeln!(out, "  clean_tmp: {},", report.clean_tmp);
            out.push_str("  protected_active_seq: ");
            write_opt_u64_ron(&mut out, report.protected_active_seq);
            out.push_str(",\n  pruned_history_files: ");
            write_str_list_ron(
                &mut out,
                report.pruned_history_files.iter().map(String::as_str),
                2,
            );
            out.push_str(",\n");
            let _ = writeln!(
                out,
                "  retained_history_count: {},",
                report.retained_history_count
            );
            out.push_str("  pruned_quarantine_files: ");
            write_str_list_ron(
                &mut out,
                report.pruned_quarantine_files.iter().map(String::as_str),
                2,
            );
            out.push_str(",\n");
            let _ = writeln!(
                out,
                "  retained_quarantine_count: {},",
                report.retained_quarantine_count
            );
            out.push_str("  cleaned_tmp_files: ");
            write_str_list_ron(
                &mut out,
                report.cleaned_tmp_files.iter().map(String::as_str),
                2,
            );
            out.push_str(",\n  report_blake3_hex: ");
            write_escaped_str(&mut out, &report.report_blake3_hex);
            out.push_str(",\n)\n");
            out
        }
    }
}

// ============================================================================
// Snapshot Canonical RON & JSON Serializers
// ============================================================================

fn write_entry_ron(out: &mut String, e: &ModLoadOrderEntry, indent: usize) {
    out.push_str("(\n");
    write_indent(out, indent + 2);
    out.push_str("mod_id: ");
    write_escaped_str(out, &e.mod_id);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "priority_slot: {},", e.priority_slot);
    write_indent(out, indent + 2);
    out.push_str("load_after: ");
    write_str_list_ron(out, e.load_after.iter().map(String::as_str), indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("load_before: ");
    write_str_list_ron(out, e.load_before.iter().map(String::as_str), indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("override_domains: ");
    write_str_list_ron(
        out,
        e.override_domains.iter().map(String::as_str),
        indent + 2,
    );
    out.push_str(",\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "enabled: {},", e.enabled);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "locked: {},", e.locked);
    write_indent(out, indent);
    out.push(')');
}

fn write_op_ron(out: &mut String, op: &ModLoadOrderDeltaOp, indent: usize) {
    out.push_str("(\n");
    write_indent(out, indent + 2);
    out.push_str("mod_id: ");
    write_escaped_str(out, &op.mod_id);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "op_kind: {},", op.op_kind.as_str());
    write_indent(out, indent + 2);
    out.push_str("inserted_entry: ");
    match &op.inserted_entry {
        Some(e) => {
            out.push_str("Some(");
            write_entry_ron(out, e, indent + 2);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("removed_entry: ");
    match &op.removed_entry {
        Some(e) => {
            out.push_str("Some(");
            write_entry_ron(out, e, indent + 2);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("previous_priority_slot: ");
    write_opt_u32_ron(out, op.previous_priority_slot);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("next_priority_slot: ");
    write_opt_u32_ron(out, op.next_priority_slot);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("added_load_after: ");
    write_str_list_ron(
        out,
        op.added_load_after.iter().map(String::as_str),
        indent + 2,
    );
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("removed_load_after: ");
    write_str_list_ron(
        out,
        op.removed_load_after.iter().map(String::as_str),
        indent + 2,
    );
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("added_load_before: ");
    write_str_list_ron(
        out,
        op.added_load_before.iter().map(String::as_str),
        indent + 2,
    );
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("removed_load_before: ");
    write_str_list_ron(
        out,
        op.removed_load_before.iter().map(String::as_str),
        indent + 2,
    );
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("added_override_domains: ");
    write_str_list_ron(
        out,
        op.added_override_domains.iter().map(String::as_str),
        indent + 2,
    );
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("removed_override_domains: ");
    write_str_list_ron(
        out,
        op.removed_override_domains.iter().map(String::as_str),
        indent + 2,
    );
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("previous_enabled: ");
    write_opt_bool_ron(out, op.previous_enabled);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("next_enabled: ");
    write_opt_bool_ron(out, op.next_enabled);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("previous_locked: ");
    write_opt_bool_ron(out, op.previous_locked);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("next_locked: ");
    write_opt_bool_ron(out, op.next_locked);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("conflict_resolution_domain: ");
    write_opt_str_ron(out, op.conflict_resolution_domain.as_deref());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("rationale: ");
    write_escaped_str(out, &op.rationale);
    out.push_str(",\n");
    write_indent(out, indent);
    out.push(')');
}

fn write_audit_ron(out: &mut String, audit: &ModLoadOrderPreflightAudit, indent: usize) {
    out.push_str("(\n");
    write_indent(out, indent + 2);
    out.push_str("auditor_id: ");
    write_escaped_str(out, &audit.auditor_id);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "audit_epoch: {},", audit.audit_epoch);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "risk_level: {},", audit.risk_level.as_str());
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "approval_verdict: {},",
        audit.approval_verdict.as_str()
    );
    write_indent(out, indent + 2);
    out.push_str("approved_override_domains: ");
    write_str_list_ron(
        out,
        audit.approved_override_domains.iter().map(String::as_str),
        indent + 2,
    );
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("findings: ");
    if audit.findings.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for f in &audit.findings {
            write_indent(out, indent + 4);
            out.push_str("(\n");
            write_indent(out, indent + 6);
            let _ = writeln!(out, "kind: {},", f.kind.as_str());
            write_indent(out, indent + 6);
            out.push_str("code: ");
            write_escaped_str(out, &f.code);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("mod_id: ");
            write_escaped_str(out, &f.mod_id);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("related_mod_id: ");
            write_opt_str_ron(out, f.related_mod_id.as_deref());
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("domain: ");
            write_opt_str_ron(out, f.domain.as_deref());
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("detail: ");
            write_escaped_str(out, &f.detail);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            let _ = writeln!(out, "blocking: {},", f.blocking);
            write_indent(out, indent + 4);
            out.push_str("),\n");
        }
        write_indent(out, indent + 2);
        out.push(']');
    }
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("warnings: ");
    write_str_list_ron(out, audit.warnings.iter().map(String::as_str), indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "inserted_count: {},", audit.inserted_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "reordered_count: {},", audit.reordered_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "pinned_top_count: {},", audit.pinned_top_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "disabled_count: {},", audit.disabled_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "removed_count: {},", audit.removed_count);
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "conflict_override_count: {},",
        audit.conflict_override_count
    );
    write_indent(out, indent + 2);
    let _ = writeln!(out, "blocking_count: {},", audit.blocking_count);
    write_indent(out, indent);
    out.push(')');
}

fn write_snapshot_ron(out: &mut String, s: &ModLoadOrderDeltaPatchSnapshot, indent: usize) {
    out.push_str("(\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "schema_version: {},", s.schema_version);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "snapshot_seq: {},", s.snapshot_seq);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "logical_patch_version: {},", s.logical_patch_version);
    write_indent(out, indent + 2);
    out.push_str("patch_id: ");
    write_escaped_str(out, &s.patch_id);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("base_order_blake3_hex: ");
    write_escaped_str(out, &s.base_order_blake3_hex);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("target_order_blake3_hex: ");
    write_escaped_str(out, &s.target_order_blake3_hex);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("baseline_entries: ");
    if s.baseline_entries.is_empty() {
        out.push_str("{}");
    } else {
        out.push_str("{\n");
        for (k, e) in &s.baseline_entries {
            write_indent(out, indent + 4);
            write_escaped_str(out, k);
            out.push_str(": ");
            write_entry_ron(out, e, indent + 4);
            out.push_str(",\n");
        }
        write_indent(out, indent + 2);
        out.push('}');
    }
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("operations: ");
    if s.operations.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for op in &s.operations {
            write_indent(out, indent + 4);
            write_op_ron(out, op, indent + 4);
            out.push_str(",\n");
        }
        write_indent(out, indent + 2);
        out.push(']');
    }
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("preflight_audit: ");
    write_audit_ron(out, &s.preflight_audit, indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("tags: ");
    write_str_list_ron(out, s.tags.iter().map(String::as_str), indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("metadata: ");
    if s.metadata.is_empty() {
        out.push_str("{}");
    } else {
        out.push_str("{\n");
        for (k, v) in &s.metadata {
            write_indent(out, indent + 4);
            write_escaped_str(out, k);
            out.push_str(": ");
            write_escaped_str(out, v);
            out.push_str(",\n");
        }
        write_indent(out, indent + 2);
        out.push('}');
    }
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("payload_blake3_hex: ");
    write_escaped_str(out, &s.payload_blake3_hex);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("content_blake3_hex: ");
    write_escaped_str(out, &s.content_blake3_hex);
    out.push_str(",\n");
    write_indent(out, indent);
    out.push(')');
}

fn write_entry_json(out: &mut String, e: &ModLoadOrderEntry, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"mod_id\": ");
    write_escaped_str(out, &e.mod_id);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"priority_slot\": {},", e.priority_slot);
    write_indent(out, indent + 2);
    out.push_str("\"load_after\": ");
    write_str_list_json(out, e.load_after.iter().map(String::as_str), indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"load_before\": ");
    write_str_list_json(out, e.load_before.iter().map(String::as_str), indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"override_domains\": ");
    write_str_list_json(
        out,
        e.override_domains.iter().map(String::as_str),
        indent + 2,
    );
    out.push_str(",\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"enabled\": {},", e.enabled);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"locked\": {}", e.locked);
    write_indent(out, indent);
    out.push('}');
}

fn write_op_json(out: &mut String, op: &ModLoadOrderDeltaOp, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"mod_id\": ");
    write_escaped_str(out, &op.mod_id);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"op_kind\": ");
    write_escaped_str(out, op.op_kind.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"inserted_entry\": ");
    match &op.inserted_entry {
        Some(e) => write_entry_json(out, e, indent + 2),
        None => out.push_str("null"),
    }
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"removed_entry\": ");
    match &op.removed_entry {
        Some(e) => write_entry_json(out, e, indent + 2),
        None => out.push_str("null"),
    }
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"previous_priority_slot\": ");
    write_opt_u32_json(out, op.previous_priority_slot);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"next_priority_slot\": ");
    write_opt_u32_json(out, op.next_priority_slot);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"added_load_after\": ");
    write_str_list_json(
        out,
        op.added_load_after.iter().map(String::as_str),
        indent + 2,
    );
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"removed_load_after\": ");
    write_str_list_json(
        out,
        op.removed_load_after.iter().map(String::as_str),
        indent + 2,
    );
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"added_load_before\": ");
    write_str_list_json(
        out,
        op.added_load_before.iter().map(String::as_str),
        indent + 2,
    );
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"removed_load_before\": ");
    write_str_list_json(
        out,
        op.removed_load_before.iter().map(String::as_str),
        indent + 2,
    );
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"added_override_domains\": ");
    write_str_list_json(
        out,
        op.added_override_domains.iter().map(String::as_str),
        indent + 2,
    );
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"removed_override_domains\": ");
    write_str_list_json(
        out,
        op.removed_override_domains.iter().map(String::as_str),
        indent + 2,
    );
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"previous_enabled\": ");
    write_opt_bool_json(out, op.previous_enabled);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"next_enabled\": ");
    write_opt_bool_json(out, op.next_enabled);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"previous_locked\": ");
    write_opt_bool_json(out, op.previous_locked);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"next_locked\": ");
    write_opt_bool_json(out, op.next_locked);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"conflict_resolution_domain\": ");
    write_opt_str_json(out, op.conflict_resolution_domain.as_deref());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"rationale\": ");
    write_escaped_str(out, &op.rationale);
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

fn write_audit_json(out: &mut String, audit: &ModLoadOrderPreflightAudit, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"auditor_id\": ");
    write_escaped_str(out, &audit.auditor_id);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"audit_epoch\": {},", audit.audit_epoch);
    write_indent(out, indent + 2);
    out.push_str("\"risk_level\": ");
    write_escaped_str(out, audit.risk_level.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"approval_verdict\": ");
    write_escaped_str(out, audit.approval_verdict.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"approved_override_domains\": ");
    write_str_list_json(
        out,
        audit.approved_override_domains.iter().map(String::as_str),
        indent + 2,
    );
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"findings\": ");
    if audit.findings.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for (idx, f) in audit.findings.iter().enumerate() {
            write_indent(out, indent + 4);
            out.push_str("{\n");
            write_indent(out, indent + 6);
            out.push_str("\"kind\": ");
            write_escaped_str(out, f.kind.as_str());
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"code\": ");
            write_escaped_str(out, &f.code);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"mod_id\": ");
            write_escaped_str(out, &f.mod_id);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"related_mod_id\": ");
            write_opt_str_json(out, f.related_mod_id.as_deref());
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"domain\": ");
            write_opt_str_json(out, f.domain.as_deref());
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"detail\": ");
            write_escaped_str(out, &f.detail);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            let _ = writeln!(out, "\"blocking\": {}", f.blocking);
            write_indent(out, indent + 4);
            out.push('}');
            if idx + 1 < audit.findings.len() {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, indent + 2);
        out.push(']');
    }
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"warnings\": ");
    write_str_list_json(out, audit.warnings.iter().map(String::as_str), indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"inserted_count\": {},", audit.inserted_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"reordered_count\": {},", audit.reordered_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"pinned_top_count\": {},", audit.pinned_top_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"disabled_count\": {},", audit.disabled_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"removed_count\": {},", audit.removed_count);
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"conflict_override_count\": {},",
        audit.conflict_override_count
    );
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"blocking_count\": {}", audit.blocking_count);
    write_indent(out, indent);
    out.push('}');
}

fn write_snapshot_json(out: &mut String, s: &ModLoadOrderDeltaPatchSnapshot, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"schema_version\": {},", s.schema_version);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"snapshot_seq\": {},", s.snapshot_seq);
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"logical_patch_version\": {},",
        s.logical_patch_version
    );
    write_indent(out, indent + 2);
    out.push_str("\"patch_id\": ");
    write_escaped_str(out, &s.patch_id);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"base_order_blake3_hex\": ");
    write_escaped_str(out, &s.base_order_blake3_hex);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"target_order_blake3_hex\": ");
    write_escaped_str(out, &s.target_order_blake3_hex);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"baseline_entries\": ");
    if s.baseline_entries.is_empty() {
        out.push_str("{}");
    } else {
        out.push_str("{\n");
        let len = s.baseline_entries.len();
        for (idx, (k, e)) in s.baseline_entries.iter().enumerate() {
            write_indent(out, indent + 4);
            write_escaped_str(out, k);
            out.push_str(": ");
            write_entry_json(out, e, indent + 4);
            if idx + 1 < len {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, indent + 2);
        out.push('}');
    }
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"operations\": ");
    if s.operations.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        let len = s.operations.len();
        for (idx, op) in s.operations.iter().enumerate() {
            write_indent(out, indent + 4);
            write_op_json(out, op, indent + 4);
            if idx + 1 < len {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, indent + 2);
        out.push(']');
    }
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"preflight_audit\": ");
    write_audit_json(out, &s.preflight_audit, indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"tags\": ");
    write_str_list_json(out, s.tags.iter().map(String::as_str), indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"metadata\": ");
    if s.metadata.is_empty() {
        out.push_str("{}");
    } else {
        out.push_str("{\n");
        let len = s.metadata.len();
        for (idx, (k, v)) in s.metadata.iter().enumerate() {
            write_indent(out, indent + 4);
            write_escaped_str(out, k);
            out.push_str(": ");
            write_escaped_str(out, v);
            if idx + 1 < len {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, indent + 2);
        out.push('}');
    }
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"payload_blake3_hex\": ");
    write_escaped_str(out, &s.payload_blake3_hex);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"content_blake3_hex\": ");
    write_escaped_str(out, &s.content_blake3_hex);
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

// ============================================================================
// Strict Hand-Written RON Parser & Decoder (zero external RON crate)
// ============================================================================

#[derive(Debug, Clone)]
enum RonVal {
    Bool(bool),
    Int(i128),
    Str(String),
    Ident(String),
    None,
    Some(Box<RonVal>),
    List(Vec<RonVal>),
    Map(BTreeMap<String, RonVal>),
    Struct(BTreeMap<String, RonVal>),
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    max_depth: usize,
}

impl<'a> RonParser<'a> {
    const fn new(input: &'a str, max_depth: usize) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            max_depth,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while self.pos < self.bytes.len()
                && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
            {
                self.pos += 1;
            }
            if self.bytes.get(self.pos..self.pos + 2) == Some(b"//") {
                self.pos += 2;
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
            } else if self.bytes.get(self.pos..self.pos + 2) == Some(b"/*") {
                self.pos += 2;
                let mut depth = 1_usize;
                while self.pos + 1 < self.bytes.len() && depth > 0 {
                    if self.bytes.get(self.pos..self.pos + 2) == Some(b"/*") {
                        depth += 1;
                        self.pos += 2;
                    } else if self.bytes.get(self.pos..self.pos + 2) == Some(b"*/") {
                        depth -= 1;
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                }
                if depth != 0 {
                    return Err(String::from("unterminated RON block comment"));
                }
            } else {
                break;
            }
        }
        Ok(())
    }

    fn parse_root(&mut self) -> Result<RonVal, String> {
        let val = self.parse_value(0)?;
        self.skip_ws_and_comments()?;
        if self.pos != self.bytes.len() {
            return Err(format!("trailing RON bytes at offset {}", self.pos));
        }
        Ok(val)
    }

    fn parse_value(&mut self, depth: usize) -> Result<RonVal, String> {
        if depth > self.max_depth {
            return Err(format!(
                "RON nesting depth {depth} exceeds limit {}",
                self.max_depth
            ));
        }
        self.skip_ws_and_comments()?;
        match self.peek() {
            Some(b'(') => self.parse_struct(depth + 1),
            Some(b'[') => self.parse_list(depth + 1),
            Some(b'{') => self.parse_map(depth + 1),
            Some(b'"') => self.parse_string().map(RonVal::Str),
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            Some(b) if b.is_ascii_alphabetic() || b == b'_' => {
                let ident = self.parse_ident()?;
                self.skip_ws_and_comments()?;
                match ident.as_str() {
                    "true" => Ok(RonVal::Bool(true)),
                    "false" => Ok(RonVal::Bool(false)),
                    "None" => Ok(RonVal::None),
                    "Some" => {
                        if self.peek() != Some(b'(') {
                            return Err(format!("expected `(` after `Some` at byte {}", self.pos));
                        }
                        self.pos += 1;
                        let inner = self.parse_value(depth + 1)?;
                        self.skip_ws_and_comments()?;
                        if self.peek() == Some(b',') {
                            self.pos += 1;
                            self.skip_ws_and_comments()?;
                        }
                        if self.peek() != Some(b')') {
                            return Err(format!(
                                "expected `)` closing `Some` at byte {}",
                                self.pos
                            ));
                        }
                        self.pos += 1;
                        Ok(RonVal::Some(Box::new(inner)))
                    }
                    _ => {
                        if self.peek() == Some(b'(') {
                            self.parse_struct(depth + 1)
                        } else {
                            Ok(RonVal::Ident(ident))
                        }
                    }
                }
            }
            Some(ch) => Err(format!(
                "unexpected RON token `{}` at byte {}",
                ch as char, self.pos
            )),
            None => Err(String::from("unexpected end of RON input")),
        }
    }

    fn parse_struct(&mut self, depth: usize) -> Result<RonVal, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(RonVal::Struct(map));
            }
            let key = self.parse_ident()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected `:` after field `{key}` at byte {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON struct field `{key}`"));
            }
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b')') => {
                    self.pos += 1;
                    return Ok(RonVal::Struct(map));
                }
                _ => return Err(format!("expected `,` or `)` at byte {}", self.pos)),
            }
        }
    }

    fn parse_list(&mut self, depth: usize) -> Result<RonVal, String> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(RonVal::List(items));
            }
            items.push(self.parse_value(depth)?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(RonVal::List(items));
                }
                _ => return Err(format!("expected `,` or `]` at byte {}", self.pos)),
            }
        }
    }

    fn parse_map(&mut self, depth: usize) -> Result<RonVal, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(RonVal::Map(map));
            }
            let key = self.parse_string()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` in RON map at byte {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON map key `{key}`"));
            }
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(RonVal::Map(map));
                }
                _ => return Err(format!("expected `,` or `}}` at byte {}", self.pos)),
            }
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        if self
            .peek()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        {
            self.pos += 1;
            while self
                .peek()
                .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                self.pos += 1;
            }
            let text =
                std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|err| err.to_string())?;
            Ok(text.to_owned())
        } else {
            Err(format!("expected RON identifier at byte {}", self.pos))
        }
    }

    fn parse_int(&mut self) -> Result<RonVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_digit() || b == b'_') {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err(format!("invalid RON integer at byte {start}"));
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(format!(
                "floating-point numbers are not permitted in RON at byte {}",
                self.pos
            ));
        }
        let raw =
            std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|err| err.to_string())?;
        let cleaned = raw.replace('_', "");
        let parsed = cleaned
            .parse::<i128>()
            .map_err(|err| format!("invalid RON integer `{raw}`: {err}"))?;
        Ok(RonVal::Int(parsed))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected `\"` at byte {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| String::from("unterminated RON string escape"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\'' => out.push('\''),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'0' => out.push('\0'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'u' => {
                            if self.peek() == Some(b'{') {
                                self.pos += 1;
                                let hex_start = self.pos;
                                while self.peek().is_some_and(|c| c != b'}') {
                                    self.pos += 1;
                                }
                                if self.peek() != Some(b'}') {
                                    return Err(String::from("unterminated \\u{...} escape"));
                                }
                                let hex = std::str::from_utf8(&self.bytes[hex_start..self.pos])
                                    .map_err(|err| err.to_string())?;
                                self.pos += 1;
                                let code = u32::from_str_radix(hex, 16)
                                    .map_err(|err| format!("invalid \\u{{{hex}}}: {err}"))?;
                                let ch = char::from_u32(code)
                                    .ok_or_else(|| format!("invalid unicode scalar {code:#x}"))?;
                                out.push(ch);
                            } else {
                                if self.pos + 4 > self.bytes.len() {
                                    return Err(String::from("truncated \\uXXXX escape"));
                                }
                                let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                    .map_err(|err| err.to_string())?;
                                self.pos += 4;
                                let code = u32::from_str_radix(hex, 16)
                                    .map_err(|err| format!("invalid \\u{hex}: {err}"))?;
                                let ch = char::from_u32(code)
                                    .ok_or_else(|| format!("invalid unicode scalar {code:#x}"))?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(format!("invalid RON escape `\\{}`", other as char));
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len()
                        && !matches!(self.bytes[self.pos], b'"' | b'\\')
                    {
                        self.pos += 1;
                    }
                    let chunk = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|err| err.to_string())?;
                    out.push_str(chunk);
                }
            }
        }
        Err(String::from("unterminated RON string"))
    }
}

fn ron_struct_strict<'a>(
    val: &'a RonVal,
    ctx: &str,
    allowed: &[&str],
) -> Result<&'a BTreeMap<String, RonVal>, String> {
    let RonVal::Struct(map) = val else {
        return Err(format!("{ctx}: expected RON struct"));
    };
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{ctx}: unknown field `{key}`"));
        }
    }
    Ok(map)
}

fn ron_req<'a>(
    map: &'a BTreeMap<String, RonVal>,
    ctx: &str,
    key: &str,
) -> Result<&'a RonVal, String> {
    map.get(key)
        .ok_or_else(|| format!("{ctx}: missing required field `{key}`"))
}

fn ron_str<'a>(val: &'a RonVal, ctx: &str) -> Result<&'a str, String> {
    match val {
        RonVal::Str(s) => Ok(s.as_str()),
        _ => Err(format!("{ctx}: expected RON string")),
    }
}

fn ron_ident<'a>(val: &'a RonVal, ctx: &str) -> Result<&'a str, String> {
    match val {
        RonVal::Ident(s) | RonVal::Str(s) => Ok(s.as_str()),
        _ => Err(format!("{ctx}: expected RON enum variant identifier")),
    }
}

fn ron_bool(val: &RonVal, ctx: &str) -> Result<bool, String> {
    match val {
        RonVal::Bool(b) => Ok(*b),
        _ => Err(format!("{ctx}: expected RON boolean")),
    }
}

fn ron_u32(val: &RonVal, ctx: &str) -> Result<u32, String> {
    match val {
        RonVal::Int(v) => u32::try_from(*v).map_err(|_| format!("{ctx}: integer {v} out of u32")),
        _ => Err(format!("{ctx}: expected RON u32")),
    }
}

fn ron_u64(val: &RonVal, ctx: &str) -> Result<u64, String> {
    match val {
        RonVal::Int(v) => u64::try_from(*v).map_err(|_| format!("{ctx}: integer {v} out of u64")),
        _ => Err(format!("{ctx}: expected RON u64")),
    }
}

fn ron_opt_str(val: &RonVal, ctx: &str) -> Result<Option<String>, String> {
    match val {
        RonVal::None => Ok(None),
        RonVal::Some(inner) => Ok(Some(ron_str(inner, ctx)?.to_owned())),
        _ => Err(format!("{ctx}: expected RON Option<String>")),
    }
}

fn ron_opt_u32(val: &RonVal, ctx: &str) -> Result<Option<u32>, String> {
    match val {
        RonVal::None => Ok(None),
        RonVal::Some(inner) => Ok(Some(ron_u32(inner, ctx)?)),
        _ => Err(format!("{ctx}: expected RON Option<u32>")),
    }
}

fn ron_opt_bool(val: &RonVal, ctx: &str) -> Result<Option<bool>, String> {
    match val {
        RonVal::None => Ok(None),
        RonVal::Some(inner) => Ok(Some(ron_bool(inner, ctx)?)),
        _ => Err(format!("{ctx}: expected RON Option<bool>")),
    }
}

fn ron_string_set(val: &RonVal, ctx: &str) -> Result<BTreeSet<String>, String> {
    let RonVal::List(items) = val else {
        return Err(format!("{ctx}: expected RON list"));
    };
    let mut set = BTreeSet::new();
    for item in items {
        let s = ron_str(item, ctx)?.to_owned();
        if !set.insert(s.clone()) {
            return Err(format!("{ctx}: duplicate set element `{s}`"));
        }
    }
    Ok(set)
}

fn ron_string_vec(val: &RonVal, ctx: &str) -> Result<Vec<String>, String> {
    let RonVal::List(items) = val else {
        return Err(format!("{ctx}: expected RON list"));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(ron_str(item, ctx)?.to_owned());
    }
    Ok(out)
}

fn decode_entry_from_ron(val: &RonVal) -> Result<ModLoadOrderEntry, String> {
    let ctx = "ModLoadOrderEntry";
    let map = ron_struct_strict(
        val,
        ctx,
        &[
            "mod_id",
            "priority_slot",
            "load_after",
            "load_before",
            "override_domains",
            "enabled",
            "locked",
        ],
    )?;
    Ok(ModLoadOrderEntry {
        mod_id: ron_str(ron_req(map, ctx, "mod_id")?, ctx)?.to_owned(),
        priority_slot: ron_u32(ron_req(map, ctx, "priority_slot")?, ctx)?,
        load_after: ron_string_set(ron_req(map, ctx, "load_after")?, ctx)?,
        load_before: ron_string_set(ron_req(map, ctx, "load_before")?, ctx)?,
        override_domains: ron_string_set(ron_req(map, ctx, "override_domains")?, ctx)?,
        enabled: ron_bool(ron_req(map, ctx, "enabled")?, ctx)?,
        locked: ron_bool(ron_req(map, ctx, "locked")?, ctx)?,
    })
}

fn decode_op_from_ron(val: &RonVal) -> Result<ModLoadOrderDeltaOp, String> {
    let ctx = "ModLoadOrderDeltaOp";
    let map = ron_struct_strict(
        val,
        ctx,
        &[
            "mod_id",
            "op_kind",
            "inserted_entry",
            "removed_entry",
            "previous_priority_slot",
            "next_priority_slot",
            "added_load_after",
            "removed_load_after",
            "added_load_before",
            "removed_load_before",
            "added_override_domains",
            "removed_override_domains",
            "previous_enabled",
            "next_enabled",
            "previous_locked",
            "next_locked",
            "conflict_resolution_domain",
            "rationale",
        ],
    )?;
    let inserted_entry = match ron_req(map, ctx, "inserted_entry")? {
        RonVal::None => None,
        RonVal::Some(inner) => Some(decode_entry_from_ron(inner)?),
        _ => return Err(format!("{ctx}: expected Option for inserted_entry")),
    };
    let removed_entry = match ron_req(map, ctx, "removed_entry")? {
        RonVal::None => None,
        RonVal::Some(inner) => Some(decode_entry_from_ron(inner)?),
        _ => return Err(format!("{ctx}: expected Option for removed_entry")),
    };
    Ok(ModLoadOrderDeltaOp {
        mod_id: ron_str(ron_req(map, ctx, "mod_id")?, ctx)?.to_owned(),
        op_kind: ModLoadOrderDeltaOpKind::parse_exact(ron_ident(
            ron_req(map, ctx, "op_kind")?,
            ctx,
        )?)?,
        inserted_entry,
        removed_entry,
        previous_priority_slot: ron_opt_u32(ron_req(map, ctx, "previous_priority_slot")?, ctx)?,
        next_priority_slot: ron_opt_u32(ron_req(map, ctx, "next_priority_slot")?, ctx)?,
        added_load_after: ron_string_set(ron_req(map, ctx, "added_load_after")?, ctx)?,
        removed_load_after: ron_string_set(ron_req(map, ctx, "removed_load_after")?, ctx)?,
        added_load_before: ron_string_set(ron_req(map, ctx, "added_load_before")?, ctx)?,
        removed_load_before: ron_string_set(ron_req(map, ctx, "removed_load_before")?, ctx)?,
        added_override_domains: ron_string_set(ron_req(map, ctx, "added_override_domains")?, ctx)?,
        removed_override_domains: ron_string_set(
            ron_req(map, ctx, "removed_override_domains")?,
            ctx,
        )?,
        previous_enabled: ron_opt_bool(ron_req(map, ctx, "previous_enabled")?, ctx)?,
        next_enabled: ron_opt_bool(ron_req(map, ctx, "next_enabled")?, ctx)?,
        previous_locked: ron_opt_bool(ron_req(map, ctx, "previous_locked")?, ctx)?,
        next_locked: ron_opt_bool(ron_req(map, ctx, "next_locked")?, ctx)?,
        conflict_resolution_domain: ron_opt_str(
            ron_req(map, ctx, "conflict_resolution_domain")?,
            ctx,
        )?,
        rationale: ron_str(ron_req(map, ctx, "rationale")?, ctx)?.to_owned(),
    })
}

fn decode_audit_from_ron(val: &RonVal) -> Result<ModLoadOrderPreflightAudit, String> {
    let ctx = "ModLoadOrderPreflightAudit";
    let map = ron_struct_strict(
        val,
        ctx,
        &[
            "auditor_id",
            "audit_epoch",
            "risk_level",
            "approval_verdict",
            "approved_override_domains",
            "findings",
            "warnings",
            "inserted_count",
            "reordered_count",
            "pinned_top_count",
            "disabled_count",
            "removed_count",
            "conflict_override_count",
            "blocking_count",
        ],
    )?;
    let RonVal::List(finding_items) = ron_req(map, ctx, "findings")? else {
        return Err(format!("{ctx}: findings must be a RON list"));
    };
    let mut findings = Vec::with_capacity(finding_items.len());
    for item in finding_items {
        let f_ctx = "ModLoadOrderConflictFinding";
        let fm = ron_struct_strict(
            item,
            f_ctx,
            &[
                "kind",
                "code",
                "mod_id",
                "related_mod_id",
                "domain",
                "detail",
                "blocking",
            ],
        )?;
        findings.push(ModLoadOrderConflictFinding {
            kind: ModLoadOrderConflictKind::parse_exact(ron_ident(
                ron_req(fm, f_ctx, "kind")?,
                f_ctx,
            )?)?,
            code: ron_str(ron_req(fm, f_ctx, "code")?, f_ctx)?.to_owned(),
            mod_id: ron_str(ron_req(fm, f_ctx, "mod_id")?, f_ctx)?.to_owned(),
            related_mod_id: ron_opt_str(ron_req(fm, f_ctx, "related_mod_id")?, f_ctx)?,
            domain: ron_opt_str(ron_req(fm, f_ctx, "domain")?, f_ctx)?,
            detail: ron_str(ron_req(fm, f_ctx, "detail")?, f_ctx)?.to_owned(),
            blocking: ron_bool(ron_req(fm, f_ctx, "blocking")?, f_ctx)?,
        });
    }
    Ok(ModLoadOrderPreflightAudit {
        auditor_id: ron_str(ron_req(map, ctx, "auditor_id")?, ctx)?.to_owned(),
        audit_epoch: ron_u64(ron_req(map, ctx, "audit_epoch")?, ctx)?,
        risk_level: ModLoadOrderRiskLevel::parse_exact(ron_ident(
            ron_req(map, ctx, "risk_level")?,
            ctx,
        )?)?,
        approval_verdict: ModLoadOrderApprovalVerdict::parse_exact(ron_ident(
            ron_req(map, ctx, "approval_verdict")?,
            ctx,
        )?)?,
        approved_override_domains: ron_string_set(
            ron_req(map, ctx, "approved_override_domains")?,
            ctx,
        )?,
        findings,
        warnings: ron_string_vec(ron_req(map, ctx, "warnings")?, ctx)?,
        inserted_count: ron_u32(ron_req(map, ctx, "inserted_count")?, ctx)?,
        reordered_count: ron_u32(ron_req(map, ctx, "reordered_count")?, ctx)?,
        pinned_top_count: ron_u32(ron_req(map, ctx, "pinned_top_count")?, ctx)?,
        disabled_count: ron_u32(ron_req(map, ctx, "disabled_count")?, ctx)?,
        removed_count: ron_u32(ron_req(map, ctx, "removed_count")?, ctx)?,
        conflict_override_count: ron_u32(ron_req(map, ctx, "conflict_override_count")?, ctx)?,
        blocking_count: ron_u32(ron_req(map, ctx, "blocking_count")?, ctx)?,
    })
}

fn decode_snapshot_from_ron(val: &RonVal) -> Result<ModLoadOrderDeltaPatchSnapshot, String> {
    let ctx = "ModLoadOrderDeltaPatchSnapshot";
    let map = ron_struct_strict(
        val,
        ctx,
        &[
            "schema_version",
            "snapshot_seq",
            "logical_patch_version",
            "patch_id",
            "base_order_blake3_hex",
            "target_order_blake3_hex",
            "baseline_entries",
            "operations",
            "preflight_audit",
            "tags",
            "metadata",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
    )?;

    let RonVal::Map(entries_map) = ron_req(map, ctx, "baseline_entries")? else {
        return Err(format!("{ctx}: baseline_entries must be a RON map"));
    };
    let mut baseline_entries = BTreeMap::new();
    for (k, v) in entries_map {
        baseline_entries.insert(k.clone(), decode_entry_from_ron(v)?);
    }

    let RonVal::List(ops_list) = ron_req(map, ctx, "operations")? else {
        return Err(format!("{ctx}: operations must be a RON list"));
    };
    let mut operations = Vec::with_capacity(ops_list.len());
    for op_val in ops_list {
        operations.push(decode_op_from_ron(op_val)?);
    }

    let RonVal::Map(meta_map) = ron_req(map, ctx, "metadata")? else {
        return Err(format!("{ctx}: metadata must be a RON map"));
    };
    let mut metadata = BTreeMap::new();
    for (k, v) in meta_map {
        metadata.insert(k.clone(), ron_str(v, "metadata")?.to_owned());
    }

    Ok(ModLoadOrderDeltaPatchSnapshot {
        schema_version: ron_u32(ron_req(map, ctx, "schema_version")?, ctx)?,
        snapshot_seq: ron_u64(ron_req(map, ctx, "snapshot_seq")?, ctx)?,
        logical_patch_version: ron_u64(ron_req(map, ctx, "logical_patch_version")?, ctx)?,
        patch_id: ron_str(ron_req(map, ctx, "patch_id")?, ctx)?.to_owned(),
        base_order_blake3_hex: ron_str(ron_req(map, ctx, "base_order_blake3_hex")?, ctx)?
            .to_owned(),
        target_order_blake3_hex: ron_str(ron_req(map, ctx, "target_order_blake3_hex")?, ctx)?
            .to_owned(),
        baseline_entries,
        operations,
        preflight_audit: decode_audit_from_ron(ron_req(map, ctx, "preflight_audit")?)?,
        tags: ron_string_set(ron_req(map, ctx, "tags")?, ctx)?,
        metadata,
        payload_blake3_hex: ron_str(ron_req(map, ctx, "payload_blake3_hex")?, ctx)?.to_owned(),
        content_blake3_hex: ron_str(ron_req(map, ctx, "content_blake3_hex")?, ctx)?.to_owned(),
    })
}

// ============================================================================
// Strict JSON Snapshot Decoder (via crate::json::ParsedJson)
// ============================================================================

fn json_obj_strict<'a>(
    val: &'a ParsedJson,
    ctx: &str,
    allowed: &[&str],
) -> Result<&'a BTreeMap<String, ParsedJson>, String> {
    let map = val
        .as_object()
        .map_err(|_| format!("{ctx}: expected JSON object"))?;
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{ctx}: unknown field `{key}`"));
        }
    }
    Ok(map)
}

fn json_req<'a>(
    map: &'a BTreeMap<String, ParsedJson>,
    ctx: &str,
    key: &str,
) -> Result<&'a ParsedJson, String> {
    map.get(key)
        .ok_or_else(|| format!("{ctx}: missing required field `{key}`"))
}

fn json_str<'a>(val: &'a ParsedJson, ctx: &str) -> Result<&'a str, String> {
    val.as_str()
        .map_err(|_| format!("{ctx}: expected JSON string"))
}

fn json_bool(val: &ParsedJson, ctx: &str) -> Result<bool, String> {
    val.as_bool()
        .map_err(|_| format!("{ctx}: expected JSON boolean"))
}

fn json_u32(val: &ParsedJson, ctx: &str) -> Result<u32, String> {
    let v = val
        .as_u64()
        .map_err(|_| format!("{ctx}: expected JSON u32 integer"))?;
    u32::try_from(v).map_err(|_| format!("{ctx}: integer {v} out of u32 range"))
}

fn json_u64(val: &ParsedJson, ctx: &str) -> Result<u64, String> {
    val.as_u64()
        .map_err(|_| format!("{ctx}: expected JSON u64 integer"))
}

fn json_opt_str(val: &ParsedJson, ctx: &str) -> Result<Option<String>, String> {
    match val {
        ParsedJson::Null => Ok(None),
        _ => Ok(Some(json_str(val, ctx)?.to_owned())),
    }
}

fn json_opt_u32(val: &ParsedJson, ctx: &str) -> Result<Option<u32>, String> {
    match val {
        ParsedJson::Null => Ok(None),
        _ => Ok(Some(json_u32(val, ctx)?)),
    }
}

fn json_opt_bool(val: &ParsedJson, ctx: &str) -> Result<Option<bool>, String> {
    match val {
        ParsedJson::Null => Ok(None),
        _ => Ok(Some(json_bool(val, ctx)?)),
    }
}

fn json_string_set(val: &ParsedJson, ctx: &str) -> Result<BTreeSet<String>, String> {
    let arr = val
        .as_array()
        .map_err(|_| format!("{ctx}: expected JSON array"))?;
    let mut set = BTreeSet::new();
    for item in arr {
        let s = json_str(item, ctx)?.to_owned();
        if !set.insert(s.clone()) {
            return Err(format!("{ctx}: duplicate set element `{s}`"));
        }
    }
    Ok(set)
}

fn json_string_vec(val: &ParsedJson, ctx: &str) -> Result<Vec<String>, String> {
    let arr = val
        .as_array()
        .map_err(|_| format!("{ctx}: expected JSON array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(json_str(item, ctx)?.to_owned());
    }
    Ok(out)
}

fn decode_entry_from_json(val: &ParsedJson) -> Result<ModLoadOrderEntry, String> {
    let ctx = "ModLoadOrderEntry";
    let map = json_obj_strict(
        val,
        ctx,
        &[
            "mod_id",
            "priority_slot",
            "load_after",
            "load_before",
            "override_domains",
            "enabled",
            "locked",
        ],
    )?;
    Ok(ModLoadOrderEntry {
        mod_id: json_str(json_req(map, ctx, "mod_id")?, ctx)?.to_owned(),
        priority_slot: json_u32(json_req(map, ctx, "priority_slot")?, ctx)?,
        load_after: json_string_set(json_req(map, ctx, "load_after")?, ctx)?,
        load_before: json_string_set(json_req(map, ctx, "load_before")?, ctx)?,
        override_domains: json_string_set(json_req(map, ctx, "override_domains")?, ctx)?,
        enabled: json_bool(json_req(map, ctx, "enabled")?, ctx)?,
        locked: json_bool(json_req(map, ctx, "locked")?, ctx)?,
    })
}

fn decode_op_from_json(val: &ParsedJson) -> Result<ModLoadOrderDeltaOp, String> {
    let ctx = "ModLoadOrderDeltaOp";
    let map = json_obj_strict(
        val,
        ctx,
        &[
            "mod_id",
            "op_kind",
            "inserted_entry",
            "removed_entry",
            "previous_priority_slot",
            "next_priority_slot",
            "added_load_after",
            "removed_load_after",
            "added_load_before",
            "removed_load_before",
            "added_override_domains",
            "removed_override_domains",
            "previous_enabled",
            "next_enabled",
            "previous_locked",
            "next_locked",
            "conflict_resolution_domain",
            "rationale",
        ],
    )?;
    let inserted_entry = match json_req(map, ctx, "inserted_entry")? {
        ParsedJson::Null => None,
        other => Some(decode_entry_from_json(other)?),
    };
    let removed_entry = match json_req(map, ctx, "removed_entry")? {
        ParsedJson::Null => None,
        other => Some(decode_entry_from_json(other)?),
    };
    Ok(ModLoadOrderDeltaOp {
        mod_id: json_str(json_req(map, ctx, "mod_id")?, ctx)?.to_owned(),
        op_kind: ModLoadOrderDeltaOpKind::parse_exact(json_str(
            json_req(map, ctx, "op_kind")?,
            ctx,
        )?)?,
        inserted_entry,
        removed_entry,
        previous_priority_slot: json_opt_u32(json_req(map, ctx, "previous_priority_slot")?, ctx)?,
        next_priority_slot: json_opt_u32(json_req(map, ctx, "next_priority_slot")?, ctx)?,
        added_load_after: json_string_set(json_req(map, ctx, "added_load_after")?, ctx)?,
        removed_load_after: json_string_set(json_req(map, ctx, "removed_load_after")?, ctx)?,
        added_load_before: json_string_set(json_req(map, ctx, "added_load_before")?, ctx)?,
        removed_load_before: json_string_set(json_req(map, ctx, "removed_load_before")?, ctx)?,
        added_override_domains: json_string_set(
            json_req(map, ctx, "added_override_domains")?,
            ctx,
        )?,
        removed_override_domains: json_string_set(
            json_req(map, ctx, "removed_override_domains")?,
            ctx,
        )?,
        previous_enabled: json_opt_bool(json_req(map, ctx, "previous_enabled")?, ctx)?,
        next_enabled: json_opt_bool(json_req(map, ctx, "next_enabled")?, ctx)?,
        previous_locked: json_opt_bool(json_req(map, ctx, "previous_locked")?, ctx)?,
        next_locked: json_opt_bool(json_req(map, ctx, "next_locked")?, ctx)?,
        conflict_resolution_domain: json_opt_str(
            json_req(map, ctx, "conflict_resolution_domain")?,
            ctx,
        )?,
        rationale: json_str(json_req(map, ctx, "rationale")?, ctx)?.to_owned(),
    })
}

fn decode_audit_from_json(val: &ParsedJson) -> Result<ModLoadOrderPreflightAudit, String> {
    let ctx = "ModLoadOrderPreflightAudit";
    let map = json_obj_strict(
        val,
        ctx,
        &[
            "auditor_id",
            "audit_epoch",
            "risk_level",
            "approval_verdict",
            "approved_override_domains",
            "findings",
            "warnings",
            "inserted_count",
            "reordered_count",
            "pinned_top_count",
            "disabled_count",
            "removed_count",
            "conflict_override_count",
            "blocking_count",
        ],
    )?;
    let findings_arr = json_req(map, ctx, "findings")?
        .as_array()
        .map_err(|_| format!("{ctx}: findings must be a JSON array"))?;
    let mut findings = Vec::with_capacity(findings_arr.len());
    for item in findings_arr {
        let f_ctx = "ModLoadOrderConflictFinding";
        let fm = json_obj_strict(
            item,
            f_ctx,
            &[
                "kind",
                "code",
                "mod_id",
                "related_mod_id",
                "domain",
                "detail",
                "blocking",
            ],
        )?;
        findings.push(ModLoadOrderConflictFinding {
            kind: ModLoadOrderConflictKind::parse_exact(json_str(
                json_req(fm, f_ctx, "kind")?,
                f_ctx,
            )?)?,
            code: json_str(json_req(fm, f_ctx, "code")?, f_ctx)?.to_owned(),
            mod_id: json_str(json_req(fm, f_ctx, "mod_id")?, f_ctx)?.to_owned(),
            related_mod_id: json_opt_str(json_req(fm, f_ctx, "related_mod_id")?, f_ctx)?,
            domain: json_opt_str(json_req(fm, f_ctx, "domain")?, f_ctx)?,
            detail: json_str(json_req(fm, f_ctx, "detail")?, f_ctx)?.to_owned(),
            blocking: json_bool(json_req(fm, f_ctx, "blocking")?, f_ctx)?,
        });
    }
    Ok(ModLoadOrderPreflightAudit {
        auditor_id: json_str(json_req(map, ctx, "auditor_id")?, ctx)?.to_owned(),
        audit_epoch: json_u64(json_req(map, ctx, "audit_epoch")?, ctx)?,
        risk_level: ModLoadOrderRiskLevel::parse_exact(json_str(
            json_req(map, ctx, "risk_level")?,
            ctx,
        )?)?,
        approval_verdict: ModLoadOrderApprovalVerdict::parse_exact(json_str(
            json_req(map, ctx, "approval_verdict")?,
            ctx,
        )?)?,
        approved_override_domains: json_string_set(
            json_req(map, ctx, "approved_override_domains")?,
            ctx,
        )?,
        findings,
        warnings: json_string_vec(json_req(map, ctx, "warnings")?, ctx)?,
        inserted_count: json_u32(json_req(map, ctx, "inserted_count")?, ctx)?,
        reordered_count: json_u32(json_req(map, ctx, "reordered_count")?, ctx)?,
        pinned_top_count: json_u32(json_req(map, ctx, "pinned_top_count")?, ctx)?,
        disabled_count: json_u32(json_req(map, ctx, "disabled_count")?, ctx)?,
        removed_count: json_u32(json_req(map, ctx, "removed_count")?, ctx)?,
        conflict_override_count: json_u32(json_req(map, ctx, "conflict_override_count")?, ctx)?,
        blocking_count: json_u32(json_req(map, ctx, "blocking_count")?, ctx)?,
    })
}

fn decode_snapshot_from_json(val: &ParsedJson) -> Result<ModLoadOrderDeltaPatchSnapshot, String> {
    let ctx = "ModLoadOrderDeltaPatchSnapshot";
    let map = json_obj_strict(
        val,
        ctx,
        &[
            "schema_version",
            "snapshot_seq",
            "logical_patch_version",
            "patch_id",
            "base_order_blake3_hex",
            "target_order_blake3_hex",
            "baseline_entries",
            "operations",
            "preflight_audit",
            "tags",
            "metadata",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
    )?;

    let entries_obj = json_req(map, ctx, "baseline_entries")?
        .as_object()
        .map_err(|_| format!("{ctx}: baseline_entries must be a JSON object"))?;
    let mut baseline_entries = BTreeMap::new();
    for (k, v) in entries_obj {
        baseline_entries.insert(k.clone(), decode_entry_from_json(v)?);
    }

    let ops_arr = json_req(map, ctx, "operations")?
        .as_array()
        .map_err(|_| format!("{ctx}: operations must be a JSON array"))?;
    let mut operations = Vec::with_capacity(ops_arr.len());
    for op_val in ops_arr {
        operations.push(decode_op_from_json(op_val)?);
    }

    let meta_obj = json_req(map, ctx, "metadata")?
        .as_object()
        .map_err(|_| format!("{ctx}: metadata must be a JSON object"))?;
    let mut metadata = BTreeMap::new();
    for (k, v) in meta_obj {
        metadata.insert(k.clone(), json_str(v, "metadata")?.to_owned());
    }

    Ok(ModLoadOrderDeltaPatchSnapshot {
        schema_version: json_u32(json_req(map, ctx, "schema_version")?, ctx)?,
        snapshot_seq: json_u64(json_req(map, ctx, "snapshot_seq")?, ctx)?,
        logical_patch_version: json_u64(json_req(map, ctx, "logical_patch_version")?, ctx)?,
        patch_id: json_str(json_req(map, ctx, "patch_id")?, ctx)?.to_owned(),
        base_order_blake3_hex: json_str(json_req(map, ctx, "base_order_blake3_hex")?, ctx)?
            .to_owned(),
        target_order_blake3_hex: json_str(json_req(map, ctx, "target_order_blake3_hex")?, ctx)?
            .to_owned(),
        baseline_entries,
        operations,
        preflight_audit: decode_audit_from_json(json_req(map, ctx, "preflight_audit")?)?,
        tags: json_string_set(json_req(map, ctx, "tags")?, ctx)?,
        metadata,
        payload_blake3_hex: json_str(json_req(map, ctx, "payload_blake3_hex")?, ctx)?.to_owned(),
        content_blake3_hex: json_str(json_req(map, ctx, "content_blake3_hex")?, ctx)?.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_seed(seed: u8) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(&[seed; 32]);
        hash_to_hex(&h.finalize())
    }

    fn sample_snapshot(seq: u64) -> ModLoadOrderDeltaPatchSnapshot {
        let mut baseline = BTreeMap::new();
        let mut core = ModLoadOrderEntry::new("mod.core", 10, true, true);
        core.override_domains.insert(String::from("engine/rules"));
        let mut alpha = ModLoadOrderEntry::new("mod.alpha", 20, true, false);
        alpha
            .override_domains
            .insert(String::from("gameplay/balance"));
        baseline.insert(core.mod_id.clone(), core);
        baseline.insert(alpha.mod_id.clone(), alpha);

        let mut reorder = ModLoadOrderDeltaOp::reorder("mod.alpha", 20, 15, "promote alpha");
        reorder.added_load_after.insert(String::from("mod.core"));
        let ops = vec![reorder];
        let audit = ModLoadOrderPreflightAudit::from_operations(
            "ci-auditor",
            seq * 10,
            &ops,
            BTreeSet::new(),
            Vec::new(),
            Vec::new(),
            ModLoadOrderApprovalVerdict::Approved,
        )
        .expect("valid audit");

        ModLoadOrderDeltaPatchSnapshot::with_metadata(
            seq,
            seq + 10,
            format!("lo-patch-r{seq}"),
            hex_seed(1),
            hex_seed(2 + seq as u8),
            baseline,
            ops,
            audit,
            BTreeSet::from([String::from("load-order")]),
            BTreeMap::from([(String::from("profile"), format!("p-{seq}"))]),
        )
        .expect("valid snapshot")
    }

    #[test]
    fn unit_ron_json_roundtrip_and_tamper_detection() {
        let snap = sample_snapshot(1);
        let ron = snap.to_canonical_ron().expect("ron encode");
        assert_eq!(
            parse_mod_load_order_delta_patch_snapshot_str(&ron).expect("ron decode"),
            snap
        );
        let json = snap.to_canonical_json().expect("json encode");
        assert_eq!(
            parse_mod_load_order_delta_patch_snapshot_str(&json).expect("json decode"),
            snap
        );

        let tampered_ron = ron.replace("promote alpha", "tampered alpha");
        assert!(parse_mod_load_order_delta_patch_snapshot_str(&tampered_ron).is_err());

        let tampered_env = ron.replace("\"load-order\"", "\"tampered-tag\"");
        assert!(parse_mod_load_order_delta_patch_snapshot_str(&tampered_env).is_err());
    }

    #[test]
    fn unit_history_filename_roundtrip() {
        let name = mod_load_order_delta_patch_history_file_name(42);
        assert_eq!(name, "seq_00000000000000000042.load_order_patch.ron");
        assert_eq!(
            parse_mod_load_order_delta_patch_history_sequence(&name),
            Some(42)
        );
        assert_eq!(
            parse_mod_load_order_delta_patch_history_sequence(
                "seq_00000000000000000000.load_order_patch.ron"
            ),
            None
        );
    }
}
