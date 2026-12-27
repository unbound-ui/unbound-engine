//! Deterministic Mod Profile Set delta patch and safe-merge verification engine (Spec #293).
//!
//! Aligns with `mod_sandbox_attestation_delta_patch`, `mod_load_order_delta_patch`, and
//! `i18n_locale_pref_delta_patch` in `unbound-engine-assets`, and complements
//! `unbound-engine-persist::mod_profile_store` with offline, zero-side-effect delta planning,
//! dual-layer domain-separated BLAKE3 integrity verification, locked-profile & core-mod policy
//! enforcement, atomic apply, single-step reversible rollback, and canonical LF RON/JSON
//! serialization with buffer reuse.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_manifest::{ModId, ModSemVer, is_valid_mod_id};

pub const MOD_PROFILE_DELTA_SCHEMA_VERSION: u32 = 1;
pub const MAX_MOD_PROFILE_DELTA_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_MOD_PROFILE_WORKSPACE_ID_LEN: usize = 128;
pub const MAX_MOD_PROFILE_ID_LEN: usize = 64;
pub const MAX_MOD_PROFILE_NAME_LEN: usize = 128;
pub const MAX_MOD_PROFILE_DESCRIPTION_LEN: usize = 512;
pub const MAX_MOD_PROFILES_PER_SET: usize = 64;
pub const MAX_MODS_PER_PROFILE: usize = 256;
pub const MAX_MOD_PROFILE_TAGS: usize = 32;
pub const MAX_MOD_PROFILE_TAG_LEN: usize = 64;
pub const MAX_MOD_PROFILE_METADATA_ENTRIES: usize = 32;
pub const MAX_MOD_PROFILE_METADATA_KEY_LEN: usize = 64;
pub const MAX_MOD_PROFILE_METADATA_VALUE_LEN: usize = 256;
pub const MAX_MOD_PROFILE_OVERRIDES_PER_MOD: usize = 64;
pub const MAX_MOD_PROFILE_OVERRIDE_KEY_LEN: usize = 128;
pub const MAX_MOD_PROFILE_OVERRIDE_VALUE_LEN: usize = 512;

pub const MOD_PROFILE_SET_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-profile-set-snapshot:v1\0";
pub const MOD_PROFILE_DELTA_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-profile-delta-payload:v1\0";
pub const MOD_PROFILE_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-profile-delta-patch:v1\0";
pub const MOD_PROFILE_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-profile-delta-rollback:v1\0";
pub const MOD_PROFILE_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-profile-delta-verification:v1\0";
pub const MOD_PROFILE_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-profile-delta-diagnostic:v1\0";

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

/// Protection level assigned to a mod profile within a profile set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModProfileProtectionPolicy {
    /// Regular user profile that can be edited or removed freely.
    Standard,
    /// Protected profile: mutations, downgrades, or removals require explicit approval.
    Locked,
    /// System baseline profile: protected like `Locked` and guarded against removal/downgrade.
    SystemDefault,
}

impl ModProfileProtectionPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Locked => "Locked",
            Self::SystemDefault => "SystemDefault",
        }
    }

    #[must_use]
    pub const fn is_protected(self) -> bool {
        matches!(self, Self::Locked | Self::SystemDefault)
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Standard" => Ok(Self::Standard),
            "Locked" => Ok(Self::Locked),
            "SystemDefault" => Ok(Self::SystemDefault),
            other => Err(format!("unknown ModProfileProtectionPolicy '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::Standard => 1,
            Self::Locked => 2,
            Self::SystemDefault => 3,
        }
    }
}

/// Strongly-typed mod activation, priority, version, tags, and config-override entry in a profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileModEntry {
    pub mod_id: ModId,
    pub enabled: bool,
    pub pinned: bool,
    pub priority: u32,
    pub declared_version: String,
    pub tags: BTreeSet<String>,
    pub config_overrides: BTreeMap<String, String>,
}

impl ModProfileModEntry {
    pub fn new(
        mod_id: ModId,
        enabled: bool,
        pinned: bool,
        priority: u32,
        declared_version: impl Into<String>,
    ) -> Self {
        Self {
            mod_id,
            enabled,
            pinned,
            priority,
            declared_version: declared_version.into(),
            tags: BTreeSet::new(),
            config_overrides: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.insert(tag.into());
        self
    }

    #[must_use]
    pub fn with_config_override(
        mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.config_overrides.insert(key.into(), value.into());
        self
    }

    pub fn validate(&self) -> Result<(), ModProfileDeltaError> {
        if !is_valid_mod_id(self.mod_id.as_str()) {
            return Err(ModProfileDeltaError::InvalidModId {
                mod_id: self.mod_id.as_str().to_owned(),
                detail: "expected `[a-z0-9][a-z0-9._-]{1,63}`".to_owned(),
            });
        }
        let trimmed_ver = self.declared_version.trim();
        if trimmed_ver != self.declared_version || ModSemVer::parse(trimmed_ver).is_err() {
            return Err(ModProfileDeltaError::InvalidModVersion {
                mod_id: self.mod_id.as_str().to_owned(),
                version: self.declared_version.clone(),
                detail: "must be a trimmed canonical SemVer string (major.minor.patch[-pre])"
                    .to_owned(),
            });
        }
        validate_tags("mod.tags", &self.tags)?;
        if self.config_overrides.len() > MAX_MOD_PROFILE_OVERRIDES_PER_MOD {
            return Err(ModProfileDeltaError::LimitExceeded {
                field: "mod.config_overrides",
                actual: self.config_overrides.len(),
                max_allowed: MAX_MOD_PROFILE_OVERRIDES_PER_MOD,
            });
        }
        for (k, v) in &self.config_overrides {
            validate_mod_profile_override_key(k)?;
            if v.len() > MAX_MOD_PROFILE_OVERRIDE_VALUE_LEN
                || v.trim() != v
                || v.chars().any(char::is_control)
            {
                return Err(ModProfileDeltaError::InvalidProfileField {
                    field: "mod.config_overrides",
                    detail: format!(
                        "override value for key '{k}' must be trimmed, <= {MAX_MOD_PROFILE_OVERRIDE_VALUE_LEN} bytes, and contain no control characters"
                    ),
                });
            }
        }
        Ok(())
    }
}

/// Complete definition of a single named Mod Profile inside a [`ModProfileSetSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileRecord {
    pub profile_id: String,
    pub display_name: String,
    pub description: String,
    pub protection: ModProfileProtectionPolicy,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
    pub mods: BTreeMap<ModId, ModProfileModEntry>,
}

impl ModProfileRecord {
    pub fn new(profile_id: impl Into<String>, display_name: impl Into<String>) -> Self {
        Self {
            profile_id: profile_id.into(),
            display_name: display_name.into(),
            description: String::new(),
            protection: ModProfileProtectionPolicy::Standard,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
            mods: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    #[must_use]
    pub const fn with_protection(mut self, protection: ModProfileProtectionPolicy) -> Self {
        self.protection = protection;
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

    #[must_use]
    pub fn with_mod(mut self, entry: ModProfileModEntry) -> Self {
        self.mods.insert(entry.mod_id.clone(), entry);
        self
    }

    #[must_use]
    pub fn enabled_mod_count(&self) -> usize {
        self.mods.values().filter(|m| m.enabled).count()
    }

    /// Returns enabled mod IDs ordered deterministically by `(priority, mod_id)`.
    #[must_use]
    pub fn resolved_enabled_mod_order(&self) -> Vec<ModId> {
        let mut pairs: Vec<(u32, &ModId)> = self
            .mods
            .values()
            .filter(|m| m.enabled)
            .map(|m| (m.priority, &m.mod_id))
            .collect();
        pairs.sort();
        pairs.into_iter().map(|(_, id)| id.clone()).collect()
    }

    pub fn validate(&self) -> Result<(), ModProfileDeltaError> {
        validate_mod_profile_id(&self.profile_id)?;
        if self.display_name.is_empty()
            || self.display_name.len() > MAX_MOD_PROFILE_NAME_LEN
            || self.display_name.trim() != self.display_name
            || self.display_name.chars().any(char::is_control)
        {
            return Err(ModProfileDeltaError::InvalidProfileField {
                field: "profile.display_name",
                detail: format!(
                    "display_name for '{}' must be non-empty, trimmed, <= {MAX_MOD_PROFILE_NAME_LEN} bytes, and contain no control characters",
                    self.profile_id
                ),
            });
        }
        if self.description.len() > MAX_MOD_PROFILE_DESCRIPTION_LEN
            || self.description.trim() != self.description
            || self.description.chars().any(char::is_control)
        {
            return Err(ModProfileDeltaError::InvalidProfileField {
                field: "profile.description",
                detail: format!(
                    "description for '{}' must be trimmed, <= {MAX_MOD_PROFILE_DESCRIPTION_LEN} bytes, and contain no control characters",
                    self.profile_id
                ),
            });
        }
        validate_tags("profile.tags", &self.tags)?;
        validate_metadata("profile.metadata", &self.metadata)?;
        if self.mods.len() > MAX_MODS_PER_PROFILE {
            return Err(ModProfileDeltaError::LimitExceeded {
                field: "profile.mods",
                actual: self.mods.len(),
                max_allowed: MAX_MODS_PER_PROFILE,
            });
        }
        let mut seen_priorities: BTreeMap<u32, &ModId> = BTreeMap::new();
        for (key, entry) in &self.mods {
            entry.validate()?;
            if key != &entry.mod_id {
                return Err(ModProfileDeltaError::InvalidProfileField {
                    field: "profile.mods",
                    detail: format!(
                        "map key '{}' does not match entry.mod_id '{}'",
                        key.as_str(),
                        entry.mod_id.as_str()
                    ),
                });
            }
            if let Some(first) = seen_priorities.insert(entry.priority, key) {
                return Err(ModProfileDeltaError::DuplicatePriorityInProfile {
                    profile_id: self.profile_id.clone(),
                    priority: entry.priority,
                    first_mod_id: first.as_str().to_owned(),
                    second_mod_id: key.as_str().to_owned(),
                });
            }
        }
        Ok(())
    }
}

/// Immutable, digest-sealed snapshot of a multi-profile Mod configuration workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileSetSnapshot {
    pub schema_version: u32,
    pub workspace_id: String,
    pub revision: u64,
    pub default_profile_id: String,
    pub active_profile_id: String,
    pub profiles: BTreeMap<String, ModProfileRecord>,
    pub core_mod_ids: BTreeSet<ModId>,
    #[serde(with = "hex32_serde")]
    pub snapshot_digest_blake3: [u8; 32],
}

/// Deterministic builder for creating digest-sealed [`ModProfileSetSnapshot`] instances.
#[derive(Debug, Clone)]
pub struct ModProfileSetSnapshotBuilder {
    workspace_id: String,
    revision: u64,
    default_profile_id: Option<String>,
    active_profile_id: Option<String>,
    profiles: BTreeMap<String, ModProfileRecord>,
    core_mod_ids: BTreeSet<ModId>,
}

impl ModProfileSetSnapshotBuilder {
    pub fn new(workspace_id: impl Into<String>, revision: u64) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            revision,
            default_profile_id: None,
            active_profile_id: None,
            profiles: BTreeMap::new(),
            core_mod_ids: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn default_profile_id(mut self, profile_id: impl Into<String>) -> Self {
        self.default_profile_id = Some(profile_id.into());
        self
    }

    #[must_use]
    pub fn active_profile_id(mut self, profile_id: impl Into<String>) -> Self {
        self.active_profile_id = Some(profile_id.into());
        self
    }

    #[must_use]
    pub fn profile(mut self, record: ModProfileRecord) -> Self {
        self.profiles.insert(record.profile_id.clone(), record);
        self
    }

    #[must_use]
    pub fn core_mod(mut self, mod_id: ModId) -> Self {
        self.core_mod_ids.insert(mod_id);
        self
    }

    #[must_use]
    pub fn core_mods(mut self, mod_ids: impl IntoIterator<Item = ModId>) -> Self {
        self.core_mod_ids.extend(mod_ids);
        self
    }

    pub fn build(self) -> Result<ModProfileSetSnapshot, ModProfileDeltaError> {
        validate_mod_profile_workspace_id(&self.workspace_id)?;
        if self.revision == 0 {
            return Err(ModProfileDeltaError::InvalidRevision {
                revision: self.revision,
                detail: "snapshot revision must be >= 1".to_owned(),
            });
        }
        if self.profiles.is_empty() {
            return Err(ModProfileDeltaError::EmptyProfileSet);
        }
        if self.profiles.len() > MAX_MOD_PROFILES_PER_SET {
            return Err(ModProfileDeltaError::LimitExceeded {
                field: "profiles",
                actual: self.profiles.len(),
                max_allowed: MAX_MOD_PROFILES_PER_SET,
            });
        }

        for (key, record) in &self.profiles {
            validate_mod_profile_id(key)?;
            record.validate()?;
            if key != &record.profile_id {
                return Err(ModProfileDeltaError::InvalidProfileField {
                    field: "profiles",
                    detail: format!(
                        "map key '{key}' does not match record.profile_id '{}'",
                        record.profile_id
                    ),
                });
            }
        }
        for core_id in &self.core_mod_ids {
            if !is_valid_mod_id(core_id.as_str()) {
                return Err(ModProfileDeltaError::InvalidModId {
                    mod_id: core_id.as_str().to_owned(),
                    detail: "core_mod_id violates `[a-z0-9][a-z0-9._-]{1,63}`".to_owned(),
                });
            }
        }

        let fallback_first = self
            .profiles
            .keys()
            .next()
            .cloned()
            .ok_or(ModProfileDeltaError::EmptyProfileSet)?;
        let default_profile_id = self.default_profile_id.unwrap_or(fallback_first);
        let active_profile_id = self
            .active_profile_id
            .unwrap_or_else(|| default_profile_id.clone());

        validate_mod_profile_id(&default_profile_id)?;
        validate_mod_profile_id(&active_profile_id)?;

        if !self.profiles.contains_key(&default_profile_id) {
            return Err(ModProfileDeltaError::DanglingProfileReference {
                role: "default_profile_id",
                profile_id: default_profile_id,
            });
        }
        if !self.profiles.contains_key(&active_profile_id) {
            return Err(ModProfileDeltaError::DanglingProfileReference {
                role: "active_profile_id",
                profile_id: active_profile_id,
            });
        }

        let mut snapshot = ModProfileSetSnapshot {
            schema_version: MOD_PROFILE_DELTA_SCHEMA_VERSION,
            workspace_id: self.workspace_id,
            revision: self.revision,
            default_profile_id,
            active_profile_id,
            profiles: self.profiles,
            core_mod_ids: self.core_mod_ids,
            snapshot_digest_blake3: [0u8; 32],
        };
        let mut scratch = Vec::with_capacity(512);
        snapshot.snapshot_digest_blake3 = snapshot.compute_digest_blake3_into(&mut scratch);
        Ok(snapshot)
    }
}

/// Scalar transition (`before -> after`) for `default_profile_id` or `active_profile_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileScalarDelta {
    pub before: String,
    pub after: String,
}

/// Kind of delta operation applied to a profile record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModProfileDeltaOpKind {
    Add,
    Update,
    Remove,
}

/// Profile record delta operation payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModProfileRecordDeltaOp {
    Add {
        after: ModProfileRecord,
    },
    Update {
        before: ModProfileRecord,
        after: ModProfileRecord,
    },
    Remove {
        before: ModProfileRecord,
    },
}

impl ModProfileRecordDeltaOp {
    #[must_use]
    pub const fn kind(&self) -> ModProfileDeltaOpKind {
        match self {
            Self::Add { .. } => ModProfileDeltaOpKind::Add,
            Self::Update { .. } => ModProfileDeltaOpKind::Update,
            Self::Remove { .. } => ModProfileDeltaOpKind::Remove,
        }
    }
}

/// Single key-sorted profile delta record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileRecordDelta {
    pub profile_id: String,
    pub op: ModProfileRecordDeltaOp,
}

/// Operation on the protected `core_mod_ids` policy set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModProfileCoreModDeltaOp {
    Add,
    Remove,
}

impl ModProfileCoreModDeltaOp {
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
            other => Err(format!("unknown ModProfileCoreModDeltaOp '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Remove => 2,
        }
    }
}

/// Single key-sorted core-mod policy delta record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileCoreModDelta {
    pub mod_id: ModId,
    pub op: ModProfileCoreModDeltaOp,
}

/// Summary operation counts embedded in a [`ModProfileDeltaPatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDeltaStats {
    pub default_profile_changed: bool,
    pub active_profile_changed: bool,
    pub added_profiles: u32,
    pub updated_profiles: u32,
    pub removed_profiles: u32,
    pub core_mods_added: u32,
    pub core_mods_removed: u32,
    pub total_operations: u32,
}

/// Dual-layer BLAKE3 sealed delta patch transitioning a [`ModProfileSetSnapshot`] from `base` to `target`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDeltaPatch {
    pub schema_version: u32,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_digest_blake3: [u8; 32],
    pub default_profile_delta: Option<ModProfileScalarDelta>,
    pub active_profile_delta: Option<ModProfileScalarDelta>,
    pub profile_deltas: Vec<ModProfileRecordDelta>,
    pub core_mod_deltas: Vec<ModProfileCoreModDelta>,
    pub stats: ModProfileDeltaStats,
    #[serde(with = "hex32_serde")]
    pub payload_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

/// Single-step reversible rollback plan sealed with its own domain-separated BLAKE3 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDeltaRollbackPlan {
    pub schema_version: u32,
    pub workspace_id: String,
    pub from_revision: u64,
    pub to_revision: u64,
    #[serde(with = "hex32_serde")]
    pub expected_current_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub restored_digest_blake3: [u8; 32],
    pub inverse_patch: ModProfileDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest_blake3: [u8; 32],
}

/// Policy knobs controlling offline preflight, verification, and application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDeltaPreflightOptions {
    pub allow_locked_profile_mutation: bool,
    pub allow_core_mod_disable_or_remove: bool,
    pub allow_core_mod_policy_change: bool,
    pub allow_noop_patch: bool,
    pub require_strictly_increasing_revision: bool,
    pub approved_locked_profile_ids: BTreeSet<String>,
    pub approved_core_mod_ids: BTreeSet<ModId>,
}

impl Default for ModProfileDeltaPreflightOptions {
    fn default() -> Self {
        Self {
            allow_locked_profile_mutation: false,
            allow_core_mod_disable_or_remove: false,
            allow_core_mod_policy_change: false,
            allow_noop_patch: true,
            require_strictly_increasing_revision: true,
            approved_locked_profile_ids: BTreeSet::new(),
            approved_core_mod_ids: BTreeSet::new(),
        }
    }
}

impl ModProfileDeltaPreflightOptions {
    #[must_use]
    pub fn for_rollback() -> Self {
        Self {
            allow_locked_profile_mutation: true,
            allow_core_mod_disable_or_remove: true,
            allow_core_mod_policy_change: true,
            allow_noop_patch: true,
            require_strictly_increasing_revision: false,
            approved_locked_profile_ids: BTreeSet::new(),
            approved_core_mod_ids: BTreeSet::new(),
        }
    }

    fn is_locked_profile_approved(&self, profile_id: &str) -> bool {
        self.allow_locked_profile_mutation || self.approved_locked_profile_ids.contains(profile_id)
    }

    fn is_core_mod_mutation_approved(&self, mod_id: &ModId) -> bool {
        self.allow_core_mod_disable_or_remove || self.approved_core_mod_ids.contains(mod_id)
    }
}

/// Severity of a structured preflight diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModProfileDeltaDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl ModProfileDeltaDiagnosticSeverity {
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
                "unknown ModProfileDeltaDiagnosticSeverity '{other}'"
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
#[serde(deny_unknown_fields)]
pub enum ModProfileDeltaDiagnosticCode {
    UnsupportedSchemaVersion,
    InvalidWorkspaceId,
    WorkspaceIdMismatch,
    InvalidProfileId,
    InvalidModId,
    InvalidModVersion,
    InvalidProfileField,
    InvalidRevision,
    RevisionDrift,
    SnapshotDigestMismatch,
    BaseDigestDrift,
    PayloadDigestMismatch,
    PatchDigestMismatch,
    TargetDigestMismatch,
    DanglingDefaultProfile,
    DanglingActiveProfile,
    EmptyProfileSet,
    DuplicatePriorityInProfile,
    LockedProfileMutationDenied,
    CoreModMutationDenied,
    CoreModPolicyMutationDenied,
    MissingTargetForRemoval,
    MissingTargetForUpdate,
    DuplicateTargetOnAdd,
    BeforeStateMismatch,
    UnsortedOrDuplicateDelta,
    StatsMismatch,
    NoOpPatchDisallowed,
    LimitExceeded,
}

impl ModProfileDeltaDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion => "UnsupportedSchemaVersion",
            Self::InvalidWorkspaceId => "InvalidWorkspaceId",
            Self::WorkspaceIdMismatch => "WorkspaceIdMismatch",
            Self::InvalidProfileId => "InvalidProfileId",
            Self::InvalidModId => "InvalidModId",
            Self::InvalidModVersion => "InvalidModVersion",
            Self::InvalidProfileField => "InvalidProfileField",
            Self::InvalidRevision => "InvalidRevision",
            Self::RevisionDrift => "RevisionDrift",
            Self::SnapshotDigestMismatch => "SnapshotDigestMismatch",
            Self::BaseDigestDrift => "BaseDigestDrift",
            Self::PayloadDigestMismatch => "PayloadDigestMismatch",
            Self::PatchDigestMismatch => "PatchDigestMismatch",
            Self::TargetDigestMismatch => "TargetDigestMismatch",
            Self::DanglingDefaultProfile => "DanglingDefaultProfile",
            Self::DanglingActiveProfile => "DanglingActiveProfile",
            Self::EmptyProfileSet => "EmptyProfileSet",
            Self::DuplicatePriorityInProfile => "DuplicatePriorityInProfile",
            Self::LockedProfileMutationDenied => "LockedProfileMutationDenied",
            Self::CoreModMutationDenied => "CoreModMutationDenied",
            Self::CoreModPolicyMutationDenied => "CoreModPolicyMutationDenied",
            Self::MissingTargetForRemoval => "MissingTargetForRemoval",
            Self::MissingTargetForUpdate => "MissingTargetForUpdate",
            Self::DuplicateTargetOnAdd => "DuplicateTargetOnAdd",
            Self::BeforeStateMismatch => "BeforeStateMismatch",
            Self::UnsortedOrDuplicateDelta => "UnsortedOrDuplicateDelta",
            Self::StatsMismatch => "StatsMismatch",
            Self::NoOpPatchDisallowed => "NoOpPatchDisallowed",
            Self::LimitExceeded => "LimitExceeded",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "UnsupportedSchemaVersion" => Ok(Self::UnsupportedSchemaVersion),
            "InvalidWorkspaceId" => Ok(Self::InvalidWorkspaceId),
            "WorkspaceIdMismatch" => Ok(Self::WorkspaceIdMismatch),
            "InvalidProfileId" => Ok(Self::InvalidProfileId),
            "InvalidModId" => Ok(Self::InvalidModId),
            "InvalidModVersion" => Ok(Self::InvalidModVersion),
            "InvalidProfileField" => Ok(Self::InvalidProfileField),
            "InvalidRevision" => Ok(Self::InvalidRevision),
            "RevisionDrift" => Ok(Self::RevisionDrift),
            "SnapshotDigestMismatch" => Ok(Self::SnapshotDigestMismatch),
            "BaseDigestDrift" => Ok(Self::BaseDigestDrift),
            "PayloadDigestMismatch" => Ok(Self::PayloadDigestMismatch),
            "PatchDigestMismatch" => Ok(Self::PatchDigestMismatch),
            "TargetDigestMismatch" => Ok(Self::TargetDigestMismatch),
            "DanglingDefaultProfile" => Ok(Self::DanglingDefaultProfile),
            "DanglingActiveProfile" => Ok(Self::DanglingActiveProfile),
            "EmptyProfileSet" => Ok(Self::EmptyProfileSet),
            "DuplicatePriorityInProfile" => Ok(Self::DuplicatePriorityInProfile),
            "LockedProfileMutationDenied" => Ok(Self::LockedProfileMutationDenied),
            "CoreModMutationDenied" => Ok(Self::CoreModMutationDenied),
            "CoreModPolicyMutationDenied" => Ok(Self::CoreModPolicyMutationDenied),
            "MissingTargetForRemoval" => Ok(Self::MissingTargetForRemoval),
            "MissingTargetForUpdate" => Ok(Self::MissingTargetForUpdate),
            "DuplicateTargetOnAdd" => Ok(Self::DuplicateTargetOnAdd),
            "BeforeStateMismatch" => Ok(Self::BeforeStateMismatch),
            "UnsortedOrDuplicateDelta" => Ok(Self::UnsortedOrDuplicateDelta),
            "StatsMismatch" => Ok(Self::StatsMismatch),
            "NoOpPatchDisallowed" => Ok(Self::NoOpPatchDisallowed),
            "LimitExceeded" => Ok(Self::LimitExceeded),
            other => Err(format!("unknown ModProfileDeltaDiagnosticCode '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::UnsupportedSchemaVersion => 1,
            Self::InvalidWorkspaceId => 2,
            Self::WorkspaceIdMismatch => 3,
            Self::InvalidProfileId => 4,
            Self::InvalidModId => 5,
            Self::InvalidModVersion => 6,
            Self::InvalidProfileField => 7,
            Self::InvalidRevision => 8,
            Self::RevisionDrift => 9,
            Self::SnapshotDigestMismatch => 10,
            Self::BaseDigestDrift => 11,
            Self::PayloadDigestMismatch => 12,
            Self::PatchDigestMismatch => 13,
            Self::TargetDigestMismatch => 14,
            Self::DanglingDefaultProfile => 15,
            Self::DanglingActiveProfile => 16,
            Self::EmptyProfileSet => 17,
            Self::DuplicatePriorityInProfile => 18,
            Self::LockedProfileMutationDenied => 19,
            Self::CoreModMutationDenied => 20,
            Self::CoreModPolicyMutationDenied => 21,
            Self::MissingTargetForRemoval => 22,
            Self::MissingTargetForUpdate => 23,
            Self::DuplicateTargetOnAdd => 24,
            Self::BeforeStateMismatch => 25,
            Self::UnsortedOrDuplicateDelta => 26,
            Self::StatsMismatch => 27,
            Self::NoOpPatchDisallowed => 28,
            Self::LimitExceeded => 29,
        }
    }
}

/// Single diagnostic item produced during preflight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDeltaDiagnostic {
    pub severity: ModProfileDeltaDiagnosticSeverity,
    pub code: ModProfileDeltaDiagnosticCode,
    pub target_key: Option<String>,
    pub message: String,
}

/// Aggregate diagnostic severity counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDeltaDiagnosticSummary {
    pub error_count: u32,
    pub warning_count: u32,
    pub info_count: u32,
}

/// Structured offline preflight report sealed with a deterministic BLAKE3 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDeltaDiagnosticReport {
    pub schema_version: u32,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    pub passed: bool,
    pub summary: ModProfileDeltaDiagnosticSummary,
    pub diagnostics: Vec<ModProfileDeltaDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

/// Verification receipt returned when preflight succeeds without errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDeltaVerificationReport {
    pub schema_version: u32,
    pub workspace_id: String,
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
    pub stats: ModProfileDeltaStats,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

/// Outcome of atomically applying a [`ModProfileDeltaPatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaApplyOutcome {
    pub applied_snapshot: ModProfileSetSnapshot,
    pub rollback_plan: ModProfileDeltaRollbackPlan,
    pub verification_report: ModProfileDeltaVerificationReport,
}

/// Error returned by planning, verification, application, rollback, or serialization APIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModProfileDeltaError {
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
    InvalidProfileId {
        profile_id: String,
        detail: String,
    },
    InvalidModId {
        mod_id: String,
        detail: String,
    },
    InvalidModVersion {
        mod_id: String,
        version: String,
        detail: String,
    },
    InvalidProfileField {
        field: &'static str,
        detail: String,
    },
    InvalidRevision {
        revision: u64,
        detail: String,
    },
    EmptyProfileSet,
    DanglingProfileReference {
        role: &'static str,
        profile_id: String,
    },
    DuplicatePriorityInProfile {
        profile_id: String,
        priority: u32,
        first_mod_id: String,
        second_mod_id: String,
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
        report: Box<ModProfileDeltaDiagnosticReport>,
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

impl fmt::Display for ModProfileDeltaError {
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
            Self::InvalidProfileId { profile_id, detail } => {
                write!(f, "invalid profile_id '{profile_id}': {detail}")
            }
            Self::InvalidModId { mod_id, detail } => {
                write!(f, "invalid mod_id '{mod_id}': {detail}")
            }
            Self::InvalidModVersion {
                mod_id,
                version,
                detail,
            } => write!(
                f,
                "invalid declared_version '{version}' for mod '{mod_id}': {detail}"
            ),
            Self::InvalidProfileField { field, detail } => {
                write!(f, "invalid field '{field}': {detail}")
            }
            Self::InvalidRevision { revision, detail } => {
                write!(f, "invalid revision {revision}: {detail}")
            }
            Self::EmptyProfileSet => {
                write!(f, "mod profile set must contain at least one profile")
            }
            Self::DanglingProfileReference { role, profile_id } => {
                write!(
                    f,
                    "dangling {role} reference to missing profile '{profile_id}'"
                )
            }
            Self::DuplicatePriorityInProfile {
                profile_id,
                priority,
                first_mod_id,
                second_mod_id,
            } => write!(
                f,
                "duplicate priority {priority} in profile '{profile_id}' shared by '{first_mod_id}' and '{second_mod_id}'"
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
                "mod profile delta preflight failed with {} error(s) for workspace '{}'",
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

impl std::error::Error for ModProfileDeltaError {}

impl From<ModProfileDeltaError> for AssetError {
    fn from(value: ModProfileDeltaError) -> Self {
        AssetError::Serialize {
            message: value.to_string(),
        }
    }
}

/// Validates a canonical workspace identifier (`[A-Za-z0-9._:-]`, non-empty, bounded length).
pub fn validate_mod_profile_workspace_id(workspace_id: &str) -> Result<(), ModProfileDeltaError> {
    if workspace_id.is_empty() || workspace_id.len() > MAX_MOD_PROFILE_WORKSPACE_ID_LEN {
        return Err(ModProfileDeltaError::InvalidWorkspaceId {
            workspace_id: workspace_id.to_owned(),
            detail: format!("length must be in 1..={MAX_MOD_PROFILE_WORKSPACE_ID_LEN}"),
        });
    }
    if workspace_id.starts_with('.') || workspace_id.ends_with('.') || workspace_id.contains("..") {
        return Err(ModProfileDeltaError::InvalidWorkspaceId {
            workspace_id: workspace_id.to_owned(),
            detail: "must not start/end with '.' or contain '..'".to_owned(),
        });
    }
    if !workspace_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(ModProfileDeltaError::InvalidWorkspaceId {
            workspace_id: workspace_id.to_owned(),
            detail:
                "contains disallowed characters (allowed: ASCII alphanumeric, '.', '_', '-', ':')"
                    .to_owned(),
        });
    }
    Ok(())
}

/// Validates a canonical profile identifier (`[a-z0-9][a-z0-9_-]{0,63}`), aligned with `mod_profile_store`.
pub fn validate_mod_profile_id(profile_id: &str) -> Result<(), ModProfileDeltaError> {
    let bytes = profile_id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_MOD_PROFILE_ID_LEN {
        return Err(ModProfileDeltaError::InvalidProfileId {
            profile_id: profile_id.to_owned(),
            detail: format!("length must be in 1..={MAX_MOD_PROFILE_ID_LEN}"),
        });
    }
    if profile_id.contains("..")
        || profile_id.contains('/')
        || profile_id.contains('\\')
        || profile_id.contains('\0')
    {
        return Err(ModProfileDeltaError::InvalidProfileId {
            profile_id: profile_id.to_owned(),
            detail: "must not contain path traversal or separator characters".to_owned(),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ModProfileDeltaError::InvalidProfileId {
            profile_id: profile_id.to_owned(),
            detail: "must start with a lowercase ASCII alphanumeric character".to_owned(),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err(ModProfileDeltaError::InvalidProfileId {
            profile_id: profile_id.to_owned(),
            detail: "allowed characters are lowercase ASCII [a-z0-9_-]".to_owned(),
        });
    }
    Ok(())
}

/// Validates a mod config override key (`[a-z0-9._-]`, non-empty, no leading/trailing `.` or `..`).
pub fn validate_mod_profile_override_key(key: &str) -> Result<(), ModProfileDeltaError> {
    if key.is_empty() || key.len() > MAX_MOD_PROFILE_OVERRIDE_KEY_LEN {
        return Err(ModProfileDeltaError::InvalidProfileField {
            field: "mod.config_overrides",
            detail: format!(
                "override key '{key}' length must be in 1..={MAX_MOD_PROFILE_OVERRIDE_KEY_LEN}"
            ),
        });
    }
    if key.starts_with('.') || key.ends_with('.') || key.contains("..") {
        return Err(ModProfileDeltaError::InvalidProfileField {
            field: "mod.config_overrides",
            detail: format!("override key '{key}' must not start/end with '.' or contain '..'"),
        });
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ModProfileDeltaError::InvalidProfileField {
            field: "mod.config_overrides",
            detail: format!(
                "override key '{key}' must contain only lowercase ASCII, digits, '.', '_', or '-'"
            ),
        });
    }
    Ok(())
}

fn validate_tags(field: &'static str, tags: &BTreeSet<String>) -> Result<(), ModProfileDeltaError> {
    if tags.len() > MAX_MOD_PROFILE_TAGS {
        return Err(ModProfileDeltaError::LimitExceeded {
            field,
            actual: tags.len(),
            max_allowed: MAX_MOD_PROFILE_TAGS,
        });
    }
    for tag in tags {
        if tag.is_empty()
            || tag.len() > MAX_MOD_PROFILE_TAG_LEN
            || tag.trim() != tag
            || !tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err(ModProfileDeltaError::InvalidProfileField {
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
) -> Result<(), ModProfileDeltaError> {
    if metadata.len() > MAX_MOD_PROFILE_METADATA_ENTRIES {
        return Err(ModProfileDeltaError::LimitExceeded {
            field,
            actual: metadata.len(),
            max_allowed: MAX_MOD_PROFILE_METADATA_ENTRIES,
        });
    }
    for (k, v) in metadata {
        if k.is_empty()
            || k.len() > MAX_MOD_PROFILE_METADATA_KEY_LEN
            || k.trim() != k
            || k.chars().any(char::is_control)
        {
            return Err(ModProfileDeltaError::InvalidProfileField {
                field,
                detail: format!("invalid metadata key '{k}'"),
            });
        }
        if v.len() > MAX_MOD_PROFILE_METADATA_VALUE_LEN
            || v.trim() != v
            || v.chars().any(char::is_control)
        {
            return Err(ModProfileDeltaError::InvalidProfileField {
                field,
                detail: format!("invalid metadata value for key '{k}'"),
            });
        }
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

fn encode_mod_entry(out: &mut Vec<u8>, entry: &ModProfileModEntry) {
    push_str(out, entry.mod_id.as_str());
    push_bool(out, entry.enabled);
    push_bool(out, entry.pinned);
    push_u32(out, entry.priority);
    push_str(out, &entry.declared_version);
    push_u32(out, u32::try_from(entry.tags.len()).unwrap_or(u32::MAX));
    for tag in &entry.tags {
        push_str(out, tag);
    }
    push_u32(
        out,
        u32::try_from(entry.config_overrides.len()).unwrap_or(u32::MAX),
    );
    for (k, v) in &entry.config_overrides {
        push_str(out, k);
        push_str(out, v);
    }
}

fn encode_profile_record(out: &mut Vec<u8>, record: &ModProfileRecord) {
    push_str(out, &record.profile_id);
    push_str(out, &record.display_name);
    push_str(out, &record.description);
    push_u8(out, record.protection.tag_byte());
    push_u32(out, u32::try_from(record.tags.len()).unwrap_or(u32::MAX));
    for tag in &record.tags {
        push_str(out, tag);
    }
    push_u32(
        out,
        u32::try_from(record.metadata.len()).unwrap_or(u32::MAX),
    );
    for (k, v) in &record.metadata {
        push_str(out, k);
        push_str(out, v);
    }
    push_u32(out, u32::try_from(record.mods.len()).unwrap_or(u32::MAX));
    for (mod_id, entry) in &record.mods {
        push_str(out, mod_id.as_str());
        encode_mod_entry(out, entry);
    }
}

fn encode_stats(out: &mut Vec<u8>, stats: &ModProfileDeltaStats) {
    push_bool(out, stats.default_profile_changed);
    push_bool(out, stats.active_profile_changed);
    push_u32(out, stats.added_profiles);
    push_u32(out, stats.updated_profiles);
    push_u32(out, stats.removed_profiles);
    push_u32(out, stats.core_mods_added);
    push_u32(out, stats.core_mods_removed);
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
) -> Result<(), ModProfileDeltaError> {
    out.clear();
    let rendered = ron::ser::to_string_pretty(value, canonical_ron_config()).map_err(|err| {
        ModProfileDeltaError::Serialize {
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

fn check_payload_size(raw: &str) -> Result<(), ModProfileDeltaError> {
    if raw.len() > MAX_MOD_PROFILE_DELTA_BYTES {
        return Err(ModProfileDeltaError::PayloadTooLarge {
            max_bytes: MAX_MOD_PROFILE_DELTA_BYTES,
            actual_bytes: raw.len(),
        });
    }
    Ok(())
}

impl ModProfileSetSnapshot {
    #[must_use]
    pub fn builder(workspace_id: impl Into<String>, revision: u64) -> ModProfileSetSnapshotBuilder {
        ModProfileSetSnapshotBuilder::new(workspace_id, revision)
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.workspace_id);
        push_u64(out, self.revision);
        push_str(out, &self.default_profile_id);
        push_str(out, &self.active_profile_id);
        push_u32(out, u32::try_from(self.profiles.len()).unwrap_or(u32::MAX));
        for (id, record) in &self.profiles {
            push_str(out, id);
            encode_profile_record(out, record);
        }
        push_u32(
            out,
            u32::try_from(self.core_mod_ids.len()).unwrap_or(u32::MAX),
        );
        for core_id in &self.core_mod_ids {
            push_str(out, core_id.as_str());
        }
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        blake3_domain_digest(MOD_PROFILE_SET_SNAPSHOT_DIGEST_DOMAIN, scratch)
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

    #[must_use]
    pub fn active_profile(&self) -> Option<&ModProfileRecord> {
        self.profiles.get(&self.active_profile_id)
    }

    #[must_use]
    pub fn default_profile(&self) -> Option<&ModProfileRecord> {
        self.profiles.get(&self.default_profile_id)
    }

    pub fn validate_integrity(&self) -> Result<(), ModProfileDeltaError> {
        if self.schema_version != MOD_PROFILE_DELTA_SCHEMA_VERSION {
            return Err(ModProfileDeltaError::UnsupportedSchemaVersion {
                kind: "ModProfileSetSnapshot",
                expected: MOD_PROFILE_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        validate_mod_profile_workspace_id(&self.workspace_id)?;
        if self.revision == 0 {
            return Err(ModProfileDeltaError::InvalidRevision {
                revision: self.revision,
                detail: "snapshot revision must be >= 1".to_owned(),
            });
        }
        if self.profiles.is_empty() {
            return Err(ModProfileDeltaError::EmptyProfileSet);
        }
        if self.profiles.len() > MAX_MOD_PROFILES_PER_SET {
            return Err(ModProfileDeltaError::LimitExceeded {
                field: "profiles",
                actual: self.profiles.len(),
                max_allowed: MAX_MOD_PROFILES_PER_SET,
            });
        }
        validate_mod_profile_id(&self.default_profile_id)?;
        validate_mod_profile_id(&self.active_profile_id)?;
        for (key, record) in &self.profiles {
            validate_mod_profile_id(key)?;
            record.validate()?;
            if key != &record.profile_id {
                return Err(ModProfileDeltaError::InvalidProfileField {
                    field: "profiles",
                    detail: format!(
                        "map key '{key}' does not match record.profile_id '{}'",
                        record.profile_id
                    ),
                });
            }
        }
        if !self.profiles.contains_key(&self.default_profile_id) {
            return Err(ModProfileDeltaError::DanglingProfileReference {
                role: "default_profile_id",
                profile_id: self.default_profile_id.clone(),
            });
        }
        if !self.profiles.contains_key(&self.active_profile_id) {
            return Err(ModProfileDeltaError::DanglingProfileReference {
                role: "active_profile_id",
                profile_id: self.active_profile_id.clone(),
            });
        }
        for core_id in &self.core_mod_ids {
            if !is_valid_mod_id(core_id.as_str()) {
                return Err(ModProfileDeltaError::InvalidModId {
                    mod_id: core_id.as_str().to_owned(),
                    detail: "core_mod_id violates `[a-z0-9][a-z0-9._-]{1,63}`".to_owned(),
                });
            }
        }
        let mut scratch = Vec::with_capacity(512);
        let actual = self.compute_digest_blake3_into(&mut scratch);
        if actual != self.snapshot_digest_blake3 {
            return Err(ModProfileDeltaError::DigestMismatch {
                kind: "ModProfileSetSnapshot",
                expected: encode_hex32(&self.snapshot_digest_blake3),
                actual: encode_hex32(&actual),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), ModProfileDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModProfileDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModProfileDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self = ron::from_str(raw).map_err(|err| ModProfileDeltaError::Deserialize {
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

    pub fn from_json_str(raw: &str) -> Result<Self, ModProfileDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_snapshot()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| ModProfileDeltaError::Deserialize { detail })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

impl ModProfileDeltaPatch {
    pub fn encode_payload_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        match &self.default_profile_delta {
            Some(delta) => {
                push_u8(out, 1);
                push_str(out, &delta.before);
                push_str(out, &delta.after);
            }
            None => push_u8(out, 0),
        }
        match &self.active_profile_delta {
            Some(delta) => {
                push_u8(out, 1);
                push_str(out, &delta.before);
                push_str(out, &delta.after);
            }
            None => push_u8(out, 0),
        }
        push_u32(
            out,
            u32::try_from(self.profile_deltas.len()).unwrap_or(u32::MAX),
        );
        for delta in &self.profile_deltas {
            push_str(out, &delta.profile_id);
            match &delta.op {
                ModProfileRecordDeltaOp::Add { after } => {
                    push_u8(out, 1);
                    encode_profile_record(out, after);
                }
                ModProfileRecordDeltaOp::Update { before, after } => {
                    push_u8(out, 2);
                    encode_profile_record(out, before);
                    encode_profile_record(out, after);
                }
                ModProfileRecordDeltaOp::Remove { before } => {
                    push_u8(out, 3);
                    encode_profile_record(out, before);
                }
            }
        }
        push_u32(
            out,
            u32::try_from(self.core_mod_deltas.len()).unwrap_or(u32::MAX),
        );
        for delta in &self.core_mod_deltas {
            push_str(out, delta.mod_id.as_str());
            push_u8(out, delta.op.tag_byte());
        }
    }

    pub fn compute_payload_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_payload_canonical_bytes_into(scratch);
        blake3_domain_digest(MOD_PROFILE_DELTA_PAYLOAD_DIGEST_DOMAIN, scratch)
    }

    pub fn encode_envelope_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.workspace_id);
        push_u64(out, self.base_revision);
        push_u64(out, self.target_revision);
        out.extend_from_slice(&self.base_digest_blake3);
        out.extend_from_slice(&self.target_digest_blake3);
        encode_stats(out, &self.stats);
        out.extend_from_slice(&self.payload_digest_blake3);
    }

    pub fn compute_patch_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_envelope_canonical_bytes_into(scratch);
        blake3_domain_digest(MOD_PROFILE_DELTA_PATCH_DIGEST_DOMAIN, scratch)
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
    pub fn recompute_stats(&self) -> ModProfileDeltaStats {
        let default_profile_changed = self.default_profile_delta.is_some();
        let active_profile_changed = self.active_profile_delta.is_some();
        let mut added_profiles = 0u32;
        let mut updated_profiles = 0u32;
        let mut removed_profiles = 0u32;
        for delta in &self.profile_deltas {
            match delta.op {
                ModProfileRecordDeltaOp::Add { .. } => added_profiles += 1,
                ModProfileRecordDeltaOp::Update { .. } => updated_profiles += 1,
                ModProfileRecordDeltaOp::Remove { .. } => removed_profiles += 1,
            }
        }
        let mut core_mods_added = 0u32;
        let mut core_mods_removed = 0u32;
        for delta in &self.core_mod_deltas {
            match delta.op {
                ModProfileCoreModDeltaOp::Add => core_mods_added += 1,
                ModProfileCoreModDeltaOp::Remove => core_mods_removed += 1,
            }
        }
        let total_operations = u32::from(default_profile_changed)
            + u32::from(active_profile_changed)
            + added_profiles
            + updated_profiles
            + removed_profiles
            + core_mods_added
            + core_mods_removed;
        ModProfileDeltaStats {
            default_profile_changed,
            active_profile_changed,
            added_profiles,
            updated_profiles,
            removed_profiles,
            core_mods_added,
            core_mods_removed,
            total_operations,
        }
    }

    pub fn validate_integrity(&self) -> Result<(), ModProfileDeltaError> {
        if self.schema_version != MOD_PROFILE_DELTA_SCHEMA_VERSION {
            return Err(ModProfileDeltaError::UnsupportedSchemaVersion {
                kind: "ModProfileDeltaPatch",
                expected: MOD_PROFILE_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        validate_mod_profile_workspace_id(&self.workspace_id)?;
        let mut scratch = Vec::with_capacity(512);
        let actual_payload = self.compute_payload_digest_blake3_into(&mut scratch);
        if actual_payload != self.payload_digest_blake3 {
            return Err(ModProfileDeltaError::DigestMismatch {
                kind: "ModProfileDeltaPatch.payload",
                expected: encode_hex32(&self.payload_digest_blake3),
                actual: encode_hex32(&actual_payload),
            });
        }
        let actual_patch = self.compute_patch_digest_blake3_into(&mut scratch);
        if actual_patch != self.patch_digest_blake3 {
            return Err(ModProfileDeltaError::DigestMismatch {
                kind: "ModProfileDeltaPatch.envelope",
                expected: encode_hex32(&self.patch_digest_blake3),
                actual: encode_hex32(&actual_patch),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), ModProfileDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModProfileDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModProfileDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self = ron::from_str(raw).map_err(|err| ModProfileDeltaError::Deserialize {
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

    pub fn from_json_str(raw: &str) -> Result<Self, ModProfileDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_patch()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| ModProfileDeltaError::Deserialize { detail })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

impl ModProfileDeltaRollbackPlan {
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
        blake3_domain_digest(MOD_PROFILE_DELTA_ROLLBACK_DIGEST_DOMAIN, scratch)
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

    pub fn validate_integrity(&self) -> Result<(), ModProfileDeltaError> {
        if self.schema_version != MOD_PROFILE_DELTA_SCHEMA_VERSION {
            return Err(ModProfileDeltaError::UnsupportedSchemaVersion {
                kind: "ModProfileDeltaRollbackPlan",
                expected: MOD_PROFILE_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        validate_mod_profile_workspace_id(&self.workspace_id)?;
        self.inverse_patch.validate_integrity()?;
        let mut scratch = Vec::with_capacity(256);
        let actual = self.compute_digest_blake3_into(&mut scratch);
        if actual != self.rollback_digest_blake3 {
            return Err(ModProfileDeltaError::DigestMismatch {
                kind: "ModProfileDeltaRollbackPlan",
                expected: encode_hex32(&self.rollback_digest_blake3),
                actual: encode_hex32(&actual),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), ModProfileDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModProfileDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModProfileDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self = ron::from_str(raw).map_err(|err| ModProfileDeltaError::Deserialize {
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

    pub fn from_json_str(raw: &str) -> Result<Self, ModProfileDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_rollback_plan()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| ModProfileDeltaError::Deserialize { detail })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

impl ModProfileDeltaVerificationReport {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.workspace_id);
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
        blake3_domain_digest(MOD_PROFILE_DELTA_VERIFICATION_DIGEST_DOMAIN, scratch)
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

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), ModProfileDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModProfileDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModProfileDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self = ron::from_str(raw).map_err(|err| ModProfileDeltaError::Deserialize {
            detail: err.to_string(),
        })?;
        if !parsed.verify_self_digest() {
            return Err(ModProfileDeltaError::DigestMismatch {
                kind: "ModProfileDeltaVerificationReport",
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

    pub fn from_json_str(raw: &str) -> Result<Self, ModProfileDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_verification_report()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| ModProfileDeltaError::Deserialize { detail })?;
        if !parsed.verify_self_digest() {
            return Err(ModProfileDeltaError::DigestMismatch {
                kind: "ModProfileDeltaVerificationReport",
                expected: encode_hex32(&parsed.report_digest_blake3),
                actual: encode_hex32(&parsed.compute_digest_blake3_into(&mut Vec::new())),
            });
        }
        Ok(parsed)
    }
}

impl ModProfileDeltaDiagnosticReport {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.workspace_id);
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
        blake3_domain_digest(MOD_PROFILE_DELTA_DIAGNOSTIC_DIGEST_DOMAIN, scratch)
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
    pub fn has_code(&self, code: ModProfileDeltaDiagnosticCode) -> bool {
        self.diagnostics.iter().any(|d| d.code == code)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), ModProfileDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModProfileDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModProfileDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self = ron::from_str(raw).map_err(|err| ModProfileDeltaError::Deserialize {
            detail: err.to_string(),
        })?;
        if !parsed.verify_self_digest() {
            return Err(ModProfileDeltaError::DigestMismatch {
                kind: "ModProfileDeltaDiagnosticReport",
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

    pub fn from_json_str(raw: &str) -> Result<Self, ModProfileDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_diagnostic_report()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| ModProfileDeltaError::Deserialize { detail })?;
        if !parsed.verify_self_digest() {
            return Err(ModProfileDeltaError::DigestMismatch {
                kind: "ModProfileDeltaDiagnosticReport",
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
pub fn plan_mod_profile_delta(
    base: &ModProfileSetSnapshot,
    target: &ModProfileSetSnapshot,
) -> Result<ModProfileDeltaPatch, ModProfileDeltaError> {
    base.validate_integrity()?;
    target.validate_integrity()?;
    if base.workspace_id != target.workspace_id {
        return Err(ModProfileDeltaError::WorkspaceIdMismatch {
            base: base.workspace_id.clone(),
            target: target.workspace_id.clone(),
        });
    }
    Ok(build_patch_unchecked(base, target))
}

/// Computes both the forward delta patch and its paired single-step rollback plan.
pub fn plan_mod_profile_delta_with_rollback(
    base: &ModProfileSetSnapshot,
    target: &ModProfileSetSnapshot,
) -> Result<(ModProfileDeltaPatch, ModProfileDeltaRollbackPlan), ModProfileDeltaError> {
    let forward = plan_mod_profile_delta(base, target)?;
    let rollback = build_rollback_plan_unchecked(base, target);
    Ok((forward, rollback))
}

/// Builds a sealed rollback plan that reverts `target` back to `base`.
pub fn build_mod_profile_rollback_plan(
    base: &ModProfileSetSnapshot,
    target: &ModProfileSetSnapshot,
) -> Result<ModProfileDeltaRollbackPlan, ModProfileDeltaError> {
    base.validate_integrity()?;
    target.validate_integrity()?;
    if base.workspace_id != target.workspace_id {
        return Err(ModProfileDeltaError::WorkspaceIdMismatch {
            base: base.workspace_id.clone(),
            target: target.workspace_id.clone(),
        });
    }
    Ok(build_rollback_plan_unchecked(base, target))
}

fn build_patch_unchecked(
    base: &ModProfileSetSnapshot,
    target: &ModProfileSetSnapshot,
) -> ModProfileDeltaPatch {
    let default_profile_delta = if base.default_profile_id != target.default_profile_id {
        Some(ModProfileScalarDelta {
            before: base.default_profile_id.clone(),
            after: target.default_profile_id.clone(),
        })
    } else {
        None
    };

    let active_profile_delta = if base.active_profile_id != target.active_profile_id {
        Some(ModProfileScalarDelta {
            before: base.active_profile_id.clone(),
            after: target.active_profile_id.clone(),
        })
    } else {
        None
    };

    let mut all_profile_ids: BTreeSet<&str> = BTreeSet::new();
    for id in base.profiles.keys() {
        all_profile_ids.insert(id.as_str());
    }
    for id in target.profiles.keys() {
        all_profile_ids.insert(id.as_str());
    }

    let mut profile_deltas = Vec::new();
    for profile_id in all_profile_ids {
        match (
            base.profiles.get(profile_id),
            target.profiles.get(profile_id),
        ) {
            (None, Some(after)) => profile_deltas.push(ModProfileRecordDelta {
                profile_id: profile_id.to_owned(),
                op: ModProfileRecordDeltaOp::Add {
                    after: after.clone(),
                },
            }),
            (Some(before), Some(after)) if before != after => {
                profile_deltas.push(ModProfileRecordDelta {
                    profile_id: profile_id.to_owned(),
                    op: ModProfileRecordDeltaOp::Update {
                        before: before.clone(),
                        after: after.clone(),
                    },
                });
            }
            (Some(before), None) => profile_deltas.push(ModProfileRecordDelta {
                profile_id: profile_id.to_owned(),
                op: ModProfileRecordDeltaOp::Remove {
                    before: before.clone(),
                },
            }),
            _ => {}
        }
    }

    let mut all_core_mods: BTreeSet<&ModId> = BTreeSet::new();
    for id in &base.core_mod_ids {
        all_core_mods.insert(id);
    }
    for id in &target.core_mod_ids {
        all_core_mods.insert(id);
    }

    let mut core_mod_deltas = Vec::new();
    for mod_id in all_core_mods {
        let in_base = base.core_mod_ids.contains(mod_id);
        let in_target = target.core_mod_ids.contains(mod_id);
        if !in_base && in_target {
            core_mod_deltas.push(ModProfileCoreModDelta {
                mod_id: mod_id.clone(),
                op: ModProfileCoreModDeltaOp::Add,
            });
        } else if in_base && !in_target {
            core_mod_deltas.push(ModProfileCoreModDelta {
                mod_id: mod_id.clone(),
                op: ModProfileCoreModDeltaOp::Remove,
            });
        }
    }

    let mut patch = ModProfileDeltaPatch {
        schema_version: MOD_PROFILE_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        base_revision: base.revision,
        target_revision: target.revision,
        base_digest_blake3: base.snapshot_digest_blake3,
        target_digest_blake3: target.snapshot_digest_blake3,
        default_profile_delta,
        active_profile_delta,
        profile_deltas,
        core_mod_deltas,
        stats: ModProfileDeltaStats::default(),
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
    base: &ModProfileSetSnapshot,
    target: &ModProfileSetSnapshot,
) -> ModProfileDeltaRollbackPlan {
    let inverse_patch = build_patch_unchecked(target, base);
    let mut plan = ModProfileDeltaRollbackPlan {
        schema_version: MOD_PROFILE_DELTA_SCHEMA_VERSION,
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

/// Runs a zero-side-effect offline preflight check with default options.
#[must_use]
pub fn preflight_mod_profile_delta(
    base: &ModProfileSetSnapshot,
    patch: &ModProfileDeltaPatch,
) -> ModProfileDeltaDiagnosticReport {
    preflight_mod_profile_delta_with_options(
        base,
        patch,
        &ModProfileDeltaPreflightOptions::default(),
    )
}

/// Runs a zero-side-effect offline preflight check with explicit policy options.
#[must_use]
pub fn preflight_mod_profile_delta_with_options(
    base: &ModProfileSetSnapshot,
    patch: &ModProfileDeltaPatch,
    options: &ModProfileDeltaPreflightOptions,
) -> ModProfileDeltaDiagnosticReport {
    let (report, _) = evaluate_preflight(base, patch, options);
    report
}

/// Alias for [`preflight_mod_profile_delta`] matching sibling `diagnose_*` modules.
#[must_use]
pub fn diagnose_mod_profile_delta(
    base: &ModProfileSetSnapshot,
    patch: &ModProfileDeltaPatch,
) -> ModProfileDeltaDiagnosticReport {
    preflight_mod_profile_delta(base, patch)
}

/// Alias for [`preflight_mod_profile_delta_with_options`] matching sibling `diagnose_*` modules.
#[must_use]
pub fn diagnose_mod_profile_delta_with_options(
    base: &ModProfileSetSnapshot,
    patch: &ModProfileDeltaPatch,
    options: &ModProfileDeltaPreflightOptions,
) -> ModProfileDeltaDiagnosticReport {
    preflight_mod_profile_delta_with_options(base, patch, options)
}

/// Verifies `patch` against `base` using default options and returns a sealed verification receipt.
pub fn verify_mod_profile_delta(
    base: &ModProfileSetSnapshot,
    patch: &ModProfileDeltaPatch,
) -> Result<ModProfileDeltaVerificationReport, ModProfileDeltaError> {
    verify_mod_profile_delta_with_options(base, patch, &ModProfileDeltaPreflightOptions::default())
}

/// Verifies `patch` against `base` with explicit options and returns a sealed verification receipt.
pub fn verify_mod_profile_delta_with_options(
    base: &ModProfileSetSnapshot,
    patch: &ModProfileDeltaPatch,
    options: &ModProfileDeltaPreflightOptions,
) -> Result<ModProfileDeltaVerificationReport, ModProfileDeltaError> {
    let (diag_report, candidate) = evaluate_preflight(base, patch, options);
    if !diag_report.passed {
        return Err(ModProfileDeltaError::PreflightFailed {
            report: Box::new(diag_report),
        });
    }
    let _candidate = candidate.ok_or_else(|| ModProfileDeltaError::PreflightFailed {
        report: Box::new(diag_report.clone()),
    })?;
    Ok(build_verification_report(base, patch))
}

/// Atomically verifies and applies `patch` in-place to `snapshot` using default options.
/// On any failure, `snapshot` is left completely untouched.
pub fn apply_mod_profile_delta(
    snapshot: &mut ModProfileSetSnapshot,
    patch: &ModProfileDeltaPatch,
) -> Result<ModProfileDeltaApplyOutcome, ModProfileDeltaError> {
    apply_mod_profile_delta_with_options(
        snapshot,
        patch,
        &ModProfileDeltaPreflightOptions::default(),
    )
}

/// Atomically verifies and applies `patch` in-place to `snapshot` with explicit options.
/// On any failure, `snapshot` is left completely untouched.
pub fn apply_mod_profile_delta_with_options(
    snapshot: &mut ModProfileSetSnapshot,
    patch: &ModProfileDeltaPatch,
    options: &ModProfileDeltaPreflightOptions,
) -> Result<ModProfileDeltaApplyOutcome, ModProfileDeltaError> {
    let outcome = apply_mod_profile_delta_cloned_with_options(snapshot, patch, options)?;
    *snapshot = outcome.applied_snapshot.clone();
    Ok(outcome)
}

/// Verifies and applies `patch` to a clone of `base` using default options.
pub fn apply_mod_profile_delta_cloned(
    base: &ModProfileSetSnapshot,
    patch: &ModProfileDeltaPatch,
) -> Result<ModProfileDeltaApplyOutcome, ModProfileDeltaError> {
    apply_mod_profile_delta_cloned_with_options(
        base,
        patch,
        &ModProfileDeltaPreflightOptions::default(),
    )
}

/// Verifies and applies `patch` to a clone of `base` with explicit options.
pub fn apply_mod_profile_delta_cloned_with_options(
    base: &ModProfileSetSnapshot,
    patch: &ModProfileDeltaPatch,
    options: &ModProfileDeltaPreflightOptions,
) -> Result<ModProfileDeltaApplyOutcome, ModProfileDeltaError> {
    let (diag_report, candidate) = evaluate_preflight(base, patch, options);
    if !diag_report.passed {
        return Err(ModProfileDeltaError::PreflightFailed {
            report: Box::new(diag_report),
        });
    }
    let applied_snapshot = candidate.ok_or_else(|| ModProfileDeltaError::PreflightFailed {
        report: Box::new(diag_report),
    })?;
    let rollback_plan = build_rollback_plan_unchecked(base, &applied_snapshot);
    let verification_report = build_verification_report(base, patch);
    Ok(ModProfileDeltaApplyOutcome {
        applied_snapshot,
        rollback_plan,
        verification_report,
    })
}

/// Atomically verifies and applies a [`ModProfileDeltaRollbackPlan`] in-place to `snapshot`.
/// On any failure, `snapshot` is left completely untouched.
pub fn apply_mod_profile_delta_rollback(
    snapshot: &mut ModProfileSetSnapshot,
    rollback: &ModProfileDeltaRollbackPlan,
) -> Result<ModProfileDeltaVerificationReport, ModProfileDeltaError> {
    let (restored, report) = apply_mod_profile_delta_rollback_cloned(snapshot, rollback)?;
    *snapshot = restored;
    Ok(report)
}

/// Verifies and applies a [`ModProfileDeltaRollbackPlan`] to a clone of `current`.
pub fn apply_mod_profile_delta_rollback_cloned(
    current: &ModProfileSetSnapshot,
    rollback: &ModProfileDeltaRollbackPlan,
) -> Result<(ModProfileSetSnapshot, ModProfileDeltaVerificationReport), ModProfileDeltaError> {
    rollback.validate_integrity()?;
    current.validate_integrity()?;
    if current.workspace_id != rollback.workspace_id {
        return Err(ModProfileDeltaError::WorkspaceIdMismatch {
            base: current.workspace_id.clone(),
            target: rollback.workspace_id.clone(),
        });
    }
    if current.snapshot_digest_blake3 != rollback.expected_current_digest_blake3 {
        return Err(ModProfileDeltaError::DigestMismatch {
            kind: "ModProfileDeltaRollbackPlan.expected_current",
            expected: encode_hex32(&rollback.expected_current_digest_blake3),
            actual: encode_hex32(&current.snapshot_digest_blake3),
        });
    }
    let rollback_options = ModProfileDeltaPreflightOptions::for_rollback();
    let outcome = apply_mod_profile_delta_cloned_with_options(
        current,
        &rollback.inverse_patch,
        &rollback_options,
    )?;
    if outcome.applied_snapshot.snapshot_digest_blake3 != rollback.restored_digest_blake3 {
        return Err(ModProfileDeltaError::DigestMismatch {
            kind: "ModProfileDeltaRollbackPlan.restored",
            expected: encode_hex32(&rollback.restored_digest_blake3),
            actual: encode_hex32(&outcome.applied_snapshot.snapshot_digest_blake3),
        });
    }
    Ok((outcome.applied_snapshot, outcome.verification_report))
}

fn build_verification_report(
    base: &ModProfileSetSnapshot,
    patch: &ModProfileDeltaPatch,
) -> ModProfileDeltaVerificationReport {
    let mut report = ModProfileDeltaVerificationReport {
        schema_version: MOD_PROFILE_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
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
    diagnostics: &mut Vec<ModProfileDeltaDiagnostic>,
    severity: ModProfileDeltaDiagnosticSeverity,
    code: ModProfileDeltaDiagnosticCode,
    target_key: Option<&str>,
    message: impl Into<String>,
) {
    diagnostics.push(ModProfileDeltaDiagnostic {
        severity,
        code,
        target_key: target_key.map(ToOwned::to_owned),
        message: message.into(),
    });
}

fn push_validation_err_diag(
    diagnostics: &mut Vec<ModProfileDeltaDiagnostic>,
    target_key: Option<&str>,
    err: &ModProfileDeltaError,
) {
    let code = match err {
        ModProfileDeltaError::InvalidProfileId { .. } => {
            ModProfileDeltaDiagnosticCode::InvalidProfileId
        }
        ModProfileDeltaError::InvalidModId { .. } => ModProfileDeltaDiagnosticCode::InvalidModId,
        ModProfileDeltaError::InvalidModVersion { .. } => {
            ModProfileDeltaDiagnosticCode::InvalidModVersion
        }
        ModProfileDeltaError::DuplicatePriorityInProfile { .. } => {
            ModProfileDeltaDiagnosticCode::DuplicatePriorityInProfile
        }
        ModProfileDeltaError::LimitExceeded { .. } => ModProfileDeltaDiagnosticCode::LimitExceeded,
        _ => ModProfileDeltaDiagnosticCode::InvalidProfileField,
    };
    push_diag(
        diagnostics,
        ModProfileDeltaDiagnosticSeverity::Error,
        code,
        target_key,
        err.to_string(),
    );
}

fn check_core_mod_guards_on_profile_update(
    profile_id: &str,
    before: &ModProfileRecord,
    after: &ModProfileRecord,
    core_mods: &BTreeSet<ModId>,
    options: &ModProfileDeltaPreflightOptions,
    diagnostics: &mut Vec<ModProfileDeltaDiagnostic>,
) {
    for core_id in core_mods {
        if let Some(prev_entry) = before.mods.get(core_id) {
            match after.mods.get(core_id) {
                None => {
                    if !options.is_core_mod_mutation_approved(core_id) {
                        push_diag(
                            diagnostics,
                            ModProfileDeltaDiagnosticSeverity::Error,
                            ModProfileDeltaDiagnosticCode::CoreModMutationDenied,
                            Some(core_id.as_str()),
                            format!(
                                "core mod '{}' cannot be removed from profile '{}' without explicit approval",
                                core_id.as_str(),
                                profile_id
                            ),
                        );
                    }
                }
                Some(next_entry) => {
                    if prev_entry.enabled
                        && !next_entry.enabled
                        && !options.is_core_mod_mutation_approved(core_id)
                    {
                        push_diag(
                            diagnostics,
                            ModProfileDeltaDiagnosticSeverity::Error,
                            ModProfileDeltaDiagnosticCode::CoreModMutationDenied,
                            Some(core_id.as_str()),
                            format!(
                                "core mod '{}' cannot be disabled in profile '{}' without explicit approval",
                                core_id.as_str(),
                                profile_id
                            ),
                        );
                    }
                }
            }
        }
    }
}

fn check_core_mod_guards_on_profile_remove(
    profile_id: &str,
    before: &ModProfileRecord,
    core_mods: &BTreeSet<ModId>,
    options: &ModProfileDeltaPreflightOptions,
    diagnostics: &mut Vec<ModProfileDeltaDiagnostic>,
) {
    for core_id in core_mods {
        if before.mods.get(core_id).is_some_and(|entry| entry.enabled)
            && !options.is_core_mod_mutation_approved(core_id)
        {
            push_diag(
                diagnostics,
                ModProfileDeltaDiagnosticSeverity::Error,
                ModProfileDeltaDiagnosticCode::CoreModMutationDenied,
                Some(core_id.as_str()),
                format!(
                    "removing profile '{}' drops active core mod '{}' without explicit approval",
                    profile_id,
                    core_id.as_str()
                ),
            );
        }
    }
}

#[allow(clippy::too_many_lines)]
fn evaluate_preflight(
    base: &ModProfileSetSnapshot,
    patch: &ModProfileDeltaPatch,
    options: &ModProfileDeltaPreflightOptions,
) -> (
    ModProfileDeltaDiagnosticReport,
    Option<ModProfileSetSnapshot>,
) {
    let mut diagnostics = Vec::new();
    let mut scratch = Vec::with_capacity(512);

    // 1. Schema versions & workspace identifiers.
    if base.schema_version != MOD_PROFILE_DELTA_SCHEMA_VERSION {
        push_diag(
            &mut diagnostics,
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::UnsupportedSchemaVersion,
            None,
            format!(
                "base snapshot schema_version {} != expected {}",
                base.schema_version, MOD_PROFILE_DELTA_SCHEMA_VERSION
            ),
        );
    }
    if patch.schema_version != MOD_PROFILE_DELTA_SCHEMA_VERSION {
        push_diag(
            &mut diagnostics,
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::UnsupportedSchemaVersion,
            None,
            format!(
                "patch schema_version {} != expected {}",
                patch.schema_version, MOD_PROFILE_DELTA_SCHEMA_VERSION
            ),
        );
    }
    if let Err(err) = validate_mod_profile_workspace_id(&base.workspace_id) {
        push_diag(
            &mut diagnostics,
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::InvalidWorkspaceId,
            None,
            err.to_string(),
        );
    }
    if let Err(err) = validate_mod_profile_workspace_id(&patch.workspace_id) {
        push_diag(
            &mut diagnostics,
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::InvalidWorkspaceId,
            None,
            err.to_string(),
        );
    }
    if base.workspace_id != patch.workspace_id {
        push_diag(
            &mut diagnostics,
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::WorkspaceIdMismatch,
            None,
            format!(
                "workspace_id mismatch: base='{}', patch='{}'",
                base.workspace_id, patch.workspace_id
            ),
        );
    }

    // 2. Revisions, baseline digest drift & dual-layer patch digest verification.
    if base.revision == 0 {
        push_diag(
            &mut diagnostics,
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::InvalidRevision,
            None,
            "base snapshot revision must be >= 1",
        );
    }
    if patch.target_revision == 0 {
        push_diag(
            &mut diagnostics,
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::InvalidRevision,
            None,
            "patch target_revision must be >= 1",
        );
    }
    if base.revision != patch.base_revision {
        push_diag(
            &mut diagnostics,
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::RevisionDrift,
            None,
            format!(
                "base revision drift: snapshot={}, patch.base_revision={}",
                base.revision, patch.base_revision
            ),
        );
    }
    let recomputed_stats = patch.recompute_stats();
    if options.require_strictly_increasing_revision
        && recomputed_stats.total_operations > 0
        && patch.target_revision <= patch.base_revision
    {
        push_diag(
            &mut diagnostics,
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::InvalidRevision,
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
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::SnapshotDigestMismatch,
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
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::BaseDigestDrift,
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
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::PayloadDigestMismatch,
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
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::PatchDigestMismatch,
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
            &mut diagnostics,
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::StatsMismatch,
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
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::NoOpPatchDisallowed,
            None,
            "no-op patch rejected by preflight options",
        );
    }

    // 3. Validate deltas, protection guards, and simulate candidate state.
    let mut candidate_default = base.default_profile_id.clone();
    let mut candidate_active = base.active_profile_id.clone();
    let mut candidate_profiles = base.profiles.clone();
    let mut candidate_core_mods = base.core_mod_ids.clone();

    if let Some(delta) = &patch.default_profile_delta {
        if delta.before != base.default_profile_id {
            push_diag(
                &mut diagnostics,
                ModProfileDeltaDiagnosticSeverity::Error,
                ModProfileDeltaDiagnosticCode::BeforeStateMismatch,
                Some("default_profile_id"),
                format!(
                    "default_profile_id before mismatch: base='{}', delta.before='{}'",
                    base.default_profile_id, delta.before
                ),
            );
        }
        if delta.before == delta.after {
            push_diag(
                &mut diagnostics,
                ModProfileDeltaDiagnosticSeverity::Error,
                ModProfileDeltaDiagnosticCode::InvalidProfileField,
                Some("default_profile_id"),
                "default_profile_delta must change value (before == after)",
            );
        }
        if let Err(err) = validate_mod_profile_id(&delta.after) {
            push_diag(
                &mut diagnostics,
                ModProfileDeltaDiagnosticSeverity::Error,
                ModProfileDeltaDiagnosticCode::InvalidProfileId,
                Some("default_profile_id"),
                err.to_string(),
            );
        } else {
            candidate_default = delta.after.clone();
        }
    }

    if let Some(delta) = &patch.active_profile_delta {
        if delta.before != base.active_profile_id {
            push_diag(
                &mut diagnostics,
                ModProfileDeltaDiagnosticSeverity::Error,
                ModProfileDeltaDiagnosticCode::BeforeStateMismatch,
                Some("active_profile_id"),
                format!(
                    "active_profile_id before mismatch: base='{}', delta.before='{}'",
                    base.active_profile_id, delta.before
                ),
            );
        }
        if delta.before == delta.after {
            push_diag(
                &mut diagnostics,
                ModProfileDeltaDiagnosticSeverity::Error,
                ModProfileDeltaDiagnosticCode::InvalidProfileField,
                Some("active_profile_id"),
                "active_profile_delta must change value (before == after)",
            );
        }
        if let Err(err) = validate_mod_profile_id(&delta.after) {
            push_diag(
                &mut diagnostics,
                ModProfileDeltaDiagnosticSeverity::Error,
                ModProfileDeltaDiagnosticCode::InvalidProfileId,
                Some("active_profile_id"),
                err.to_string(),
            );
        } else {
            candidate_active = delta.after.clone();
        }
    }

    // Profile deltas (strictly ascending unique profile_ids).
    let mut prev_profile_id: Option<&str> = None;
    for delta in &patch.profile_deltas {
        if let Some(prev) = prev_profile_id
            && delta.profile_id.as_str() <= prev
        {
            push_diag(
                &mut diagnostics,
                ModProfileDeltaDiagnosticSeverity::Error,
                ModProfileDeltaDiagnosticCode::UnsortedOrDuplicateDelta,
                Some(&delta.profile_id),
                format!(
                    "profile_deltas not strictly sorted/unique at profile_id '{}'",
                    delta.profile_id
                ),
            );
        }
        prev_profile_id = Some(delta.profile_id.as_str());

        if let Err(err) = validate_mod_profile_id(&delta.profile_id) {
            push_diag(
                &mut diagnostics,
                ModProfileDeltaDiagnosticSeverity::Error,
                ModProfileDeltaDiagnosticCode::InvalidProfileId,
                Some(&delta.profile_id),
                err.to_string(),
            );
        }

        match &delta.op {
            ModProfileRecordDeltaOp::Add { after } => {
                if candidate_profiles.contains_key(&delta.profile_id) {
                    push_diag(
                        &mut diagnostics,
                        ModProfileDeltaDiagnosticSeverity::Error,
                        ModProfileDeltaDiagnosticCode::DuplicateTargetOnAdd,
                        Some(&delta.profile_id),
                        format!(
                            "cannot add profile '{}' because it already exists",
                            delta.profile_id
                        ),
                    );
                }
                if after.profile_id != delta.profile_id {
                    push_diag(
                        &mut diagnostics,
                        ModProfileDeltaDiagnosticSeverity::Error,
                        ModProfileDeltaDiagnosticCode::InvalidProfileField,
                        Some(&delta.profile_id),
                        format!(
                            "profile record id '{}' mismatches delta key '{}'",
                            after.profile_id, delta.profile_id
                        ),
                    );
                }
                if let Err(err) = after.validate() {
                    push_validation_err_diag(&mut diagnostics, Some(&delta.profile_id), &err);
                }
                candidate_profiles.insert(delta.profile_id.clone(), after.clone());
            }
            ModProfileRecordDeltaOp::Update { before, after } => {
                if before == after {
                    push_diag(
                        &mut diagnostics,
                        ModProfileDeltaDiagnosticSeverity::Error,
                        ModProfileDeltaDiagnosticCode::InvalidProfileField,
                        Some(&delta.profile_id),
                        format!(
                            "update delta for profile '{}' is a no-op (before == after)",
                            delta.profile_id
                        ),
                    );
                }
                if before.profile_id != delta.profile_id || after.profile_id != delta.profile_id {
                    push_diag(
                        &mut diagnostics,
                        ModProfileDeltaDiagnosticSeverity::Error,
                        ModProfileDeltaDiagnosticCode::InvalidProfileField,
                        Some(&delta.profile_id),
                        format!(
                            "profile record id mismatch inside Update delta for '{}'",
                            delta.profile_id
                        ),
                    );
                }
                match candidate_profiles.get(&delta.profile_id) {
                    None => {
                        push_diag(
                            &mut diagnostics,
                            ModProfileDeltaDiagnosticSeverity::Error,
                            ModProfileDeltaDiagnosticCode::MissingTargetForUpdate,
                            Some(&delta.profile_id),
                            format!(
                                "cannot update profile '{}' because it does not exist in base",
                                delta.profile_id
                            ),
                        );
                    }
                    Some(existing) if existing != before => {
                        push_diag(
                            &mut diagnostics,
                            ModProfileDeltaDiagnosticSeverity::Error,
                            ModProfileDeltaDiagnosticCode::BeforeStateMismatch,
                            Some(&delta.profile_id),
                            format!(
                                "profile '{}' before state does not match base snapshot",
                                delta.profile_id
                            ),
                        );
                    }
                    Some(existing) => {
                        if existing.protection.is_protected()
                            && !options.is_locked_profile_approved(&delta.profile_id)
                        {
                            push_diag(
                                &mut diagnostics,
                                ModProfileDeltaDiagnosticSeverity::Error,
                                ModProfileDeltaDiagnosticCode::LockedProfileMutationDenied,
                                Some(&delta.profile_id),
                                format!(
                                    "protected profile '{}' ({}) cannot be modified without explicit approval",
                                    delta.profile_id,
                                    existing.protection.as_str()
                                ),
                            );
                        }
                        check_core_mod_guards_on_profile_update(
                            &delta.profile_id,
                            existing,
                            after,
                            &base.core_mod_ids,
                            options,
                            &mut diagnostics,
                        );
                    }
                }
                if let Err(err) = after.validate() {
                    push_validation_err_diag(&mut diagnostics, Some(&delta.profile_id), &err);
                }
                candidate_profiles.insert(delta.profile_id.clone(), after.clone());
            }
            ModProfileRecordDeltaOp::Remove { before } => {
                if before.profile_id != delta.profile_id {
                    push_diag(
                        &mut diagnostics,
                        ModProfileDeltaDiagnosticSeverity::Error,
                        ModProfileDeltaDiagnosticCode::InvalidProfileField,
                        Some(&delta.profile_id),
                        format!(
                            "profile record id '{}' mismatches Remove delta key '{}'",
                            before.profile_id, delta.profile_id
                        ),
                    );
                }
                match candidate_profiles.get(&delta.profile_id) {
                    None => {
                        push_diag(
                            &mut diagnostics,
                            ModProfileDeltaDiagnosticSeverity::Error,
                            ModProfileDeltaDiagnosticCode::MissingTargetForRemoval,
                            Some(&delta.profile_id),
                            format!(
                                "cannot remove profile '{}' because it does not exist in base",
                                delta.profile_id
                            ),
                        );
                    }
                    Some(existing) if existing != before => {
                        push_diag(
                            &mut diagnostics,
                            ModProfileDeltaDiagnosticSeverity::Error,
                            ModProfileDeltaDiagnosticCode::BeforeStateMismatch,
                            Some(&delta.profile_id),
                            format!(
                                "profile '{}' remove before state does not match base snapshot",
                                delta.profile_id
                            ),
                        );
                    }
                    Some(existing) => {
                        if existing.protection.is_protected()
                            && !options.is_locked_profile_approved(&delta.profile_id)
                        {
                            push_diag(
                                &mut diagnostics,
                                ModProfileDeltaDiagnosticSeverity::Error,
                                ModProfileDeltaDiagnosticCode::LockedProfileMutationDenied,
                                Some(&delta.profile_id),
                                format!(
                                    "protected profile '{}' ({}) cannot be removed without explicit approval",
                                    delta.profile_id,
                                    existing.protection.as_str()
                                ),
                            );
                        }
                        check_core_mod_guards_on_profile_remove(
                            &delta.profile_id,
                            existing,
                            &base.core_mod_ids,
                            options,
                            &mut diagnostics,
                        );
                        candidate_profiles.remove(&delta.profile_id);
                    }
                }
            }
        }
    }

    // Core mod policy deltas (strictly ascending unique mod_ids).
    let mut prev_core_mod: Option<&ModId> = None;
    for delta in &patch.core_mod_deltas {
        if let Some(prev) = prev_core_mod
            && &delta.mod_id <= prev
        {
            push_diag(
                &mut diagnostics,
                ModProfileDeltaDiagnosticSeverity::Error,
                ModProfileDeltaDiagnosticCode::UnsortedOrDuplicateDelta,
                Some(delta.mod_id.as_str()),
                format!(
                    "core_mod_deltas not strictly sorted/unique at mod_id '{}'",
                    delta.mod_id.as_str()
                ),
            );
        }
        prev_core_mod = Some(&delta.mod_id);

        if !is_valid_mod_id(delta.mod_id.as_str()) {
            push_diag(
                &mut diagnostics,
                ModProfileDeltaDiagnosticSeverity::Error,
                ModProfileDeltaDiagnosticCode::InvalidModId,
                Some(delta.mod_id.as_str()),
                format!("invalid core mod_id '{}'", delta.mod_id.as_str()),
            );
        }

        if !options.allow_core_mod_policy_change {
            push_diag(
                &mut diagnostics,
                ModProfileDeltaDiagnosticSeverity::Error,
                ModProfileDeltaDiagnosticCode::CoreModPolicyMutationDenied,
                Some(delta.mod_id.as_str()),
                format!(
                    "core_mod_ids policy change ({}) on '{}' denied by preflight options",
                    delta.op.as_str(),
                    delta.mod_id.as_str()
                ),
            );
        }

        match delta.op {
            ModProfileCoreModDeltaOp::Add => {
                if candidate_core_mods.contains(&delta.mod_id) {
                    push_diag(
                        &mut diagnostics,
                        ModProfileDeltaDiagnosticSeverity::Error,
                        ModProfileDeltaDiagnosticCode::DuplicateTargetOnAdd,
                        Some(delta.mod_id.as_str()),
                        format!(
                            "core mod '{}' is already in core_mod_ids",
                            delta.mod_id.as_str()
                        ),
                    );
                } else {
                    candidate_core_mods.insert(delta.mod_id.clone());
                }
            }
            ModProfileCoreModDeltaOp::Remove => {
                if !candidate_core_mods.remove(&delta.mod_id) {
                    push_diag(
                        &mut diagnostics,
                        ModProfileDeltaDiagnosticSeverity::Error,
                        ModProfileDeltaDiagnosticCode::MissingTargetForRemoval,
                        Some(delta.mod_id.as_str()),
                        format!(
                            "cannot remove core mod '{}' because it is not in core_mod_ids",
                            delta.mod_id.as_str()
                        ),
                    );
                }
            }
        }
    }

    // 4. Post-apply referential integrity & limits.
    if candidate_profiles.is_empty() {
        push_diag(
            &mut diagnostics,
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::EmptyProfileSet,
            None,
            "target mod profile set must contain at least one profile",
        );
    }
    if candidate_profiles.len() > MAX_MOD_PROFILES_PER_SET {
        push_diag(
            &mut diagnostics,
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::LimitExceeded,
            None,
            format!(
                "target profile count {} exceeds maximum {MAX_MOD_PROFILES_PER_SET}",
                candidate_profiles.len()
            ),
        );
    }
    if !candidate_profiles.contains_key(&candidate_default) {
        push_diag(
            &mut diagnostics,
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::DanglingDefaultProfile,
            Some(&candidate_default),
            format!("default_profile_id '{candidate_default}' does not exist in target profiles"),
        );
    }
    if !candidate_profiles.contains_key(&candidate_active) {
        push_diag(
            &mut diagnostics,
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::DanglingActiveProfile,
            Some(&candidate_active),
            format!("active_profile_id '{candidate_active}' does not exist in target profiles"),
        );
    }

    // 5. Construct candidate snapshot & verify target digest if no prior errors.
    let mut candidate_snapshot = ModProfileSetSnapshot {
        schema_version: MOD_PROFILE_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        revision: patch.target_revision,
        default_profile_id: candidate_default,
        active_profile_id: candidate_active,
        profiles: candidate_profiles,
        core_mod_ids: candidate_core_mods,
        snapshot_digest_blake3: [0u8; 32],
    };
    candidate_snapshot.snapshot_digest_blake3 =
        candidate_snapshot.compute_digest_blake3_into(&mut scratch);

    let has_pre_target_errors = diagnostics
        .iter()
        .any(|d| d.severity == ModProfileDeltaDiagnosticSeverity::Error);
    if !has_pre_target_errors
        && candidate_snapshot.snapshot_digest_blake3 != patch.target_digest_blake3
    {
        push_diag(
            &mut diagnostics,
            ModProfileDeltaDiagnosticSeverity::Error,
            ModProfileDeltaDiagnosticCode::TargetDigestMismatch,
            None,
            format!(
                "computed target snapshot digest {} != patch.target_digest {}",
                encode_hex32(&candidate_snapshot.snapshot_digest_blake3),
                encode_hex32(&patch.target_digest_blake3)
            ),
        );
    }

    let mut summary = ModProfileDeltaDiagnosticSummary::default();
    for d in &diagnostics {
        match d.severity {
            ModProfileDeltaDiagnosticSeverity::Error => summary.error_count += 1,
            ModProfileDeltaDiagnosticSeverity::Warning => summary.warning_count += 1,
            ModProfileDeltaDiagnosticSeverity::Info => summary.info_count += 1,
        }
    }
    let passed = summary.error_count == 0;
    let mut report = ModProfileDeltaDiagnosticReport {
        schema_version: MOD_PROFILE_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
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

    fn write_mod_id_set(&mut self, items: &BTreeSet<ModId>) {
        self.out.push('[');
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(item.as_str());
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

    fn write_mod_entry(&mut self, entry: &ModProfileModEntry) {
        self.out.push_str("{\"config_overrides\":");
        self.write_str_map(&entry.config_overrides);
        self.out.push_str(",\"declared_version\":");
        self.write_str(&entry.declared_version);
        self.out.push_str(",\"enabled\":");
        self.write_bool(entry.enabled);
        self.out.push_str(",\"mod_id\":");
        self.write_str(entry.mod_id.as_str());
        self.out.push_str(",\"pinned\":");
        self.write_bool(entry.pinned);
        self.out.push_str(",\"priority\":");
        self.write_u32(entry.priority);
        self.out.push_str(",\"tags\":");
        self.write_str_set(&entry.tags);
        self.out.push('}');
    }

    fn write_profile_record(&mut self, record: &ModProfileRecord) {
        self.out.push_str("{\"description\":");
        self.write_str(&record.description);
        self.out.push_str(",\"display_name\":");
        self.write_str(&record.display_name);
        self.out.push_str(",\"metadata\":");
        self.write_str_map(&record.metadata);
        self.out.push_str(",\"mods\":{");
        for (i, (mod_id, entry)) in record.mods.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(mod_id.as_str());
            self.out.push(':');
            self.write_mod_entry(entry);
        }
        self.out.push_str("},\"profile_id\":");
        self.write_str(&record.profile_id);
        self.out.push_str(",\"protection\":");
        self.write_str(record.protection.as_str());
        self.out.push_str(",\"tags\":");
        self.write_str_set(&record.tags);
        self.out.push('}');
    }

    fn write_snapshot(&mut self, snap: &ModProfileSetSnapshot) {
        self.out.push_str("{\"active_profile_id\":");
        self.write_str(&snap.active_profile_id);
        self.out.push_str(",\"core_mod_ids\":");
        self.write_mod_id_set(&snap.core_mod_ids);
        self.out.push_str(",\"default_profile_id\":");
        self.write_str(&snap.default_profile_id);
        self.out.push_str(",\"profiles\":{");
        for (i, (id, rec)) in snap.profiles.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(id);
            self.out.push(':');
            self.write_profile_record(rec);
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

    fn write_scalar_delta(&mut self, delta: Option<&ModProfileScalarDelta>) {
        match delta {
            Some(d) => {
                self.out.push_str("{\"after\":");
                self.write_str(&d.after);
                self.out.push_str(",\"before\":");
                self.write_str(&d.before);
                self.out.push('}');
            }
            None => self.out.push_str("null"),
        }
    }

    fn write_stats(&mut self, stats: &ModProfileDeltaStats) {
        self.out.push_str("{\"active_profile_changed\":");
        self.write_bool(stats.active_profile_changed);
        self.out.push_str(",\"added_profiles\":");
        self.write_u32(stats.added_profiles);
        self.out.push_str(",\"core_mods_added\":");
        self.write_u32(stats.core_mods_added);
        self.out.push_str(",\"core_mods_removed\":");
        self.write_u32(stats.core_mods_removed);
        self.out.push_str(",\"default_profile_changed\":");
        self.write_bool(stats.default_profile_changed);
        self.out.push_str(",\"removed_profiles\":");
        self.write_u32(stats.removed_profiles);
        self.out.push_str(",\"total_operations\":");
        self.write_u32(stats.total_operations);
        self.out.push_str(",\"updated_profiles\":");
        self.write_u32(stats.updated_profiles);
        self.out.push('}');
    }

    fn write_profile_delta(&mut self, delta: &ModProfileRecordDelta) {
        self.out.push_str("{\"op\":");
        match &delta.op {
            ModProfileRecordDeltaOp::Add { after } => {
                self.out.push_str("{\"Add\":{\"after\":");
                self.write_profile_record(after);
                self.out.push_str("}}");
            }
            ModProfileRecordDeltaOp::Update { before, after } => {
                self.out.push_str("{\"Update\":{\"after\":");
                self.write_profile_record(after);
                self.out.push_str(",\"before\":");
                self.write_profile_record(before);
                self.out.push_str("}}");
            }
            ModProfileRecordDeltaOp::Remove { before } => {
                self.out.push_str("{\"Remove\":{\"before\":");
                self.write_profile_record(before);
                self.out.push_str("}}");
            }
        }
        self.out.push_str(",\"profile_id\":");
        self.write_str(&delta.profile_id);
        self.out.push('}');
    }

    fn write_core_mod_delta(&mut self, delta: &ModProfileCoreModDelta) {
        self.out.push_str("{\"mod_id\":");
        self.write_str(delta.mod_id.as_str());
        self.out.push_str(",\"op\":");
        self.write_str(delta.op.as_str());
        self.out.push('}');
    }

    fn write_patch(&mut self, patch: &ModProfileDeltaPatch) {
        self.out.push_str("{\"active_profile_delta\":");
        self.write_scalar_delta(patch.active_profile_delta.as_ref());
        self.out.push_str(",\"base_digest_blake3\":");
        self.write_hex32(&patch.base_digest_blake3);
        self.out.push_str(",\"base_revision\":");
        self.write_u64(patch.base_revision);
        self.out.push_str(",\"core_mod_deltas\":[");
        for (i, d) in patch.core_mod_deltas.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_core_mod_delta(d);
        }
        self.out.push_str("],\"default_profile_delta\":");
        self.write_scalar_delta(patch.default_profile_delta.as_ref());
        self.out.push_str(",\"patch_digest_blake3\":");
        self.write_hex32(&patch.patch_digest_blake3);
        self.out.push_str(",\"payload_digest_blake3\":");
        self.write_hex32(&patch.payload_digest_blake3);
        self.out.push_str(",\"profile_deltas\":[");
        for (i, d) in patch.profile_deltas.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_profile_delta(d);
        }
        self.out.push_str("],\"schema_version\":");
        self.write_u32(patch.schema_version);
        self.out.push_str(",\"stats\":");
        self.write_stats(&patch.stats);
        self.out.push_str(",\"target_digest_blake3\":");
        self.write_hex32(&patch.target_digest_blake3);
        self.out.push_str(",\"target_revision\":");
        self.write_u64(patch.target_revision);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&patch.workspace_id);
        self.out.push('}');
    }

    fn write_rollback_plan(&mut self, plan: &ModProfileDeltaRollbackPlan) {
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

    fn write_verification_report(&mut self, report: &ModProfileDeltaVerificationReport) {
        self.out.push_str("{\"base_digest_blake3\":");
        self.write_hex32(&report.base_digest_blake3);
        self.out.push_str(",\"base_revision\":");
        self.write_u64(report.base_revision);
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
        self.out.push_str(",\"target_revision\":");
        self.write_u64(report.target_revision);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&report.workspace_id);
        self.out.push('}');
    }

    fn write_diagnostic_report(&mut self, report: &ModProfileDeltaDiagnosticReport) {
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

    fn parse_mod_id_set(&mut self) -> Result<BTreeSet<ModId>, String> {
        let items = self.parse_array(Self::parse_string)?;
        let mut set = BTreeSet::new();
        for item in items {
            let id = ModId::parse(item)?;
            if !set.insert(id.clone()) {
                return Err(format!("duplicate mod_id '{}'", id.as_str()));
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

    fn parse_mod_entry(&mut self) -> Result<ModProfileModEntry, String> {
        let mut mod_id = None;
        let mut enabled = None;
        let mut pinned = None;
        let mut priority = None;
        let mut declared_version = None;
        let mut tags = None;
        let mut config_overrides = None;
        self.parse_object(|p, key| match key {
            "mod_id" => {
                mod_id = Some(ModId::parse(p.parse_string()?)?);
                Ok(())
            }
            "enabled" => {
                enabled = Some(p.parse_bool()?);
                Ok(())
            }
            "pinned" => {
                pinned = Some(p.parse_bool()?);
                Ok(())
            }
            "priority" => {
                priority = Some(p.parse_u32()?);
                Ok(())
            }
            "declared_version" => {
                declared_version = Some(p.parse_string()?);
                Ok(())
            }
            "tags" => {
                tags = Some(p.parse_string_set()?);
                Ok(())
            }
            "config_overrides" => {
                config_overrides = Some(p.parse_string_map()?);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in ModProfileModEntry")),
        })?;
        Ok(ModProfileModEntry {
            mod_id: mod_id.ok_or("missing field 'mod_id'")?,
            enabled: enabled.ok_or("missing field 'enabled'")?,
            pinned: pinned.ok_or("missing field 'pinned'")?,
            priority: priority.ok_or("missing field 'priority'")?,
            declared_version: declared_version.ok_or("missing field 'declared_version'")?,
            tags: tags.ok_or("missing field 'tags'")?,
            config_overrides: config_overrides.ok_or("missing field 'config_overrides'")?,
        })
    }

    fn parse_profile_record(&mut self) -> Result<ModProfileRecord, String> {
        let mut profile_id = None;
        let mut display_name = None;
        let mut description = None;
        let mut protection = None;
        let mut tags = None;
        let mut metadata = None;
        let mut mods = None;
        self.parse_object(|p, key| match key {
            "profile_id" => {
                profile_id = Some(p.parse_string()?);
                Ok(())
            }
            "display_name" => {
                display_name = Some(p.parse_string()?);
                Ok(())
            }
            "description" => {
                description = Some(p.parse_string()?);
                Ok(())
            }
            "protection" => {
                let s = p.parse_string()?;
                protection = Some(ModProfileProtectionPolicy::from_str_strict(&s)?);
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
            "mods" => {
                let mut map = BTreeMap::new();
                p.parse_object(|p2, k| {
                    let id = ModId::parse(k)?;
                    let entry = p2.parse_mod_entry()?;
                    map.insert(id, entry);
                    Ok(())
                })?;
                mods = Some(map);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in ModProfileRecord")),
        })?;
        Ok(ModProfileRecord {
            profile_id: profile_id.ok_or("missing field 'profile_id'")?,
            display_name: display_name.ok_or("missing field 'display_name'")?,
            description: description.ok_or("missing field 'description'")?,
            protection: protection.ok_or("missing field 'protection'")?,
            tags: tags.ok_or("missing field 'tags'")?,
            metadata: metadata.ok_or("missing field 'metadata'")?,
            mods: mods.ok_or("missing field 'mods'")?,
        })
    }

    fn parse_snapshot(&mut self) -> Result<ModProfileSetSnapshot, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut revision = None;
        let mut default_profile_id = None;
        let mut active_profile_id = None;
        let mut profiles = None;
        let mut core_mod_ids = None;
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
            "default_profile_id" => {
                default_profile_id = Some(p.parse_string()?);
                Ok(())
            }
            "active_profile_id" => {
                active_profile_id = Some(p.parse_string()?);
                Ok(())
            }
            "profiles" => {
                let mut map = BTreeMap::new();
                p.parse_object(|p2, k| {
                    let rec = p2.parse_profile_record()?;
                    map.insert(k.to_owned(), rec);
                    Ok(())
                })?;
                profiles = Some(map);
                Ok(())
            }
            "core_mod_ids" => {
                core_mod_ids = Some(p.parse_mod_id_set()?);
                Ok(())
            }
            "snapshot_digest_blake3" => {
                snapshot_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in ModProfileSetSnapshot")),
        })?;
        Ok(ModProfileSetSnapshot {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            workspace_id: workspace_id.ok_or("missing field 'workspace_id'")?,
            revision: revision.ok_or("missing field 'revision'")?,
            default_profile_id: default_profile_id.ok_or("missing field 'default_profile_id'")?,
            active_profile_id: active_profile_id.ok_or("missing field 'active_profile_id'")?,
            profiles: profiles.ok_or("missing field 'profiles'")?,
            core_mod_ids: core_mod_ids.ok_or("missing field 'core_mod_ids'")?,
            snapshot_digest_blake3: snapshot_digest_blake3
                .ok_or("missing field 'snapshot_digest_blake3'")?,
        })
    }

    fn parse_opt_scalar_delta(&mut self) -> Result<Option<ModProfileScalarDelta>, String> {
        if self.parse_null() {
            return Ok(None);
        }
        let mut before = None;
        let mut after = None;
        self.parse_object(|p, key| match key {
            "before" => {
                before = Some(p.parse_string()?);
                Ok(())
            }
            "after" => {
                after = Some(p.parse_string()?);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in ModProfileScalarDelta")),
        })?;
        Ok(Some(ModProfileScalarDelta {
            before: before.ok_or("missing field 'before'")?,
            after: after.ok_or("missing field 'after'")?,
        }))
    }

    fn parse_stats(&mut self) -> Result<ModProfileDeltaStats, String> {
        let mut default_profile_changed = None;
        let mut active_profile_changed = None;
        let mut added_profiles = None;
        let mut updated_profiles = None;
        let mut removed_profiles = None;
        let mut core_mods_added = None;
        let mut core_mods_removed = None;
        let mut total_operations = None;
        self.parse_object(|p, key| match key {
            "default_profile_changed" => {
                default_profile_changed = Some(p.parse_bool()?);
                Ok(())
            }
            "active_profile_changed" => {
                active_profile_changed = Some(p.parse_bool()?);
                Ok(())
            }
            "added_profiles" => {
                added_profiles = Some(p.parse_u32()?);
                Ok(())
            }
            "updated_profiles" => {
                updated_profiles = Some(p.parse_u32()?);
                Ok(())
            }
            "removed_profiles" => {
                removed_profiles = Some(p.parse_u32()?);
                Ok(())
            }
            "core_mods_added" => {
                core_mods_added = Some(p.parse_u32()?);
                Ok(())
            }
            "core_mods_removed" => {
                core_mods_removed = Some(p.parse_u32()?);
                Ok(())
            }
            "total_operations" => {
                total_operations = Some(p.parse_u32()?);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in ModProfileDeltaStats")),
        })?;
        Ok(ModProfileDeltaStats {
            default_profile_changed: default_profile_changed
                .ok_or("missing field 'default_profile_changed'")?,
            active_profile_changed: active_profile_changed
                .ok_or("missing field 'active_profile_changed'")?,
            added_profiles: added_profiles.ok_or("missing field 'added_profiles'")?,
            updated_profiles: updated_profiles.ok_or("missing field 'updated_profiles'")?,
            removed_profiles: removed_profiles.ok_or("missing field 'removed_profiles'")?,
            core_mods_added: core_mods_added.ok_or("missing field 'core_mods_added'")?,
            core_mods_removed: core_mods_removed.ok_or("missing field 'core_mods_removed'")?,
            total_operations: total_operations.ok_or("missing field 'total_operations'")?,
        })
    }

    fn parse_profile_delta_op(&mut self) -> Result<ModProfileRecordDeltaOp, String> {
        let mut result = None;
        self.parse_object(|p, variant| {
            if result.is_some() {
                return Err("multiple enum variants in ModProfileRecordDeltaOp".to_owned());
            }
            match variant {
                "Add" => {
                    let mut after = None;
                    p.parse_object(|p2, k| match k {
                        "after" => {
                            after = Some(p2.parse_profile_record()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in Add")),
                    })?;
                    result = Some(ModProfileRecordDeltaOp::Add {
                        after: after.ok_or("missing field 'after' in Add")?,
                    });
                    Ok(())
                }
                "Update" => {
                    let mut before = None;
                    let mut after = None;
                    p.parse_object(|p2, k| match k {
                        "before" => {
                            before = Some(p2.parse_profile_record()?);
                            Ok(())
                        }
                        "after" => {
                            after = Some(p2.parse_profile_record()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in Update")),
                    })?;
                    result = Some(ModProfileRecordDeltaOp::Update {
                        before: before.ok_or("missing field 'before' in Update")?,
                        after: after.ok_or("missing field 'after' in Update")?,
                    });
                    Ok(())
                }
                "Remove" => {
                    let mut before = None;
                    p.parse_object(|p2, k| match k {
                        "before" => {
                            before = Some(p2.parse_profile_record()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in Remove")),
                    })?;
                    result = Some(ModProfileRecordDeltaOp::Remove {
                        before: before.ok_or("missing field 'before' in Remove")?,
                    });
                    Ok(())
                }
                other => Err(format!("unknown ModProfileRecordDeltaOp variant '{other}'")),
            }
        })?;
        result.ok_or_else(|| "empty ModProfileRecordDeltaOp object".to_owned())
    }

    fn parse_profile_delta(&mut self) -> Result<ModProfileRecordDelta, String> {
        let mut profile_id = None;
        let mut op = None;
        self.parse_object(|p, field| match field {
            "profile_id" => {
                profile_id = Some(p.parse_string()?);
                Ok(())
            }
            "op" => {
                op = Some(p.parse_profile_delta_op()?);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in ModProfileRecordDelta")),
        })?;
        Ok(ModProfileRecordDelta {
            profile_id: profile_id.ok_or("missing field 'profile_id'")?,
            op: op.ok_or("missing field 'op'")?,
        })
    }

    fn parse_core_mod_delta(&mut self) -> Result<ModProfileCoreModDelta, String> {
        let mut mod_id = None;
        let mut op = None;
        self.parse_object(|p, field| match field {
            "mod_id" => {
                mod_id = Some(ModId::parse(p.parse_string()?)?);
                Ok(())
            }
            "op" => {
                let s = p.parse_string()?;
                op = Some(ModProfileCoreModDeltaOp::from_str_strict(&s)?);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in ModProfileCoreModDelta")),
        })?;
        Ok(ModProfileCoreModDelta {
            mod_id: mod_id.ok_or("missing field 'mod_id'")?,
            op: op.ok_or("missing field 'op'")?,
        })
    }

    fn parse_patch(&mut self) -> Result<ModProfileDeltaPatch, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut base_revision = None;
        let mut target_revision = None;
        let mut base_digest_blake3 = None;
        let mut target_digest_blake3 = None;
        let mut default_profile_delta = None;
        let mut active_profile_delta = None;
        let mut profile_deltas = None;
        let mut core_mod_deltas = None;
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
            "base_digest_blake3" => {
                base_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "target_digest_blake3" => {
                target_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "default_profile_delta" => {
                default_profile_delta = Some(p.parse_opt_scalar_delta()?);
                Ok(())
            }
            "active_profile_delta" => {
                active_profile_delta = Some(p.parse_opt_scalar_delta()?);
                Ok(())
            }
            "profile_deltas" => {
                profile_deltas = Some(p.parse_array(Self::parse_profile_delta)?);
                Ok(())
            }
            "core_mod_deltas" => {
                core_mod_deltas = Some(p.parse_array(Self::parse_core_mod_delta)?);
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
            other => Err(format!("unknown field '{other}' in ModProfileDeltaPatch")),
        })?;
        Ok(ModProfileDeltaPatch {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            workspace_id: workspace_id.ok_or("missing field 'workspace_id'")?,
            base_revision: base_revision.ok_or("missing field 'base_revision'")?,
            target_revision: target_revision.ok_or("missing field 'target_revision'")?,
            base_digest_blake3: base_digest_blake3.ok_or("missing field 'base_digest_blake3'")?,
            target_digest_blake3: target_digest_blake3
                .ok_or("missing field 'target_digest_blake3'")?,
            default_profile_delta: default_profile_delta
                .ok_or("missing field 'default_profile_delta'")?,
            active_profile_delta: active_profile_delta
                .ok_or("missing field 'active_profile_delta'")?,
            profile_deltas: profile_deltas.ok_or("missing field 'profile_deltas'")?,
            core_mod_deltas: core_mod_deltas.ok_or("missing field 'core_mod_deltas'")?,
            stats: stats.ok_or("missing field 'stats'")?,
            payload_digest_blake3: payload_digest_blake3
                .ok_or("missing field 'payload_digest_blake3'")?,
            patch_digest_blake3: patch_digest_blake3
                .ok_or("missing field 'patch_digest_blake3'")?,
        })
    }

    fn parse_rollback_plan(&mut self) -> Result<ModProfileDeltaRollbackPlan, String> {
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
                "unknown field '{other}' in ModProfileDeltaRollbackPlan"
            )),
        })?;
        Ok(ModProfileDeltaRollbackPlan {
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

    fn parse_verification_report(&mut self) -> Result<ModProfileDeltaVerificationReport, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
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
                "unknown field '{other}' in ModProfileDeltaVerificationReport"
            )),
        })?;
        Ok(ModProfileDeltaVerificationReport {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            workspace_id: workspace_id.ok_or("missing field 'workspace_id'")?,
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

    fn parse_diagnostic(&mut self) -> Result<ModProfileDeltaDiagnostic, String> {
        let mut severity = None;
        let mut code = None;
        let mut target_key = None;
        let mut message = None;
        self.parse_object(|p, key| match key {
            "severity" => {
                let s = p.parse_string()?;
                severity = Some(ModProfileDeltaDiagnosticSeverity::from_str_strict(&s)?);
                Ok(())
            }
            "code" => {
                let s = p.parse_string()?;
                code = Some(ModProfileDeltaDiagnosticCode::from_str_strict(&s)?);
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
                "unknown field '{other}' in ModProfileDeltaDiagnostic"
            )),
        })?;
        Ok(ModProfileDeltaDiagnostic {
            severity: severity.ok_or("missing field 'severity'")?,
            code: code.ok_or("missing field 'code'")?,
            target_key: target_key.ok_or("missing field 'target_key'")?,
            message: message.ok_or("missing field 'message'")?,
        })
    }

    fn parse_diagnostic_summary(&mut self) -> Result<ModProfileDeltaDiagnosticSummary, String> {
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
                "unknown field '{other}' in ModProfileDeltaDiagnosticSummary"
            )),
        })?;
        Ok(ModProfileDeltaDiagnosticSummary {
            error_count: error_count.ok_or("missing field 'error_count'")?,
            warning_count: warning_count.ok_or("missing field 'warning_count'")?,
            info_count: info_count.ok_or("missing field 'info_count'")?,
        })
    }

    fn parse_diagnostic_report(&mut self) -> Result<ModProfileDeltaDiagnosticReport, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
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
                "unknown field '{other}' in ModProfileDeltaDiagnosticReport"
            )),
        })?;
        Ok(ModProfileDeltaDiagnosticReport {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            workspace_id: workspace_id.ok_or("missing field 'workspace_id'")?,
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

    fn mid(raw: &str) -> ModId {
        ModId::parse(raw).expect("valid mod id")
    }

    fn base_snapshot() -> ModProfileSetSnapshot {
        let default_profile = ModProfileRecord::new("default", "System Default")
            .with_description("Baseline vanilla + core runtime profile")
            .with_protection(ModProfileProtectionPolicy::SystemDefault)
            .with_tag("baseline")
            .with_mod(
                ModProfileModEntry::new(mid("core.runtime"), true, true, 10, "1.0.0")
                    .with_tag("core"),
            );

        let campaign_profile = ModProfileRecord::new("campaign", "Campaign Loadout")
            .with_description("Story campaign with QoL and HUD tweaks")
            .with_protection(ModProfileProtectionPolicy::Standard)
            .with_tag("story")
            .with_metadata("difficulty", "normal")
            .with_mod(
                ModProfileModEntry::new(mid("core.runtime"), true, true, 10, "1.0.0")
                    .with_tag("core"),
            )
            .with_mod(
                ModProfileModEntry::new(mid("ui.compact_hud"), true, false, 20, "2.1.0")
                    .with_config_override("hud.scale", "90"),
            );

        let sandbox_profile = ModProfileRecord::new("sandbox", "Sandbox Experiment")
            .with_protection(ModProfileProtectionPolicy::Standard)
            .with_mod(ModProfileModEntry::new(
                mid("lab.sandbox_tools"),
                true,
                false,
                40,
                "0.3.0",
            ));

        ModProfileSetSnapshot::builder("game.survivor_profiles", 1)
            .default_profile_id("default")
            .active_profile_id("campaign")
            .profile(default_profile)
            .profile(campaign_profile)
            .profile(sandbox_profile)
            .core_mod(mid("core.runtime"))
            .build()
            .expect("base snapshot should build")
    }

    fn target_snapshot() -> ModProfileSetSnapshot {
        let default_profile = ModProfileRecord::new("default", "System Default")
            .with_description("Baseline vanilla + core runtime profile")
            .with_protection(ModProfileProtectionPolicy::SystemDefault)
            .with_tag("baseline")
            .with_mod(
                ModProfileModEntry::new(mid("core.runtime"), true, true, 10, "1.0.0")
                    .with_tag("core"),
            );

        let campaign_profile = ModProfileRecord::new("campaign", "Campaign Loadout v2")
            .with_description("Story campaign with combat rebalance")
            .with_protection(ModProfileProtectionPolicy::Standard)
            .with_tag("story")
            .with_tag("balanced")
            .with_metadata("difficulty", "hard")
            .with_mod(
                ModProfileModEntry::new(mid("core.runtime"), true, true, 10, "1.0.0")
                    .with_tag("core"),
            )
            .with_mod(
                ModProfileModEntry::new(mid("ui.compact_hud"), true, false, 20, "2.2.0")
                    .with_config_override("hud.scale", "100"),
            )
            .with_mod(
                ModProfileModEntry::new(mid("combat.rebalance"), true, false, 30, "1.4.2-beta.1")
                    .with_tag("gameplay")
                    .with_config_override("enemy.hp_pct", "125"),
            );

        let coop_profile = ModProfileRecord::new("coop", "Co-op Party")
            .with_protection(ModProfileProtectionPolicy::Standard)
            .with_tag("multiplayer")
            .with_mod(ModProfileModEntry::new(
                mid("core.runtime"),
                true,
                true,
                10,
                "1.0.0",
            ))
            .with_mod(ModProfileModEntry::new(
                mid("net.party_sync"),
                true,
                true,
                25,
                "0.8.0",
            ));

        ModProfileSetSnapshot::builder("game.survivor_profiles", 2)
            .default_profile_id("default")
            .active_profile_id("coop")
            .profile(default_profile)
            .profile(campaign_profile)
            .profile(coop_profile)
            .core_mod(mid("core.runtime"))
            .build()
            .expect("target snapshot should build")
    }

    #[test]
    fn unit_plan_preflight_apply_and_rollback_roundtrip() {
        let base = base_snapshot();
        let target = target_snapshot();

        let (patch, planned_rb) =
            plan_mod_profile_delta_with_rollback(&base, &target).expect("plan should succeed");
        assert!(patch.verify_self_digest());
        assert!(planned_rb.verify_self_digest());
        assert!(!patch.stats.default_profile_changed);
        assert!(patch.stats.active_profile_changed);
        assert_eq!(patch.stats.added_profiles, 1);
        assert_eq!(patch.stats.updated_profiles, 1);
        assert_eq!(patch.stats.removed_profiles, 1);
        assert_eq!(patch.stats.core_mods_added, 0);
        assert_eq!(patch.stats.core_mods_removed, 0);
        assert_eq!(patch.stats.total_operations, 4);

        let standalone_rb =
            build_mod_profile_rollback_plan(&base, &target).expect("rollback plan should build");
        assert_eq!(planned_rb, standalone_rb);

        let diag = preflight_mod_profile_delta(&base, &patch);
        assert!(diag.passed, "diagnostics: {:?}", diag.diagnostics);
        assert!(diag.verify_self_digest());
        assert_eq!(diag, diagnose_mod_profile_delta(&base, &patch));

        let receipt = verify_mod_profile_delta(&base, &patch).expect("verify should succeed");
        assert!(receipt.verify_self_digest());
        assert_eq!(receipt.payload_digest_blake3, patch.payload_digest_blake3);
        assert_eq!(receipt.patch_digest_blake3, patch.patch_digest_blake3);

        let mut working = base.clone();
        let outcome = apply_mod_profile_delta(&mut working, &patch).expect("apply should succeed");
        assert_eq!(working, target);
        assert_eq!(outcome.applied_snapshot, target);
        assert_eq!(outcome.rollback_plan, planned_rb);
        assert_eq!(outcome.verification_report, receipt);

        let rb_receipt = apply_mod_profile_delta_rollback(&mut working, &outcome.rollback_plan)
            .expect("rollback should restore exact base");
        assert!(rb_receipt.verify_self_digest());
        assert_eq!(working, base);
        assert_eq!(working.snapshot_digest_blake3, base.snapshot_digest_blake3);
    }

    #[test]
    fn unit_locked_profile_and_core_mod_guards_are_zero_side_effect() {
        let base = base_snapshot();

        // Attempt 1: mutate SystemDefault profile + disable core mod in campaign.
        let mut mutated_profiles = base.profiles.clone();
        mutated_profiles
            .get_mut("default")
            .expect("default exists")
            .display_name = "Hijacked Default".to_owned();
        mutated_profiles
            .get_mut("campaign")
            .expect("campaign exists")
            .mods
            .get_mut(&mid("core.runtime"))
            .expect("core.runtime exists")
            .enabled = false;

        let mut builder = ModProfileSetSnapshot::builder("game.survivor_profiles", 2)
            .default_profile_id("default")
            .active_profile_id("campaign")
            .core_mod(mid("core.runtime"));
        for (_, rec) in mutated_profiles {
            builder = builder.profile(rec);
        }
        let target = builder.build().expect("target builds");
        let patch = plan_mod_profile_delta(&base, &target).expect("plan builds");

        let report = preflight_mod_profile_delta(&base, &patch);
        assert!(!report.passed);
        assert!(report.has_code(ModProfileDeltaDiagnosticCode::LockedProfileMutationDenied));
        assert!(report.has_code(ModProfileDeltaDiagnosticCode::CoreModMutationDenied));

        let mut snapshot = base.clone();
        let err = apply_mod_profile_delta(&mut snapshot, &patch).expect_err("must reject");
        assert!(matches!(err, ModProfileDeltaError::PreflightFailed { .. }));
        assert_eq!(snapshot, base, "failed apply must have zero side effects");

        // Explicit whitelist options allow both mutations and remain rollback-safe.
        let mut opts = ModProfileDeltaPreflightOptions::default();
        opts.approved_locked_profile_ids
            .insert("default".to_owned());
        opts.approved_core_mod_ids.insert(mid("core.runtime"));
        let outcome =
            apply_mod_profile_delta_with_options(&mut snapshot, &patch, &opts).expect("approved");
        assert_eq!(snapshot, target);
        apply_mod_profile_delta_rollback(&mut snapshot, &outcome.rollback_plan)
            .expect("rollback must succeed");
        assert_eq!(snapshot, base);
    }

    #[test]
    fn unit_dual_layer_digest_tamper_and_baseline_drift_rejected() {
        let base = base_snapshot();
        let target = target_snapshot();
        let patch = plan_mod_profile_delta(&base, &target).expect("plan");

        // 1. Tamper payload (rename active_profile_delta.after) without resealing.
        let mut payload_tampered = patch.clone();
        payload_tampered
            .active_profile_delta
            .as_mut()
            .expect("active delta")
            .after = "default".to_owned();
        assert!(!payload_tampered.verify_self_digest());
        let diag = preflight_mod_profile_delta(&base, &payload_tampered);
        assert!(!diag.passed);
        assert!(diag.has_code(ModProfileDeltaDiagnosticCode::PayloadDigestMismatch));

        // 2. Tamper envelope metadata (target_revision) without resealing.
        let mut envelope_tampered = patch.clone();
        envelope_tampered.target_revision = 99;
        assert!(!envelope_tampered.verify_self_digest());
        let diag2 = preflight_mod_profile_delta(&base, &envelope_tampered);
        assert!(!diag2.passed);
        assert!(!diag2.has_code(ModProfileDeltaDiagnosticCode::PayloadDigestMismatch));
        assert!(diag2.has_code(ModProfileDeltaDiagnosticCode::PatchDigestMismatch));

        // 3. Baseline drift (snapshot mutated to revision 2 before applying rev 1->2 patch).
        let drift_diag = preflight_mod_profile_delta(&target, &patch);
        assert!(!drift_diag.passed);
        assert!(drift_diag.has_code(ModProfileDeltaDiagnosticCode::RevisionDrift));
        assert!(drift_diag.has_code(ModProfileDeltaDiagnosticCode::BaseDigestDrift));
    }

    #[test]
    fn unit_validation_rejects_bad_ids_duplicate_priority_and_dangling_refs() {
        assert!(validate_mod_profile_id("Valid-Upper").is_err());
        assert!(validate_mod_profile_id("-leading-dash").is_err());
        assert!(validate_mod_profile_id("campaign_01").is_ok());
        assert!(validate_mod_profile_workspace_id("bad space").is_err());
        assert!(validate_mod_profile_override_key("hud.scale").is_ok());
        assert!(validate_mod_profile_override_key("bad key!").is_err());

        // Duplicate priority inside one profile.
        let dup_prio = ModProfileRecord::new("dup", "Dup Priority")
            .with_mod(ModProfileModEntry::new(
                mid("mod.alpha"),
                true,
                false,
                10,
                "1.0.0",
            ))
            .with_mod(ModProfileModEntry::new(
                mid("mod.beta"),
                true,
                false,
                10,
                "1.0.0",
            ));
        let err = dup_prio.validate().expect_err("duplicate priority");
        assert!(matches!(
            err,
            ModProfileDeltaError::DuplicatePriorityInProfile { priority: 10, .. }
        ));

        // Dangling active profile.
        let dangling = ModProfileSetSnapshot::builder("ws.demo", 1)
            .default_profile_id("default")
            .active_profile_id("missing")
            .profile(ModProfileRecord::new("default", "Default"))
            .build()
            .expect_err("dangling active profile");
        assert!(matches!(
            dangling,
            ModProfileDeltaError::DanglingProfileReference {
                role: "active_profile_id",
                ..
            }
        ));
    }

    #[test]
    fn unit_canonical_ron_and_json_roundtrip_with_buffer_reuse() {
        let base = base_snapshot();
        let target = target_snapshot();
        let (patch, rb) = plan_mod_profile_delta_with_rollback(&base, &target).expect("plan");
        let diag = preflight_mod_profile_delta(&base, &patch);
        let receipt = verify_mod_profile_delta(&base, &patch).expect("verify");

        let mut ron_buf = String::from("stale");
        let mut json_buf = String::from("stale");

        base.to_canonical_ron_into(&mut ron_buf).expect("snap ron");
        assert!(!ron_buf.contains('\r'));
        assert_eq!(
            ModProfileSetSnapshot::from_ron_str(&ron_buf).expect("parse"),
            base
        );

        base.to_deterministic_json_into(&mut json_buf);
        assert!(!json_buf.contains('\r'));
        assert_eq!(
            ModProfileSetSnapshot::from_json_str(&json_buf).expect("parse"),
            base
        );

        patch
            .to_canonical_ron_into(&mut ron_buf)
            .expect("patch ron");
        assert_eq!(
            ModProfileDeltaPatch::from_ron_str(&ron_buf).expect("parse"),
            patch
        );

        patch.to_deterministic_json_into(&mut json_buf);
        assert_eq!(
            ModProfileDeltaPatch::from_json_str(&json_buf).expect("parse"),
            patch
        );

        rb.to_canonical_ron_into(&mut ron_buf).expect("rb ron");
        assert_eq!(
            ModProfileDeltaRollbackPlan::from_ron_str(&ron_buf).expect("parse"),
            rb
        );

        rb.to_deterministic_json_into(&mut json_buf);
        assert_eq!(
            ModProfileDeltaRollbackPlan::from_json_str(&json_buf).expect("parse"),
            rb
        );

        receipt
            .to_canonical_ron_into(&mut ron_buf)
            .expect("receipt ron");
        assert_eq!(
            ModProfileDeltaVerificationReport::from_ron_str(&ron_buf).expect("parse"),
            receipt
        );

        receipt.to_deterministic_json_into(&mut json_buf);
        assert_eq!(
            ModProfileDeltaVerificationReport::from_json_str(&json_buf).expect("parse"),
            receipt
        );

        diag.to_canonical_ron_into(&mut ron_buf).expect("diag ron");
        assert_eq!(
            ModProfileDeltaDiagnosticReport::from_ron_str(&ron_buf).expect("parse"),
            diag
        );

        diag.to_deterministic_json_into(&mut json_buf);
        assert_eq!(
            ModProfileDeltaDiagnosticReport::from_json_str(&json_buf).expect("parse"),
            diag
        );
    }
}
