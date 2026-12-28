use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_manifest::is_valid_mod_id;

pub const MOD_SAVE_COMPAT_SCHEMA_VERSION: u32 = 1;
pub const MOD_SAVE_COMPAT_DELTA_SCHEMA_VERSION: u32 = 1;
pub const MOD_SAVE_COMPAT_BPS_DENOMINATOR: u32 = 10_000;
pub const MAX_MOD_SAVE_COMPAT_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
pub const MIN_MOD_SAVE_COMPAT_APPROVAL_TOKEN_LEN: usize = 8;
pub const MAX_MOD_SAVE_COMPAT_APPROVAL_TOKEN_LEN: usize = 128;
pub const MAX_SAVE_NAMESPACE_LEN: usize = 128;
pub const MAX_MIGRATION_HOOK_ID_LEN: usize = 128;
pub const MAX_MIGRATION_HANDLER_SYMBOL_LEN: usize = 128;

pub const MOD_SAVE_COMPAT_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-save-compat-snapshot:v1\0";
pub const MOD_SAVE_COMPAT_ENTRY_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-save-compat-entry:v1\0";
pub const MOD_SAVE_COMPAT_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-save-compat-delta-payload:v1\0";
pub const MOD_SAVE_COMPAT_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-save-compat-delta-patch:v1\0";
pub const MOD_SAVE_COMPAT_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-save-compat-rollback-plan:v1\0";
pub const MOD_SAVE_COMPAT_PREFLIGHT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-save-compat-preflight:v1\0";
pub const MOD_SAVE_COMPAT_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-save-compat-diagnostic:v1\0";
pub const MOD_SAVE_COMPAT_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-save-compat-verification:v1\0";
pub const MOD_SAVE_COMPAT_CONFLICT_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-save-compat-conflict-report:v1\0";

mod hex32_serde {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&super::encode_hex32(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        super::decode_hex32(&raw).map_err(de::Error::custom)
    }
}

#[must_use]
pub fn encode_hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_hex32(raw: &str) -> Result<[u8; 32], String> {
    let bytes = raw.as_bytes();
    if bytes.len() != 64 {
        return Err(format!(
            "expected 64 lowercase hex characters, found {}",
            bytes.len()
        ));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| {
            format!(
                "invalid lowercase hex character `{}` at offset {}",
                chunk[0] as char,
                idx * 2
            )
        })?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| {
            format!(
                "invalid lowercase hex character `{}` at offset {}",
                chunk[1] as char,
                idx * 2 + 1
            )
        })?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

#[must_use]
pub fn is_valid_save_namespace(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 || bytes.len() > MAX_SAVE_NAMESPACE_LEN {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    if bytes.contains(&b'/') || raw.contains("..") {
        return false;
    }
    bytes.iter().all(|&b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-' | b':')
    })
}

#[must_use]
pub fn is_valid_identifier(raw: &str, max_len: usize) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

#[must_use]
pub fn is_valid_approval_token(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < MIN_MOD_SAVE_COMPAT_APPROVAL_TOKEN_LEN
        || bytes.len() > MAX_MOD_SAVE_COMPAT_APPROVAL_TOKEN_LEN
    {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'/' | b'-'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MissingModStrategy {
    BlockLoad,
    WarnAndStrip,
    MigrateToFallback,
}

impl MissingModStrategy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BlockLoad => "BlockLoad",
            Self::WarnAndStrip => "WarnAndStrip",
            Self::MigrateToFallback => "MigrateToFallback",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "BlockLoad" => Some(Self::BlockLoad),
            "WarnAndStrip" => Some(Self::WarnAndStrip),
            "MigrateToFallback" => Some(Self::MigrateToFallback),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveSchemaVersionRange {
    pub min_version: u32,
    pub max_version: u32,
}

impl SaveSchemaVersionRange {
    #[must_use]
    pub const fn new(min_version: u32, max_version: u32) -> Self {
        Self {
            min_version,
            max_version,
        }
    }

    #[must_use]
    pub const fn contains(self, version: u32) -> bool {
        version >= self.min_version && version <= self.max_version
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationHookRule {
    pub hook_id: String,
    pub from_schema_version: u32,
    pub to_schema_version: u32,
    pub target_namespace: String,
    pub handler_symbol: String,
    pub estimated_data_loss_bps: u32,
    pub preserve_unknown_fields: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSaveCompatBudgetPolicy {
    pub max_single_hook_data_loss_bps: u32,
    pub max_cumulative_mod_data_loss_bps: u32,
    pub max_migration_hops_per_mod: u32,
    pub max_hooks_per_mod: u32,
    pub allow_lossy_fallback_on_core_namespace: bool,
}

impl Default for ModSaveCompatBudgetPolicy {
    fn default() -> Self {
        Self {
            max_single_hook_data_loss_bps: 500,
            max_cumulative_mod_data_loss_bps: 1_500,
            max_migration_hops_per_mod: 8,
            max_hooks_per_mod: 16,
            allow_lossy_fallback_on_core_namespace: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSaveCompatRuleEntry {
    pub mod_id: String,
    pub schema_range: SaveSchemaVersionRange,
    pub missing_mod_strategy: MissingModStrategy,
    pub fallback_mod_id: Option<String>,
    pub owned_save_namespaces: BTreeSet<String>,
    pub migration_hooks: BTreeMap<String, MigrationHookRule>,
    pub max_data_loss_bps_override: Option<u32>,
    #[serde(with = "hex32_serde")]
    pub entry_digest_blake3: [u8; 32],
}

impl ModSaveCompatRuleEntry {
    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_SAVE_COMPAT_ENTRY_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.mod_id);
        hasher.update(&self.schema_range.min_version.to_le_bytes());
        hasher.update(&self.schema_range.max_version.to_le_bytes());
        hash_str(&mut hasher, self.missing_mod_strategy.as_str());
        hash_opt_str(&mut hasher, self.fallback_mod_id.as_deref());
        hash_str_set(&mut hasher, &self.owned_save_namespaces);
        hash_u64(&mut hasher, self.migration_hooks.len() as u64);
        for (hook_key, hook) in &self.migration_hooks {
            hash_str(&mut hasher, hook_key);
            hash_migration_hook(&mut hasher, hook);
        }
        match self.max_data_loss_bps_override {
            Some(v) => {
                hasher.update(&[1]);
                hasher.update(&v.to_le_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        *hasher.finalize().as_bytes()
    }

    pub fn recompute_digest(&mut self) {
        self.entry_digest_blake3 = self.compute_digest();
    }

    #[must_use]
    pub fn cumulative_data_loss_bps(&self) -> u32 {
        self.migration_hooks.values().fold(0_u32, |acc, h| {
            acc.saturating_add(h.estimated_data_loss_bps)
        })
    }

    #[must_use]
    pub fn referenced_namespaces(&self) -> BTreeSet<String> {
        let mut out = self.owned_save_namespaces.clone();
        for hook in self.migration_hooks.values() {
            out.insert(hook.target_namespace.clone());
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSaveCompatSnapshot {
    pub schema_version: u32,
    pub workspace_id: String,
    pub revision: u64,
    pub budget_policy: ModSaveCompatBudgetPolicy,
    pub locked_core_mods: BTreeSet<String>,
    pub protected_save_namespaces: BTreeSet<String>,
    pub rules: BTreeMap<String, ModSaveCompatRuleEntry>,
    #[serde(with = "hex32_serde")]
    pub snapshot_digest_blake3: [u8; 32],
}

impl ModSaveCompatSnapshot {
    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_SAVE_COMPAT_SNAPSHOT_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hash_str(&mut hasher, &self.workspace_id);
        hash_u64(&mut hasher, self.revision);
        hash_budget_policy(&mut hasher, &self.budget_policy);
        hash_str_set(&mut hasher, &self.locked_core_mods);
        hash_str_set(&mut hasher, &self.protected_save_namespaces);
        hash_u64(&mut hasher, self.rules.len() as u64);
        for (mod_id, entry) in &self.rules {
            hash_str(&mut hasher, mod_id);
            hasher.update(&entry.entry_digest_blake3);
            hasher.update(&entry.compute_digest());
        }
        *hasher.finalize().as_bytes()
    }

    pub fn recompute_digest(&mut self) {
        for entry in self.rules.values_mut() {
            entry.recompute_digest();
        }
        self.snapshot_digest_blake3 = self.compute_digest();
    }

    pub fn validate(&self) -> Result<(), ModSaveCompatDeltaPatchError> {
        if self.schema_version != MOD_SAVE_COMPAT_SCHEMA_VERSION {
            return Err(ModSaveCompatDeltaPatchError::UnsupportedSchemaVersion {
                kind: "ModSaveCompatSnapshot",
                expected: MOD_SAVE_COMPAT_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        if !is_valid_identifier(&self.workspace_id, 128) {
            return Err(ModSaveCompatDeltaPatchError::InvalidIdentifier {
                field: "workspace_id",
                value: self.workspace_id.clone(),
            });
        }
        validate_budget_policy(&self.budget_policy)?;

        for locked_mod in &self.locked_core_mods {
            if !is_valid_mod_id(locked_mod) {
                return Err(ModSaveCompatDeltaPatchError::InvalidModId {
                    mod_id: locked_mod.clone(),
                });
            }
        }
        for ns in &self.protected_save_namespaces {
            if !is_valid_save_namespace(ns) {
                return Err(ModSaveCompatDeltaPatchError::InvalidSaveNamespace {
                    namespace: ns.clone(),
                });
            }
        }

        for (key, entry) in &self.rules {
            if key != &entry.mod_id {
                return Err(ModSaveCompatDeltaPatchError::RuleKeyMismatch {
                    map_key: key.clone(),
                    entry_mod_id: entry.mod_id.clone(),
                });
            }
            validate_rule_entry(entry, &self.budget_policy, &self.protected_save_namespaces)?;
        }

        let computed = self.compute_digest();
        if computed != self.snapshot_digest_blake3 {
            return Err(ModSaveCompatDeltaPatchError::SnapshotDigestMismatch {
                expected: encode_hex32(&computed),
                found: encode_hex32(&self.snapshot_digest_blake3),
            });
        }
        Ok(())
    }

    pub fn to_ron_canonical(&self) -> Result<String, ModSaveCompatDeltaPatchError> {
        let mut out = String::new();
        self.to_ron_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_ron_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModSaveCompatDeltaPatchError> {
        self.validate()?;
        serialize_ron_canonical_into(self, out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModSaveCompatDeltaPatchError> {
        let parsed: Self = deserialize_ron_strict(raw)?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn to_json_canonical(&self) -> Result<String, ModSaveCompatDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModSaveCompatDeltaPatchError> {
        self.validate()?;
        out.clear();
        write_snapshot_json(self, out);
        out.push('\n');
        check_payload_size(out.len(), "JSON")
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModSaveCompatDeltaPatchError> {
        check_payload_size(raw.len(), "JSON")?;
        let mut parser = StrictJsonParser::new(raw);
        let val = parser.parse_root()?;
        let parsed = parse_snapshot_json(&val)?;
        parsed.validate()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone)]
pub struct ModSaveCompatSnapshotBuilder {
    workspace_id: String,
    revision: u64,
    budget_policy: ModSaveCompatBudgetPolicy,
    locked_core_mods: BTreeSet<String>,
    protected_save_namespaces: BTreeSet<String>,
    rules: BTreeMap<String, ModSaveCompatRuleEntry>,
}

impl ModSaveCompatSnapshotBuilder {
    #[must_use]
    pub fn new(workspace_id: impl Into<String>) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            revision: 1,
            budget_policy: ModSaveCompatBudgetPolicy::default(),
            locked_core_mods: BTreeSet::new(),
            protected_save_namespaces: BTreeSet::new(),
            rules: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn revision(mut self, revision: u64) -> Self {
        self.revision = revision;
        self
    }

    #[must_use]
    pub const fn budget_policy(mut self, policy: ModSaveCompatBudgetPolicy) -> Self {
        self.budget_policy = policy;
        self
    }

    #[must_use]
    pub fn lock_core_mod(mut self, mod_id: impl Into<String>) -> Self {
        self.locked_core_mods.insert(mod_id.into());
        self
    }

    #[must_use]
    pub fn protect_save_namespace(mut self, namespace: impl Into<String>) -> Self {
        self.protected_save_namespaces.insert(namespace.into());
        self
    }

    pub fn add_rule(
        mut self,
        mut entry: ModSaveCompatRuleEntry,
    ) -> Result<Self, ModSaveCompatDeltaPatchError> {
        entry.recompute_digest();
        if self.rules.contains_key(&entry.mod_id) {
            return Err(ModSaveCompatDeltaPatchError::DuplicateRuleEntry {
                mod_id: entry.mod_id,
            });
        }
        self.rules.insert(entry.mod_id.clone(), entry);
        Ok(self)
    }

    pub fn build(self) -> Result<ModSaveCompatSnapshot, ModSaveCompatDeltaPatchError> {
        let mut snap = ModSaveCompatSnapshot {
            schema_version: MOD_SAVE_COMPAT_SCHEMA_VERSION,
            workspace_id: self.workspace_id,
            revision: self.revision,
            budget_policy: self.budget_policy,
            locked_core_mods: self.locked_core_mods,
            protected_save_namespaces: self.protected_save_namespaces,
            rules: self.rules,
            snapshot_digest_blake3: [0_u8; 32],
        };
        snap.recompute_digest();
        snap.validate()?;
        Ok(snap)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSaveCompatDeltaPayload {
    pub budget_policy_update: Option<ModSaveCompatBudgetPolicy>,
    pub added_locked_core_mods: BTreeSet<String>,
    pub removed_locked_core_mods: BTreeSet<String>,
    pub added_protected_save_namespaces: BTreeSet<String>,
    pub removed_protected_save_namespaces: BTreeSet<String>,
    pub added_rules: BTreeMap<String, ModSaveCompatRuleEntry>,
    pub updated_rules: BTreeMap<String, ModSaveCompatRuleEntry>,
    pub removed_rules: BTreeSet<String>,
}

impl ModSaveCompatDeltaPayload {
    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_SAVE_COMPAT_PAYLOAD_DIGEST_DOMAIN);
        match &self.budget_policy_update {
            Some(p) => {
                hasher.update(&[1]);
                hash_budget_policy(&mut hasher, p);
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hash_str_set(&mut hasher, &self.added_locked_core_mods);
        hash_str_set(&mut hasher, &self.removed_locked_core_mods);
        hash_str_set(&mut hasher, &self.added_protected_save_namespaces);
        hash_str_set(&mut hasher, &self.removed_protected_save_namespaces);
        hash_rule_map(&mut hasher, &self.added_rules);
        hash_rule_map(&mut hasher, &self.updated_rules);
        hash_str_set(&mut hasher, &self.removed_rules);
        *hasher.finalize().as_bytes()
    }

    #[must_use]
    pub fn compute_stats(&self) -> ModSaveCompatDeltaStats {
        let budget_policy_changed = self.budget_policy_update.is_some();
        let added_locked_core_mods =
            u32::try_from(self.added_locked_core_mods.len()).unwrap_or(u32::MAX);
        let removed_locked_core_mods =
            u32::try_from(self.removed_locked_core_mods.len()).unwrap_or(u32::MAX);
        let added_protected_save_namespaces =
            u32::try_from(self.added_protected_save_namespaces.len()).unwrap_or(u32::MAX);
        let removed_protected_save_namespaces =
            u32::try_from(self.removed_protected_save_namespaces.len()).unwrap_or(u32::MAX);
        let added_rules = u32::try_from(self.added_rules.len()).unwrap_or(u32::MAX);
        let updated_rules = u32::try_from(self.updated_rules.len()).unwrap_or(u32::MAX);
        let removed_rules = u32::try_from(self.removed_rules.len()).unwrap_or(u32::MAX);
        let total_changes = u32::from(budget_policy_changed)
            .saturating_add(added_locked_core_mods)
            .saturating_add(removed_locked_core_mods)
            .saturating_add(added_protected_save_namespaces)
            .saturating_add(removed_protected_save_namespaces)
            .saturating_add(added_rules)
            .saturating_add(updated_rules)
            .saturating_add(removed_rules);
        ModSaveCompatDeltaStats {
            budget_policy_changed,
            added_locked_core_mods,
            removed_locked_core_mods,
            added_protected_save_namespaces,
            removed_protected_save_namespaces,
            added_rules,
            updated_rules,
            removed_rules,
            total_changes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSaveCompatDeltaStats {
    pub budget_policy_changed: bool,
    pub added_locked_core_mods: u32,
    pub removed_locked_core_mods: u32,
    pub added_protected_save_namespaces: u32,
    pub removed_protected_save_namespaces: u32,
    pub added_rules: u32,
    pub updated_rules: u32,
    pub removed_rules: u32,
    pub total_changes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSaveCompatDeltaPatch {
    pub schema_version: u32,
    pub patch_id: String,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_snapshot_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_snapshot_digest_blake3: [u8; 32],
    pub stats: ModSaveCompatDeltaStats,
    pub payload: ModSaveCompatDeltaPayload,
    #[serde(with = "hex32_serde")]
    pub payload_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

impl ModSaveCompatDeltaPatch {
    #[must_use]
    pub fn compute_envelope_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_SAVE_COMPAT_PATCH_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hash_str(&mut hasher, &self.patch_id);
        hash_str(&mut hasher, &self.workspace_id);
        hash_u64(&mut hasher, self.base_revision);
        hash_u64(&mut hasher, self.target_revision);
        hasher.update(&self.base_snapshot_digest_blake3);
        hasher.update(&self.target_snapshot_digest_blake3);
        hash_stats(&mut hasher, &self.stats);
        hasher.update(&self.payload_digest_blake3);
        *hasher.finalize().as_bytes()
    }

    pub fn validate(&self) -> Result<(), ModSaveCompatDeltaPatchError> {
        if self.schema_version != MOD_SAVE_COMPAT_DELTA_SCHEMA_VERSION {
            return Err(ModSaveCompatDeltaPatchError::UnsupportedSchemaVersion {
                kind: "ModSaveCompatDeltaPatch",
                expected: MOD_SAVE_COMPAT_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        if !is_valid_identifier(&self.patch_id, 128) {
            return Err(ModSaveCompatDeltaPatchError::InvalidIdentifier {
                field: "patch_id",
                value: self.patch_id.clone(),
            });
        }
        if !is_valid_identifier(&self.workspace_id, 128) {
            return Err(ModSaveCompatDeltaPatchError::InvalidIdentifier {
                field: "workspace_id",
                value: self.workspace_id.clone(),
            });
        }

        if let Some(policy) = &self.payload.budget_policy_update {
            validate_budget_policy(policy)?;
        }

        for id in self
            .payload
            .added_locked_core_mods
            .iter()
            .chain(self.payload.removed_locked_core_mods.iter())
        {
            if !is_valid_mod_id(id) {
                return Err(ModSaveCompatDeltaPatchError::InvalidModId { mod_id: id.clone() });
            }
        }
        if let Some(dup) = self
            .payload
            .added_locked_core_mods
            .intersection(&self.payload.removed_locked_core_mods)
            .next()
        {
            return Err(ModSaveCompatDeltaPatchError::OverlappingPayloadMutation {
                section: "locked_core_mods",
                key: dup.clone(),
            });
        }

        for ns in self
            .payload
            .added_protected_save_namespaces
            .iter()
            .chain(self.payload.removed_protected_save_namespaces.iter())
        {
            if !is_valid_save_namespace(ns) {
                return Err(ModSaveCompatDeltaPatchError::InvalidSaveNamespace {
                    namespace: ns.clone(),
                });
            }
        }
        if let Some(dup) = self
            .payload
            .added_protected_save_namespaces
            .intersection(&self.payload.removed_protected_save_namespaces)
            .next()
        {
            return Err(ModSaveCompatDeltaPatchError::OverlappingPayloadMutation {
                section: "protected_save_namespaces",
                key: dup.clone(),
            });
        }

        for (k, entry) in self
            .payload
            .added_rules
            .iter()
            .chain(self.payload.updated_rules.iter())
        {
            if k != &entry.mod_id {
                return Err(ModSaveCompatDeltaPatchError::RuleKeyMismatch {
                    map_key: k.clone(),
                    entry_mod_id: entry.mod_id.clone(),
                });
            }
            let expected_entry_digest = entry.compute_digest();
            if expected_entry_digest != entry.entry_digest_blake3 {
                return Err(ModSaveCompatDeltaPatchError::EntryDigestMismatch {
                    mod_id: entry.mod_id.clone(),
                    expected: encode_hex32(&expected_entry_digest),
                    found: encode_hex32(&entry.entry_digest_blake3),
                });
            }
        }
        for k in &self.payload.removed_rules {
            if !is_valid_mod_id(k) {
                return Err(ModSaveCompatDeltaPatchError::InvalidModId { mod_id: k.clone() });
            }
        }
        for k in self.payload.added_rules.keys() {
            if self.payload.updated_rules.contains_key(k) || self.payload.removed_rules.contains(k)
            {
                return Err(ModSaveCompatDeltaPatchError::OverlappingPayloadMutation {
                    section: "rules",
                    key: k.clone(),
                });
            }
        }
        for k in self.payload.updated_rules.keys() {
            if self.payload.removed_rules.contains(k) {
                return Err(ModSaveCompatDeltaPatchError::OverlappingPayloadMutation {
                    section: "rules",
                    key: k.clone(),
                });
            }
        }

        let expected_stats = self.payload.compute_stats();
        if expected_stats != self.stats {
            return Err(ModSaveCompatDeltaPatchError::StatsMismatch {
                expected_total: expected_stats.total_changes,
                found_total: self.stats.total_changes,
            });
        }

        let computed_payload = self.payload.compute_digest();
        if computed_payload != self.payload_digest_blake3 {
            return Err(ModSaveCompatDeltaPatchError::PayloadDigestMismatch {
                expected: encode_hex32(&computed_payload),
                found: encode_hex32(&self.payload_digest_blake3),
            });
        }

        let computed_envelope = self.compute_envelope_digest();
        if computed_envelope != self.patch_digest_blake3 {
            return Err(ModSaveCompatDeltaPatchError::PatchDigestMismatch {
                expected: encode_hex32(&computed_envelope),
                found: encode_hex32(&self.patch_digest_blake3),
            });
        }
        Ok(())
    }

    pub fn to_ron_canonical(&self) -> Result<String, ModSaveCompatDeltaPatchError> {
        let mut out = String::new();
        self.to_ron_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_ron_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModSaveCompatDeltaPatchError> {
        self.validate()?;
        serialize_ron_canonical_into(self, out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModSaveCompatDeltaPatchError> {
        let parsed: Self = deserialize_ron_strict(raw)?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn to_json_canonical(&self) -> Result<String, ModSaveCompatDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModSaveCompatDeltaPatchError> {
        self.validate()?;
        out.clear();
        write_patch_json(self, out);
        out.push('\n');
        check_payload_size(out.len(), "JSON")
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModSaveCompatDeltaPatchError> {
        check_payload_size(raw.len(), "JSON")?;
        let mut parser = StrictJsonParser::new(raw);
        let val = parser.parse_root()?;
        let parsed = parse_patch_json(&val)?;
        parsed.validate()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSaveCompatRollbackPlan {
    pub schema_version: u32,
    pub forward_patch_id: String,
    pub rollback_patch: ModSaveCompatDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_plan_digest_blake3: [u8; 32],
}

impl ModSaveCompatRollbackPlan {
    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_SAVE_COMPAT_ROLLBACK_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hash_str(&mut hasher, &self.forward_patch_id);
        hasher.update(&self.rollback_patch.patch_digest_blake3);
        *hasher.finalize().as_bytes()
    }

    pub fn validate(&self) -> Result<(), ModSaveCompatDeltaPatchError> {
        if self.schema_version != MOD_SAVE_COMPAT_DELTA_SCHEMA_VERSION {
            return Err(ModSaveCompatDeltaPatchError::UnsupportedSchemaVersion {
                kind: "ModSaveCompatRollbackPlan",
                expected: MOD_SAVE_COMPAT_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        if !is_valid_identifier(&self.forward_patch_id, 128) {
            return Err(ModSaveCompatDeltaPatchError::InvalidIdentifier {
                field: "forward_patch_id",
                value: self.forward_patch_id.clone(),
            });
        }
        self.rollback_patch.validate()?;
        let computed = self.compute_digest();
        if computed != self.rollback_plan_digest_blake3 {
            return Err(ModSaveCompatDeltaPatchError::RollbackPlanDigestMismatch {
                expected: encode_hex32(&computed),
                found: encode_hex32(&self.rollback_plan_digest_blake3),
            });
        }
        Ok(())
    }

    pub fn to_ron_canonical(&self) -> Result<String, ModSaveCompatDeltaPatchError> {
        let mut out = String::new();
        self.to_ron_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_ron_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModSaveCompatDeltaPatchError> {
        self.validate()?;
        serialize_ron_canonical_into(self, out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModSaveCompatDeltaPatchError> {
        let parsed: Self = deserialize_ron_strict(raw)?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn to_json_canonical(&self) -> Result<String, ModSaveCompatDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModSaveCompatDeltaPatchError> {
        self.validate()?;
        out.clear();
        write_rollback_json(self, out);
        out.push('\n');
        check_payload_size(out.len(), "JSON")
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModSaveCompatDeltaPatchError> {
        check_payload_size(raw.len(), "JSON")?;
        let mut parser = StrictJsonParser::new(raw);
        let val = parser.parse_root()?;
        let parsed = parse_rollback_json(&val)?;
        parsed.validate()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModSaveCompatApplyOptions {
    pub allow_locked_core_mod_mutation: bool,
    pub allow_protected_namespace_mutation: bool,
    pub approval_token: Option<String>,
    pub required_approval_token: Option<String>,
}

impl ModSaveCompatApplyOptions {
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            allow_locked_core_mod_mutation: false,
            allow_protected_namespace_mutation: false,
            approval_token: None,
            required_approval_token: None,
        }
    }

    #[must_use]
    pub fn with_approval(
        mut self,
        allow_locked_core_mod_mutation: bool,
        allow_protected_namespace_mutation: bool,
        approval_token: impl Into<String>,
    ) -> Self {
        self.allow_locked_core_mod_mutation = allow_locked_core_mod_mutation;
        self.allow_protected_namespace_mutation = allow_protected_namespace_mutation;
        self.approval_token = Some(approval_token.into());
        self
    }

    #[must_use]
    pub fn require_token(mut self, required_token: impl Into<String>) -> Self {
        self.required_approval_token = Some(required_token.into());
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModSaveCompatPreflightStatus {
    Ready,
    AlreadyApplied,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModSaveCompatApplyStatus {
    Applied,
    AlreadyApplied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModSaveCompatIssueSeverity {
    Warning,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModSaveCompatIssueCode {
    InvalidSnapshot,
    InvalidPatch,
    WorkspaceMismatch,
    BaseRevisionMismatch,
    BaseDigestMismatch,
    TargetDigestMismatch,
    PreconditionFailed,
    LockedCoreModMutationDenied,
    ProtectedSaveNamespaceMutationDenied,
    InvalidApprovalToken,
    ApprovalTokenMismatch,
    DataLossBudgetExceeded,
    ProtectedNamespaceLossyMigrationDenied,
    PostApplyValidationFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ModSaveCompatIssue {
    pub severity: ModSaveCompatIssueSeverity,
    pub code: ModSaveCompatIssueCode,
    pub target: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSaveCompatPreflightReport {
    pub status: ModSaveCompatPreflightStatus,
    pub patch_id: String,
    pub workspace_id: String,
    pub touched_locked_core_mods: Vec<String>,
    pub touched_protected_save_namespaces: Vec<String>,
    pub issues: Vec<ModSaveCompatIssue>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSaveCompatDiagnosticReport {
    pub is_applicable: bool,
    pub already_applied: bool,
    pub patch_id: String,
    pub workspace_id: String,
    pub stats: ModSaveCompatDeltaStats,
    pub touched_locked_core_mods: Vec<String>,
    pub touched_protected_save_namespaces: Vec<String>,
    pub issues: Vec<ModSaveCompatIssue>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSaveCompatApplyOutcome {
    pub status: ModSaveCompatApplyStatus,
    pub patch_id: String,
    pub workspace_id: String,
    pub previous_revision: u64,
    pub new_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_snapshot_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub resulting_snapshot_digest_blake3: [u8; 32],
    pub stats: ModSaveCompatDeltaStats,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSaveCompatVerificationReport {
    pub verified: bool,
    pub patch_id: String,
    pub workspace_id: String,
    pub issues: Vec<ModSaveCompatIssue>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModSaveCompatConflictKind {
    BudgetPolicyConflict,
    LockedCoreModConflict,
    ProtectedSaveNamespaceConflict,
    ModRuleConflict,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ModSaveCompatPatchConflict {
    pub kind: ModSaveCompatConflictKind,
    pub patch_a_id: String,
    pub patch_b_id: String,
    pub key: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSaveCompatConflictReport {
    pub workspace_id: String,
    #[serde(with = "hex32_serde")]
    pub base_snapshot_digest_blake3: [u8; 32],
    pub has_conflicts: bool,
    pub conflicts: Vec<ModSaveCompatPatchConflict>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSaveCompatDeltaPatchError {
    UnsupportedSchemaVersion {
        kind: &'static str,
        expected: u32,
        found: u32,
    },
    InvalidIdentifier {
        field: &'static str,
        value: String,
    },
    InvalidModId {
        mod_id: String,
    },
    InvalidSaveNamespace {
        namespace: String,
    },
    InvalidBudgetPolicy {
        reason: String,
    },
    InvalidSchemaVersionRange {
        mod_id: String,
        min_version: u32,
        max_version: u32,
    },
    InvalidFallbackMod {
        mod_id: String,
        reason: String,
    },
    EmptyOwnedNamespaces {
        mod_id: String,
    },
    InvalidMigrationHook {
        mod_id: String,
        hook_id: String,
        reason: String,
    },
    DataLossBudgetExceeded {
        mod_id: String,
        hook_id: Option<String>,
        actual_bps: u32,
        max_bps: u32,
    },
    ProtectedNamespaceLossyMigrationDenied {
        mod_id: String,
        hook_id: String,
        namespace: String,
        estimated_data_loss_bps: u32,
    },
    DuplicateRuleEntry {
        mod_id: String,
    },
    RuleKeyMismatch {
        map_key: String,
        entry_mod_id: String,
    },
    EntryDigestMismatch {
        mod_id: String,
        expected: String,
        found: String,
    },
    SnapshotDigestMismatch {
        expected: String,
        found: String,
    },
    PayloadDigestMismatch {
        expected: String,
        found: String,
    },
    PatchDigestMismatch {
        expected: String,
        found: String,
    },
    RollbackPlanDigestMismatch {
        expected: String,
        found: String,
    },
    OverlappingPayloadMutation {
        section: &'static str,
        key: String,
    },
    StatsMismatch {
        expected_total: u32,
        found_total: u32,
    },
    WorkspaceMismatch {
        expected: String,
        found: String,
    },
    BaseRevisionMismatch {
        expected: u64,
        found: u64,
    },
    BaseDigestMismatch {
        expected: String,
        found: String,
    },
    TargetDigestMismatch {
        expected: String,
        found: String,
    },
    PreconditionFailed {
        section: &'static str,
        key: String,
        reason: String,
    },
    LockedCoreModMutationDenied {
        mod_ids: Vec<String>,
        reason: String,
    },
    ProtectedSaveNamespaceMutationDenied {
        namespaces: Vec<String>,
        reason: String,
    },
    InvalidApprovalToken {
        reason: String,
    },
    ConflictDetectionMismatch {
        reason: String,
    },
    PayloadTooLarge {
        format: &'static str,
        bytes: usize,
        max_bytes: usize,
    },
    Serialize {
        format: &'static str,
        message: String,
    },
    Deserialize {
        format: &'static str,
        message: String,
    },
}

impl fmt::Display for ModSaveCompatDeltaPatchError {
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
            Self::InvalidIdentifier { field, value } => {
                write!(f, "invalid identifier for `{field}`: `{value}`")
            }
            Self::InvalidModId { mod_id } => write!(f, "invalid mod_id `{mod_id}`"),
            Self::InvalidSaveNamespace { namespace } => {
                write!(f, "invalid save namespace `{namespace}`")
            }
            Self::InvalidBudgetPolicy { reason } => {
                write!(f, "invalid save compat budget policy: {reason}")
            }
            Self::InvalidSchemaVersionRange {
                mod_id,
                min_version,
                max_version,
            } => write!(
                f,
                "mod `{mod_id}` has invalid schema version range [{min_version}..={max_version}]"
            ),
            Self::InvalidFallbackMod { mod_id, reason } => {
                write!(f, "mod `{mod_id}` has invalid fallback_mod_id: {reason}")
            }
            Self::EmptyOwnedNamespaces { mod_id } => {
                write!(
                    f,
                    "mod `{mod_id}` must declare at least one owned save namespace"
                )
            }
            Self::InvalidMigrationHook {
                mod_id,
                hook_id,
                reason,
            } => write!(
                f,
                "mod `{mod_id}` migration hook `{hook_id}` is invalid: {reason}"
            ),
            Self::DataLossBudgetExceeded {
                mod_id,
                hook_id,
                actual_bps,
                max_bps,
            } => match hook_id {
                Some(h) => write!(
                    f,
                    "mod `{mod_id}` hook `{h}` data loss {actual_bps} bps exceeds max {max_bps} bps"
                ),
                None => write!(
                    f,
                    "mod `{mod_id}` cumulative data loss {actual_bps} bps exceeds max {max_bps} bps"
                ),
            },
            Self::ProtectedNamespaceLossyMigrationDenied {
                mod_id,
                hook_id,
                namespace,
                estimated_data_loss_bps,
            } => write!(
                f,
                "mod `{mod_id}` hook `{hook_id}` targets protected save namespace `{namespace}` with non-zero data loss ({estimated_data_loss_bps} bps)"
            ),
            Self::DuplicateRuleEntry { mod_id } => {
                write!(f, "duplicate save compat rule for mod `{mod_id}`")
            }
            Self::RuleKeyMismatch {
                map_key,
                entry_mod_id,
            } => write!(
                f,
                "rule map key `{map_key}` does not match entry.mod_id `{entry_mod_id}`"
            ),
            Self::EntryDigestMismatch {
                mod_id,
                expected,
                found,
            } => write!(
                f,
                "entry digest mismatch for mod `{mod_id}`: expected {expected}, found {found}"
            ),
            Self::SnapshotDigestMismatch { expected, found } => {
                write!(
                    f,
                    "snapshot digest mismatch: expected {expected}, found {found}"
                )
            }
            Self::PayloadDigestMismatch { expected, found } => {
                write!(
                    f,
                    "patch payload digest mismatch: expected {expected}, found {found}"
                )
            }
            Self::PatchDigestMismatch { expected, found } => {
                write!(
                    f,
                    "patch envelope digest mismatch: expected {expected}, found {found}"
                )
            }
            Self::RollbackPlanDigestMismatch { expected, found } => {
                write!(
                    f,
                    "rollback plan digest mismatch: expected {expected}, found {found}"
                )
            }
            Self::OverlappingPayloadMutation { section, key } => {
                write!(f, "overlapping payload mutation in `{section}` for `{key}`")
            }
            Self::StatsMismatch {
                expected_total,
                found_total,
            } => write!(
                f,
                "patch stats mismatch: expected total_changes {expected_total}, found {found_total}"
            ),
            Self::WorkspaceMismatch { expected, found } => {
                write!(
                    f,
                    "workspace mismatch: expected `{expected}`, found `{found}`"
                )
            }
            Self::BaseRevisionMismatch { expected, found } => {
                write!(
                    f,
                    "base revision mismatch: expected {expected}, found {found}"
                )
            }
            Self::BaseDigestMismatch { expected, found } => {
                write!(
                    f,
                    "base snapshot digest mismatch: expected {expected}, found {found}"
                )
            }
            Self::TargetDigestMismatch { expected, found } => {
                write!(
                    f,
                    "target snapshot digest mismatch: expected {expected}, found {found}"
                )
            }
            Self::PreconditionFailed {
                section,
                key,
                reason,
            } => write!(
                f,
                "precondition failed in `{section}` for `{key}`: {reason}"
            ),
            Self::LockedCoreModMutationDenied { mod_ids, reason } => write!(
                f,
                "mutation to locked core mod(s) [{}] denied: {reason}",
                mod_ids.join(", ")
            ),
            Self::ProtectedSaveNamespaceMutationDenied { namespaces, reason } => write!(
                f,
                "mutation to protected save namespace(s) [{}] denied: {reason}",
                namespaces.join(", ")
            ),
            Self::InvalidApprovalToken { reason } => {
                write!(f, "invalid approval token: {reason}")
            }
            Self::ConflictDetectionMismatch { reason } => {
                write!(f, "patch conflict detection mismatch: {reason}")
            }
            Self::PayloadTooLarge {
                format,
                bytes,
                max_bytes,
            } => write!(
                f,
                "{format} payload size {bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::Serialize { format, message } => {
                write!(f, "failed to serialize {format}: {message}")
            }
            Self::Deserialize { format, message } => {
                write!(f, "failed to deserialize {format}: {message}")
            }
        }
    }
}

impl std::error::Error for ModSaveCompatDeltaPatchError {}

impl From<ModSaveCompatDeltaPatchError> for AssetError {
    fn from(err: ModSaveCompatDeltaPatchError) -> Self {
        match err {
            ModSaveCompatDeltaPatchError::Deserialize { format, message } => Self::Deserialize {
                path: format!("mod_save_compat_delta_patch.{format}"),
                message,
            },
            other => Self::Serialize {
                message: other.to_string(),
            },
        }
    }
}

fn validate_budget_policy(
    policy: &ModSaveCompatBudgetPolicy,
) -> Result<(), ModSaveCompatDeltaPatchError> {
    if policy.max_single_hook_data_loss_bps > MOD_SAVE_COMPAT_BPS_DENOMINATOR {
        return Err(ModSaveCompatDeltaPatchError::InvalidBudgetPolicy {
            reason: format!(
                "max_single_hook_data_loss_bps {} exceeds {MOD_SAVE_COMPAT_BPS_DENOMINATOR}",
                policy.max_single_hook_data_loss_bps
            ),
        });
    }
    if policy.max_cumulative_mod_data_loss_bps > MOD_SAVE_COMPAT_BPS_DENOMINATOR {
        return Err(ModSaveCompatDeltaPatchError::InvalidBudgetPolicy {
            reason: format!(
                "max_cumulative_mod_data_loss_bps {} exceeds {MOD_SAVE_COMPAT_BPS_DENOMINATOR}",
                policy.max_cumulative_mod_data_loss_bps
            ),
        });
    }
    if policy.max_cumulative_mod_data_loss_bps < policy.max_single_hook_data_loss_bps {
        return Err(ModSaveCompatDeltaPatchError::InvalidBudgetPolicy {
            reason: format!(
                "max_cumulative_mod_data_loss_bps ({}) must be >= max_single_hook_data_loss_bps ({})",
                policy.max_cumulative_mod_data_loss_bps, policy.max_single_hook_data_loss_bps
            ),
        });
    }
    if policy.max_migration_hops_per_mod == 0 {
        return Err(ModSaveCompatDeltaPatchError::InvalidBudgetPolicy {
            reason: String::from("max_migration_hops_per_mod must be >= 1"),
        });
    }
    if policy.max_hooks_per_mod == 0 {
        return Err(ModSaveCompatDeltaPatchError::InvalidBudgetPolicy {
            reason: String::from("max_hooks_per_mod must be >= 1"),
        });
    }
    Ok(())
}

fn validate_rule_entry(
    entry: &ModSaveCompatRuleEntry,
    policy: &ModSaveCompatBudgetPolicy,
    protected_namespaces: &BTreeSet<String>,
) -> Result<(), ModSaveCompatDeltaPatchError> {
    if !is_valid_mod_id(&entry.mod_id) {
        return Err(ModSaveCompatDeltaPatchError::InvalidModId {
            mod_id: entry.mod_id.clone(),
        });
    }
    if entry.schema_range.min_version == 0
        || entry.schema_range.min_version > entry.schema_range.max_version
    {
        return Err(ModSaveCompatDeltaPatchError::InvalidSchemaVersionRange {
            mod_id: entry.mod_id.clone(),
            min_version: entry.schema_range.min_version,
            max_version: entry.schema_range.max_version,
        });
    }

    match (entry.missing_mod_strategy, &entry.fallback_mod_id) {
        (MissingModStrategy::MigrateToFallback, Some(fb)) => {
            if !is_valid_mod_id(fb) {
                return Err(ModSaveCompatDeltaPatchError::InvalidFallbackMod {
                    mod_id: entry.mod_id.clone(),
                    reason: format!("fallback_mod_id `{fb}` is not a valid mod id"),
                });
            }
            if fb == &entry.mod_id {
                return Err(ModSaveCompatDeltaPatchError::InvalidFallbackMod {
                    mod_id: entry.mod_id.clone(),
                    reason: String::from("fallback_mod_id must not equal mod_id"),
                });
            }
        }
        (MissingModStrategy::MigrateToFallback, None) => {
            return Err(ModSaveCompatDeltaPatchError::InvalidFallbackMod {
                mod_id: entry.mod_id.clone(),
                reason: String::from("MigrateToFallback requires a fallback_mod_id"),
            });
        }
        (_, Some(fb)) => {
            return Err(ModSaveCompatDeltaPatchError::InvalidFallbackMod {
                mod_id: entry.mod_id.clone(),
                reason: format!(
                    "fallback_mod_id `{fb}` is only allowed when missing_mod_strategy is MigrateToFallback"
                ),
            });
        }
        (_, None) => {}
    }

    if entry.owned_save_namespaces.is_empty() {
        return Err(ModSaveCompatDeltaPatchError::EmptyOwnedNamespaces {
            mod_id: entry.mod_id.clone(),
        });
    }
    for ns in &entry.owned_save_namespaces {
        if !is_valid_save_namespace(ns) {
            return Err(ModSaveCompatDeltaPatchError::InvalidSaveNamespace {
                namespace: ns.clone(),
            });
        }
    }

    let max_hooks = usize::try_from(policy.max_hooks_per_mod).unwrap_or(usize::MAX);
    if entry.migration_hooks.len() > max_hooks {
        return Err(ModSaveCompatDeltaPatchError::InvalidMigrationHook {
            mod_id: entry.mod_id.clone(),
            hook_id: String::from("*"),
            reason: format!(
                "migration hook count {} exceeds max_hooks_per_mod {}",
                entry.migration_hooks.len(),
                policy.max_hooks_per_mod
            ),
        });
    }

    if let Some(override_bps) = entry.max_data_loss_bps_override
        && override_bps > policy.max_cumulative_mod_data_loss_bps
    {
        return Err(ModSaveCompatDeltaPatchError::DataLossBudgetExceeded {
            mod_id: entry.mod_id.clone(),
            hook_id: None,
            actual_bps: override_bps,
            max_bps: policy.max_cumulative_mod_data_loss_bps,
        });
    }

    let effective_mod_ceiling = entry
        .max_data_loss_bps_override
        .unwrap_or(policy.max_cumulative_mod_data_loss_bps);

    let mut cumulative_loss_bps = 0_u32;
    let mut hops_count = 0_u32;
    for (map_hook_id, hook) in &entry.migration_hooks {
        if map_hook_id != &hook.hook_id {
            return Err(ModSaveCompatDeltaPatchError::InvalidMigrationHook {
                mod_id: entry.mod_id.clone(),
                hook_id: map_hook_id.clone(),
                reason: format!(
                    "hook map key does not match hook.hook_id `{}`",
                    hook.hook_id
                ),
            });
        }
        if !is_valid_identifier(&hook.hook_id, MAX_MIGRATION_HOOK_ID_LEN) {
            return Err(ModSaveCompatDeltaPatchError::InvalidMigrationHook {
                mod_id: entry.mod_id.clone(),
                hook_id: hook.hook_id.clone(),
                reason: String::from("invalid hook_id syntax"),
            });
        }
        if !is_valid_identifier(&hook.handler_symbol, MAX_MIGRATION_HANDLER_SYMBOL_LEN) {
            return Err(ModSaveCompatDeltaPatchError::InvalidMigrationHook {
                mod_id: entry.mod_id.clone(),
                hook_id: hook.hook_id.clone(),
                reason: format!("invalid handler_symbol `{}`", hook.handler_symbol),
            });
        }
        if !is_valid_save_namespace(&hook.target_namespace) {
            return Err(ModSaveCompatDeltaPatchError::InvalidSaveNamespace {
                namespace: hook.target_namespace.clone(),
            });
        }
        if hook.from_schema_version >= hook.to_schema_version {
            return Err(ModSaveCompatDeltaPatchError::InvalidMigrationHook {
                mod_id: entry.mod_id.clone(),
                hook_id: hook.hook_id.clone(),
                reason: format!(
                    "from_schema_version ({}) must be < to_schema_version ({})",
                    hook.from_schema_version, hook.to_schema_version
                ),
            });
        }
        if !entry.schema_range.contains(hook.from_schema_version)
            || !entry.schema_range.contains(hook.to_schema_version)
        {
            return Err(ModSaveCompatDeltaPatchError::InvalidMigrationHook {
                mod_id: entry.mod_id.clone(),
                hook_id: hook.hook_id.clone(),
                reason: format!(
                    "hook versions ({} -> {}) outside mod schema_range [{}..={}]",
                    hook.from_schema_version,
                    hook.to_schema_version,
                    entry.schema_range.min_version,
                    entry.schema_range.max_version
                ),
            });
        }
        if hook.estimated_data_loss_bps > policy.max_single_hook_data_loss_bps {
            return Err(ModSaveCompatDeltaPatchError::DataLossBudgetExceeded {
                mod_id: entry.mod_id.clone(),
                hook_id: Some(hook.hook_id.clone()),
                actual_bps: hook.estimated_data_loss_bps,
                max_bps: policy.max_single_hook_data_loss_bps,
            });
        }
        if !policy.allow_lossy_fallback_on_core_namespace
            && protected_namespaces.contains(&hook.target_namespace)
            && hook.estimated_data_loss_bps > 0
        {
            return Err(
                ModSaveCompatDeltaPatchError::ProtectedNamespaceLossyMigrationDenied {
                    mod_id: entry.mod_id.clone(),
                    hook_id: hook.hook_id.clone(),
                    namespace: hook.target_namespace.clone(),
                    estimated_data_loss_bps: hook.estimated_data_loss_bps,
                },
            );
        }

        cumulative_loss_bps = cumulative_loss_bps.saturating_add(hook.estimated_data_loss_bps);
        hops_count = hops_count.saturating_add(1);
    }

    if hops_count > policy.max_migration_hops_per_mod {
        return Err(ModSaveCompatDeltaPatchError::InvalidMigrationHook {
            mod_id: entry.mod_id.clone(),
            hook_id: String::from("*"),
            reason: format!(
                "migration hop count {hops_count} exceeds max_migration_hops_per_mod {}",
                policy.max_migration_hops_per_mod
            ),
        });
    }
    if cumulative_loss_bps > effective_mod_ceiling {
        return Err(ModSaveCompatDeltaPatchError::DataLossBudgetExceeded {
            mod_id: entry.mod_id.clone(),
            hook_id: None,
            actual_bps: cumulative_loss_bps,
            max_bps: effective_mod_ceiling,
        });
    }

    let expected_digest = entry.compute_digest();
    if expected_digest != entry.entry_digest_blake3 {
        return Err(ModSaveCompatDeltaPatchError::EntryDigestMismatch {
            mod_id: entry.mod_id.clone(),
            expected: encode_hex32(&expected_digest),
            found: encode_hex32(&entry.entry_digest_blake3),
        });
    }

    Ok(())
}

pub fn plan_mod_save_compat_delta(
    patch_id: impl Into<String>,
    base: &ModSaveCompatSnapshot,
    target: &ModSaveCompatSnapshot,
) -> Result<ModSaveCompatDeltaPatch, ModSaveCompatDeltaPatchError> {
    let patch_id = patch_id.into();
    if !is_valid_identifier(&patch_id, 128) {
        return Err(ModSaveCompatDeltaPatchError::InvalidIdentifier {
            field: "patch_id",
            value: patch_id,
        });
    }
    base.validate()?;
    target.validate()?;
    if base.workspace_id != target.workspace_id {
        return Err(ModSaveCompatDeltaPatchError::WorkspaceMismatch {
            expected: base.workspace_id.clone(),
            found: target.workspace_id.clone(),
        });
    }

    let budget_policy_update = if base.budget_policy != target.budget_policy {
        Some(target.budget_policy.clone())
    } else {
        None
    };

    let added_locked_core_mods: BTreeSet<String> = target
        .locked_core_mods
        .difference(&base.locked_core_mods)
        .cloned()
        .collect();
    let removed_locked_core_mods: BTreeSet<String> = base
        .locked_core_mods
        .difference(&target.locked_core_mods)
        .cloned()
        .collect();

    let added_protected_save_namespaces: BTreeSet<String> = target
        .protected_save_namespaces
        .difference(&base.protected_save_namespaces)
        .cloned()
        .collect();
    let removed_protected_save_namespaces: BTreeSet<String> = base
        .protected_save_namespaces
        .difference(&target.protected_save_namespaces)
        .cloned()
        .collect();

    let mut added_rules = BTreeMap::new();
    let mut updated_rules = BTreeMap::new();
    let mut removed_rules = BTreeSet::new();

    for (mod_id, target_entry) in &target.rules {
        match base.rules.get(mod_id) {
            None => {
                added_rules.insert(mod_id.clone(), target_entry.clone());
            }
            Some(base_entry) if base_entry != target_entry => {
                updated_rules.insert(mod_id.clone(), target_entry.clone());
            }
            Some(_) => {}
        }
    }
    for mod_id in base.rules.keys() {
        if !target.rules.contains_key(mod_id) {
            removed_rules.insert(mod_id.clone());
        }
    }

    let payload = ModSaveCompatDeltaPayload {
        budget_policy_update,
        added_locked_core_mods,
        removed_locked_core_mods,
        added_protected_save_namespaces,
        removed_protected_save_namespaces,
        added_rules,
        updated_rules,
        removed_rules,
    };
    let stats = payload.compute_stats();
    let payload_digest_blake3 = payload.compute_digest();

    let mut patch = ModSaveCompatDeltaPatch {
        schema_version: MOD_SAVE_COMPAT_DELTA_SCHEMA_VERSION,
        patch_id,
        workspace_id: base.workspace_id.clone(),
        base_revision: base.revision,
        target_revision: target.revision,
        base_snapshot_digest_blake3: base.snapshot_digest_blake3,
        target_snapshot_digest_blake3: target.snapshot_digest_blake3,
        stats,
        payload,
        payload_digest_blake3,
        patch_digest_blake3: [0_u8; 32],
    };
    patch.patch_digest_blake3 = patch.compute_envelope_digest();
    patch.validate()?;
    Ok(patch)
}

pub fn build_mod_save_compat_rollback_plan(
    rollback_patch_id: impl Into<String>,
    base: &ModSaveCompatSnapshot,
    target: &ModSaveCompatSnapshot,
    forward_patch: &ModSaveCompatDeltaPatch,
) -> Result<ModSaveCompatRollbackPlan, ModSaveCompatDeltaPatchError> {
    forward_patch.validate()?;
    base.validate()?;
    target.validate()?;

    if forward_patch.base_snapshot_digest_blake3 != base.snapshot_digest_blake3 {
        return Err(ModSaveCompatDeltaPatchError::BaseDigestMismatch {
            expected: encode_hex32(&base.snapshot_digest_blake3),
            found: encode_hex32(&forward_patch.base_snapshot_digest_blake3),
        });
    }
    if forward_patch.target_snapshot_digest_blake3 != target.snapshot_digest_blake3 {
        return Err(ModSaveCompatDeltaPatchError::TargetDigestMismatch {
            expected: encode_hex32(&target.snapshot_digest_blake3),
            found: encode_hex32(&forward_patch.target_snapshot_digest_blake3),
        });
    }

    let rollback_patch = plan_mod_save_compat_delta(rollback_patch_id, target, base)?;
    let mut plan = ModSaveCompatRollbackPlan {
        schema_version: MOD_SAVE_COMPAT_DELTA_SCHEMA_VERSION,
        forward_patch_id: forward_patch.patch_id.clone(),
        rollback_patch,
        rollback_plan_digest_blake3: [0_u8; 32],
    };
    plan.rollback_plan_digest_blake3 = plan.compute_digest();
    plan.validate()?;
    Ok(plan)
}

pub fn plan_mod_save_compat_delta_with_rollback(
    forward_patch_id: impl Into<String>,
    rollback_patch_id: impl Into<String>,
    base: &ModSaveCompatSnapshot,
    target: &ModSaveCompatSnapshot,
) -> Result<(ModSaveCompatDeltaPatch, ModSaveCompatRollbackPlan), ModSaveCompatDeltaPatchError> {
    let forward = plan_mod_save_compat_delta(forward_patch_id, base, target)?;
    let rollback = build_mod_save_compat_rollback_plan(rollback_patch_id, base, target, &forward)?;
    Ok((forward, rollback))
}

fn collect_touched_guards(
    snapshot: &ModSaveCompatSnapshot,
    patch: &ModSaveCompatDeltaPatch,
) -> (Vec<String>, Vec<String>) {
    let mut touched_locked = BTreeSet::new();
    for mod_id in &patch.payload.removed_locked_core_mods {
        if snapshot.locked_core_mods.contains(mod_id) {
            touched_locked.insert(mod_id.clone());
        }
    }
    for mod_id in patch
        .payload
        .updated_rules
        .keys()
        .chain(patch.payload.removed_rules.iter())
    {
        if snapshot.locked_core_mods.contains(mod_id) {
            touched_locked.insert(mod_id.clone());
        }
    }

    let mut touched_protected = BTreeSet::new();
    for ns in &patch.payload.removed_protected_save_namespaces {
        if snapshot.protected_save_namespaces.contains(ns) {
            touched_protected.insert(ns.clone());
        }
    }
    for entry in patch
        .payload
        .added_rules
        .values()
        .chain(patch.payload.updated_rules.values())
    {
        for ns in entry.referenced_namespaces() {
            if snapshot.protected_save_namespaces.contains(&ns) {
                touched_protected.insert(ns);
            }
        }
    }
    for mod_id in patch
        .payload
        .updated_rules
        .keys()
        .chain(patch.payload.removed_rules.iter())
    {
        if let Some(existing) = snapshot.rules.get(mod_id) {
            for ns in existing.referenced_namespaces() {
                if snapshot.protected_save_namespaces.contains(&ns) {
                    touched_protected.insert(ns);
                }
            }
        }
    }

    (
        touched_locked.into_iter().collect(),
        touched_protected.into_iter().collect(),
    )
}

fn validate_approval_token_for_gate(
    options: &ModSaveCompatApplyOptions,
) -> Result<(), (ModSaveCompatIssueCode, String)> {
    let Some(token) = options.approval_token.as_deref() else {
        return Err((
            ModSaveCompatIssueCode::InvalidApprovalToken,
            String::from("explicit approval_token is required for protected mutation"),
        ));
    };
    if !is_valid_approval_token(token) {
        return Err((
            ModSaveCompatIssueCode::InvalidApprovalToken,
            format!(
                "approval_token `{token}` violates length ({MIN_MOD_SAVE_COMPAT_APPROVAL_TOKEN_LEN}..={MAX_MOD_SAVE_COMPAT_APPROVAL_TOKEN_LEN}) or ASCII charset"
            ),
        ));
    }
    if let Some(required) = options.required_approval_token.as_deref() {
        if !is_valid_approval_token(required) {
            return Err((
                ModSaveCompatIssueCode::InvalidApprovalToken,
                String::from("required_approval_token is not a valid token"),
            ));
        }
        if token != required {
            return Err((
                ModSaveCompatIssueCode::ApprovalTokenMismatch,
                String::from("provided approval_token does not match required_approval_token"),
            ));
        }
    }
    Ok(())
}

fn simulate_apply(
    snapshot: &ModSaveCompatSnapshot,
    patch: &ModSaveCompatDeltaPatch,
    options: &ModSaveCompatApplyOptions,
) -> Result<(ModSaveCompatSnapshot, ModSaveCompatApplyStatus), ModSaveCompatDeltaPatchError> {
    snapshot.validate()?;
    patch.validate()?;

    if snapshot.workspace_id != patch.workspace_id {
        return Err(ModSaveCompatDeltaPatchError::WorkspaceMismatch {
            expected: snapshot.workspace_id.clone(),
            found: patch.workspace_id.clone(),
        });
    }

    if snapshot.snapshot_digest_blake3 == patch.target_snapshot_digest_blake3
        && snapshot.revision == patch.target_revision
    {
        return Ok((snapshot.clone(), ModSaveCompatApplyStatus::AlreadyApplied));
    }

    if snapshot.revision != patch.base_revision {
        return Err(ModSaveCompatDeltaPatchError::BaseRevisionMismatch {
            expected: patch.base_revision,
            found: snapshot.revision,
        });
    }
    if snapshot.snapshot_digest_blake3 != patch.base_snapshot_digest_blake3 {
        return Err(ModSaveCompatDeltaPatchError::BaseDigestMismatch {
            expected: encode_hex32(&patch.base_snapshot_digest_blake3),
            found: encode_hex32(&snapshot.snapshot_digest_blake3),
        });
    }

    let (touched_locked, touched_protected) = collect_touched_guards(snapshot, patch);
    if !touched_locked.is_empty() {
        if !options.allow_locked_core_mod_mutation {
            return Err(ModSaveCompatDeltaPatchError::LockedCoreModMutationDenied {
                mod_ids: touched_locked,
                reason: String::from("allow_locked_core_mod_mutation is false"),
            });
        }
        if let Err((_code, reason)) = validate_approval_token_for_gate(options) {
            return Err(ModSaveCompatDeltaPatchError::LockedCoreModMutationDenied {
                mod_ids: touched_locked,
                reason,
            });
        }
    }
    if !touched_protected.is_empty() {
        if !options.allow_protected_namespace_mutation {
            return Err(
                ModSaveCompatDeltaPatchError::ProtectedSaveNamespaceMutationDenied {
                    namespaces: touched_protected,
                    reason: String::from("allow_protected_namespace_mutation is false"),
                },
            );
        }
        if let Err((_code, reason)) = validate_approval_token_for_gate(options) {
            return Err(
                ModSaveCompatDeltaPatchError::ProtectedSaveNamespaceMutationDenied {
                    namespaces: touched_protected,
                    reason,
                },
            );
        }
    }

    let mut next = snapshot.clone();
    next.revision = patch.target_revision;

    if let Some(new_policy) = &patch.payload.budget_policy_update {
        next.budget_policy = new_policy.clone();
    }

    for mod_id in &patch.payload.added_locked_core_mods {
        if !next.locked_core_mods.insert(mod_id.clone()) {
            return Err(ModSaveCompatDeltaPatchError::PreconditionFailed {
                section: "locked_core_mods",
                key: mod_id.clone(),
                reason: String::from("already locked in base snapshot"),
            });
        }
    }
    for mod_id in &patch.payload.removed_locked_core_mods {
        if !next.locked_core_mods.remove(mod_id) {
            return Err(ModSaveCompatDeltaPatchError::PreconditionFailed {
                section: "locked_core_mods",
                key: mod_id.clone(),
                reason: String::from("not present in base locked_core_mods"),
            });
        }
    }

    for ns in &patch.payload.added_protected_save_namespaces {
        if !next.protected_save_namespaces.insert(ns.clone()) {
            return Err(ModSaveCompatDeltaPatchError::PreconditionFailed {
                section: "protected_save_namespaces",
                key: ns.clone(),
                reason: String::from("already protected in base snapshot"),
            });
        }
    }
    for ns in &patch.payload.removed_protected_save_namespaces {
        if !next.protected_save_namespaces.remove(ns) {
            return Err(ModSaveCompatDeltaPatchError::PreconditionFailed {
                section: "protected_save_namespaces",
                key: ns.clone(),
                reason: String::from("not present in base protected_save_namespaces"),
            });
        }
    }

    for (mod_id, entry) in &patch.payload.added_rules {
        if next.rules.contains_key(mod_id) {
            return Err(ModSaveCompatDeltaPatchError::PreconditionFailed {
                section: "rules",
                key: mod_id.clone(),
                reason: String::from("rule already exists in base snapshot"),
            });
        }
        next.rules.insert(mod_id.clone(), entry.clone());
    }
    for (mod_id, entry) in &patch.payload.updated_rules {
        if !next.rules.contains_key(mod_id) {
            return Err(ModSaveCompatDeltaPatchError::PreconditionFailed {
                section: "rules",
                key: mod_id.clone(),
                reason: String::from("rule does not exist in base snapshot for update"),
            });
        }
        next.rules.insert(mod_id.clone(), entry.clone());
    }
    for mod_id in &patch.payload.removed_rules {
        if next.rules.remove(mod_id).is_none() {
            return Err(ModSaveCompatDeltaPatchError::PreconditionFailed {
                section: "rules",
                key: mod_id.clone(),
                reason: String::from("rule does not exist in base snapshot for removal"),
            });
        }
    }

    next.recompute_digest();
    next.validate()?;

    if next.snapshot_digest_blake3 != patch.target_snapshot_digest_blake3 {
        return Err(ModSaveCompatDeltaPatchError::TargetDigestMismatch {
            expected: encode_hex32(&patch.target_snapshot_digest_blake3),
            found: encode_hex32(&next.snapshot_digest_blake3),
        });
    }

    Ok((next, ModSaveCompatApplyStatus::Applied))
}

#[must_use]
pub fn preflight_mod_save_compat_delta(
    snapshot: &ModSaveCompatSnapshot,
    patch: &ModSaveCompatDeltaPatch,
) -> ModSaveCompatPreflightReport {
    preflight_mod_save_compat_delta_with_options(
        snapshot,
        patch,
        &ModSaveCompatApplyOptions::strict(),
    )
}

#[must_use]
pub fn preflight_mod_save_compat_delta_with_options(
    snapshot: &ModSaveCompatSnapshot,
    patch: &ModSaveCompatDeltaPatch,
    options: &ModSaveCompatApplyOptions,
) -> ModSaveCompatPreflightReport {
    let mut issues = Vec::new();

    if let Err(err) = snapshot.validate() {
        issues.push(ModSaveCompatIssue {
            severity: ModSaveCompatIssueSeverity::Error,
            code: ModSaveCompatIssueCode::InvalidSnapshot,
            target: None,
            message: err.to_string(),
        });
    }
    if let Err(err) = patch.validate() {
        issues.push(ModSaveCompatIssue {
            severity: ModSaveCompatIssueSeverity::Error,
            code: ModSaveCompatIssueCode::InvalidPatch,
            target: Some(patch.patch_id.clone()),
            message: err.to_string(),
        });
    }

    let (touched_locked_core_mods, touched_protected_save_namespaces) =
        collect_touched_guards(snapshot, patch);

    if issues.is_empty()
        && snapshot.workspace_id == patch.workspace_id
        && snapshot.snapshot_digest_blake3 == patch.target_snapshot_digest_blake3
        && snapshot.revision == patch.target_revision
    {
        return finalize_preflight_report(
            ModSaveCompatPreflightStatus::AlreadyApplied,
            patch,
            touched_locked_core_mods,
            touched_protected_save_namespaces,
            issues,
        );
    }

    if snapshot.workspace_id != patch.workspace_id {
        issues.push(ModSaveCompatIssue {
            severity: ModSaveCompatIssueSeverity::Error,
            code: ModSaveCompatIssueCode::WorkspaceMismatch,
            target: Some(patch.workspace_id.clone()),
            message: format!(
                "workspace mismatch: expected `{}`, found `{}`",
                snapshot.workspace_id, patch.workspace_id
            ),
        });
    }
    if snapshot.revision != patch.base_revision {
        issues.push(ModSaveCompatIssue {
            severity: ModSaveCompatIssueSeverity::Error,
            code: ModSaveCompatIssueCode::BaseRevisionMismatch,
            target: None,
            message: format!(
                "base revision mismatch: expected {}, found {}",
                patch.base_revision, snapshot.revision
            ),
        });
    }
    if snapshot.snapshot_digest_blake3 != patch.base_snapshot_digest_blake3 {
        issues.push(ModSaveCompatIssue {
            severity: ModSaveCompatIssueSeverity::Error,
            code: ModSaveCompatIssueCode::BaseDigestMismatch,
            target: None,
            message: format!(
                "base snapshot digest mismatch: expected {}, found {}",
                encode_hex32(&patch.base_snapshot_digest_blake3),
                encode_hex32(&snapshot.snapshot_digest_blake3)
            ),
        });
    }

    if !touched_locked_core_mods.is_empty() {
        if !options.allow_locked_core_mod_mutation {
            issues.push(ModSaveCompatIssue {
                severity: ModSaveCompatIssueSeverity::Error,
                code: ModSaveCompatIssueCode::LockedCoreModMutationDenied,
                target: Some(touched_locked_core_mods.join(",")),
                message: String::from(
                    "locked core mod mutation requires allow_locked_core_mod_mutation=true and a valid approval_token",
                ),
            });
        } else if let Err((code, reason)) = validate_approval_token_for_gate(options) {
            issues.push(ModSaveCompatIssue {
                severity: ModSaveCompatIssueSeverity::Error,
                code,
                target: Some(touched_locked_core_mods.join(",")),
                message: reason,
            });
        }
    }

    if !touched_protected_save_namespaces.is_empty() {
        if !options.allow_protected_namespace_mutation {
            issues.push(ModSaveCompatIssue {
                severity: ModSaveCompatIssueSeverity::Error,
                code: ModSaveCompatIssueCode::ProtectedSaveNamespaceMutationDenied,
                target: Some(touched_protected_save_namespaces.join(",")),
                message: String::from(
                    "protected save namespace mutation requires allow_protected_namespace_mutation=true and a valid approval_token",
                ),
            });
        } else if let Err((code, reason)) = validate_approval_token_for_gate(options) {
            issues.push(ModSaveCompatIssue {
                severity: ModSaveCompatIssueSeverity::Error,
                code,
                target: Some(touched_protected_save_namespaces.join(",")),
                message: reason,
            });
        }
    }

    if issues.is_empty()
        && let Err(err) = simulate_apply(snapshot, patch, options)
    {
        let code = match &err {
            ModSaveCompatDeltaPatchError::PreconditionFailed { .. } => {
                ModSaveCompatIssueCode::PreconditionFailed
            }
            ModSaveCompatDeltaPatchError::DataLossBudgetExceeded { .. } => {
                ModSaveCompatIssueCode::DataLossBudgetExceeded
            }
            ModSaveCompatDeltaPatchError::ProtectedNamespaceLossyMigrationDenied { .. } => {
                ModSaveCompatIssueCode::ProtectedNamespaceLossyMigrationDenied
            }
            ModSaveCompatDeltaPatchError::TargetDigestMismatch { .. } => {
                ModSaveCompatIssueCode::TargetDigestMismatch
            }
            _ => ModSaveCompatIssueCode::PostApplyValidationFailed,
        };
        issues.push(ModSaveCompatIssue {
            severity: ModSaveCompatIssueSeverity::Error,
            code,
            target: Some(patch.patch_id.clone()),
            message: err.to_string(),
        });
    }

    issues.sort();
    let status = if issues.is_empty() {
        ModSaveCompatPreflightStatus::Ready
    } else {
        ModSaveCompatPreflightStatus::Blocked
    };
    finalize_preflight_report(
        status,
        patch,
        touched_locked_core_mods,
        touched_protected_save_namespaces,
        issues,
    )
}

fn finalize_preflight_report(
    status: ModSaveCompatPreflightStatus,
    patch: &ModSaveCompatDeltaPatch,
    touched_locked_core_mods: Vec<String>,
    touched_protected_save_namespaces: Vec<String>,
    issues: Vec<ModSaveCompatIssue>,
) -> ModSaveCompatPreflightReport {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_SAVE_COMPAT_PREFLIGHT_DIGEST_DOMAIN);
    hash_str(
        &mut hasher,
        match status {
            ModSaveCompatPreflightStatus::Ready => "Ready",
            ModSaveCompatPreflightStatus::AlreadyApplied => "AlreadyApplied",
            ModSaveCompatPreflightStatus::Blocked => "Blocked",
        },
    );
    hash_str(&mut hasher, &patch.patch_id);
    hash_str(&mut hasher, &patch.workspace_id);
    hash_str_slice(&mut hasher, &touched_locked_core_mods);
    hash_str_slice(&mut hasher, &touched_protected_save_namespaces);
    hash_issues(&mut hasher, &issues);

    ModSaveCompatPreflightReport {
        status,
        patch_id: patch.patch_id.clone(),
        workspace_id: patch.workspace_id.clone(),
        touched_locked_core_mods,
        touched_protected_save_namespaces,
        issues,
        report_digest_blake3: *hasher.finalize().as_bytes(),
    }
}

#[must_use]
pub fn diagnose_mod_save_compat_delta(
    snapshot: &ModSaveCompatSnapshot,
    patch: &ModSaveCompatDeltaPatch,
) -> ModSaveCompatDiagnosticReport {
    diagnose_mod_save_compat_delta_with_options(
        snapshot,
        patch,
        &ModSaveCompatApplyOptions::strict(),
    )
}

#[must_use]
pub fn diagnose_mod_save_compat_delta_with_options(
    snapshot: &ModSaveCompatSnapshot,
    patch: &ModSaveCompatDeltaPatch,
    options: &ModSaveCompatApplyOptions,
) -> ModSaveCompatDiagnosticReport {
    let preflight = preflight_mod_save_compat_delta_with_options(snapshot, patch, options);
    let already_applied = preflight.status == ModSaveCompatPreflightStatus::AlreadyApplied;
    let is_applicable = preflight.status != ModSaveCompatPreflightStatus::Blocked;

    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_SAVE_COMPAT_DIAGNOSTIC_DIGEST_DOMAIN);
    hasher.update(&[u8::from(is_applicable), u8::from(already_applied)]);
    hash_str(&mut hasher, &patch.patch_id);
    hash_str(&mut hasher, &patch.workspace_id);
    hash_stats(&mut hasher, &patch.stats);
    hasher.update(&preflight.report_digest_blake3);

    ModSaveCompatDiagnosticReport {
        is_applicable,
        already_applied,
        patch_id: patch.patch_id.clone(),
        workspace_id: patch.workspace_id.clone(),
        stats: patch.stats,
        touched_locked_core_mods: preflight.touched_locked_core_mods,
        touched_protected_save_namespaces: preflight.touched_protected_save_namespaces,
        issues: preflight.issues,
        report_digest_blake3: *hasher.finalize().as_bytes(),
    }
}

pub fn apply_mod_save_compat_delta(
    snapshot: &mut ModSaveCompatSnapshot,
    patch: &ModSaveCompatDeltaPatch,
) -> Result<ModSaveCompatApplyOutcome, ModSaveCompatDeltaPatchError> {
    apply_mod_save_compat_delta_with_options(snapshot, patch, &ModSaveCompatApplyOptions::strict())
}

pub fn apply_mod_save_compat_delta_with_options(
    snapshot: &mut ModSaveCompatSnapshot,
    patch: &ModSaveCompatDeltaPatch,
    options: &ModSaveCompatApplyOptions,
) -> Result<ModSaveCompatApplyOutcome, ModSaveCompatDeltaPatchError> {
    let previous_revision = snapshot.revision;
    let base_digest = snapshot.snapshot_digest_blake3;
    let (next, status) = simulate_apply(snapshot, patch, options)?;
    if status == ModSaveCompatApplyStatus::Applied {
        *snapshot = next;
    }
    Ok(ModSaveCompatApplyOutcome {
        status,
        patch_id: patch.patch_id.clone(),
        workspace_id: patch.workspace_id.clone(),
        previous_revision,
        new_revision: snapshot.revision,
        base_snapshot_digest_blake3: base_digest,
        resulting_snapshot_digest_blake3: snapshot.snapshot_digest_blake3,
        stats: patch.stats,
    })
}

pub fn apply_mod_save_compat_delta_cloned(
    snapshot: &ModSaveCompatSnapshot,
    patch: &ModSaveCompatDeltaPatch,
) -> Result<(ModSaveCompatSnapshot, ModSaveCompatApplyOutcome), ModSaveCompatDeltaPatchError> {
    apply_mod_save_compat_delta_cloned_with_options(
        snapshot,
        patch,
        &ModSaveCompatApplyOptions::strict(),
    )
}

pub fn apply_mod_save_compat_delta_cloned_with_options(
    snapshot: &ModSaveCompatSnapshot,
    patch: &ModSaveCompatDeltaPatch,
    options: &ModSaveCompatApplyOptions,
) -> Result<(ModSaveCompatSnapshot, ModSaveCompatApplyOutcome), ModSaveCompatDeltaPatchError> {
    let mut working = snapshot.clone();
    let outcome = apply_mod_save_compat_delta_with_options(&mut working, patch, options)?;
    Ok((working, outcome))
}

pub fn apply_mod_save_compat_delta_rollback(
    snapshot: &mut ModSaveCompatSnapshot,
    rollback_plan: &ModSaveCompatRollbackPlan,
) -> Result<ModSaveCompatApplyOutcome, ModSaveCompatDeltaPatchError> {
    apply_mod_save_compat_delta_rollback_with_options(
        snapshot,
        rollback_plan,
        &ModSaveCompatApplyOptions::strict(),
    )
}

pub fn apply_mod_save_compat_delta_rollback_with_options(
    snapshot: &mut ModSaveCompatSnapshot,
    rollback_plan: &ModSaveCompatRollbackPlan,
    options: &ModSaveCompatApplyOptions,
) -> Result<ModSaveCompatApplyOutcome, ModSaveCompatDeltaPatchError> {
    rollback_plan.validate()?;
    apply_mod_save_compat_delta_with_options(snapshot, &rollback_plan.rollback_patch, options)
}

pub fn apply_mod_save_compat_delta_rollback_cloned(
    snapshot: &ModSaveCompatSnapshot,
    rollback_plan: &ModSaveCompatRollbackPlan,
) -> Result<(ModSaveCompatSnapshot, ModSaveCompatApplyOutcome), ModSaveCompatDeltaPatchError> {
    apply_mod_save_compat_delta_rollback_cloned_with_options(
        snapshot,
        rollback_plan,
        &ModSaveCompatApplyOptions::strict(),
    )
}

pub fn apply_mod_save_compat_delta_rollback_cloned_with_options(
    snapshot: &ModSaveCompatSnapshot,
    rollback_plan: &ModSaveCompatRollbackPlan,
    options: &ModSaveCompatApplyOptions,
) -> Result<(ModSaveCompatSnapshot, ModSaveCompatApplyOutcome), ModSaveCompatDeltaPatchError> {
    rollback_plan.validate()?;
    apply_mod_save_compat_delta_cloned_with_options(
        snapshot,
        &rollback_plan.rollback_patch,
        options,
    )
}

#[must_use]
pub fn verify_mod_save_compat_delta(
    base: &ModSaveCompatSnapshot,
    after: &ModSaveCompatSnapshot,
    patch: &ModSaveCompatDeltaPatch,
) -> ModSaveCompatVerificationReport {
    verify_mod_save_compat_delta_with_options(
        base,
        after,
        patch,
        &ModSaveCompatApplyOptions::strict(),
    )
}

#[must_use]
pub fn verify_mod_save_compat_delta_with_options(
    base: &ModSaveCompatSnapshot,
    after: &ModSaveCompatSnapshot,
    patch: &ModSaveCompatDeltaPatch,
    options: &ModSaveCompatApplyOptions,
) -> ModSaveCompatVerificationReport {
    let mut issues = Vec::new();
    if let Err(err) = after.validate() {
        issues.push(ModSaveCompatIssue {
            severity: ModSaveCompatIssueSeverity::Error,
            code: ModSaveCompatIssueCode::InvalidSnapshot,
            target: Some(after.workspace_id.clone()),
            message: format!("after snapshot invalid: {err}"),
        });
    }
    match apply_mod_save_compat_delta_cloned_with_options(base, patch, options) {
        Ok((expected, _)) => {
            if expected != *after {
                issues.push(ModSaveCompatIssue {
                    severity: ModSaveCompatIssueSeverity::Error,
                    code: ModSaveCompatIssueCode::TargetDigestMismatch,
                    target: Some(patch.patch_id.clone()),
                    message: format!(
                        "resulting snapshot does not match expected target digest {} (found {})",
                        encode_hex32(&expected.snapshot_digest_blake3),
                        encode_hex32(&after.snapshot_digest_blake3)
                    ),
                });
            }
        }
        Err(err) => {
            issues.push(ModSaveCompatIssue {
                severity: ModSaveCompatIssueSeverity::Error,
                code: ModSaveCompatIssueCode::PostApplyValidationFailed,
                target: Some(patch.patch_id.clone()),
                message: err.to_string(),
            });
        }
    }

    issues.sort();
    let verified = issues.is_empty();
    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_SAVE_COMPAT_VERIFICATION_DIGEST_DOMAIN);
    hasher.update(&[u8::from(verified)]);
    hash_str(&mut hasher, &patch.patch_id);
    hash_str(&mut hasher, &patch.workspace_id);
    hasher.update(&base.snapshot_digest_blake3);
    hasher.update(&after.snapshot_digest_blake3);
    hash_issues(&mut hasher, &issues);

    ModSaveCompatVerificationReport {
        verified,
        patch_id: patch.patch_id.clone(),
        workspace_id: patch.workspace_id.clone(),
        issues,
        report_digest_blake3: *hasher.finalize().as_bytes(),
    }
}

pub fn detect_mod_save_compat_patch_conflicts(
    patches: &[ModSaveCompatDeltaPatch],
) -> Result<ModSaveCompatConflictReport, ModSaveCompatDeltaPatchError> {
    if patches.is_empty() {
        return Err(ModSaveCompatDeltaPatchError::ConflictDetectionMismatch {
            reason: String::from("at least one patch is required for conflict detection"),
        });
    }

    let mut seen_ids = BTreeSet::new();
    for patch in patches {
        patch.validate()?;
        if !seen_ids.insert(patch.patch_id.clone()) {
            return Err(ModSaveCompatDeltaPatchError::ConflictDetectionMismatch {
                reason: format!("duplicate patch_id `{}` in conflict batch", patch.patch_id),
            });
        }
    }

    let workspace_id = patches[0].workspace_id.clone();
    let base_digest = patches[0].base_snapshot_digest_blake3;
    for patch in &patches[1..] {
        if patch.workspace_id != workspace_id {
            return Err(ModSaveCompatDeltaPatchError::WorkspaceMismatch {
                expected: workspace_id,
                found: patch.workspace_id.clone(),
            });
        }
        if patch.base_snapshot_digest_blake3 != base_digest {
            return Err(ModSaveCompatDeltaPatchError::BaseDigestMismatch {
                expected: encode_hex32(&base_digest),
                found: encode_hex32(&patch.base_snapshot_digest_blake3),
            });
        }
    }

    let mut conflicts = Vec::new();
    for i in 0..patches.len() {
        for j in (i + 1)..patches.len() {
            let a = &patches[i];
            let b = &patches[j];
            let (pa, pb) = if a.patch_id <= b.patch_id {
                (a, b)
            } else {
                (b, a)
            };

            if let (Some(pol_a), Some(pol_b)) = (
                &pa.payload.budget_policy_update,
                &pb.payload.budget_policy_update,
            ) && pol_a != pol_b
            {
                conflicts.push(ModSaveCompatPatchConflict {
                    kind: ModSaveCompatConflictKind::BudgetPolicyConflict,
                    patch_a_id: pa.patch_id.clone(),
                    patch_b_id: pb.patch_id.clone(),
                    key: String::from("budget_policy"),
                    detail: String::from("both patches modify budget_policy to different values"),
                });
            }

            let locked_a: BTreeSet<&String> = pa
                .payload
                .added_locked_core_mods
                .iter()
                .chain(pa.payload.removed_locked_core_mods.iter())
                .collect();
            let locked_b: BTreeSet<&String> = pb
                .payload
                .added_locked_core_mods
                .iter()
                .chain(pb.payload.removed_locked_core_mods.iter())
                .collect();
            for mod_id in locked_a.intersection(&locked_b) {
                let same_add = pa.payload.added_locked_core_mods.contains(*mod_id)
                    && pb.payload.added_locked_core_mods.contains(*mod_id);
                let same_rem = pa.payload.removed_locked_core_mods.contains(*mod_id)
                    && pb.payload.removed_locked_core_mods.contains(*mod_id);
                if !(same_add || same_rem) {
                    conflicts.push(ModSaveCompatPatchConflict {
                        kind: ModSaveCompatConflictKind::LockedCoreModConflict,
                        patch_a_id: pa.patch_id.clone(),
                        patch_b_id: pb.patch_id.clone(),
                        key: (*mod_id).clone(),
                        detail: format!("conflicting locked_core_mods mutation for `{mod_id}`"),
                    });
                }
            }

            let prot_a: BTreeSet<&String> = pa
                .payload
                .added_protected_save_namespaces
                .iter()
                .chain(pa.payload.removed_protected_save_namespaces.iter())
                .collect();
            let prot_b: BTreeSet<&String> = pb
                .payload
                .added_protected_save_namespaces
                .iter()
                .chain(pb.payload.removed_protected_save_namespaces.iter())
                .collect();
            for ns in prot_a.intersection(&prot_b) {
                let same_add = pa.payload.added_protected_save_namespaces.contains(*ns)
                    && pb.payload.added_protected_save_namespaces.contains(*ns);
                let same_rem = pa.payload.removed_protected_save_namespaces.contains(*ns)
                    && pb.payload.removed_protected_save_namespaces.contains(*ns);
                if !(same_add || same_rem) {
                    conflicts.push(ModSaveCompatPatchConflict {
                        kind: ModSaveCompatConflictKind::ProtectedSaveNamespaceConflict,
                        patch_a_id: pa.patch_id.clone(),
                        patch_b_id: pb.patch_id.clone(),
                        key: (*ns).clone(),
                        detail: format!(
                            "conflicting protected_save_namespaces mutation for `{ns}`"
                        ),
                    });
                }
            }

            let rules_a: BTreeSet<&String> = pa
                .payload
                .added_rules
                .keys()
                .chain(pa.payload.updated_rules.keys())
                .chain(pa.payload.removed_rules.iter())
                .collect();
            let rules_b: BTreeSet<&String> = pb
                .payload
                .added_rules
                .keys()
                .chain(pb.payload.updated_rules.keys())
                .chain(pb.payload.removed_rules.iter())
                .collect();
            for mod_id in rules_a.intersection(&rules_b) {
                let identical_add = match (
                    pa.payload.added_rules.get(*mod_id),
                    pb.payload.added_rules.get(*mod_id),
                ) {
                    (Some(ea), Some(eb)) => ea == eb,
                    _ => false,
                };
                let identical_upd = match (
                    pa.payload.updated_rules.get(*mod_id),
                    pb.payload.updated_rules.get(*mod_id),
                ) {
                    (Some(ea), Some(eb)) => ea == eb,
                    _ => false,
                };
                let identical_rem = pa.payload.removed_rules.contains(*mod_id)
                    && pb.payload.removed_rules.contains(*mod_id);
                if !(identical_add || identical_upd || identical_rem) {
                    conflicts.push(ModSaveCompatPatchConflict {
                        kind: ModSaveCompatConflictKind::ModRuleConflict,
                        patch_a_id: pa.patch_id.clone(),
                        patch_b_id: pb.patch_id.clone(),
                        key: (*mod_id).clone(),
                        detail: format!(
                            "concurrent patches mutate save compat rule for mod `{mod_id}` divergently"
                        ),
                    });
                }
            }
        }
    }

    conflicts.sort();
    let has_conflicts = !conflicts.is_empty();
    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_SAVE_COMPAT_CONFLICT_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, &workspace_id);
    hasher.update(&base_digest);
    hasher.update(&[u8::from(has_conflicts)]);
    hash_u64(&mut hasher, conflicts.len() as u64);
    for c in &conflicts {
        hash_str(&mut hasher, &c.patch_a_id);
        hash_str(&mut hasher, &c.patch_b_id);
        hash_str(&mut hasher, &c.key);
        hash_str(&mut hasher, &c.detail);
    }

    Ok(ModSaveCompatConflictReport {
        workspace_id,
        base_snapshot_digest_blake3: base_digest,
        has_conflicts,
        conflicts,
        report_digest_blake3: *hasher.finalize().as_bytes(),
    })
}

// ============================================================================
// Hashing Helpers
// ============================================================================

fn hash_u64(hasher: &mut blake3::Hasher, v: u64) {
    hasher.update(&v.to_le_bytes());
}

fn hash_str(hasher: &mut blake3::Hasher, s: &str) {
    hash_u64(hasher, s.len() as u64);
    hasher.update(s.as_bytes());
}

fn hash_opt_str(hasher: &mut blake3::Hasher, opt: Option<&str>) {
    match opt {
        Some(s) => {
            hasher.update(&[1]);
            hash_str(hasher, s);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_str_set(hasher: &mut blake3::Hasher, set: &BTreeSet<String>) {
    hash_u64(hasher, set.len() as u64);
    for item in set {
        hash_str(hasher, item);
    }
}

fn hash_str_slice(hasher: &mut blake3::Hasher, items: &[String]) {
    hash_u64(hasher, items.len() as u64);
    for item in items {
        hash_str(hasher, item);
    }
}

fn hash_budget_policy(hasher: &mut blake3::Hasher, policy: &ModSaveCompatBudgetPolicy) {
    hasher.update(&policy.max_single_hook_data_loss_bps.to_le_bytes());
    hasher.update(&policy.max_cumulative_mod_data_loss_bps.to_le_bytes());
    hasher.update(&policy.max_migration_hops_per_mod.to_le_bytes());
    hasher.update(&policy.max_hooks_per_mod.to_le_bytes());
    hasher.update(&[u8::from(policy.allow_lossy_fallback_on_core_namespace)]);
}

fn hash_migration_hook(hasher: &mut blake3::Hasher, hook: &MigrationHookRule) {
    hash_str(hasher, &hook.hook_id);
    hasher.update(&hook.from_schema_version.to_le_bytes());
    hasher.update(&hook.to_schema_version.to_le_bytes());
    hash_str(hasher, &hook.target_namespace);
    hash_str(hasher, &hook.handler_symbol);
    hasher.update(&hook.estimated_data_loss_bps.to_le_bytes());
    hasher.update(&[u8::from(hook.preserve_unknown_fields)]);
}

fn hash_rule_map(hasher: &mut blake3::Hasher, map: &BTreeMap<String, ModSaveCompatRuleEntry>) {
    hash_u64(hasher, map.len() as u64);
    for (k, v) in map {
        hash_str(hasher, k);
        hasher.update(&v.entry_digest_blake3);
        hasher.update(&v.compute_digest());
    }
}

fn hash_stats(hasher: &mut blake3::Hasher, stats: &ModSaveCompatDeltaStats) {
    hasher.update(&[u8::from(stats.budget_policy_changed)]);
    hasher.update(&stats.added_locked_core_mods.to_le_bytes());
    hasher.update(&stats.removed_locked_core_mods.to_le_bytes());
    hasher.update(&stats.added_protected_save_namespaces.to_le_bytes());
    hasher.update(&stats.removed_protected_save_namespaces.to_le_bytes());
    hasher.update(&stats.added_rules.to_le_bytes());
    hasher.update(&stats.updated_rules.to_le_bytes());
    hasher.update(&stats.removed_rules.to_le_bytes());
    hasher.update(&stats.total_changes.to_le_bytes());
}

fn hash_issues(hasher: &mut blake3::Hasher, issues: &[ModSaveCompatIssue]) {
    hash_u64(hasher, issues.len() as u64);
    for issue in issues {
        hasher.update(&[match issue.severity {
            ModSaveCompatIssueSeverity::Warning => 1,
            ModSaveCompatIssueSeverity::Error => 2,
        }]);
        hash_opt_str(hasher, issue.target.as_deref());
        hash_str(hasher, &issue.message);
    }
}

// ============================================================================
// Canonical LF RON Helpers
// ============================================================================

fn check_payload_size(
    bytes: usize,
    format: &'static str,
) -> Result<(), ModSaveCompatDeltaPatchError> {
    if bytes > MAX_MOD_SAVE_COMPAT_PAYLOAD_BYTES {
        return Err(ModSaveCompatDeltaPatchError::PayloadTooLarge {
            format,
            bytes,
            max_bytes: MAX_MOD_SAVE_COMPAT_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

fn serialize_ron_canonical_into<T: Serialize>(
    value: &T,
    out: &mut String,
) -> Result<(), ModSaveCompatDeltaPatchError> {
    let cfg = PrettyConfig::new()
        .depth_limit(16)
        .struct_names(true)
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .new_line(String::from("\n"));
    let rendered = ron::ser::to_string_pretty(value, cfg).map_err(|err| {
        ModSaveCompatDeltaPatchError::Serialize {
            format: "RON",
            message: err.to_string(),
        }
    })?;
    out.clear();
    out.reserve(rendered.len() + 1);
    for ch in rendered.chars() {
        if ch != '\r' {
            out.push(ch);
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    check_payload_size(out.len(), "RON")
}

fn deserialize_ron_strict<T: for<'de> Deserialize<'de>>(
    raw: &str,
) -> Result<T, ModSaveCompatDeltaPatchError> {
    check_payload_size(raw.len(), "RON")?;
    ron::from_str(raw).map_err(|err| ModSaveCompatDeltaPatchError::Deserialize {
        format: "RON",
        message: err.to_string(),
    })
}

// ============================================================================
// Deterministic Strict JSON Writer & Parser (zero floats, zero duplicate keys)
// ============================================================================

fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_json_str_set(set: &BTreeSet<String>, out: &mut String) {
    out.push('[');
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(item, out);
    }
    out.push(']');
}

fn write_budget_policy_json(p: &ModSaveCompatBudgetPolicy, out: &mut String) {
    use fmt::Write as _;
    let _ = write!(
        out,
        "{{\"allow_lossy_fallback_on_core_namespace\":{},\"max_cumulative_mod_data_loss_bps\":{},\"max_hooks_per_mod\":{},\"max_migration_hops_per_mod\":{},\"max_single_hook_data_loss_bps\":{}}}",
        p.allow_lossy_fallback_on_core_namespace,
        p.max_cumulative_mod_data_loss_bps,
        p.max_hooks_per_mod,
        p.max_migration_hops_per_mod,
        p.max_single_hook_data_loss_bps
    );
}

fn write_migration_hook_json(h: &MigrationHookRule, out: &mut String) {
    use fmt::Write as _;
    out.push_str("{\"estimated_data_loss_bps\":");
    let _ = write!(
        out,
        "{},\"from_schema_version\":{},\"handler_symbol\":",
        h.estimated_data_loss_bps, h.from_schema_version
    );
    write_json_str(&h.handler_symbol, out);
    out.push_str(",\"hook_id\":");
    write_json_str(&h.hook_id, out);
    let _ = write!(
        out,
        ",\"preserve_unknown_fields\":{},\"target_namespace\":",
        h.preserve_unknown_fields
    );
    write_json_str(&h.target_namespace, out);
    let _ = write!(out, ",\"to_schema_version\":{}}}", h.to_schema_version);
}

fn write_rule_entry_json(e: &ModSaveCompatRuleEntry, out: &mut String) {
    use fmt::Write as _;
    out.push_str("{\"entry_digest_blake3\":");
    write_json_str(&encode_hex32(&e.entry_digest_blake3), out);
    out.push_str(",\"fallback_mod_id\":");
    match &e.fallback_mod_id {
        Some(fb) => write_json_str(fb, out),
        None => out.push_str("null"),
    }
    out.push_str(",\"max_data_loss_bps_override\":");
    match e.max_data_loss_bps_override {
        Some(v) => {
            let _ = write!(out, "{v}");
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"migration_hooks\":{");
    for (idx, (k, h)) in e.migration_hooks.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(k, out);
        out.push(':');
        write_migration_hook_json(h, out);
    }
    out.push_str("},\"missing_mod_strategy\":");
    write_json_str(e.missing_mod_strategy.as_str(), out);
    out.push_str(",\"mod_id\":");
    write_json_str(&e.mod_id, out);
    out.push_str(",\"owned_save_namespaces\":");
    write_json_str_set(&e.owned_save_namespaces, out);
    let _ = write!(
        out,
        ",\"schema_range\":{{\"max_version\":{},\"min_version\":{}}}}}",
        e.schema_range.max_version, e.schema_range.min_version
    );
}

fn write_rule_map_json(map: &BTreeMap<String, ModSaveCompatRuleEntry>, out: &mut String) {
    out.push('{');
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(k, out);
        out.push(':');
        write_rule_entry_json(v, out);
    }
    out.push('}');
}

fn write_snapshot_json(s: &ModSaveCompatSnapshot, out: &mut String) {
    use fmt::Write as _;
    out.push_str("{\"budget_policy\":");
    write_budget_policy_json(&s.budget_policy, out);
    out.push_str(",\"locked_core_mods\":");
    write_json_str_set(&s.locked_core_mods, out);
    out.push_str(",\"protected_save_namespaces\":");
    write_json_str_set(&s.protected_save_namespaces, out);
    let _ = write!(out, ",\"revision\":{},\"rules\":", s.revision);
    write_rule_map_json(&s.rules, out);
    let _ = write!(
        out,
        ",\"schema_version\":{},\"snapshot_digest_blake3\":",
        s.schema_version
    );
    write_json_str(&encode_hex32(&s.snapshot_digest_blake3), out);
    out.push_str(",\"workspace_id\":");
    write_json_str(&s.workspace_id, out);
    out.push('}');
}

fn write_stats_json(s: &ModSaveCompatDeltaStats, out: &mut String) {
    use fmt::Write as _;
    let _ = write!(
        out,
        "{{\"added_locked_core_mods\":{},\"added_protected_save_namespaces\":{},\"added_rules\":{},\"budget_policy_changed\":{},\"removed_locked_core_mods\":{},\"removed_protected_save_namespaces\":{},\"removed_rules\":{},\"total_changes\":{},\"updated_rules\":{}}}",
        s.added_locked_core_mods,
        s.added_protected_save_namespaces,
        s.added_rules,
        s.budget_policy_changed,
        s.removed_locked_core_mods,
        s.removed_protected_save_namespaces,
        s.removed_rules,
        s.total_changes,
        s.updated_rules
    );
}

fn write_payload_json(p: &ModSaveCompatDeltaPayload, out: &mut String) {
    out.push_str("{\"added_locked_core_mods\":");
    write_json_str_set(&p.added_locked_core_mods, out);
    out.push_str(",\"added_protected_save_namespaces\":");
    write_json_str_set(&p.added_protected_save_namespaces, out);
    out.push_str(",\"added_rules\":");
    write_rule_map_json(&p.added_rules, out);
    out.push_str(",\"budget_policy_update\":");
    match &p.budget_policy_update {
        Some(pol) => write_budget_policy_json(pol, out),
        None => out.push_str("null"),
    }
    out.push_str(",\"removed_locked_core_mods\":");
    write_json_str_set(&p.removed_locked_core_mods, out);
    out.push_str(",\"removed_protected_save_namespaces\":");
    write_json_str_set(&p.removed_protected_save_namespaces, out);
    out.push_str(",\"removed_rules\":");
    write_json_str_set(&p.removed_rules, out);
    out.push_str(",\"updated_rules\":");
    write_rule_map_json(&p.updated_rules, out);
    out.push('}');
}

fn write_patch_json(p: &ModSaveCompatDeltaPatch, out: &mut String) {
    use fmt::Write as _;
    let _ = write!(
        out,
        "{{\"base_revision\":{},\"base_snapshot_digest_blake3\":",
        p.base_revision
    );
    write_json_str(&encode_hex32(&p.base_snapshot_digest_blake3), out);
    out.push_str(",\"patch_digest_blake3\":");
    write_json_str(&encode_hex32(&p.patch_digest_blake3), out);
    out.push_str(",\"patch_id\":");
    write_json_str(&p.patch_id, out);
    out.push_str(",\"payload\":");
    write_payload_json(&p.payload, out);
    out.push_str(",\"payload_digest_blake3\":");
    write_json_str(&encode_hex32(&p.payload_digest_blake3), out);
    let _ = write!(out, ",\"schema_version\":{},\"stats\":", p.schema_version);
    write_stats_json(&p.stats, out);
    let _ = write!(
        out,
        ",\"target_revision\":{},\"target_snapshot_digest_blake3\":",
        p.target_revision
    );
    write_json_str(&encode_hex32(&p.target_snapshot_digest_blake3), out);
    out.push_str(",\"workspace_id\":");
    write_json_str(&p.workspace_id, out);
    out.push('}');
}

fn write_rollback_json(r: &ModSaveCompatRollbackPlan, out: &mut String) {
    use fmt::Write as _;
    out.push_str("{\"forward_patch_id\":");
    write_json_str(&r.forward_patch_id, out);
    out.push_str(",\"rollback_patch\":");
    write_patch_json(&r.rollback_patch, out);
    out.push_str(",\"rollback_plan_digest_blake3\":");
    write_json_str(&encode_hex32(&r.rollback_plan_digest_blake3), out);
    let _ = write!(out, ",\"schema_version\":{}}}", r.schema_version);
}

const MAX_JSON_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonVal {
    Null,
    Bool(bool),
    UInt(u64),
    Str(String),
    Array(Vec<JsonVal>),
    Object(BTreeMap<String, JsonVal>),
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonParser<'a> {
    const fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
        }
    }

    fn err(&self, message: impl Into<String>) -> ModSaveCompatDeltaPatchError {
        ModSaveCompatDeltaPatchError::Deserialize {
            format: "JSON",
            message: format!("offset {}: {}", self.pos, message.into()),
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_root(&mut self) -> Result<JsonVal, ModSaveCompatDeltaPatchError> {
        self.skip_ws();
        let val = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing bytes after JSON root"));
        }
        Ok(val)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, ModSaveCompatDeltaPatchError> {
        if depth > MAX_JSON_DEPTH {
            return Err(self.err("JSON nesting depth exceeds maximum"));
        }
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(self.err("unexpected end of JSON input"));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonVal::Str),
            b't' => self.expect_literal(b"true", JsonVal::Bool(true)),
            b'f' => self.expect_literal(b"false", JsonVal::Bool(false)),
            b'n' => self.expect_literal(b"null", JsonVal::Null),
            b'0'..=b'9' => self.parse_uint().map(JsonVal::UInt),
            b'-' => Err(self.err("negative numbers are not permitted in strict integer JSON")),
            _ => Err(self.err(format!("unexpected byte `{}`", b as char))),
        }
    }

    fn expect_literal(
        &mut self,
        lit: &[u8],
        val: JsonVal,
    ) -> Result<JsonVal, ModSaveCompatDeltaPatchError> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_uint(&mut self) -> Result<u64, ModSaveCompatDeltaPatchError> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'0') {
            self.pos += 1;
            if let Some(&next) = self.bytes.get(self.pos) {
                if next.is_ascii_digit() {
                    return Err(self.err("leading zeros are not allowed in JSON integers"));
                }
                if matches!(next, b'.' | b'e' | b'E') {
                    return Err(self.err("floating-point numbers are forbidden in strict JSON"));
                }
            }
            return Ok(0);
        }
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else if matches!(b, b'.' | b'e' | b'E') {
                return Err(self.err("floating-point numbers are forbidden in strict JSON"));
            } else {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in integer"))?;
        slice
            .parse::<u64>()
            .map_err(|_| self.err(format!("u64 overflow: `{slice}`")))
    }

    fn parse_string(&mut self) -> Result<String, ModSaveCompatDeltaPatchError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(self.err("expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(self.err("unterminated escape sequence"));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| self.err("truncated \\uXXXX escape"))?;
                            let hex_str = std::str::from_utf8(hex)
                                .map_err(|_| self.err("invalid \\uXXXX escape"))?;
                            let code = u32::from_str_radix(hex_str, 16)
                                .map_err(|_| self.err("invalid hex in \\uXXXX escape"))?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| self.err("invalid unicode scalar in \\uXXXX"))?;
                            self.pos += 4;
                            out.push(ch);
                        }
                        _ => return Err(self.err("unsupported JSON escape character")),
                    }
                }
                c if c < 0x20 => return Err(self.err("unescaped control character in JSON string")),
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| self.err("invalid UTF-8 in JSON string"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("unexpected EOF in string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, ModSaveCompatDeltaPatchError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, ModSaveCompatDeltaPatchError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(self.err("expected ':' after object key"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(self.err(format!("duplicate JSON object key `{key}`")));
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(map));
                }
                _ => return Err(self.err("expected ',' or '}' in JSON object")),
            }
        }
    }
}

fn json_err(msg: impl Into<String>) -> ModSaveCompatDeltaPatchError {
    ModSaveCompatDeltaPatchError::Deserialize {
        format: "JSON",
        message: msg.into(),
    }
}

fn as_object<'a>(
    v: &'a JsonVal,
    expected_fields: &[&str],
) -> Result<&'a BTreeMap<String, JsonVal>, ModSaveCompatDeltaPatchError> {
    let JsonVal::Object(map) = v else {
        return Err(json_err("expected JSON object"));
    };
    for key in map.keys() {
        if !expected_fields.contains(&key.as_str()) {
            return Err(json_err(format!("unknown field `{key}`")));
        }
    }
    Ok(map)
}

fn req_field<'a>(
    map: &'a BTreeMap<String, JsonVal>,
    name: &str,
) -> Result<&'a JsonVal, ModSaveCompatDeltaPatchError> {
    map.get(name)
        .ok_or_else(|| json_err(format!("missing required field `{name}`")))
}

fn as_u32(v: &JsonVal, field: &str) -> Result<u32, ModSaveCompatDeltaPatchError> {
    let JsonVal::UInt(n) = v else {
        return Err(json_err(format!(
            "field `{field}` must be unsigned integer"
        )));
    };
    u32::try_from(*n).map_err(|_| json_err(format!("field `{field}` overflows u32")))
}

fn as_u64(v: &JsonVal, field: &str) -> Result<u64, ModSaveCompatDeltaPatchError> {
    let JsonVal::UInt(n) = v else {
        return Err(json_err(format!(
            "field `{field}` must be unsigned integer"
        )));
    };
    Ok(*n)
}

fn as_bool(v: &JsonVal, field: &str) -> Result<bool, ModSaveCompatDeltaPatchError> {
    let JsonVal::Bool(b) = v else {
        return Err(json_err(format!("field `{field}` must be boolean")));
    };
    Ok(*b)
}

fn as_str<'a>(v: &'a JsonVal, field: &str) -> Result<&'a str, ModSaveCompatDeltaPatchError> {
    let JsonVal::Str(s) = v else {
        return Err(json_err(format!("field `{field}` must be string")));
    };
    Ok(s.as_str())
}

fn as_hex32(v: &JsonVal, field: &str) -> Result<[u8; 32], ModSaveCompatDeltaPatchError> {
    let s = as_str(v, field)?;
    decode_hex32(s).map_err(|e| json_err(format!("field `{field}`: {e}")))
}

fn as_str_set(v: &JsonVal, field: &str) -> Result<BTreeSet<String>, ModSaveCompatDeltaPatchError> {
    let JsonVal::Array(arr) = v else {
        return Err(json_err(format!(
            "field `{field}` must be array of strings"
        )));
    };
    let mut set = BTreeSet::new();
    for item in arr {
        let s = as_str(item, field)?;
        if !set.insert(s.to_owned()) {
            return Err(json_err(format!(
                "duplicate string `{s}` in set field `{field}`"
            )));
        }
    }
    Ok(set)
}

fn parse_budget_policy_json(
    v: &JsonVal,
) -> Result<ModSaveCompatBudgetPolicy, ModSaveCompatDeltaPatchError> {
    let m = as_object(
        v,
        &[
            "max_single_hook_data_loss_bps",
            "max_cumulative_mod_data_loss_bps",
            "max_migration_hops_per_mod",
            "max_hooks_per_mod",
            "allow_lossy_fallback_on_core_namespace",
        ],
    )?;
    Ok(ModSaveCompatBudgetPolicy {
        max_single_hook_data_loss_bps: as_u32(
            req_field(m, "max_single_hook_data_loss_bps")?,
            "max_single_hook_data_loss_bps",
        )?,
        max_cumulative_mod_data_loss_bps: as_u32(
            req_field(m, "max_cumulative_mod_data_loss_bps")?,
            "max_cumulative_mod_data_loss_bps",
        )?,
        max_migration_hops_per_mod: as_u32(
            req_field(m, "max_migration_hops_per_mod")?,
            "max_migration_hops_per_mod",
        )?,
        max_hooks_per_mod: as_u32(req_field(m, "max_hooks_per_mod")?, "max_hooks_per_mod")?,
        allow_lossy_fallback_on_core_namespace: as_bool(
            req_field(m, "allow_lossy_fallback_on_core_namespace")?,
            "allow_lossy_fallback_on_core_namespace",
        )?,
    })
}

fn parse_migration_hook_json(
    v: &JsonVal,
) -> Result<MigrationHookRule, ModSaveCompatDeltaPatchError> {
    let m = as_object(
        v,
        &[
            "hook_id",
            "from_schema_version",
            "to_schema_version",
            "target_namespace",
            "handler_symbol",
            "estimated_data_loss_bps",
            "preserve_unknown_fields",
        ],
    )?;
    Ok(MigrationHookRule {
        hook_id: as_str(req_field(m, "hook_id")?, "hook_id")?.to_owned(),
        from_schema_version: as_u32(req_field(m, "from_schema_version")?, "from_schema_version")?,
        to_schema_version: as_u32(req_field(m, "to_schema_version")?, "to_schema_version")?,
        target_namespace: as_str(req_field(m, "target_namespace")?, "target_namespace")?.to_owned(),
        handler_symbol: as_str(req_field(m, "handler_symbol")?, "handler_symbol")?.to_owned(),
        estimated_data_loss_bps: as_u32(
            req_field(m, "estimated_data_loss_bps")?,
            "estimated_data_loss_bps",
        )?,
        preserve_unknown_fields: as_bool(
            req_field(m, "preserve_unknown_fields")?,
            "preserve_unknown_fields",
        )?,
    })
}

fn parse_rule_entry_json(
    v: &JsonVal,
) -> Result<ModSaveCompatRuleEntry, ModSaveCompatDeltaPatchError> {
    let m = as_object(
        v,
        &[
            "mod_id",
            "schema_range",
            "missing_mod_strategy",
            "fallback_mod_id",
            "owned_save_namespaces",
            "migration_hooks",
            "max_data_loss_bps_override",
            "entry_digest_blake3",
        ],
    )?;
    let range_m = as_object(
        req_field(m, "schema_range")?,
        &["min_version", "max_version"],
    )?;
    let schema_range = SaveSchemaVersionRange {
        min_version: as_u32(req_field(range_m, "min_version")?, "min_version")?,
        max_version: as_u32(req_field(range_m, "max_version")?, "max_version")?,
    };
    let strat_raw = as_str(
        req_field(m, "missing_mod_strategy")?,
        "missing_mod_strategy",
    )?;
    let missing_mod_strategy = MissingModStrategy::parse_str(strat_raw)
        .ok_or_else(|| json_err(format!("unknown missing_mod_strategy `{strat_raw}`")))?;
    let fallback_mod_id = match req_field(m, "fallback_mod_id")? {
        JsonVal::Null => None,
        other => Some(as_str(other, "fallback_mod_id")?.to_owned()),
    };
    let max_data_loss_bps_override = match req_field(m, "max_data_loss_bps_override")? {
        JsonVal::Null => None,
        other => Some(as_u32(other, "max_data_loss_bps_override")?),
    };
    let JsonVal::Object(hooks_obj) = req_field(m, "migration_hooks")? else {
        return Err(json_err("field `migration_hooks` must be object"));
    };
    let mut migration_hooks = BTreeMap::new();
    for (k, hv) in hooks_obj {
        migration_hooks.insert(k.clone(), parse_migration_hook_json(hv)?);
    }
    Ok(ModSaveCompatRuleEntry {
        mod_id: as_str(req_field(m, "mod_id")?, "mod_id")?.to_owned(),
        schema_range,
        missing_mod_strategy,
        fallback_mod_id,
        owned_save_namespaces: as_str_set(
            req_field(m, "owned_save_namespaces")?,
            "owned_save_namespaces",
        )?,
        migration_hooks,
        max_data_loss_bps_override,
        entry_digest_blake3: as_hex32(req_field(m, "entry_digest_blake3")?, "entry_digest_blake3")?,
    })
}

fn parse_rule_map_json(
    v: &JsonVal,
    field: &str,
) -> Result<BTreeMap<String, ModSaveCompatRuleEntry>, ModSaveCompatDeltaPatchError> {
    let JsonVal::Object(obj) = v else {
        return Err(json_err(format!("field `{field}` must be object")));
    };
    let mut out = BTreeMap::new();
    for (k, ev) in obj {
        out.insert(k.clone(), parse_rule_entry_json(ev)?);
    }
    Ok(out)
}

fn parse_snapshot_json(v: &JsonVal) -> Result<ModSaveCompatSnapshot, ModSaveCompatDeltaPatchError> {
    let m = as_object(
        v,
        &[
            "schema_version",
            "workspace_id",
            "revision",
            "budget_policy",
            "locked_core_mods",
            "protected_save_namespaces",
            "rules",
            "snapshot_digest_blake3",
        ],
    )?;
    Ok(ModSaveCompatSnapshot {
        schema_version: as_u32(req_field(m, "schema_version")?, "schema_version")?,
        workspace_id: as_str(req_field(m, "workspace_id")?, "workspace_id")?.to_owned(),
        revision: as_u64(req_field(m, "revision")?, "revision")?,
        budget_policy: parse_budget_policy_json(req_field(m, "budget_policy")?)?,
        locked_core_mods: as_str_set(req_field(m, "locked_core_mods")?, "locked_core_mods")?,
        protected_save_namespaces: as_str_set(
            req_field(m, "protected_save_namespaces")?,
            "protected_save_namespaces",
        )?,
        rules: parse_rule_map_json(req_field(m, "rules")?, "rules")?,
        snapshot_digest_blake3: as_hex32(
            req_field(m, "snapshot_digest_blake3")?,
            "snapshot_digest_blake3",
        )?,
    })
}

fn parse_stats_json(v: &JsonVal) -> Result<ModSaveCompatDeltaStats, ModSaveCompatDeltaPatchError> {
    let m = as_object(
        v,
        &[
            "budget_policy_changed",
            "added_locked_core_mods",
            "removed_locked_core_mods",
            "added_protected_save_namespaces",
            "removed_protected_save_namespaces",
            "added_rules",
            "updated_rules",
            "removed_rules",
            "total_changes",
        ],
    )?;
    Ok(ModSaveCompatDeltaStats {
        budget_policy_changed: as_bool(
            req_field(m, "budget_policy_changed")?,
            "budget_policy_changed",
        )?,
        added_locked_core_mods: as_u32(
            req_field(m, "added_locked_core_mods")?,
            "added_locked_core_mods",
        )?,
        removed_locked_core_mods: as_u32(
            req_field(m, "removed_locked_core_mods")?,
            "removed_locked_core_mods",
        )?,
        added_protected_save_namespaces: as_u32(
            req_field(m, "added_protected_save_namespaces")?,
            "added_protected_save_namespaces",
        )?,
        removed_protected_save_namespaces: as_u32(
            req_field(m, "removed_protected_save_namespaces")?,
            "removed_protected_save_namespaces",
        )?,
        added_rules: as_u32(req_field(m, "added_rules")?, "added_rules")?,
        updated_rules: as_u32(req_field(m, "updated_rules")?, "updated_rules")?,
        removed_rules: as_u32(req_field(m, "removed_rules")?, "removed_rules")?,
        total_changes: as_u32(req_field(m, "total_changes")?, "total_changes")?,
    })
}

fn parse_payload_json(
    v: &JsonVal,
) -> Result<ModSaveCompatDeltaPayload, ModSaveCompatDeltaPatchError> {
    let m = as_object(
        v,
        &[
            "budget_policy_update",
            "added_locked_core_mods",
            "removed_locked_core_mods",
            "added_protected_save_namespaces",
            "removed_protected_save_namespaces",
            "added_rules",
            "updated_rules",
            "removed_rules",
        ],
    )?;
    let budget_policy_update = match req_field(m, "budget_policy_update")? {
        JsonVal::Null => None,
        other => Some(parse_budget_policy_json(other)?),
    };
    Ok(ModSaveCompatDeltaPayload {
        budget_policy_update,
        added_locked_core_mods: as_str_set(
            req_field(m, "added_locked_core_mods")?,
            "added_locked_core_mods",
        )?,
        removed_locked_core_mods: as_str_set(
            req_field(m, "removed_locked_core_mods")?,
            "removed_locked_core_mods",
        )?,
        added_protected_save_namespaces: as_str_set(
            req_field(m, "added_protected_save_namespaces")?,
            "added_protected_save_namespaces",
        )?,
        removed_protected_save_namespaces: as_str_set(
            req_field(m, "removed_protected_save_namespaces")?,
            "removed_protected_save_namespaces",
        )?,
        added_rules: parse_rule_map_json(req_field(m, "added_rules")?, "added_rules")?,
        updated_rules: parse_rule_map_json(req_field(m, "updated_rules")?, "updated_rules")?,
        removed_rules: as_str_set(req_field(m, "removed_rules")?, "removed_rules")?,
    })
}

fn parse_patch_json(v: &JsonVal) -> Result<ModSaveCompatDeltaPatch, ModSaveCompatDeltaPatchError> {
    let m = as_object(
        v,
        &[
            "schema_version",
            "patch_id",
            "workspace_id",
            "base_revision",
            "target_revision",
            "base_snapshot_digest_blake3",
            "target_snapshot_digest_blake3",
            "stats",
            "payload",
            "payload_digest_blake3",
            "patch_digest_blake3",
        ],
    )?;
    Ok(ModSaveCompatDeltaPatch {
        schema_version: as_u32(req_field(m, "schema_version")?, "schema_version")?,
        patch_id: as_str(req_field(m, "patch_id")?, "patch_id")?.to_owned(),
        workspace_id: as_str(req_field(m, "workspace_id")?, "workspace_id")?.to_owned(),
        base_revision: as_u64(req_field(m, "base_revision")?, "base_revision")?,
        target_revision: as_u64(req_field(m, "target_revision")?, "target_revision")?,
        base_snapshot_digest_blake3: as_hex32(
            req_field(m, "base_snapshot_digest_blake3")?,
            "base_snapshot_digest_blake3",
        )?,
        target_snapshot_digest_blake3: as_hex32(
            req_field(m, "target_snapshot_digest_blake3")?,
            "target_snapshot_digest_blake3",
        )?,
        stats: parse_stats_json(req_field(m, "stats")?)?,
        payload: parse_payload_json(req_field(m, "payload")?)?,
        payload_digest_blake3: as_hex32(
            req_field(m, "payload_digest_blake3")?,
            "payload_digest_blake3",
        )?,
        patch_digest_blake3: as_hex32(req_field(m, "patch_digest_blake3")?, "patch_digest_blake3")?,
    })
}

fn parse_rollback_json(
    v: &JsonVal,
) -> Result<ModSaveCompatRollbackPlan, ModSaveCompatDeltaPatchError> {
    let m = as_object(
        v,
        &[
            "schema_version",
            "forward_patch_id",
            "rollback_patch",
            "rollback_plan_digest_blake3",
        ],
    )?;
    Ok(ModSaveCompatRollbackPlan {
        schema_version: as_u32(req_field(m, "schema_version")?, "schema_version")?,
        forward_patch_id: as_str(req_field(m, "forward_patch_id")?, "forward_patch_id")?.to_owned(),
        rollback_patch: parse_patch_json(req_field(m, "rollback_patch")?)?,
        rollback_plan_digest_blake3: as_hex32(
            req_field(m, "rollback_plan_digest_blake3")?,
            "rollback_plan_digest_blake3",
        )?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_rule(
        mod_id: &str,
        strategy: MissingModStrategy,
        fallback: Option<&str>,
        namespaces: &[&str],
        hooks: Vec<MigrationHookRule>,
    ) -> ModSaveCompatRuleEntry {
        let mut owned = BTreeSet::new();
        for ns in namespaces {
            owned.insert((*ns).to_owned());
        }
        let mut hook_map = BTreeMap::new();
        for h in hooks {
            hook_map.insert(h.hook_id.clone(), h);
        }
        let mut entry = ModSaveCompatRuleEntry {
            mod_id: mod_id.to_owned(),
            schema_range: SaveSchemaVersionRange::new(1, 3),
            missing_mod_strategy: strategy,
            fallback_mod_id: fallback.map(str::to_owned),
            owned_save_namespaces: owned,
            migration_hooks: hook_map,
            max_data_loss_bps_override: None,
            entry_digest_blake3: [0_u8; 32],
        };
        entry.recompute_digest();
        entry
    }

    fn sample_snapshot() -> ModSaveCompatSnapshot {
        ModSaveCompatSnapshotBuilder::new("ws.survivor.save_compat")
            .revision(1)
            .lock_core_mod("core.engine.base")
            .protect_save_namespace("core.player.profile")
            .add_rule(make_rule(
                "core.engine.base",
                MissingModStrategy::BlockLoad,
                None,
                &["core.player.profile"],
                vec![MigrationHookRule {
                    hook_id: String::from("core_v1_to_v2"),
                    from_schema_version: 1,
                    to_schema_version: 2,
                    target_namespace: String::from("core.player.profile"),
                    handler_symbol: String::from("core_save::migrate_v1_v2"),
                    estimated_data_loss_bps: 0,
                    preserve_unknown_fields: true,
                }],
            ))
            .expect("core rule")
            .add_rule(make_rule(
                "community.weapons_plus",
                MissingModStrategy::WarnAndStrip,
                None,
                &["mod.weapons_plus.loadout"],
                vec![MigrationHookRule {
                    hook_id: String::from("wp_v1_to_v2"),
                    from_schema_version: 1,
                    to_schema_version: 2,
                    target_namespace: String::from("mod.weapons_plus.loadout"),
                    handler_symbol: String::from("weapons_plus::migrate_v1_v2"),
                    estimated_data_loss_bps: 200,
                    preserve_unknown_fields: true,
                }],
            ))
            .expect("community rule")
            .build()
            .expect("build snapshot")
    }

    #[test]
    fn unit_plan_apply_idempotent_and_rollback() {
        let base = sample_snapshot();
        let mut target = base.clone();
        target.revision = 2;
        target.rules.insert(
            String::from("community.cosmetics"),
            make_rule(
                "community.cosmetics",
                MissingModStrategy::MigrateToFallback,
                Some("core.engine.base"),
                &["mod.cosmetics.skins"],
                Vec::new(),
            ),
        );
        target.recompute_digest();

        let (patch, rollback) = plan_mod_save_compat_delta_with_rollback(
            "patch.add_cosmetics",
            "patch.add_cosmetics.rb",
            &base,
            &target,
        )
        .expect("plan");

        let pre = preflight_mod_save_compat_delta(&base, &patch);
        assert_eq!(pre.status, ModSaveCompatPreflightStatus::Ready);

        let mut working = base.clone();
        let out = apply_mod_save_compat_delta(&mut working, &patch).expect("apply");
        assert_eq!(out.status, ModSaveCompatApplyStatus::Applied);
        assert_eq!(working, target);

        let replay = apply_mod_save_compat_delta(&mut working, &patch).expect("replay");
        assert_eq!(replay.status, ModSaveCompatApplyStatus::AlreadyApplied);

        let rb = apply_mod_save_compat_delta_rollback(&mut working, &rollback).expect("rollback");
        assert_eq!(rb.status, ModSaveCompatApplyStatus::Applied);
        assert_eq!(working, base);
    }

    #[test]
    fn unit_budget_and_lossy_core_namespace_rejected() {
        let base = sample_snapshot();
        let mut bad_bps = base.clone();
        bad_bps
            .rules
            .get_mut("community.weapons_plus")
            .expect("rule")
            .migration_hooks
            .get_mut("wp_v1_to_v2")
            .expect("hook")
            .estimated_data_loss_bps = 501;
        bad_bps.recompute_digest();
        assert!(matches!(
            bad_bps.validate(),
            Err(ModSaveCompatDeltaPatchError::DataLossBudgetExceeded { .. })
        ));

        let mut bad_core_loss = base;
        bad_core_loss
            .rules
            .get_mut("core.engine.base")
            .expect("core")
            .migration_hooks
            .get_mut("core_v1_to_v2")
            .expect("hook")
            .estimated_data_loss_bps = 10;
        bad_core_loss.recompute_digest();
        assert!(matches!(
            bad_core_loss.validate(),
            Err(ModSaveCompatDeltaPatchError::ProtectedNamespaceLossyMigrationDenied { .. })
        ));
    }

    #[test]
    fn unit_ron_and_strict_json_roundtrip() {
        let base = sample_snapshot();
        let ron_s = base.to_ron_canonical().expect("ron");
        assert!(!ron_s.contains('\r') && ron_s.ends_with('\n'));
        assert_eq!(
            ModSaveCompatSnapshot::from_ron_str(&ron_s).expect("from ron"),
            base
        );

        let json_s = base.to_json_canonical().expect("json");
        assert!(!json_s.contains('\r') && json_s.ends_with('\n'));
        assert_eq!(
            ModSaveCompatSnapshot::from_json_str(&json_s).expect("from json"),
            base
        );
    }
}
