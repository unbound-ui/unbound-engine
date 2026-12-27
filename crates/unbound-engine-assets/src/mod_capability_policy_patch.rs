use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_manifest::{MAX_ACTIVE_MODS, ModId, is_reserved_mod_path};
use crate::virtual_mounts::normalize_virtual_path;

pub const MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION: u32 = 1;
pub const MAX_MOD_CAPABILITY_POLICY_PATCH_BYTES: usize = 16 * 1024 * 1024;
pub const MOD_CAPABILITY_POLICY_MANIFEST_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-capability-policy-manifest:v1\0";
pub const MOD_CAPABILITY_POLICY_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-capability-policy-patch:v1\0";
pub const MOD_CAPABILITY_POLICY_PREFLIGHT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-capability-policy-preflight:v1\0";
pub const MOD_CAPABILITY_POLICY_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-capability-policy-rollback:v1\0";

pub const DEFAULT_MAX_SCRIPT_OPS_PER_TICK: u64 = 100_000;
pub const DEFAULT_MAX_SCRIPT_HEAP_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MAX_SCRIPT_FRAME_BUDGET_US: u64 = 4_000;
pub const DEFAULT_MAX_SCRIPT_CALL_DEPTH: u32 = 64;

const MAX_JSON_DEPTH: usize = 64;

mod hex32_serde {
    use serde::{Deserializer, Serializer, de};

    use super::{decode_lower_hex_32, encode_lower_hex_into};

    pub(super) fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(bytes, &mut out);
        serializer.serialize_str(&out)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Hex32Visitor;

        impl de::Visitor<'_> for Hex32Visitor {
            type Value = [u8; 32];

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a 64-character lowercase hexadecimal 32-byte digest")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                decode_lower_hex_32(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(Hex32Visitor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModCapabilityPolicyPatchError {
    UnsupportedSchemaVersion {
        expected: u32,
        actual: u32,
    },
    SizeLimitExceeded {
        bytes: usize,
        max_bytes: usize,
    },
    Deserialize {
        format: &'static str,
        message: String,
    },
    InvalidPatchVersion {
        version: u64,
    },
    InvalidManifest {
        reason: String,
    },
    PathEscapeViolation {
        scope: String,
        reason: String,
    },
    WildcardPrivilegeEscalation {
        subject: String,
        reason: String,
    },
    InvalidNetworkDomain {
        domain: String,
        reason: String,
    },
    InvalidScriptBudget {
        reason: String,
    },
    SelfDigestMismatch {
        subject: &'static str,
        expected_hex: String,
        actual_hex: String,
    },
    BaseDigestMismatch {
        subject: &'static str,
        expected_hex: String,
        actual_hex: String,
    },
    TargetDigestMismatch {
        subject: &'static str,
        expected_hex: String,
        actual_hex: String,
    },
    DuplicateKey {
        key: String,
    },
    NonCanonicalOrder {
        message: String,
    },
    InvalidDeltaEntry {
        subject: String,
        reason: String,
    },
    StatsMismatch {
        reason: String,
    },
    PreflightRejected {
        error_count: usize,
        first_code: ModPolicyPatchDiagnosticCode,
        first_detail: String,
    },
}

impl fmt::Display for ModCapabilityPolicyPatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported mod capability policy patch schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "mod capability policy patch payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Deserialize { format, message } => write!(
                f,
                "failed to deserialize mod capability policy patch {format}: {message}"
            ),
            Self::InvalidPatchVersion { version } => {
                write!(f, "logical_patch_version must be >= 1, got {version}")
            }
            Self::InvalidManifest { reason } => {
                write!(f, "invalid mod capability policy manifest: {reason}")
            }
            Self::PathEscapeViolation { scope, reason } => {
                write!(f, "path escape violation in scope `{scope}`: {reason}")
            }
            Self::WildcardPrivilegeEscalation { subject, reason } => {
                write!(f, "wildcard privilege escalation in `{subject}`: {reason}")
            }
            Self::InvalidNetworkDomain { domain, reason } => {
                write!(f, "invalid network domain `{domain}`: {reason}")
            }
            Self::InvalidScriptBudget { reason } => {
                write!(f, "invalid script budget: {reason}")
            }
            Self::SelfDigestMismatch {
                subject,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "{subject} self digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::BaseDigestMismatch {
                subject,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "base {subject} digest mismatch: expected {expected_hex}, actual {actual_hex}"
            ),
            Self::TargetDigestMismatch {
                subject,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "target {subject} digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::DuplicateKey { key } => {
                write!(f, "duplicate mod capability policy delta key `{key}`")
            }
            Self::NonCanonicalOrder { message } => {
                write!(f, "non-canonical mod capability policy ordering: {message}")
            }
            Self::InvalidDeltaEntry { subject, reason } => {
                write!(f, "invalid delta entry `{subject}`: {reason}")
            }
            Self::StatsMismatch { reason } => {
                write!(f, "mod capability policy patch stats mismatch: {reason}")
            }
            Self::PreflightRejected {
                error_count,
                first_code,
                first_detail,
            } => write!(
                f,
                "mod capability policy patch preflight rejected with {error_count} error(s) [{}]: {first_detail}",
                first_code.as_str()
            ),
        }
    }
}

impl std::error::Error for ModCapabilityPolicyPatchError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModHostApiCapability {
    ReadVfsAssets,
    ReadConfigOverlay,
    EmitGameplayEvents,
    QueryDeterministicTime,
    QueryWorldSnapshot,
    PersistModSaveData,
    DispatchAudioCue,
    RegisterUiWidget,
    WriteVfsWorkspace,
    OutboundNetworkHttp,
    LoadWasmModule,
    LoadNativePlugin,
    CrossModIpc,
    InspectEngineTelemetry,
}

impl ModHostApiCapability {
    #[must_use]
    pub const fn is_dangerous(self) -> bool {
        matches!(
            self,
            Self::WriteVfsWorkspace
                | Self::OutboundNetworkHttp
                | Self::LoadWasmModule
                | Self::LoadNativePlugin
                | Self::CrossModIpc
                | Self::InspectEngineTelemetry
        )
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadVfsAssets => "ReadVfsAssets",
            Self::ReadConfigOverlay => "ReadConfigOverlay",
            Self::EmitGameplayEvents => "EmitGameplayEvents",
            Self::QueryDeterministicTime => "QueryDeterministicTime",
            Self::QueryWorldSnapshot => "QueryWorldSnapshot",
            Self::PersistModSaveData => "PersistModSaveData",
            Self::DispatchAudioCue => "DispatchAudioCue",
            Self::RegisterUiWidget => "RegisterUiWidget",
            Self::WriteVfsWorkspace => "WriteVfsWorkspace",
            Self::OutboundNetworkHttp => "OutboundNetworkHttp",
            Self::LoadWasmModule => "LoadWasmModule",
            Self::LoadNativePlugin => "LoadNativePlugin",
            Self::CrossModIpc => "CrossModIpc",
            Self::InspectEngineTelemetry => "InspectEngineTelemetry",
        }
    }

    fn from_str_exact(raw: &str) -> Result<Self, String> {
        match raw {
            "ReadVfsAssets" => Ok(Self::ReadVfsAssets),
            "ReadConfigOverlay" => Ok(Self::ReadConfigOverlay),
            "EmitGameplayEvents" => Ok(Self::EmitGameplayEvents),
            "QueryDeterministicTime" => Ok(Self::QueryDeterministicTime),
            "QueryWorldSnapshot" => Ok(Self::QueryWorldSnapshot),
            "PersistModSaveData" => Ok(Self::PersistModSaveData),
            "DispatchAudioCue" => Ok(Self::DispatchAudioCue),
            "RegisterUiWidget" => Ok(Self::RegisterUiWidget),
            "WriteVfsWorkspace" => Ok(Self::WriteVfsWorkspace),
            "OutboundNetworkHttp" => Ok(Self::OutboundNetworkHttp),
            "LoadWasmModule" => Ok(Self::LoadWasmModule),
            "LoadNativePlugin" => Ok(Self::LoadNativePlugin),
            "CrossModIpc" => Ok(Self::CrossModIpc),
            "InspectEngineTelemetry" => Ok(Self::InspectEngineTelemetry),
            other => Err(format!("unknown ModHostApiCapability `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModScriptBudgetPolicy {
    pub max_ops_per_tick: u64,
    pub max_heap_bytes: u64,
    pub max_frame_budget_us: u64,
    pub max_call_depth: u32,
}

impl Default for ModScriptBudgetPolicy {
    fn default() -> Self {
        Self {
            max_ops_per_tick: DEFAULT_MAX_SCRIPT_OPS_PER_TICK,
            max_heap_bytes: DEFAULT_MAX_SCRIPT_HEAP_BYTES,
            max_frame_budget_us: DEFAULT_MAX_SCRIPT_FRAME_BUDGET_US,
            max_call_depth: DEFAULT_MAX_SCRIPT_CALL_DEPTH,
        }
    }
}

impl ModScriptBudgetPolicy {
    pub fn validate_nonzero(&self) -> Result<(), ModCapabilityPolicyPatchError> {
        if self.max_ops_per_tick == 0 {
            return Err(ModCapabilityPolicyPatchError::InvalidScriptBudget {
                reason: String::from("max_ops_per_tick must be >= 1"),
            });
        }
        if self.max_heap_bytes == 0 {
            return Err(ModCapabilityPolicyPatchError::InvalidScriptBudget {
                reason: String::from("max_heap_bytes must be >= 1"),
            });
        }
        if self.max_frame_budget_us == 0 {
            return Err(ModCapabilityPolicyPatchError::InvalidScriptBudget {
                reason: String::from("max_frame_budget_us must be >= 1"),
            });
        }
        if self.max_call_depth == 0 {
            return Err(ModCapabilityPolicyPatchError::InvalidScriptBudget {
                reason: String::from("max_call_depth must be >= 1"),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyEntry {
    pub mod_id: ModId,
    pub fs_read_scopes: BTreeSet<String>,
    pub fs_write_scopes: BTreeSet<String>,
    pub network_domain_allowlist: BTreeSet<String>,
    pub script_budget: ModScriptBudgetPolicy,
    pub host_capabilities: BTreeSet<ModHostApiCapability>,
}

impl ModCapabilityPolicyEntry {
    #[must_use]
    pub fn new(mod_id: ModId, script_budget: ModScriptBudgetPolicy) -> Self {
        Self {
            mod_id,
            fs_read_scopes: BTreeSet::new(),
            fs_write_scopes: BTreeSet::new(),
            network_domain_allowlist: BTreeSet::new(),
            script_budget,
            host_capabilities: BTreeSet::new(),
        }
    }

    pub fn validate(&self) -> Result<(), ModCapabilityPolicyPatchError> {
        self.script_budget.validate_nonzero()?;
        for scope in &self.fs_read_scopes {
            let normalized = validate_policy_fs_scope(scope)?;
            if normalized != *scope {
                return Err(ModCapabilityPolicyPatchError::InvalidManifest {
                    reason: format!(
                        "mod `{}` fs_read_scope `{scope}` is not canonical (expected `{normalized}`)",
                        self.mod_id.as_str()
                    ),
                });
            }
        }
        for scope in &self.fs_write_scopes {
            let normalized = validate_policy_fs_scope(scope)?;
            if normalized != *scope {
                return Err(ModCapabilityPolicyPatchError::InvalidManifest {
                    reason: format!(
                        "mod `{}` fs_write_scope `{scope}` is not canonical (expected `{normalized}`)",
                        self.mod_id.as_str()
                    ),
                });
            }
        }
        for domain in &self.network_domain_allowlist {
            let normalized = validate_policy_network_domain(domain)?;
            if normalized != *domain {
                return Err(ModCapabilityPolicyPatchError::InvalidManifest {
                    reason: format!(
                        "mod `{}` network_domain `{domain}` is not canonical (expected `{normalized}`)",
                        self.mod_id.as_str()
                    ),
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyManifest {
    pub schema_version: u32,
    pub entries: BTreeMap<ModId, ModCapabilityPolicyEntry>,
    #[serde(with = "hex32_serde")]
    pub manifest_digest_blake3: [u8; 32],
}

#[derive(Debug, Default, Clone)]
pub struct ModCapabilityPolicyManifestBuilder {
    entries: BTreeMap<ModId, ModCapabilityPolicyEntry>,
    duplicate_mod_ids: Vec<ModId>,
}

impl ModCapabilityPolicyManifestBuilder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_entry(mut self, mut entry: ModCapabilityPolicyEntry) -> Self {
        let id = entry.mod_id.clone();
        if self.entries.contains_key(&id) {
            self.duplicate_mod_ids.push(id.clone());
        }
        entry.network_domain_allowlist = entry
            .network_domain_allowlist
            .into_iter()
            .map(|domain| domain.to_ascii_lowercase())
            .collect();
        self.entries.insert(id, entry);
        self
    }

    pub fn add_entries<I>(mut self, entries: I) -> Self
    where
        I: IntoIterator<Item = ModCapabilityPolicyEntry>,
    {
        for entry in entries {
            self = self.add_entry(entry);
        }
        self
    }

    pub fn build(self) -> Result<ModCapabilityPolicyManifest, ModCapabilityPolicyPatchError> {
        if let Some(dup) = self.duplicate_mod_ids.first() {
            return Err(ModCapabilityPolicyPatchError::DuplicateKey {
                key: dup.as_str().to_owned(),
            });
        }
        ModCapabilityPolicyManifest::from_entries(self.entries)
    }
}

impl ModCapabilityPolicyManifest {
    #[must_use]
    pub fn builder() -> ModCapabilityPolicyManifestBuilder {
        ModCapabilityPolicyManifestBuilder::new()
    }

    #[must_use]
    pub fn empty() -> Self {
        let mut manifest = Self {
            schema_version: MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION,
            entries: BTreeMap::new(),
            manifest_digest_blake3: [0_u8; 32],
        };
        let mut scratch = Vec::with_capacity(256);
        manifest.manifest_digest_blake3 = manifest.compute_digest_blake3_into(&mut scratch);
        manifest
    }

    pub fn from_entries(
        entries: BTreeMap<ModId, ModCapabilityPolicyEntry>,
    ) -> Result<Self, ModCapabilityPolicyPatchError> {
        if entries.len() > MAX_ACTIVE_MODS {
            return Err(ModCapabilityPolicyPatchError::InvalidManifest {
                reason: format!(
                    "manifest contains {} mods, exceeding MAX_ACTIVE_MODS ({MAX_ACTIVE_MODS})",
                    entries.len()
                ),
            });
        }
        for (key, entry) in &entries {
            if key != &entry.mod_id {
                return Err(ModCapabilityPolicyPatchError::InvalidManifest {
                    reason: format!(
                        "manifest map key `{}` does not match entry mod_id `{}`",
                        key.as_str(),
                        entry.mod_id.as_str()
                    ),
                });
            }
            entry.validate()?;
        }
        let mut manifest = Self {
            schema_version: MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION,
            entries,
            manifest_digest_blake3: [0_u8; 32],
        };
        let mut scratch = Vec::with_capacity(512);
        manifest.manifest_digest_blake3 = manifest.compute_digest_blake3_into(&mut scratch);
        Ok(manifest)
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_CAPABILITY_POLICY_MANIFEST_DIGEST_DOMAIN);
        push_u32(out, self.schema_version);
        push_usize(out, self.entries.len());
        for (mod_id, entry) in &self.entries {
            push_str(out, mod_id.as_str());
            encode_entry_canonical(out, entry);
        }
    }

    #[must_use]
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.manifest_digest_blake3
    }

    #[must_use]
    pub fn manifest_digest_hex(&self) -> String {
        format_hex32(&self.manifest_digest_blake3)
    }

    pub fn validate_integrity(&self) -> Result<(), ModCapabilityPolicyPatchError> {
        if self.schema_version != MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION {
            return Err(ModCapabilityPolicyPatchError::UnsupportedSchemaVersion {
                expected: MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.entries.len() > MAX_ACTIVE_MODS {
            return Err(ModCapabilityPolicyPatchError::InvalidManifest {
                reason: format!(
                    "manifest contains {} mods, exceeding MAX_ACTIVE_MODS ({MAX_ACTIVE_MODS})",
                    self.entries.len()
                ),
            });
        }
        for (key, entry) in &self.entries {
            if key != &entry.mod_id {
                return Err(ModCapabilityPolicyPatchError::InvalidManifest {
                    reason: format!(
                        "manifest map key `{}` does not match entry mod_id `{}`",
                        key.as_str(),
                        entry.mod_id.as_str()
                    ),
                });
            }
            entry.validate()?;
        }
        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.manifest_digest_blake3 {
            return Err(ModCapabilityPolicyPatchError::SelfDigestMismatch {
                subject: "mod capability policy manifest",
                expected_hex: self.manifest_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModCapabilityPolicyPatchError> {
        check_payload_size(raw)?;
        let normalized = normalize_crlf_to_lf(raw);
        let parsed = ron::from_str::<Self>(normalized.as_ref()).map_err(|err| {
            ModCapabilityPolicyPatchError::Deserialize {
                format: "RON",
                message: err.to_string(),
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_manifest_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModCapabilityPolicyPatchError> {
        check_payload_size(raw)?;
        let normalized = normalize_crlf_to_lf(raw);
        let value = parse_json_str(normalized.as_ref()).map_err(|message| {
            ModCapabilityPolicyPatchError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        let parsed = decode_manifest_json(&value).map_err(|message| {
            ModCapabilityPolicyPatchError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModPolicyDeltaOpKind {
    Add,
    Remove,
    Modify,
}

impl ModPolicyDeltaOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Remove => "Remove",
            Self::Modify => "Modify",
        }
    }

    fn from_str_exact(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Remove" => Ok(Self::Remove),
            "Modify" => Ok(Self::Modify),
            other => Err(format!("unknown ModPolicyDeltaOpKind `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModPolicySetOpKind {
    Grant,
    Revoke,
}

impl ModPolicySetOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Grant => "Grant",
            Self::Revoke => "Revoke",
        }
    }

    #[must_use]
    pub const fn invert(self) -> Self {
        match self {
            Self::Grant => Self::Revoke,
            Self::Revoke => Self::Grant,
        }
    }

    fn from_str_exact(raw: &str) -> Result<Self, String> {
        match raw {
            "Grant" => Ok(Self::Grant),
            "Revoke" => Ok(Self::Revoke),
            other => Err(format!("unknown ModPolicySetOpKind `{other}`")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModPolicyScopeDelta {
    pub op: ModPolicySetOpKind,
    pub scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModPolicyDomainDelta {
    pub op: ModPolicySetOpKind,
    pub domain: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHostCapabilityDelta {
    pub op: ModPolicySetOpKind,
    pub capability: ModHostApiCapability,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModScriptBudgetDelta {
    pub previous: ModScriptBudgetPolicy,
    pub next: ModScriptBudgetPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyEntryDelta {
    pub mod_id: ModId,
    pub op: ModPolicyDeltaOpKind,
    pub added_entry: Option<ModCapabilityPolicyEntry>,
    pub removed_entry: Option<ModCapabilityPolicyEntry>,
    pub fs_read_deltas: Vec<ModPolicyScopeDelta>,
    pub fs_write_deltas: Vec<ModPolicyScopeDelta>,
    pub network_domain_deltas: Vec<ModPolicyDomainDelta>,
    pub script_budget_delta: Option<ModScriptBudgetDelta>,
    pub host_capability_deltas: Vec<ModHostCapabilityDelta>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyPatchStats {
    pub mods_added: u32,
    pub mods_removed: u32,
    pub mods_modified: u32,
    pub fs_read_grants: u32,
    pub fs_read_revokes: u32,
    pub fs_write_grants: u32,
    pub fs_write_revokes: u32,
    pub network_domain_grants: u32,
    pub network_domain_revokes: u32,
    pub script_budget_updates: u32,
    pub host_capability_grants: u32,
    pub host_capability_revokes: u32,
    pub dangerous_capability_grants: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyPatch {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub base_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_manifest_digest_blake3: [u8; 32],
    pub mod_deltas: Vec<ModCapabilityPolicyEntryDelta>,
    pub stats: ModCapabilityPolicyPatchStats,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

impl ModCapabilityPolicyPatch {
    #[must_use]
    pub fn is_no_op(&self) -> bool {
        self.mod_deltas.is_empty()
            && self.base_manifest_digest_blake3 == self.target_manifest_digest_blake3
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_CAPABILITY_POLICY_PATCH_DIGEST_DOMAIN);
        push_u32(out, self.schema_version);
        push_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.base_manifest_digest_blake3);
        out.extend_from_slice(&self.target_manifest_digest_blake3);
        push_usize(out, self.mod_deltas.len());
        for delta in &self.mod_deltas {
            encode_entry_delta_canonical(out, delta);
        }
        encode_stats_canonical(out, &self.stats);
    }

    #[must_use]
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.patch_digest_blake3
    }

    #[must_use]
    pub fn patch_digest_hex(&self) -> String {
        format_hex32(&self.patch_digest_blake3)
    }

    #[must_use]
    pub fn base_manifest_digest_hex(&self) -> String {
        format_hex32(&self.base_manifest_digest_blake3)
    }

    #[must_use]
    pub fn target_manifest_digest_hex(&self) -> String {
        format_hex32(&self.target_manifest_digest_blake3)
    }

    pub fn validate_integrity(&self) -> Result<(), ModCapabilityPolicyPatchError> {
        if self.schema_version != MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION {
            return Err(ModCapabilityPolicyPatchError::UnsupportedSchemaVersion {
                expected: MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(ModCapabilityPolicyPatchError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        let mut prev_mod: Option<&ModId> = None;
        let mut seen_mods = BTreeSet::new();
        for delta in &self.mod_deltas {
            if !seen_mods.insert(delta.mod_id.clone()) {
                return Err(ModCapabilityPolicyPatchError::DuplicateKey {
                    key: delta.mod_id.as_str().to_owned(),
                });
            }
            if let Some(prev) = prev_mod
                && prev >= &delta.mod_id
            {
                return Err(ModCapabilityPolicyPatchError::NonCanonicalOrder {
                    message: format!(
                        "mod_deltas not strictly sorted: `{}` followed by `{}`",
                        prev.as_str(),
                        delta.mod_id.as_str()
                    ),
                });
            }
            prev_mod = Some(&delta.mod_id);
            validate_entry_delta_structure(delta)?;
        }
        let expected_stats = compute_patch_stats(&self.mod_deltas);
        if expected_stats != self.stats {
            return Err(ModCapabilityPolicyPatchError::StatsMismatch {
                reason: format!("expected {:?}, found {:?}", expected_stats, self.stats),
            });
        }
        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.patch_digest_blake3 {
            return Err(ModCapabilityPolicyPatchError::SelfDigestMismatch {
                subject: "mod capability policy patch",
                expected_hex: self.patch_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModCapabilityPolicyPatchError> {
        check_payload_size(raw)?;
        let normalized = normalize_crlf_to_lf(raw);
        let parsed = ron::from_str::<Self>(normalized.as_ref()).map_err(|err| {
            ModCapabilityPolicyPatchError::Deserialize {
                format: "RON",
                message: err.to_string(),
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_patch_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(1024);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModCapabilityPolicyPatchError> {
        check_payload_size(raw)?;
        let normalized = normalize_crlf_to_lf(raw);
        let value = parse_json_str(normalized.as_ref()).map_err(|message| {
            ModCapabilityPolicyPatchError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        let parsed = decode_patch_json(&value).map_err(|message| {
            ModCapabilityPolicyPatchError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModPolicyPatchDiagnosticSeverity {
    Error,
    Warning,
}

impl ModPolicyPatchDiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "Error",
            Self::Warning => "Warning",
        }
    }

    fn from_str_exact(raw: &str) -> Result<Self, String> {
        match raw {
            "Error" => Ok(Self::Error),
            "Warning" => Ok(Self::Warning),
            other => Err(format!(
                "unknown ModPolicyPatchDiagnosticSeverity `{other}`"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModPolicyPatchDiagnosticCode {
    BaseManifestInvalid,
    UnsupportedSchemaVersion,
    InvalidPatchVersion,
    BaseManifestDigestMismatch,
    TargetManifestDigestMismatch,
    SelfDigestMismatch,
    PathEscapeViolation,
    WildcardPrivilegeEscalation,
    InvalidNetworkDomain,
    UnapprovedDangerousCapabilityElevation,
    QuotaLimitExceeded,
    InvalidScriptBudget,
    DuplicateConflictingEntry,
    NonCanonicalOrder,
    StatsMismatch,
    DeltaPreconditionMismatch,
    MaxActiveModsExceeded,
}

impl ModPolicyPatchDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BaseManifestInvalid => "BaseManifestInvalid",
            Self::UnsupportedSchemaVersion => "UnsupportedSchemaVersion",
            Self::InvalidPatchVersion => "InvalidPatchVersion",
            Self::BaseManifestDigestMismatch => "BaseManifestDigestMismatch",
            Self::TargetManifestDigestMismatch => "TargetManifestDigestMismatch",
            Self::SelfDigestMismatch => "SelfDigestMismatch",
            Self::PathEscapeViolation => "PathEscapeViolation",
            Self::WildcardPrivilegeEscalation => "WildcardPrivilegeEscalation",
            Self::InvalidNetworkDomain => "InvalidNetworkDomain",
            Self::UnapprovedDangerousCapabilityElevation => {
                "UnapprovedDangerousCapabilityElevation"
            }
            Self::QuotaLimitExceeded => "QuotaLimitExceeded",
            Self::InvalidScriptBudget => "InvalidScriptBudget",
            Self::DuplicateConflictingEntry => "DuplicateConflictingEntry",
            Self::NonCanonicalOrder => "NonCanonicalOrder",
            Self::StatsMismatch => "StatsMismatch",
            Self::DeltaPreconditionMismatch => "DeltaPreconditionMismatch",
            Self::MaxActiveModsExceeded => "MaxActiveModsExceeded",
        }
    }

    fn from_str_exact(raw: &str) -> Result<Self, String> {
        match raw {
            "BaseManifestInvalid" => Ok(Self::BaseManifestInvalid),
            "UnsupportedSchemaVersion" => Ok(Self::UnsupportedSchemaVersion),
            "InvalidPatchVersion" => Ok(Self::InvalidPatchVersion),
            "BaseManifestDigestMismatch" => Ok(Self::BaseManifestDigestMismatch),
            "TargetManifestDigestMismatch" => Ok(Self::TargetManifestDigestMismatch),
            "SelfDigestMismatch" => Ok(Self::SelfDigestMismatch),
            "PathEscapeViolation" => Ok(Self::PathEscapeViolation),
            "WildcardPrivilegeEscalation" => Ok(Self::WildcardPrivilegeEscalation),
            "InvalidNetworkDomain" => Ok(Self::InvalidNetworkDomain),
            "UnapprovedDangerousCapabilityElevation" => {
                Ok(Self::UnapprovedDangerousCapabilityElevation)
            }
            "QuotaLimitExceeded" => Ok(Self::QuotaLimitExceeded),
            "InvalidScriptBudget" => Ok(Self::InvalidScriptBudget),
            "DuplicateConflictingEntry" => Ok(Self::DuplicateConflictingEntry),
            "NonCanonicalOrder" => Ok(Self::NonCanonicalOrder),
            "StatsMismatch" => Ok(Self::StatsMismatch),
            "DeltaPreconditionMismatch" => Ok(Self::DeltaPreconditionMismatch),
            "MaxActiveModsExceeded" => Ok(Self::MaxActiveModsExceeded),
            other => Err(format!("unknown ModPolicyPatchDiagnosticCode `{other}`")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModPolicyPatchDiagnostic {
    pub severity: ModPolicyPatchDiagnosticSeverity,
    pub code: ModPolicyPatchDiagnosticCode,
    pub mod_id: Option<ModId>,
    pub field: String,
    pub detail: String,
}

impl ModPolicyPatchDiagnostic {
    #[must_use]
    pub fn error(
        code: ModPolicyPatchDiagnosticCode,
        mod_id: Option<ModId>,
        field: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            severity: ModPolicyPatchDiagnosticSeverity::Error,
            code,
            mod_id,
            field: field.into(),
            detail: detail.into(),
        }
    }

    #[must_use]
    pub fn warning(
        code: ModPolicyPatchDiagnosticCode,
        mod_id: Option<ModId>,
        field: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            severity: ModPolicyPatchDiagnosticSeverity::Warning,
            code,
            mod_id,
            field: field.into(),
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModPolicyPatchDiagnosticSummary {
    pub error_count: u32,
    pub warning_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyPreflightOptions {
    pub max_script_budget: ModScriptBudgetPolicy,
    pub max_active_mods: usize,
    pub approved_dangerous_grants: BTreeMap<ModId, BTreeSet<ModHostApiCapability>>,
}

impl Default for ModCapabilityPolicyPreflightOptions {
    fn default() -> Self {
        Self {
            max_script_budget: ModScriptBudgetPolicy::default(),
            max_active_mods: MAX_ACTIVE_MODS,
            approved_dangerous_grants: BTreeMap::new(),
        }
    }
}

impl ModCapabilityPolicyPreflightOptions {
    pub fn approve_dangerous_capability(
        mut self,
        mod_id: ModId,
        capability: ModHostApiCapability,
    ) -> Self {
        self.approved_dangerous_grants
            .entry(mod_id)
            .or_default()
            .insert(capability);
        self
    }

    #[must_use]
    pub fn is_dangerous_grant_approved(
        &self,
        mod_id: &ModId,
        capability: ModHostApiCapability,
    ) -> bool {
        self.approved_dangerous_grants
            .get(mod_id)
            .is_some_and(|caps| caps.contains(&capability))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyPreflightReport {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub base_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    pub passed: bool,
    pub summary: ModPolicyPatchDiagnosticSummary,
    pub diagnostics: Vec<ModPolicyPatchDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModCapabilityPolicyPreflightReport {
    #[must_use]
    pub fn count_by_code(&self, code: ModPolicyPatchDiagnosticCode) -> usize {
        self.diagnostics.iter().filter(|d| d.code == code).count()
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_CAPABILITY_POLICY_PREFLIGHT_DIGEST_DOMAIN);
        push_u32(out, self.schema_version);
        push_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.base_manifest_digest_blake3);
        out.extend_from_slice(&self.target_manifest_digest_blake3);
        out.extend_from_slice(&self.patch_digest_blake3);
        out.push(u8::from(self.passed));
        push_u32(out, self.summary.error_count);
        push_u32(out, self.summary.warning_count);
        push_usize(out, self.diagnostics.len());
        for diag in &self.diagnostics {
            push_str(out, diag.severity.as_str());
            push_str(out, diag.code.as_str());
            push_opt_str(out, diag.mod_id.as_ref().map(ModId::as_str));
            push_str(out, &diag.field);
            push_str(out, &diag.detail);
        }
    }

    #[must_use]
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        format_hex32(&self.report_digest_blake3)
    }

    pub fn validate_integrity(&self) -> Result<(), ModCapabilityPolicyPatchError> {
        if self.schema_version != MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION {
            return Err(ModCapabilityPolicyPatchError::UnsupportedSchemaVersion {
                expected: MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.report_digest_blake3 {
            return Err(ModCapabilityPolicyPatchError::SelfDigestMismatch {
                subject: "mod capability policy preflight report",
                expected_hex: self.report_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModCapabilityPolicyPatchError> {
        check_payload_size(raw)?;
        let normalized = normalize_crlf_to_lf(raw);
        let parsed = ron::from_str::<Self>(normalized.as_ref()).map_err(|err| {
            ModCapabilityPolicyPatchError::Deserialize {
                format: "RON",
                message: err.to_string(),
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_preflight_report_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModCapabilityPolicyPatchError> {
        check_payload_size(raw)?;
        let normalized = normalize_crlf_to_lf(raw);
        let value = parse_json_str(normalized.as_ref()).map_err(|message| {
            ModCapabilityPolicyPatchError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        let parsed = decode_preflight_report_json(&value).map_err(|message| {
            ModCapabilityPolicyPatchError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyRollbackPlan {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub pre_apply_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub post_apply_manifest_digest_blake3: [u8; 32],
    pub inverse_patch: ModCapabilityPolicyPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest_blake3: [u8; 32],
}

impl ModCapabilityPolicyRollbackPlan {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_CAPABILITY_POLICY_ROLLBACK_DIGEST_DOMAIN);
        push_u32(out, self.schema_version);
        push_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.pre_apply_manifest_digest_blake3);
        out.extend_from_slice(&self.post_apply_manifest_digest_blake3);
        out.extend_from_slice(&self.inverse_patch.patch_digest_blake3);
    }

    #[must_use]
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.rollback_digest_blake3
    }

    #[must_use]
    pub fn rollback_digest_hex(&self) -> String {
        format_hex32(&self.rollback_digest_blake3)
    }

    pub fn validate_integrity(&self) -> Result<(), ModCapabilityPolicyPatchError> {
        if self.schema_version != MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION {
            return Err(ModCapabilityPolicyPatchError::UnsupportedSchemaVersion {
                expected: MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(ModCapabilityPolicyPatchError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        self.inverse_patch.validate_integrity()?;
        if self.inverse_patch.base_manifest_digest_blake3 != self.post_apply_manifest_digest_blake3
        {
            return Err(ModCapabilityPolicyPatchError::BaseDigestMismatch {
                subject: "rollback inverse patch base",
                expected_hex: format_hex32(&self.post_apply_manifest_digest_blake3),
                actual_hex: self.inverse_patch.base_manifest_digest_hex(),
            });
        }
        if self.inverse_patch.target_manifest_digest_blake3 != self.pre_apply_manifest_digest_blake3
        {
            return Err(ModCapabilityPolicyPatchError::TargetDigestMismatch {
                subject: "rollback inverse patch target",
                expected_hex: format_hex32(&self.pre_apply_manifest_digest_blake3),
                actual_hex: self.inverse_patch.target_manifest_digest_hex(),
            });
        }
        let mut scratch = Vec::with_capacity(256);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.rollback_digest_blake3 {
            return Err(ModCapabilityPolicyPatchError::SelfDigestMismatch {
                subject: "mod capability policy rollback plan",
                expected_hex: self.rollback_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModCapabilityPolicyPatchError> {
        check_payload_size(raw)?;
        let normalized = normalize_crlf_to_lf(raw);
        let parsed = ron::from_str::<Self>(normalized.as_ref()).map_err(|err| {
            ModCapabilityPolicyPatchError::Deserialize {
                format: "RON",
                message: err.to_string(),
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_rollback_plan_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(1024);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModCapabilityPolicyPatchError> {
        check_payload_size(raw)?;
        let normalized = normalize_crlf_to_lf(raw);
        let value = parse_json_str(normalized.as_ref()).map_err(|message| {
            ModCapabilityPolicyPatchError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        let parsed = decode_rollback_plan_json(&value).map_err(|message| {
            ModCapabilityPolicyPatchError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyApplyOutcome {
    pub preflight: ModCapabilityPolicyPreflightReport,
    pub rollback: ModCapabilityPolicyRollbackPlan,
}

pub fn validate_policy_fs_scope(scope: &str) -> Result<String, ModCapabilityPolicyPatchError> {
    if scope.is_empty() || scope.trim() != scope {
        return Err(ModCapabilityPolicyPatchError::PathEscapeViolation {
            scope: scope.to_owned(),
            reason: String::from("scope must be non-empty without leading or trailing whitespace"),
        });
    }
    if scope.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return Err(ModCapabilityPolicyPatchError::PathEscapeViolation {
            scope: scope.to_owned(),
            reason: String::from("scope contains NUL or control characters"),
        });
    }
    if scope.contains('*') || scope.contains('?') || scope.contains('[') || scope.contains(']') {
        return Err(ModCapabilityPolicyPatchError::WildcardPrivilegeEscalation {
            subject: scope.to_owned(),
            reason: String::from("wildcard glob syntax is prohibited in filesystem scopes"),
        });
    }
    if scope.contains('\\')
        || scope.starts_with('/')
        || scope.ends_with('/')
        || scope.contains("//")
        || scope.contains(':')
    {
        return Err(ModCapabilityPolicyPatchError::PathEscapeViolation {
            scope: scope.to_owned(),
            reason: String::from(
                "absolute paths, backslashes, drive prefixes, and trailing/empty segments are prohibited",
            ),
        });
    }
    for segment in scope.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ModCapabilityPolicyPatchError::PathEscapeViolation {
                scope: scope.to_owned(),
                reason: format!("prohibited path segment `{segment}`"),
            });
        }
    }
    let normalized = normalize_virtual_path(scope).map_err(|err| {
        ModCapabilityPolicyPatchError::PathEscapeViolation {
            scope: scope.to_owned(),
            reason: err.to_string(),
        }
    })?;
    if is_reserved_mod_path(&normalized)
        || normalized == "engine/internal"
        || normalized == "crash-bundle"
    {
        return Err(ModCapabilityPolicyPatchError::PathEscapeViolation {
            scope: scope.to_owned(),
            reason: format!("scope `{normalized}` targets a reserved engine namespace"),
        });
    }
    Ok(normalized)
}

pub fn validate_policy_network_domain(
    domain: &str,
) -> Result<String, ModCapabilityPolicyPatchError> {
    if domain.is_empty() || domain.trim() != domain || domain.len() > 253 {
        return Err(ModCapabilityPolicyPatchError::InvalidNetworkDomain {
            domain: domain.to_owned(),
            reason: String::from("domain must be 1..=253 bytes without surrounding whitespace"),
        });
    }
    if domain.contains('*') || domain.contains('?') {
        return Err(ModCapabilityPolicyPatchError::WildcardPrivilegeEscalation {
            subject: domain.to_owned(),
            reason: String::from("wildcard domains are prohibited in network allowlist"),
        });
    }
    if domain.contains("://")
        || domain.contains('/')
        || domain.contains('\\')
        || domain.contains(':')
        || domain.contains('@')
        || domain.contains('#')
        || domain
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(ModCapabilityPolicyPatchError::InvalidNetworkDomain {
            domain: domain.to_owned(),
            reason: String::from(
                "domain must be a bare hostname without scheme, port, path, or whitespace",
            ),
        });
    }
    let lower = domain.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return Err(ModCapabilityPolicyPatchError::InvalidNetworkDomain {
            domain: domain.to_owned(),
            reason: String::from("domain must contain at least two DNS labels"),
        });
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(ModCapabilityPolicyPatchError::InvalidNetworkDomain {
                domain: domain.to_owned(),
                reason: String::from("each DNS label must be 1..=63 characters"),
            });
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(ModCapabilityPolicyPatchError::InvalidNetworkDomain {
                domain: domain.to_owned(),
                reason: format!("DNS label `{label}` cannot start or end with `-`"),
            });
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(ModCapabilityPolicyPatchError::InvalidNetworkDomain {
                domain: domain.to_owned(),
                reason: format!("DNS label `{label}` contains non-hostname characters"),
            });
        }
    }
    if labels
        .iter()
        .all(|label| label.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(ModCapabilityPolicyPatchError::InvalidNetworkDomain {
            domain: domain.to_owned(),
            reason: String::from("numeric IPv4 literals are prohibited in network allowlist"),
        });
    }
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        return Err(ModCapabilityPolicyPatchError::InvalidNetworkDomain {
            domain: domain.to_owned(),
            reason: String::from("loopback and local/internal domains are prohibited"),
        });
    }
    Ok(lower)
}

pub fn plan_mod_capability_policy_patch(
    base: &ModCapabilityPolicyManifest,
    target: &ModCapabilityPolicyManifest,
    logical_patch_version: u64,
) -> Result<ModCapabilityPolicyPatch, ModCapabilityPolicyPatchError> {
    if logical_patch_version == 0 {
        return Err(ModCapabilityPolicyPatchError::InvalidPatchVersion {
            version: logical_patch_version,
        });
    }
    base.validate_integrity()?;
    target.validate_integrity()?;

    let mut all_ids = BTreeSet::new();
    for id in base.entries.keys() {
        all_ids.insert(id.clone());
    }
    for id in target.entries.keys() {
        all_ids.insert(id.clone());
    }

    let mut mod_deltas = Vec::new();
    for id in all_ids {
        match (base.entries.get(&id), target.entries.get(&id)) {
            (None, Some(new_entry)) => {
                mod_deltas.push(ModCapabilityPolicyEntryDelta {
                    mod_id: id,
                    op: ModPolicyDeltaOpKind::Add,
                    added_entry: Some(new_entry.clone()),
                    removed_entry: None,
                    fs_read_deltas: Vec::new(),
                    fs_write_deltas: Vec::new(),
                    network_domain_deltas: Vec::new(),
                    script_budget_delta: None,
                    host_capability_deltas: Vec::new(),
                });
            }
            (Some(old_entry), None) => {
                mod_deltas.push(ModCapabilityPolicyEntryDelta {
                    mod_id: id,
                    op: ModPolicyDeltaOpKind::Remove,
                    added_entry: None,
                    removed_entry: Some(old_entry.clone()),
                    fs_read_deltas: Vec::new(),
                    fs_write_deltas: Vec::new(),
                    network_domain_deltas: Vec::new(),
                    script_budget_delta: None,
                    host_capability_deltas: Vec::new(),
                });
            }
            (Some(old_entry), Some(new_entry)) => {
                if old_entry == new_entry {
                    continue;
                }
                let fs_read_deltas =
                    diff_scope_sets(&old_entry.fs_read_scopes, &new_entry.fs_read_scopes);
                let fs_write_deltas =
                    diff_scope_sets(&old_entry.fs_write_scopes, &new_entry.fs_write_scopes);
                let network_domain_deltas = diff_domain_sets(
                    &old_entry.network_domain_allowlist,
                    &new_entry.network_domain_allowlist,
                );
                let script_budget_delta = if old_entry.script_budget != new_entry.script_budget {
                    Some(ModScriptBudgetDelta {
                        previous: old_entry.script_budget,
                        next: new_entry.script_budget,
                    })
                } else {
                    None
                };
                let host_capability_deltas = diff_capability_sets(
                    &old_entry.host_capabilities,
                    &new_entry.host_capabilities,
                );
                mod_deltas.push(ModCapabilityPolicyEntryDelta {
                    mod_id: id,
                    op: ModPolicyDeltaOpKind::Modify,
                    added_entry: None,
                    removed_entry: None,
                    fs_read_deltas,
                    fs_write_deltas,
                    network_domain_deltas,
                    script_budget_delta,
                    host_capability_deltas,
                });
            }
            (None, None) => {}
        }
    }

    let stats = compute_patch_stats(&mod_deltas);
    let mut patch = ModCapabilityPolicyPatch {
        schema_version: MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION,
        logical_patch_version,
        base_manifest_digest_blake3: base.manifest_digest_blake3,
        target_manifest_digest_blake3: target.manifest_digest_blake3,
        mod_deltas,
        stats,
        patch_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(512);
    patch.patch_digest_blake3 = patch.compute_digest_blake3_into(&mut scratch);
    Ok(patch)
}

#[must_use]
pub fn preflight_mod_capability_policy_patch(
    current: &ModCapabilityPolicyManifest,
    patch: &ModCapabilityPolicyPatch,
) -> ModCapabilityPolicyPreflightReport {
    let options = ModCapabilityPolicyPreflightOptions::default();
    preflight_mod_capability_policy_patch_with_options(current, patch, &options)
}

#[must_use]
pub fn preflight_mod_capability_policy_patch_with_options(
    current: &ModCapabilityPolicyManifest,
    patch: &ModCapabilityPolicyPatch,
    options: &ModCapabilityPolicyPreflightOptions,
) -> ModCapabilityPolicyPreflightReport {
    let (_, report) = simulate_preflight(current, patch, options);
    report
}

pub fn apply_mod_capability_policy_patch(
    current: &mut ModCapabilityPolicyManifest,
    patch: &ModCapabilityPolicyPatch,
) -> Result<ModCapabilityPolicyApplyOutcome, ModCapabilityPolicyPatchError> {
    let options = ModCapabilityPolicyPreflightOptions::default();
    apply_mod_capability_policy_patch_with_options(current, patch, &options)
}

pub fn apply_mod_capability_policy_patch_with_options(
    current: &mut ModCapabilityPolicyManifest,
    patch: &ModCapabilityPolicyPatch,
    options: &ModCapabilityPolicyPreflightOptions,
) -> Result<ModCapabilityPolicyApplyOutcome, ModCapabilityPolicyPatchError> {
    let (next_manifest, outcome) =
        apply_mod_capability_policy_patch_cloned(current, patch, options)?;
    *current = next_manifest;
    Ok(outcome)
}

pub fn apply_mod_capability_policy_patch_cloned(
    current: &ModCapabilityPolicyManifest,
    patch: &ModCapabilityPolicyPatch,
    options: &ModCapabilityPolicyPreflightOptions,
) -> Result<
    (ModCapabilityPolicyManifest, ModCapabilityPolicyApplyOutcome),
    ModCapabilityPolicyPatchError,
> {
    let (staged, report) = simulate_preflight(current, patch, options);
    if !report.passed {
        let first = report
            .diagnostics
            .iter()
            .find(|d| d.severity == ModPolicyPatchDiagnosticSeverity::Error);
        return Err(ModCapabilityPolicyPatchError::PreflightRejected {
            error_count: report.summary.error_count as usize,
            first_code: first
                .map(|d| d.code)
                .unwrap_or(ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch),
            first_detail: first
                .map(|d| d.detail.clone())
                .unwrap_or_else(|| String::from("preflight failed")),
        });
    }
    let next_manifest = staged.ok_or_else(|| ModCapabilityPolicyPatchError::InvalidManifest {
        reason: String::from("staged manifest unavailable after passing preflight"),
    })?;
    let inverse_patch =
        plan_mod_capability_policy_patch(&next_manifest, current, patch.logical_patch_version)?;
    let mut rollback = ModCapabilityPolicyRollbackPlan {
        schema_version: MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        pre_apply_manifest_digest_blake3: current.manifest_digest_blake3,
        post_apply_manifest_digest_blake3: next_manifest.manifest_digest_blake3,
        inverse_patch,
        rollback_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    rollback.rollback_digest_blake3 = rollback.compute_digest_blake3_into(&mut scratch);

    Ok((
        next_manifest,
        ModCapabilityPolicyApplyOutcome {
            preflight: report,
            rollback,
        },
    ))
}

pub fn apply_mod_capability_policy_rollback(
    current: &mut ModCapabilityPolicyManifest,
    rollback: &ModCapabilityPolicyRollbackPlan,
) -> Result<ModCapabilityPolicyPreflightReport, ModCapabilityPolicyPatchError> {
    let (restored, report) = apply_mod_capability_policy_rollback_cloned(current, rollback)?;
    *current = restored;
    Ok(report)
}

pub fn apply_mod_capability_policy_rollback_cloned(
    current: &ModCapabilityPolicyManifest,
    rollback: &ModCapabilityPolicyRollbackPlan,
) -> Result<
    (
        ModCapabilityPolicyManifest,
        ModCapabilityPolicyPreflightReport,
    ),
    ModCapabilityPolicyPatchError,
> {
    rollback.validate_integrity()?;
    if current.manifest_digest_blake3 != rollback.post_apply_manifest_digest_blake3 {
        return Err(ModCapabilityPolicyPatchError::BaseDigestMismatch {
            subject: "rollback current manifest",
            expected_hex: format_hex32(&rollback.post_apply_manifest_digest_blake3),
            actual_hex: current.manifest_digest_hex(),
        });
    }

    let mut rollback_options = ModCapabilityPolicyPreflightOptions {
        max_script_budget: ModScriptBudgetPolicy {
            max_ops_per_tick: u64::MAX,
            max_heap_bytes: u64::MAX,
            max_frame_budget_us: u64::MAX,
            max_call_depth: u32::MAX,
        },
        max_active_mods: MAX_ACTIVE_MODS,
        approved_dangerous_grants: BTreeMap::new(),
    };
    for delta in &rollback.inverse_patch.mod_deltas {
        match delta.op {
            ModPolicyDeltaOpKind::Add => {
                if let Some(entry) = &delta.added_entry {
                    for &cap in &entry.host_capabilities {
                        if cap.is_dangerous() {
                            rollback_options
                                .approved_dangerous_grants
                                .entry(delta.mod_id.clone())
                                .or_default()
                                .insert(cap);
                        }
                    }
                }
            }
            ModPolicyDeltaOpKind::Modify => {
                for cap_delta in &delta.host_capability_deltas {
                    if cap_delta.op == ModPolicySetOpKind::Grant
                        && cap_delta.capability.is_dangerous()
                    {
                        rollback_options
                            .approved_dangerous_grants
                            .entry(delta.mod_id.clone())
                            .or_default()
                            .insert(cap_delta.capability);
                    }
                }
            }
            ModPolicyDeltaOpKind::Remove => {}
        }
    }

    let (restored, outcome) = apply_mod_capability_policy_patch_cloned(
        current,
        &rollback.inverse_patch,
        &rollback_options,
    )?;
    if restored.manifest_digest_blake3 != rollback.pre_apply_manifest_digest_blake3 {
        return Err(ModCapabilityPolicyPatchError::TargetDigestMismatch {
            subject: "rollback restored manifest",
            expected_hex: format_hex32(&rollback.pre_apply_manifest_digest_blake3),
            actual_hex: restored.manifest_digest_hex(),
        });
    }
    Ok((restored, outcome.preflight))
}

fn simulate_preflight(
    current: &ModCapabilityPolicyManifest,
    patch: &ModCapabilityPolicyPatch,
    options: &ModCapabilityPolicyPreflightOptions,
) -> (
    Option<ModCapabilityPolicyManifest>,
    ModCapabilityPolicyPreflightReport,
) {
    let mut diagnostics = Vec::new();
    let mut scratch = Vec::with_capacity(512);

    if let Err(err) = current.validate_integrity() {
        diagnostics.push(ModPolicyPatchDiagnostic::error(
            ModPolicyPatchDiagnosticCode::BaseManifestInvalid,
            None,
            "base.manifest",
            err.to_string(),
        ));
    }

    if patch.schema_version != MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION {
        diagnostics.push(ModPolicyPatchDiagnostic::error(
            ModPolicyPatchDiagnosticCode::UnsupportedSchemaVersion,
            None,
            "patch.schema_version",
            format!(
                "unsupported schema version {} (expected {})",
                patch.schema_version, MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION
            ),
        ));
    }

    if patch.logical_patch_version == 0 {
        diagnostics.push(ModPolicyPatchDiagnostic::error(
            ModPolicyPatchDiagnosticCode::InvalidPatchVersion,
            None,
            "patch.logical_patch_version",
            "logical_patch_version must be >= 1",
        ));
    }

    if current.manifest_digest_blake3 != patch.base_manifest_digest_blake3 {
        diagnostics.push(ModPolicyPatchDiagnostic::error(
            ModPolicyPatchDiagnosticCode::BaseManifestDigestMismatch,
            None,
            "patch.base_manifest_digest_blake3",
            format!(
                "expected base manifest digest {}, observed {}",
                patch.base_manifest_digest_hex(),
                current.manifest_digest_hex()
            ),
        ));
    }

    let computed_patch_digest = patch.compute_digest_blake3_into(&mut scratch);
    if computed_patch_digest != patch.patch_digest_blake3 {
        diagnostics.push(ModPolicyPatchDiagnostic::error(
            ModPolicyPatchDiagnosticCode::SelfDigestMismatch,
            None,
            "patch.patch_digest_blake3",
            format!(
                "expected patch digest {}, computed {}",
                patch.patch_digest_hex(),
                format_hex32(&computed_patch_digest)
            ),
        ));
    }

    let expected_stats = compute_patch_stats(&patch.mod_deltas);
    if expected_stats != patch.stats {
        diagnostics.push(ModPolicyPatchDiagnostic::error(
            ModPolicyPatchDiagnosticCode::StatsMismatch,
            None,
            "patch.stats",
            format!("expected {:?}, found {:?}", expected_stats, patch.stats),
        ));
    }

    let mut staged = current.entries.clone();
    let mut seen_mods = BTreeSet::new();
    let mut prev_mod: Option<&ModId> = None;

    for delta in &patch.mod_deltas {
        if !seen_mods.insert(delta.mod_id.clone()) {
            diagnostics.push(ModPolicyPatchDiagnostic::error(
                ModPolicyPatchDiagnosticCode::DuplicateConflictingEntry,
                Some(delta.mod_id.clone()),
                "patch.mod_deltas",
                format!("duplicate mod delta for `{}`", delta.mod_id.as_str()),
            ));
            continue;
        }
        if let Some(prev) = prev_mod
            && prev >= &delta.mod_id
        {
            diagnostics.push(ModPolicyPatchDiagnostic::error(
                ModPolicyPatchDiagnosticCode::NonCanonicalOrder,
                Some(delta.mod_id.clone()),
                "patch.mod_deltas",
                format!(
                    "mod_deltas not strictly sorted: `{}` followed by `{}`",
                    prev.as_str(),
                    delta.mod_id.as_str()
                ),
            ));
        }
        prev_mod = Some(&delta.mod_id);

        match delta.op {
            ModPolicyDeltaOpKind::Add => {
                if staged.contains_key(&delta.mod_id) {
                    diagnostics.push(ModPolicyPatchDiagnostic::error(
                        ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch,
                        Some(delta.mod_id.clone()),
                        "mod_deltas.op",
                        format!(
                            "cannot Add mod `{}`: already exists in base",
                            delta.mod_id.as_str()
                        ),
                    ));
                    continue;
                }
                if delta.removed_entry.is_some()
                    || !delta.fs_read_deltas.is_empty()
                    || !delta.fs_write_deltas.is_empty()
                    || !delta.network_domain_deltas.is_empty()
                    || delta.script_budget_delta.is_some()
                    || !delta.host_capability_deltas.is_empty()
                {
                    diagnostics.push(ModPolicyPatchDiagnostic::error(
                        ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch,
                        Some(delta.mod_id.clone()),
                        "mod_deltas",
                        "Add delta must not carry Remove/Modify sub-fields",
                    ));
                    continue;
                }
                let Some(entry) = &delta.added_entry else {
                    diagnostics.push(ModPolicyPatchDiagnostic::error(
                        ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch,
                        Some(delta.mod_id.clone()),
                        "mod_deltas.added_entry",
                        "Add delta requires added_entry",
                    ));
                    continue;
                };
                if entry.mod_id != delta.mod_id {
                    diagnostics.push(ModPolicyPatchDiagnostic::error(
                        ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch,
                        Some(delta.mod_id.clone()),
                        "mod_deltas.added_entry.mod_id",
                        format!(
                            "added_entry mod_id `{}` mismatches delta mod_id `{}`",
                            entry.mod_id.as_str(),
                            delta.mod_id.as_str()
                        ),
                    ));
                    continue;
                }
                validate_entry_against_policy(entry, options, &mut diagnostics);
                for &cap in &entry.host_capabilities {
                    if cap.is_dangerous()
                        && !options.is_dangerous_grant_approved(&delta.mod_id, cap)
                    {
                        diagnostics.push(ModPolicyPatchDiagnostic::error(
                            ModPolicyPatchDiagnosticCode::UnapprovedDangerousCapabilityElevation,
                            Some(delta.mod_id.clone()),
                            "host_capabilities",
                            format!(
                                "unapproved dangerous capability grant `{}` for newly added mod `{}`",
                                cap.as_str(),
                                delta.mod_id.as_str()
                            ),
                        ));
                    }
                }
                staged.insert(delta.mod_id.clone(), entry.clone());
            }
            ModPolicyDeltaOpKind::Remove => {
                let Some(existing) = staged.get(&delta.mod_id) else {
                    diagnostics.push(ModPolicyPatchDiagnostic::error(
                        ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch,
                        Some(delta.mod_id.clone()),
                        "mod_deltas.op",
                        format!(
                            "cannot Remove mod `{}`: absent in base",
                            delta.mod_id.as_str()
                        ),
                    ));
                    continue;
                };
                if delta.added_entry.is_some()
                    || !delta.fs_read_deltas.is_empty()
                    || !delta.fs_write_deltas.is_empty()
                    || !delta.network_domain_deltas.is_empty()
                    || delta.script_budget_delta.is_some()
                    || !delta.host_capability_deltas.is_empty()
                {
                    diagnostics.push(ModPolicyPatchDiagnostic::error(
                        ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch,
                        Some(delta.mod_id.clone()),
                        "mod_deltas",
                        "Remove delta must not carry Add/Modify sub-fields",
                    ));
                    continue;
                }
                let Some(expected_removed) = &delta.removed_entry else {
                    diagnostics.push(ModPolicyPatchDiagnostic::error(
                        ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch,
                        Some(delta.mod_id.clone()),
                        "mod_deltas.removed_entry",
                        "Remove delta requires removed_entry",
                    ));
                    continue;
                };
                if existing != expected_removed {
                    diagnostics.push(ModPolicyPatchDiagnostic::error(
                        ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch,
                        Some(delta.mod_id.clone()),
                        "mod_deltas.removed_entry",
                        format!(
                            "removed_entry snapshot for `{}` does not match base state",
                            delta.mod_id.as_str()
                        ),
                    ));
                    continue;
                }
                staged.remove(&delta.mod_id);
            }
            ModPolicyDeltaOpKind::Modify => {
                if delta.added_entry.is_some() || delta.removed_entry.is_some() {
                    diagnostics.push(ModPolicyPatchDiagnostic::error(
                        ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch,
                        Some(delta.mod_id.clone()),
                        "mod_deltas",
                        "Modify delta must not carry added_entry or removed_entry",
                    ));
                    continue;
                }
                let Some(entry) = staged.get_mut(&delta.mod_id) else {
                    diagnostics.push(ModPolicyPatchDiagnostic::error(
                        ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch,
                        Some(delta.mod_id.clone()),
                        "mod_deltas.op",
                        format!(
                            "cannot Modify mod `{}`: absent in base",
                            delta.mod_id.as_str()
                        ),
                    ));
                    continue;
                };

                apply_scope_deltas(
                    &delta.mod_id,
                    "fs_read_scopes",
                    &delta.fs_read_deltas,
                    &mut entry.fs_read_scopes,
                    &mut diagnostics,
                );
                apply_scope_deltas(
                    &delta.mod_id,
                    "fs_write_scopes",
                    &delta.fs_write_deltas,
                    &mut entry.fs_write_scopes,
                    &mut diagnostics,
                );
                apply_domain_deltas(
                    &delta.mod_id,
                    &delta.network_domain_deltas,
                    &mut entry.network_domain_allowlist,
                    &mut diagnostics,
                );

                if let Some(budget_delta) = delta.script_budget_delta {
                    if entry.script_budget != budget_delta.previous {
                        diagnostics.push(ModPolicyPatchDiagnostic::error(
                            ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch,
                            Some(delta.mod_id.clone()),
                            "script_budget",
                            "script_budget_delta.previous does not match base script_budget",
                        ));
                    } else {
                        validate_script_budget(
                            &delta.mod_id,
                            &budget_delta.next,
                            &options.max_script_budget,
                            &mut diagnostics,
                        );
                        entry.script_budget = budget_delta.next;
                    }
                }

                apply_capability_deltas(
                    &delta.mod_id,
                    &delta.host_capability_deltas,
                    &mut entry.host_capabilities,
                    options,
                    &mut diagnostics,
                );
            }
        }
    }

    if staged.len() > options.max_active_mods {
        diagnostics.push(ModPolicyPatchDiagnostic::error(
            ModPolicyPatchDiagnosticCode::MaxActiveModsExceeded,
            None,
            "manifest.entries",
            format!(
                "resulting active mod count {} exceeds limit {}",
                staged.len(),
                options.max_active_mods
            ),
        ));
    }

    let candidate_manifest = if diagnostics
        .iter()
        .all(|d| d.severity != ModPolicyPatchDiagnosticSeverity::Error)
    {
        match ModCapabilityPolicyManifest::from_entries(staged) {
            Ok(manifest) => {
                if manifest.manifest_digest_blake3 != patch.target_manifest_digest_blake3 {
                    diagnostics.push(ModPolicyPatchDiagnostic::error(
                        ModPolicyPatchDiagnosticCode::TargetManifestDigestMismatch,
                        None,
                        "patch.target_manifest_digest_blake3",
                        format!(
                            "expected target manifest digest {}, computed {}",
                            patch.target_manifest_digest_hex(),
                            manifest.manifest_digest_hex()
                        ),
                    ));
                    None
                } else {
                    Some(manifest)
                }
            }
            Err(err) => {
                diagnostics.push(ModPolicyPatchDiagnostic::error(
                    ModPolicyPatchDiagnosticCode::BaseManifestInvalid,
                    None,
                    "manifest",
                    err.to_string(),
                ));
                None
            }
        }
    } else {
        None
    };

    diagnostics.sort();
    let error_count = diagnostics
        .iter()
        .filter(|d| d.severity == ModPolicyPatchDiagnosticSeverity::Error)
        .count() as u32;
    let warning_count = diagnostics
        .iter()
        .filter(|d| d.severity == ModPolicyPatchDiagnosticSeverity::Warning)
        .count() as u32;
    let passed = error_count == 0 && candidate_manifest.is_some();

    let mut report = ModCapabilityPolicyPreflightReport {
        schema_version: MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        base_manifest_digest_blake3: patch.base_manifest_digest_blake3,
        target_manifest_digest_blake3: patch.target_manifest_digest_blake3,
        patch_digest_blake3: patch.patch_digest_blake3,
        passed,
        summary: ModPolicyPatchDiagnosticSummary {
            error_count,
            warning_count,
        },
        diagnostics,
        report_digest_blake3: [0_u8; 32],
    };
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);

    (candidate_manifest, report)
}

fn validate_entry_against_policy(
    entry: &ModCapabilityPolicyEntry,
    options: &ModCapabilityPolicyPreflightOptions,
    diagnostics: &mut Vec<ModPolicyPatchDiagnostic>,
) {
    for scope in &entry.fs_read_scopes {
        if let Err(err) = validate_policy_fs_scope(scope) {
            push_scope_error_diagnostic(&entry.mod_id, "fs_read_scopes", err, diagnostics);
        }
    }
    for scope in &entry.fs_write_scopes {
        if let Err(err) = validate_policy_fs_scope(scope) {
            push_scope_error_diagnostic(&entry.mod_id, "fs_write_scopes", err, diagnostics);
        }
    }
    for domain in &entry.network_domain_allowlist {
        if let Err(err) = validate_policy_network_domain(domain) {
            push_domain_error_diagnostic(&entry.mod_id, err, diagnostics);
        }
    }
    validate_script_budget(
        &entry.mod_id,
        &entry.script_budget,
        &options.max_script_budget,
        diagnostics,
    );
}

fn validate_script_budget(
    mod_id: &ModId,
    budget: &ModScriptBudgetPolicy,
    limit: &ModScriptBudgetPolicy,
    diagnostics: &mut Vec<ModPolicyPatchDiagnostic>,
) {
    if let Err(err) = budget.validate_nonzero() {
        diagnostics.push(ModPolicyPatchDiagnostic::error(
            ModPolicyPatchDiagnosticCode::InvalidScriptBudget,
            Some(mod_id.clone()),
            "script_budget",
            err.to_string(),
        ));
    }
    if budget.max_ops_per_tick > limit.max_ops_per_tick {
        diagnostics.push(ModPolicyPatchDiagnostic::error(
            ModPolicyPatchDiagnosticCode::QuotaLimitExceeded,
            Some(mod_id.clone()),
            "script_budget.max_ops_per_tick",
            format!(
                "max_ops_per_tick {} exceeds ceiling {}",
                budget.max_ops_per_tick, limit.max_ops_per_tick
            ),
        ));
    }
    if budget.max_heap_bytes > limit.max_heap_bytes {
        diagnostics.push(ModPolicyPatchDiagnostic::error(
            ModPolicyPatchDiagnosticCode::QuotaLimitExceeded,
            Some(mod_id.clone()),
            "script_budget.max_heap_bytes",
            format!(
                "max_heap_bytes {} exceeds ceiling {}",
                budget.max_heap_bytes, limit.max_heap_bytes
            ),
        ));
    }
    if budget.max_frame_budget_us > limit.max_frame_budget_us {
        diagnostics.push(ModPolicyPatchDiagnostic::error(
            ModPolicyPatchDiagnosticCode::QuotaLimitExceeded,
            Some(mod_id.clone()),
            "script_budget.max_frame_budget_us",
            format!(
                "max_frame_budget_us {} exceeds ceiling {}",
                budget.max_frame_budget_us, limit.max_frame_budget_us
            ),
        ));
    }
    if budget.max_call_depth > limit.max_call_depth {
        diagnostics.push(ModPolicyPatchDiagnostic::error(
            ModPolicyPatchDiagnosticCode::QuotaLimitExceeded,
            Some(mod_id.clone()),
            "script_budget.max_call_depth",
            format!(
                "max_call_depth {} exceeds ceiling {}",
                budget.max_call_depth, limit.max_call_depth
            ),
        ));
    }
}

fn push_scope_error_diagnostic(
    mod_id: &ModId,
    field: &str,
    err: ModCapabilityPolicyPatchError,
    diagnostics: &mut Vec<ModPolicyPatchDiagnostic>,
) {
    let code = match err {
        ModCapabilityPolicyPatchError::WildcardPrivilegeEscalation { .. } => {
            ModPolicyPatchDiagnosticCode::WildcardPrivilegeEscalation
        }
        _ => ModPolicyPatchDiagnosticCode::PathEscapeViolation,
    };
    diagnostics.push(ModPolicyPatchDiagnostic::error(
        code,
        Some(mod_id.clone()),
        field,
        err.to_string(),
    ));
}

fn push_domain_error_diagnostic(
    mod_id: &ModId,
    err: ModCapabilityPolicyPatchError,
    diagnostics: &mut Vec<ModPolicyPatchDiagnostic>,
) {
    let code = match err {
        ModCapabilityPolicyPatchError::WildcardPrivilegeEscalation { .. } => {
            ModPolicyPatchDiagnosticCode::WildcardPrivilegeEscalation
        }
        _ => ModPolicyPatchDiagnosticCode::InvalidNetworkDomain,
    };
    diagnostics.push(ModPolicyPatchDiagnostic::error(
        code,
        Some(mod_id.clone()),
        "network_domain_allowlist",
        err.to_string(),
    ));
}

fn apply_scope_deltas(
    mod_id: &ModId,
    field: &str,
    deltas: &[ModPolicyScopeDelta],
    target_set: &mut BTreeSet<String>,
    diagnostics: &mut Vec<ModPolicyPatchDiagnostic>,
) {
    let mut seen = BTreeSet::new();
    let mut prev: Option<&str> = None;
    for delta in deltas {
        if !seen.insert(delta.scope.as_str()) {
            diagnostics.push(ModPolicyPatchDiagnostic::error(
                ModPolicyPatchDiagnosticCode::DuplicateConflictingEntry,
                Some(mod_id.clone()),
                field,
                format!("duplicate or conflicting scope delta `{}`", delta.scope),
            ));
            continue;
        }
        if let Some(prev_scope) = prev
            && prev_scope >= delta.scope.as_str()
        {
            diagnostics.push(ModPolicyPatchDiagnostic::error(
                ModPolicyPatchDiagnosticCode::NonCanonicalOrder,
                Some(mod_id.clone()),
                field,
                format!(
                    "{field} deltas not strictly sorted: `{prev_scope}` followed by `{}`",
                    delta.scope
                ),
            ));
        }
        prev = Some(delta.scope.as_str());

        match validate_policy_fs_scope(&delta.scope) {
            Ok(normalized) if normalized == delta.scope => {}
            Ok(normalized) => {
                diagnostics.push(ModPolicyPatchDiagnostic::error(
                    ModPolicyPatchDiagnosticCode::PathEscapeViolation,
                    Some(mod_id.clone()),
                    field,
                    format!(
                        "scope `{}` is not canonical (expected `{normalized}`)",
                        delta.scope
                    ),
                ));
                continue;
            }
            Err(err) => {
                push_scope_error_diagnostic(mod_id, field, err, diagnostics);
                continue;
            }
        }

        match delta.op {
            ModPolicySetOpKind::Grant => {
                if !target_set.insert(delta.scope.clone()) {
                    diagnostics.push(ModPolicyPatchDiagnostic::error(
                        ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch,
                        Some(mod_id.clone()),
                        field,
                        format!("cannot Grant scope `{}`: already present", delta.scope),
                    ));
                }
            }
            ModPolicySetOpKind::Revoke => {
                if !target_set.remove(&delta.scope) {
                    diagnostics.push(ModPolicyPatchDiagnostic::error(
                        ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch,
                        Some(mod_id.clone()),
                        field,
                        format!("cannot Revoke scope `{}`: absent in base", delta.scope),
                    ));
                }
            }
        }
    }
}

fn apply_domain_deltas(
    mod_id: &ModId,
    deltas: &[ModPolicyDomainDelta],
    target_set: &mut BTreeSet<String>,
    diagnostics: &mut Vec<ModPolicyPatchDiagnostic>,
) {
    let mut seen = BTreeSet::new();
    let mut prev: Option<&str> = None;
    for delta in deltas {
        if !seen.insert(delta.domain.as_str()) {
            diagnostics.push(ModPolicyPatchDiagnostic::error(
                ModPolicyPatchDiagnosticCode::DuplicateConflictingEntry,
                Some(mod_id.clone()),
                "network_domain_allowlist",
                format!(
                    "duplicate or conflicting network domain delta `{}`",
                    delta.domain
                ),
            ));
            continue;
        }
        if let Some(prev_domain) = prev
            && prev_domain >= delta.domain.as_str()
        {
            diagnostics.push(ModPolicyPatchDiagnostic::error(
                ModPolicyPatchDiagnosticCode::NonCanonicalOrder,
                Some(mod_id.clone()),
                "network_domain_allowlist",
                format!(
                    "network_domain_deltas not strictly sorted: `{prev_domain}` followed by `{}`",
                    delta.domain
                ),
            ));
        }
        prev = Some(delta.domain.as_str());

        match validate_policy_network_domain(&delta.domain) {
            Ok(normalized) if normalized == delta.domain => {}
            Ok(normalized) => {
                diagnostics.push(ModPolicyPatchDiagnostic::error(
                    ModPolicyPatchDiagnosticCode::InvalidNetworkDomain,
                    Some(mod_id.clone()),
                    "network_domain_allowlist",
                    format!(
                        "domain `{}` is not canonical lowercase (expected `{normalized}`)",
                        delta.domain
                    ),
                ));
                continue;
            }
            Err(err) => {
                push_domain_error_diagnostic(mod_id, err, diagnostics);
                continue;
            }
        }

        match delta.op {
            ModPolicySetOpKind::Grant => {
                if !target_set.insert(delta.domain.clone()) {
                    diagnostics.push(ModPolicyPatchDiagnostic::error(
                        ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch,
                        Some(mod_id.clone()),
                        "network_domain_allowlist",
                        format!("cannot Grant domain `{}`: already present", delta.domain),
                    ));
                }
            }
            ModPolicySetOpKind::Revoke => {
                if !target_set.remove(&delta.domain) {
                    diagnostics.push(ModPolicyPatchDiagnostic::error(
                        ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch,
                        Some(mod_id.clone()),
                        "network_domain_allowlist",
                        format!("cannot Revoke domain `{}`: absent in base", delta.domain),
                    ));
                }
            }
        }
    }
}

fn apply_capability_deltas(
    mod_id: &ModId,
    deltas: &[ModHostCapabilityDelta],
    target_set: &mut BTreeSet<ModHostApiCapability>,
    options: &ModCapabilityPolicyPreflightOptions,
    diagnostics: &mut Vec<ModPolicyPatchDiagnostic>,
) {
    let mut seen = BTreeSet::new();
    let mut prev: Option<ModHostApiCapability> = None;
    for delta in deltas {
        if !seen.insert(delta.capability) {
            diagnostics.push(ModPolicyPatchDiagnostic::error(
                ModPolicyPatchDiagnosticCode::DuplicateConflictingEntry,
                Some(mod_id.clone()),
                "host_capabilities",
                format!(
                    "duplicate or conflicting host capability delta `{}`",
                    delta.capability.as_str()
                ),
            ));
            continue;
        }
        if let Some(prev_cap) = prev
            && prev_cap >= delta.capability
        {
            diagnostics.push(ModPolicyPatchDiagnostic::error(
                ModPolicyPatchDiagnosticCode::NonCanonicalOrder,
                Some(mod_id.clone()),
                "host_capabilities",
                format!(
                    "host_capability_deltas not strictly sorted: `{}` followed by `{}`",
                    prev_cap.as_str(),
                    delta.capability.as_str()
                ),
            ));
        }
        prev = Some(delta.capability);

        match delta.op {
            ModPolicySetOpKind::Grant => {
                if delta.capability.is_dangerous()
                    && !options.is_dangerous_grant_approved(mod_id, delta.capability)
                {
                    diagnostics.push(ModPolicyPatchDiagnostic::error(
                        ModPolicyPatchDiagnosticCode::UnapprovedDangerousCapabilityElevation,
                        Some(mod_id.clone()),
                        "host_capabilities",
                        format!(
                            "unapproved dangerous capability elevation `{}` for mod `{}`",
                            delta.capability.as_str(),
                            mod_id.as_str()
                        ),
                    ));
                }
                if !target_set.insert(delta.capability) {
                    diagnostics.push(ModPolicyPatchDiagnostic::error(
                        ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch,
                        Some(mod_id.clone()),
                        "host_capabilities",
                        format!(
                            "cannot Grant capability `{}`: already held",
                            delta.capability.as_str()
                        ),
                    ));
                }
            }
            ModPolicySetOpKind::Revoke => {
                if !target_set.remove(&delta.capability) {
                    diagnostics.push(ModPolicyPatchDiagnostic::error(
                        ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch,
                        Some(mod_id.clone()),
                        "host_capabilities",
                        format!(
                            "cannot Revoke capability `{}`: absent in base",
                            delta.capability.as_str()
                        ),
                    ));
                }
            }
        }
    }
}

fn validate_entry_delta_structure(
    delta: &ModCapabilityPolicyEntryDelta,
) -> Result<(), ModCapabilityPolicyPatchError> {
    match delta.op {
        ModPolicyDeltaOpKind::Add => {
            let Some(entry) = &delta.added_entry else {
                return Err(ModCapabilityPolicyPatchError::InvalidDeltaEntry {
                    subject: delta.mod_id.as_str().to_owned(),
                    reason: String::from("Add delta requires added_entry"),
                });
            };
            if delta.removed_entry.is_some()
                || !delta.fs_read_deltas.is_empty()
                || !delta.fs_write_deltas.is_empty()
                || !delta.network_domain_deltas.is_empty()
                || delta.script_budget_delta.is_some()
                || !delta.host_capability_deltas.is_empty()
            {
                return Err(ModCapabilityPolicyPatchError::InvalidDeltaEntry {
                    subject: delta.mod_id.as_str().to_owned(),
                    reason: String::from("Add delta cannot carry Remove/Modify fields"),
                });
            }
            if entry.mod_id != delta.mod_id {
                return Err(ModCapabilityPolicyPatchError::InvalidDeltaEntry {
                    subject: delta.mod_id.as_str().to_owned(),
                    reason: String::from("added_entry.mod_id must match delta.mod_id"),
                });
            }
            entry.validate()?;
        }
        ModPolicyDeltaOpKind::Remove => {
            let Some(entry) = &delta.removed_entry else {
                return Err(ModCapabilityPolicyPatchError::InvalidDeltaEntry {
                    subject: delta.mod_id.as_str().to_owned(),
                    reason: String::from("Remove delta requires removed_entry"),
                });
            };
            if delta.added_entry.is_some()
                || !delta.fs_read_deltas.is_empty()
                || !delta.fs_write_deltas.is_empty()
                || !delta.network_domain_deltas.is_empty()
                || delta.script_budget_delta.is_some()
                || !delta.host_capability_deltas.is_empty()
            {
                return Err(ModCapabilityPolicyPatchError::InvalidDeltaEntry {
                    subject: delta.mod_id.as_str().to_owned(),
                    reason: String::from("Remove delta cannot carry Add/Modify fields"),
                });
            }
            if entry.mod_id != delta.mod_id {
                return Err(ModCapabilityPolicyPatchError::InvalidDeltaEntry {
                    subject: delta.mod_id.as_str().to_owned(),
                    reason: String::from("removed_entry.mod_id must match delta.mod_id"),
                });
            }
            entry.validate()?;
        }
        ModPolicyDeltaOpKind::Modify => {
            if delta.added_entry.is_some() || delta.removed_entry.is_some() {
                return Err(ModCapabilityPolicyPatchError::InvalidDeltaEntry {
                    subject: delta.mod_id.as_str().to_owned(),
                    reason: String::from("Modify delta cannot carry added_entry or removed_entry"),
                });
            }
            if delta.fs_read_deltas.is_empty()
                && delta.fs_write_deltas.is_empty()
                && delta.network_domain_deltas.is_empty()
                && delta.script_budget_delta.is_none()
                && delta.host_capability_deltas.is_empty()
            {
                return Err(ModCapabilityPolicyPatchError::InvalidDeltaEntry {
                    subject: delta.mod_id.as_str().to_owned(),
                    reason: String::from("Modify delta must contain at least one change"),
                });
            }
            validate_scope_delta_list(&delta.fs_read_deltas, "fs_read_deltas")?;
            validate_scope_delta_list(&delta.fs_write_deltas, "fs_write_deltas")?;
            validate_domain_delta_list(&delta.network_domain_deltas)?;
            validate_capability_delta_list(&delta.host_capability_deltas)?;
            if let Some(budget_delta) = delta.script_budget_delta {
                budget_delta.previous.validate_nonzero()?;
                budget_delta.next.validate_nonzero()?;
                if budget_delta.previous == budget_delta.next {
                    return Err(ModCapabilityPolicyPatchError::InvalidDeltaEntry {
                        subject: delta.mod_id.as_str().to_owned(),
                        reason: String::from("script_budget_delta must change at least one field"),
                    });
                }
            }
        }
    }
    Ok(())
}

fn validate_scope_delta_list(
    deltas: &[ModPolicyScopeDelta],
    label: &str,
) -> Result<(), ModCapabilityPolicyPatchError> {
    let mut seen = BTreeSet::new();
    let mut prev: Option<&str> = None;
    for item in deltas {
        if !seen.insert(item.scope.as_str()) {
            return Err(ModCapabilityPolicyPatchError::DuplicateKey {
                key: format!("{label}:{}", item.scope),
            });
        }
        if let Some(prev_scope) = prev
            && prev_scope >= item.scope.as_str()
        {
            return Err(ModCapabilityPolicyPatchError::NonCanonicalOrder {
                message: format!("{label} not strictly sorted"),
            });
        }
        prev = Some(item.scope.as_str());
        let normalized = validate_policy_fs_scope(&item.scope)?;
        if normalized != item.scope {
            return Err(ModCapabilityPolicyPatchError::PathEscapeViolation {
                scope: item.scope.clone(),
                reason: format!("expected canonical `{normalized}`"),
            });
        }
    }
    Ok(())
}

fn validate_domain_delta_list(
    deltas: &[ModPolicyDomainDelta],
) -> Result<(), ModCapabilityPolicyPatchError> {
    let mut seen = BTreeSet::new();
    let mut prev: Option<&str> = None;
    for item in deltas {
        if !seen.insert(item.domain.as_str()) {
            return Err(ModCapabilityPolicyPatchError::DuplicateKey {
                key: format!("network_domain_deltas:{}", item.domain),
            });
        }
        if let Some(prev_domain) = prev
            && prev_domain >= item.domain.as_str()
        {
            return Err(ModCapabilityPolicyPatchError::NonCanonicalOrder {
                message: String::from("network_domain_deltas not strictly sorted"),
            });
        }
        prev = Some(item.domain.as_str());
        let normalized = validate_policy_network_domain(&item.domain)?;
        if normalized != item.domain {
            return Err(ModCapabilityPolicyPatchError::InvalidNetworkDomain {
                domain: item.domain.clone(),
                reason: format!("expected canonical lowercase `{normalized}`"),
            });
        }
    }
    Ok(())
}

fn validate_capability_delta_list(
    deltas: &[ModHostCapabilityDelta],
) -> Result<(), ModCapabilityPolicyPatchError> {
    let mut seen = BTreeSet::new();
    let mut prev: Option<ModHostApiCapability> = None;
    for item in deltas {
        if !seen.insert(item.capability) {
            return Err(ModCapabilityPolicyPatchError::DuplicateKey {
                key: format!("host_capability_deltas:{}", item.capability.as_str()),
            });
        }
        if let Some(prev_cap) = prev
            && prev_cap >= item.capability
        {
            return Err(ModCapabilityPolicyPatchError::NonCanonicalOrder {
                message: String::from("host_capability_deltas not strictly sorted"),
            });
        }
        prev = Some(item.capability);
    }
    Ok(())
}

fn diff_scope_sets(base: &BTreeSet<String>, target: &BTreeSet<String>) -> Vec<ModPolicyScopeDelta> {
    let mut out = Vec::new();
    let mut all = BTreeSet::new();
    for s in base {
        all.insert(s.as_str());
    }
    for s in target {
        all.insert(s.as_str());
    }
    for scope in all {
        match (base.contains(scope), target.contains(scope)) {
            (false, true) => out.push(ModPolicyScopeDelta {
                op: ModPolicySetOpKind::Grant,
                scope: scope.to_owned(),
            }),
            (true, false) => out.push(ModPolicyScopeDelta {
                op: ModPolicySetOpKind::Revoke,
                scope: scope.to_owned(),
            }),
            _ => {}
        }
    }
    out
}

fn diff_domain_sets(
    base: &BTreeSet<String>,
    target: &BTreeSet<String>,
) -> Vec<ModPolicyDomainDelta> {
    let mut out = Vec::new();
    let mut all = BTreeSet::new();
    for d in base {
        all.insert(d.as_str());
    }
    for d in target {
        all.insert(d.as_str());
    }
    for domain in all {
        match (base.contains(domain), target.contains(domain)) {
            (false, true) => out.push(ModPolicyDomainDelta {
                op: ModPolicySetOpKind::Grant,
                domain: domain.to_owned(),
            }),
            (true, false) => out.push(ModPolicyDomainDelta {
                op: ModPolicySetOpKind::Revoke,
                domain: domain.to_owned(),
            }),
            _ => {}
        }
    }
    out
}

fn diff_capability_sets(
    base: &BTreeSet<ModHostApiCapability>,
    target: &BTreeSet<ModHostApiCapability>,
) -> Vec<ModHostCapabilityDelta> {
    let mut out = Vec::new();
    let mut all = BTreeSet::new();
    for &cap in base {
        all.insert(cap);
    }
    for &cap in target {
        all.insert(cap);
    }
    for cap in all {
        match (base.contains(&cap), target.contains(&cap)) {
            (false, true) => out.push(ModHostCapabilityDelta {
                op: ModPolicySetOpKind::Grant,
                capability: cap,
            }),
            (true, false) => out.push(ModHostCapabilityDelta {
                op: ModPolicySetOpKind::Revoke,
                capability: cap,
            }),
            _ => {}
        }
    }
    out
}

fn compute_patch_stats(deltas: &[ModCapabilityPolicyEntryDelta]) -> ModCapabilityPolicyPatchStats {
    let mut stats = ModCapabilityPolicyPatchStats::default();
    for delta in deltas {
        match delta.op {
            ModPolicyDeltaOpKind::Add => {
                stats.mods_added += 1;
                if let Some(entry) = &delta.added_entry {
                    stats.fs_read_grants += entry.fs_read_scopes.len() as u32;
                    stats.fs_write_grants += entry.fs_write_scopes.len() as u32;
                    stats.network_domain_grants += entry.network_domain_allowlist.len() as u32;
                    stats.host_capability_grants += entry.host_capabilities.len() as u32;
                    stats.dangerous_capability_grants += entry
                        .host_capabilities
                        .iter()
                        .filter(|cap| cap.is_dangerous())
                        .count() as u32;
                }
            }
            ModPolicyDeltaOpKind::Remove => {
                stats.mods_removed += 1;
                if let Some(entry) = &delta.removed_entry {
                    stats.fs_read_revokes += entry.fs_read_scopes.len() as u32;
                    stats.fs_write_revokes += entry.fs_write_scopes.len() as u32;
                    stats.network_domain_revokes += entry.network_domain_allowlist.len() as u32;
                    stats.host_capability_revokes += entry.host_capabilities.len() as u32;
                }
            }
            ModPolicyDeltaOpKind::Modify => {
                stats.mods_modified += 1;
                for item in &delta.fs_read_deltas {
                    match item.op {
                        ModPolicySetOpKind::Grant => stats.fs_read_grants += 1,
                        ModPolicySetOpKind::Revoke => stats.fs_read_revokes += 1,
                    }
                }
                for item in &delta.fs_write_deltas {
                    match item.op {
                        ModPolicySetOpKind::Grant => stats.fs_write_grants += 1,
                        ModPolicySetOpKind::Revoke => stats.fs_write_revokes += 1,
                    }
                }
                for item in &delta.network_domain_deltas {
                    match item.op {
                        ModPolicySetOpKind::Grant => stats.network_domain_grants += 1,
                        ModPolicySetOpKind::Revoke => stats.network_domain_revokes += 1,
                    }
                }
                if delta.script_budget_delta.is_some() {
                    stats.script_budget_updates += 1;
                }
                for item in &delta.host_capability_deltas {
                    match item.op {
                        ModPolicySetOpKind::Grant => {
                            stats.host_capability_grants += 1;
                            if item.capability.is_dangerous() {
                                stats.dangerous_capability_grants += 1;
                            }
                        }
                        ModPolicySetOpKind::Revoke => stats.host_capability_revokes += 1,
                    }
                }
            }
        }
    }
    stats
}

fn encode_entry_canonical(out: &mut Vec<u8>, entry: &ModCapabilityPolicyEntry) {
    push_str(out, entry.mod_id.as_str());
    push_usize(out, entry.fs_read_scopes.len());
    for scope in &entry.fs_read_scopes {
        push_str(out, scope);
    }
    push_usize(out, entry.fs_write_scopes.len());
    for scope in &entry.fs_write_scopes {
        push_str(out, scope);
    }
    push_usize(out, entry.network_domain_allowlist.len());
    for domain in &entry.network_domain_allowlist {
        push_str(out, domain);
    }
    encode_budget_canonical(out, &entry.script_budget);
    push_usize(out, entry.host_capabilities.len());
    for cap in &entry.host_capabilities {
        push_str(out, cap.as_str());
    }
}

fn encode_budget_canonical(out: &mut Vec<u8>, budget: &ModScriptBudgetPolicy) {
    push_u64(out, budget.max_ops_per_tick);
    push_u64(out, budget.max_heap_bytes);
    push_u64(out, budget.max_frame_budget_us);
    push_u32(out, budget.max_call_depth);
}

fn encode_entry_delta_canonical(out: &mut Vec<u8>, delta: &ModCapabilityPolicyEntryDelta) {
    push_str(out, delta.mod_id.as_str());
    push_str(out, delta.op.as_str());
    match &delta.added_entry {
        Some(entry) => {
            out.push(1);
            encode_entry_canonical(out, entry);
        }
        None => out.push(0),
    }
    match &delta.removed_entry {
        Some(entry) => {
            out.push(1);
            encode_entry_canonical(out, entry);
        }
        None => out.push(0),
    }
    push_usize(out, delta.fs_read_deltas.len());
    for item in &delta.fs_read_deltas {
        push_str(out, item.op.as_str());
        push_str(out, &item.scope);
    }
    push_usize(out, delta.fs_write_deltas.len());
    for item in &delta.fs_write_deltas {
        push_str(out, item.op.as_str());
        push_str(out, &item.scope);
    }
    push_usize(out, delta.network_domain_deltas.len());
    for item in &delta.network_domain_deltas {
        push_str(out, item.op.as_str());
        push_str(out, &item.domain);
    }
    match &delta.script_budget_delta {
        Some(bd) => {
            out.push(1);
            encode_budget_canonical(out, &bd.previous);
            encode_budget_canonical(out, &bd.next);
        }
        None => out.push(0),
    }
    push_usize(out, delta.host_capability_deltas.len());
    for item in &delta.host_capability_deltas {
        push_str(out, item.op.as_str());
        push_str(out, item.capability.as_str());
    }
}

fn encode_stats_canonical(out: &mut Vec<u8>, stats: &ModCapabilityPolicyPatchStats) {
    push_u32(out, stats.mods_added);
    push_u32(out, stats.mods_removed);
    push_u32(out, stats.mods_modified);
    push_u32(out, stats.fs_read_grants);
    push_u32(out, stats.fs_read_revokes);
    push_u32(out, stats.fs_write_grants);
    push_u32(out, stats.fs_write_revokes);
    push_u32(out, stats.network_domain_grants);
    push_u32(out, stats.network_domain_revokes);
    push_u32(out, stats.script_budget_updates);
    push_u32(out, stats.host_capability_grants);
    push_u32(out, stats.host_capability_revokes);
    push_u32(out, stats.dangerous_capability_grants);
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_usize(out: &mut Vec<u8>, value: usize) {
    push_u64(out, value as u64);
}

fn push_str(out: &mut Vec<u8>, value: &str) {
    push_usize(out, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn push_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(v) => {
            out.push(1);
            push_str(out, v);
        }
        None => out.push(0),
    }
}

fn check_payload_size(raw: &str) -> Result<(), ModCapabilityPolicyPatchError> {
    if raw.len() > MAX_MOD_CAPABILITY_POLICY_PATCH_BYTES {
        return Err(ModCapabilityPolicyPatchError::SizeLimitExceeded {
            bytes: raw.len(),
            max_bytes: MAX_MOD_CAPABILITY_POLICY_PATCH_BYTES,
        });
    }
    Ok(())
}

fn normalize_crlf_to_lf(raw: &str) -> std::borrow::Cow<'_, str> {
    if raw.contains('\r') {
        std::borrow::Cow::Owned(raw.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        std::borrow::Cow::Borrowed(raw)
    }
}

fn encode_canonical_ron_into<T: Serialize>(value: &T, out: &mut String) -> Result<(), AssetError> {
    out.clear();
    let config = PrettyConfig::new()
        .depth_limit(16)
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .new_line("\n");
    let rendered =
        ron::ser::to_string_pretty(value, config).map_err(|err| AssetError::Serialize {
            message: err.to_string(),
        })?;
    out.push_str(&rendered);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

fn format_hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    encode_lower_hex_into(bytes, &mut out);
    out
}

fn encode_lower_hex_into(bytes: &[u8; 32], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
}

fn decode_lower_hex_32(value: &str) -> Result<[u8; 32], String> {
    let bytes = value.as_bytes();
    if bytes.len() != 64 {
        return Err(format!(
            "expected 64 lowercase hex characters, got {} bytes",
            bytes.len()
        ));
    }
    let mut out = [0_u8; 32];
    for i in 0..32 {
        let hi = decode_lower_hex_nibble(bytes[i * 2])?;
        let lo = decode_lower_hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_lower_hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(format!(
            "invalid lowercase hex character `{}`",
            byte as char
        )),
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

    fn finish_lf(&mut self) {
        if !self.out.ends_with('\n') {
            self.out.push('\n');
        }
    }

    fn write_indent(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("  ");
        }
    }

    fn begin_object(&mut self) {
        self.out.push('{');
        self.indent += 1;
    }

    fn end_object(&mut self, empty: bool) {
        self.indent -= 1;
        if !empty && self.pretty {
            self.out.push('\n');
            self.write_indent();
        }
        self.out.push('}');
    }

    fn begin_array(&mut self) {
        self.out.push('[');
        self.indent += 1;
    }

    fn end_array(&mut self, empty: bool) {
        self.indent -= 1;
        if !empty && self.pretty {
            self.out.push('\n');
            self.write_indent();
        }
        self.out.push(']');
    }

    fn write_field_key(&mut self, first: bool, key: &str) {
        if !first {
            self.out.push(',');
        }
        if self.pretty {
            self.out.push('\n');
            self.write_indent();
        }
        self.write_str(key);
        self.out.push(':');
        if self.pretty {
            self.out.push(' ');
        }
    }

    fn write_array_sep(&mut self, first: bool) {
        if !first {
            self.out.push(',');
        }
        if self.pretty {
            self.out.push('\n');
            self.write_indent();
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
                '\u{08}' => self.out.push_str("\\b"),
                '\u{0c}' => self.out.push_str("\\f"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.out, "\\u{:04x}", c as u32);
                }
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }

    fn write_hex32(&mut self, digest: &[u8; 32]) {
        self.out.push('"');
        encode_lower_hex_into(digest, self.out);
        self.out.push('"');
    }

    fn write_u64(&mut self, value: u64) {
        let _ = write!(self.out, "{value}");
    }

    fn write_bool(&mut self, value: bool) {
        self.out.push_str(if value { "true" } else { "false" });
    }

    fn write_null(&mut self) {
        self.out.push_str("null");
    }
}

fn write_budget_json(w: &mut JsonWriter<'_>, budget: &ModScriptBudgetPolicy) {
    w.begin_object();
    w.write_field_key(true, "max_ops_per_tick");
    w.write_u64(budget.max_ops_per_tick);
    w.write_field_key(false, "max_heap_bytes");
    w.write_u64(budget.max_heap_bytes);
    w.write_field_key(false, "max_frame_budget_us");
    w.write_u64(budget.max_frame_budget_us);
    w.write_field_key(false, "max_call_depth");
    w.write_u64(u64::from(budget.max_call_depth));
    w.end_object(false);
}

fn write_entry_json(w: &mut JsonWriter<'_>, entry: &ModCapabilityPolicyEntry) {
    w.begin_object();
    w.write_field_key(true, "mod_id");
    w.write_str(entry.mod_id.as_str());

    w.write_field_key(false, "fs_read_scopes");
    w.begin_array();
    for (idx, scope) in entry.fs_read_scopes.iter().enumerate() {
        w.write_array_sep(idx == 0);
        w.write_str(scope);
    }
    w.end_array(entry.fs_read_scopes.is_empty());

    w.write_field_key(false, "fs_write_scopes");
    w.begin_array();
    for (idx, scope) in entry.fs_write_scopes.iter().enumerate() {
        w.write_array_sep(idx == 0);
        w.write_str(scope);
    }
    w.end_array(entry.fs_write_scopes.is_empty());

    w.write_field_key(false, "network_domain_allowlist");
    w.begin_array();
    for (idx, domain) in entry.network_domain_allowlist.iter().enumerate() {
        w.write_array_sep(idx == 0);
        w.write_str(domain);
    }
    w.end_array(entry.network_domain_allowlist.is_empty());

    w.write_field_key(false, "script_budget");
    write_budget_json(w, &entry.script_budget);

    w.write_field_key(false, "host_capabilities");
    w.begin_array();
    for (idx, cap) in entry.host_capabilities.iter().enumerate() {
        w.write_array_sep(idx == 0);
        w.write_str(cap.as_str());
    }
    w.end_array(entry.host_capabilities.is_empty());

    w.end_object(false);
}

fn write_manifest_json(w: &mut JsonWriter<'_>, manifest: &ModCapabilityPolicyManifest) {
    w.begin_object();
    w.write_field_key(true, "schema_version");
    w.write_u64(u64::from(manifest.schema_version));
    w.write_field_key(false, "entries");
    w.begin_object();
    for (idx, (id, entry)) in manifest.entries.iter().enumerate() {
        w.write_field_key(idx == 0, id.as_str());
        write_entry_json(w, entry);
    }
    w.end_object(manifest.entries.is_empty());
    w.write_field_key(false, "manifest_digest_blake3");
    w.write_hex32(&manifest.manifest_digest_blake3);
    w.end_object(false);
}

fn write_entry_delta_json(w: &mut JsonWriter<'_>, delta: &ModCapabilityPolicyEntryDelta) {
    w.begin_object();
    w.write_field_key(true, "mod_id");
    w.write_str(delta.mod_id.as_str());
    w.write_field_key(false, "op");
    w.write_str(delta.op.as_str());

    w.write_field_key(false, "added_entry");
    match &delta.added_entry {
        Some(entry) => write_entry_json(w, entry),
        None => w.write_null(),
    }

    w.write_field_key(false, "removed_entry");
    match &delta.removed_entry {
        Some(entry) => write_entry_json(w, entry),
        None => w.write_null(),
    }

    w.write_field_key(false, "fs_read_deltas");
    w.begin_array();
    for (idx, item) in delta.fs_read_deltas.iter().enumerate() {
        w.write_array_sep(idx == 0);
        w.begin_object();
        w.write_field_key(true, "op");
        w.write_str(item.op.as_str());
        w.write_field_key(false, "scope");
        w.write_str(&item.scope);
        w.end_object(false);
    }
    w.end_array(delta.fs_read_deltas.is_empty());

    w.write_field_key(false, "fs_write_deltas");
    w.begin_array();
    for (idx, item) in delta.fs_write_deltas.iter().enumerate() {
        w.write_array_sep(idx == 0);
        w.begin_object();
        w.write_field_key(true, "op");
        w.write_str(item.op.as_str());
        w.write_field_key(false, "scope");
        w.write_str(&item.scope);
        w.end_object(false);
    }
    w.end_array(delta.fs_write_deltas.is_empty());

    w.write_field_key(false, "network_domain_deltas");
    w.begin_array();
    for (idx, item) in delta.network_domain_deltas.iter().enumerate() {
        w.write_array_sep(idx == 0);
        w.begin_object();
        w.write_field_key(true, "op");
        w.write_str(item.op.as_str());
        w.write_field_key(false, "domain");
        w.write_str(&item.domain);
        w.end_object(false);
    }
    w.end_array(delta.network_domain_deltas.is_empty());

    w.write_field_key(false, "script_budget_delta");
    match &delta.script_budget_delta {
        Some(bd) => {
            w.begin_object();
            w.write_field_key(true, "previous");
            write_budget_json(w, &bd.previous);
            w.write_field_key(false, "next");
            write_budget_json(w, &bd.next);
            w.end_object(false);
        }
        None => w.write_null(),
    }

    w.write_field_key(false, "host_capability_deltas");
    w.begin_array();
    for (idx, item) in delta.host_capability_deltas.iter().enumerate() {
        w.write_array_sep(idx == 0);
        w.begin_object();
        w.write_field_key(true, "op");
        w.write_str(item.op.as_str());
        w.write_field_key(false, "capability");
        w.write_str(item.capability.as_str());
        w.end_object(false);
    }
    w.end_array(delta.host_capability_deltas.is_empty());

    w.end_object(false);
}

fn write_stats_json(w: &mut JsonWriter<'_>, stats: &ModCapabilityPolicyPatchStats) {
    w.begin_object();
    w.write_field_key(true, "mods_added");
    w.write_u64(u64::from(stats.mods_added));
    w.write_field_key(false, "mods_removed");
    w.write_u64(u64::from(stats.mods_removed));
    w.write_field_key(false, "mods_modified");
    w.write_u64(u64::from(stats.mods_modified));
    w.write_field_key(false, "fs_read_grants");
    w.write_u64(u64::from(stats.fs_read_grants));
    w.write_field_key(false, "fs_read_revokes");
    w.write_u64(u64::from(stats.fs_read_revokes));
    w.write_field_key(false, "fs_write_grants");
    w.write_u64(u64::from(stats.fs_write_grants));
    w.write_field_key(false, "fs_write_revokes");
    w.write_u64(u64::from(stats.fs_write_revokes));
    w.write_field_key(false, "network_domain_grants");
    w.write_u64(u64::from(stats.network_domain_grants));
    w.write_field_key(false, "network_domain_revokes");
    w.write_u64(u64::from(stats.network_domain_revokes));
    w.write_field_key(false, "script_budget_updates");
    w.write_u64(u64::from(stats.script_budget_updates));
    w.write_field_key(false, "host_capability_grants");
    w.write_u64(u64::from(stats.host_capability_grants));
    w.write_field_key(false, "host_capability_revokes");
    w.write_u64(u64::from(stats.host_capability_revokes));
    w.write_field_key(false, "dangerous_capability_grants");
    w.write_u64(u64::from(stats.dangerous_capability_grants));
    w.end_object(false);
}

fn write_patch_json(w: &mut JsonWriter<'_>, patch: &ModCapabilityPolicyPatch) {
    w.begin_object();
    w.write_field_key(true, "schema_version");
    w.write_u64(u64::from(patch.schema_version));
    w.write_field_key(false, "logical_patch_version");
    w.write_u64(patch.logical_patch_version);
    w.write_field_key(false, "base_manifest_digest_blake3");
    w.write_hex32(&patch.base_manifest_digest_blake3);
    w.write_field_key(false, "target_manifest_digest_blake3");
    w.write_hex32(&patch.target_manifest_digest_blake3);
    w.write_field_key(false, "mod_deltas");
    w.begin_array();
    for (idx, delta) in patch.mod_deltas.iter().enumerate() {
        w.write_array_sep(idx == 0);
        write_entry_delta_json(w, delta);
    }
    w.end_array(patch.mod_deltas.is_empty());
    w.write_field_key(false, "stats");
    write_stats_json(w, &patch.stats);
    w.write_field_key(false, "patch_digest_blake3");
    w.write_hex32(&patch.patch_digest_blake3);
    w.end_object(false);
}

fn write_preflight_report_json(
    w: &mut JsonWriter<'_>,
    report: &ModCapabilityPolicyPreflightReport,
) {
    w.begin_object();
    w.write_field_key(true, "schema_version");
    w.write_u64(u64::from(report.schema_version));
    w.write_field_key(false, "logical_patch_version");
    w.write_u64(report.logical_patch_version);
    w.write_field_key(false, "base_manifest_digest_blake3");
    w.write_hex32(&report.base_manifest_digest_blake3);
    w.write_field_key(false, "target_manifest_digest_blake3");
    w.write_hex32(&report.target_manifest_digest_blake3);
    w.write_field_key(false, "patch_digest_blake3");
    w.write_hex32(&report.patch_digest_blake3);
    w.write_field_key(false, "passed");
    w.write_bool(report.passed);
    w.write_field_key(false, "summary");
    w.begin_object();
    w.write_field_key(true, "error_count");
    w.write_u64(u64::from(report.summary.error_count));
    w.write_field_key(false, "warning_count");
    w.write_u64(u64::from(report.summary.warning_count));
    w.end_object(false);
    w.write_field_key(false, "diagnostics");
    w.begin_array();
    for (idx, diag) in report.diagnostics.iter().enumerate() {
        w.write_array_sep(idx == 0);
        w.begin_object();
        w.write_field_key(true, "severity");
        w.write_str(diag.severity.as_str());
        w.write_field_key(false, "code");
        w.write_str(diag.code.as_str());
        w.write_field_key(false, "mod_id");
        match &diag.mod_id {
            Some(id) => w.write_str(id.as_str()),
            None => w.write_null(),
        }
        w.write_field_key(false, "field");
        w.write_str(&diag.field);
        w.write_field_key(false, "detail");
        w.write_str(&diag.detail);
        w.end_object(false);
    }
    w.end_array(report.diagnostics.is_empty());
    w.write_field_key(false, "report_digest_blake3");
    w.write_hex32(&report.report_digest_blake3);
    w.end_object(false);
}

fn write_rollback_plan_json(w: &mut JsonWriter<'_>, rollback: &ModCapabilityPolicyRollbackPlan) {
    w.begin_object();
    w.write_field_key(true, "schema_version");
    w.write_u64(u64::from(rollback.schema_version));
    w.write_field_key(false, "logical_patch_version");
    w.write_u64(rollback.logical_patch_version);
    w.write_field_key(false, "pre_apply_manifest_digest_blake3");
    w.write_hex32(&rollback.pre_apply_manifest_digest_blake3);
    w.write_field_key(false, "post_apply_manifest_digest_blake3");
    w.write_hex32(&rollback.post_apply_manifest_digest_blake3);
    w.write_field_key(false, "inverse_patch");
    write_patch_json(w, &rollback.inverse_patch);
    w.write_field_key(false, "rollback_digest_blake3");
    w.write_hex32(&rollback.rollback_digest_blake3);
    w.end_object(false);
}

enum JsonValue {
    Null,
    Bool(bool),
    U64(u64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\n' | b'\r' | b'\t' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        let byte = self
            .peek()
            .ok_or_else(|| String::from("unexpected end of JSON input"))?;
        match byte {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.expect_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.expect_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.expect_literal(b"null", JsonValue::Null),
            b'0'..=b'9' => self.parse_u64().map(JsonValue::U64),
            other => Err(format!(
                "unexpected JSON token `{}` at byte {}",
                other as char, self.pos
            )),
        }
    }

    fn expect_literal(&mut self, literal: &[u8], value: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            Ok(value)
        } else {
            Err(format!("invalid JSON literal at byte {}", self.pos))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let start = self.pos;
        if self.bytes[self.pos] == b'0' {
            self.pos += 1;
            if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err(format!("leading zeros are invalid in JSON at byte {start}"));
            }
        } else {
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        let slice =
            std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|err| err.to_string())?;
        slice
            .parse::<u64>()
            .map_err(|err| format!("invalid unsigned integer `{slice}`: {err}"))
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
                        .ok_or_else(|| String::from("unterminated JSON escape"))?;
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
                            let code = self.parse_hex4()?;
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| format!("invalid unicode escape \\u{code:04x}"))?;
                            out.push(ch);
                        }
                        other => {
                            return Err(format!("invalid JSON escape `\\{}`", other as char));
                        }
                    }
                }
                0x00..=0x1f => {
                    return Err(format!(
                        "unescaped control character in JSON string at byte {}",
                        self.pos - 1
                    ));
                }
                _ => {
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len() {
                        let next = self.bytes[self.pos];
                        if next == b'"' || next == b'\\' || next < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let chunk = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|err| err.to_string())?;
                    out.push_str(chunk);
                }
            }
        }
        Err(String::from("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err(String::from("truncated \\uXXXX escape"));
        }
        let mut val = 0_u16;
        for _ in 0..4 {
            let b = self.bytes[self.pos];
            self.pos += 1;
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(format!("invalid hex digit `{}` in \\u escape", b as char)),
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(String::from("JSON nesting depth limit exceeded"));
        }
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(format!("expected `,` or `]` at byte {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(String::from("JSON nesting depth limit exceeded"));
        }
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected `:` after key `{key}` at byte {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(format!("duplicate JSON object key `{key}`"));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(format!("expected `,` or `}}` at byte {}", self.pos)),
            }
        }
    }
}

fn parse_json_str(raw: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser::new(raw);
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing JSON data at byte {}", parser.pos));
    }
    Ok(value)
}

fn as_object<'a>(
    value: &'a JsonValue,
    expected_keys: &[&str],
) -> Result<&'a BTreeMap<String, JsonValue>, String> {
    let JsonValue::Object(map) = value else {
        return Err(String::from("expected JSON object"));
    };
    for key in map.keys() {
        if !expected_keys.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}`"));
        }
    }
    Ok(map)
}

fn req_field<'a>(map: &'a BTreeMap<String, JsonValue>, key: &str) -> Result<&'a JsonValue, String> {
    map.get(key)
        .ok_or_else(|| format!("missing required field `{key}`"))
}

fn as_str(value: &JsonValue) -> Result<&str, String> {
    match value {
        JsonValue::String(s) => Ok(s.as_str()),
        _ => Err(String::from("expected JSON string")),
    }
}

fn as_u64(value: &JsonValue) -> Result<u64, String> {
    match value {
        JsonValue::U64(v) => Ok(*v),
        _ => Err(String::from("expected JSON unsigned integer")),
    }
}

fn as_u32(value: &JsonValue) -> Result<u32, String> {
    let v = as_u64(value)?;
    u32::try_from(v).map_err(|_| format!("integer {v} overflows u32"))
}

fn as_bool(value: &JsonValue) -> Result<bool, String> {
    match value {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(String::from("expected JSON boolean")),
    }
}

fn as_array(value: &JsonValue) -> Result<&[JsonValue], String> {
    match value {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(String::from("expected JSON array")),
    }
}

fn as_hex32(value: &JsonValue) -> Result<[u8; 32], String> {
    decode_lower_hex_32(as_str(value)?)
}

fn decode_mod_id(raw: &str) -> Result<ModId, String> {
    ModId::parse(raw)
}

fn decode_budget_json(value: &JsonValue) -> Result<ModScriptBudgetPolicy, String> {
    let map = as_object(
        value,
        &[
            "max_ops_per_tick",
            "max_heap_bytes",
            "max_frame_budget_us",
            "max_call_depth",
        ],
    )?;
    Ok(ModScriptBudgetPolicy {
        max_ops_per_tick: as_u64(req_field(map, "max_ops_per_tick")?)?,
        max_heap_bytes: as_u64(req_field(map, "max_heap_bytes")?)?,
        max_frame_budget_us: as_u64(req_field(map, "max_frame_budget_us")?)?,
        max_call_depth: as_u32(req_field(map, "max_call_depth")?)?,
    })
}

fn decode_string_set(value: &JsonValue) -> Result<BTreeSet<String>, String> {
    let items = as_array(value)?;
    let mut set = BTreeSet::new();
    for item in items {
        let s = as_str(item)?.to_owned();
        if !set.insert(s.clone()) {
            return Err(format!("duplicate set element `{s}`"));
        }
    }
    Ok(set)
}

fn decode_entry_json(value: &JsonValue) -> Result<ModCapabilityPolicyEntry, String> {
    let map = as_object(
        value,
        &[
            "mod_id",
            "fs_read_scopes",
            "fs_write_scopes",
            "network_domain_allowlist",
            "script_budget",
            "host_capabilities",
        ],
    )?;
    let mod_id = decode_mod_id(as_str(req_field(map, "mod_id")?)?)?;
    let fs_read_scopes = decode_string_set(req_field(map, "fs_read_scopes")?)?;
    let fs_write_scopes = decode_string_set(req_field(map, "fs_write_scopes")?)?;
    let network_domain_allowlist = decode_string_set(req_field(map, "network_domain_allowlist")?)?;
    let script_budget = decode_budget_json(req_field(map, "script_budget")?)?;
    let cap_items = as_array(req_field(map, "host_capabilities")?)?;
    let mut host_capabilities = BTreeSet::new();
    for item in cap_items {
        let cap = ModHostApiCapability::from_str_exact(as_str(item)?)?;
        if !host_capabilities.insert(cap) {
            return Err(format!("duplicate host capability `{}`", cap.as_str()));
        }
    }
    Ok(ModCapabilityPolicyEntry {
        mod_id,
        fs_read_scopes,
        fs_write_scopes,
        network_domain_allowlist,
        script_budget,
        host_capabilities,
    })
}

fn decode_manifest_json(value: &JsonValue) -> Result<ModCapabilityPolicyManifest, String> {
    let map = as_object(
        value,
        &["schema_version", "entries", "manifest_digest_blake3"],
    )?;
    let schema_version = as_u32(req_field(map, "schema_version")?)?;
    let JsonValue::Object(entries_obj) = req_field(map, "entries")? else {
        return Err(String::from("entries must be a JSON object"));
    };
    let mut entries = BTreeMap::new();
    for (k, v) in entries_obj {
        let id = decode_mod_id(k)?;
        let entry = decode_entry_json(v)?;
        entries.insert(id, entry);
    }
    let manifest_digest_blake3 = as_hex32(req_field(map, "manifest_digest_blake3")?)?;
    Ok(ModCapabilityPolicyManifest {
        schema_version,
        entries,
        manifest_digest_blake3,
    })
}

fn decode_scope_delta_json(value: &JsonValue) -> Result<ModPolicyScopeDelta, String> {
    let map = as_object(value, &["op", "scope"])?;
    Ok(ModPolicyScopeDelta {
        op: ModPolicySetOpKind::from_str_exact(as_str(req_field(map, "op")?)?)?,
        scope: as_str(req_field(map, "scope")?)?.to_owned(),
    })
}

fn decode_domain_delta_json(value: &JsonValue) -> Result<ModPolicyDomainDelta, String> {
    let map = as_object(value, &["op", "domain"])?;
    Ok(ModPolicyDomainDelta {
        op: ModPolicySetOpKind::from_str_exact(as_str(req_field(map, "op")?)?)?,
        domain: as_str(req_field(map, "domain")?)?.to_owned(),
    })
}

fn decode_capability_delta_json(value: &JsonValue) -> Result<ModHostCapabilityDelta, String> {
    let map = as_object(value, &["op", "capability"])?;
    Ok(ModHostCapabilityDelta {
        op: ModPolicySetOpKind::from_str_exact(as_str(req_field(map, "op")?)?)?,
        capability: ModHostApiCapability::from_str_exact(as_str(req_field(map, "capability")?)?)?,
    })
}

fn decode_entry_delta_json(value: &JsonValue) -> Result<ModCapabilityPolicyEntryDelta, String> {
    let map = as_object(
        value,
        &[
            "mod_id",
            "op",
            "added_entry",
            "removed_entry",
            "fs_read_deltas",
            "fs_write_deltas",
            "network_domain_deltas",
            "script_budget_delta",
            "host_capability_deltas",
        ],
    )?;
    let mod_id = decode_mod_id(as_str(req_field(map, "mod_id")?)?)?;
    let op = ModPolicyDeltaOpKind::from_str_exact(as_str(req_field(map, "op")?)?)?;
    let added_entry = match req_field(map, "added_entry")? {
        JsonValue::Null => None,
        other => Some(decode_entry_json(other)?),
    };
    let removed_entry = match req_field(map, "removed_entry")? {
        JsonValue::Null => None,
        other => Some(decode_entry_json(other)?),
    };
    let fs_read_deltas = as_array(req_field(map, "fs_read_deltas")?)?
        .iter()
        .map(decode_scope_delta_json)
        .collect::<Result<Vec<_>, _>>()?;
    let fs_write_deltas = as_array(req_field(map, "fs_write_deltas")?)?
        .iter()
        .map(decode_scope_delta_json)
        .collect::<Result<Vec<_>, _>>()?;
    let network_domain_deltas = as_array(req_field(map, "network_domain_deltas")?)?
        .iter()
        .map(decode_domain_delta_json)
        .collect::<Result<Vec<_>, _>>()?;
    let script_budget_delta = match req_field(map, "script_budget_delta")? {
        JsonValue::Null => None,
        other => {
            let bd_map = as_object(other, &["previous", "next"])?;
            Some(ModScriptBudgetDelta {
                previous: decode_budget_json(req_field(bd_map, "previous")?)?,
                next: decode_budget_json(req_field(bd_map, "next")?)?,
            })
        }
    };
    let host_capability_deltas = as_array(req_field(map, "host_capability_deltas")?)?
        .iter()
        .map(decode_capability_delta_json)
        .collect::<Result<Vec<_>, _>>()?;

    Ok(ModCapabilityPolicyEntryDelta {
        mod_id,
        op,
        added_entry,
        removed_entry,
        fs_read_deltas,
        fs_write_deltas,
        network_domain_deltas,
        script_budget_delta,
        host_capability_deltas,
    })
}

fn decode_stats_json(value: &JsonValue) -> Result<ModCapabilityPolicyPatchStats, String> {
    let map = as_object(
        value,
        &[
            "mods_added",
            "mods_removed",
            "mods_modified",
            "fs_read_grants",
            "fs_read_revokes",
            "fs_write_grants",
            "fs_write_revokes",
            "network_domain_grants",
            "network_domain_revokes",
            "script_budget_updates",
            "host_capability_grants",
            "host_capability_revokes",
            "dangerous_capability_grants",
        ],
    )?;
    Ok(ModCapabilityPolicyPatchStats {
        mods_added: as_u32(req_field(map, "mods_added")?)?,
        mods_removed: as_u32(req_field(map, "mods_removed")?)?,
        mods_modified: as_u32(req_field(map, "mods_modified")?)?,
        fs_read_grants: as_u32(req_field(map, "fs_read_grants")?)?,
        fs_read_revokes: as_u32(req_field(map, "fs_read_revokes")?)?,
        fs_write_grants: as_u32(req_field(map, "fs_write_grants")?)?,
        fs_write_revokes: as_u32(req_field(map, "fs_write_revokes")?)?,
        network_domain_grants: as_u32(req_field(map, "network_domain_grants")?)?,
        network_domain_revokes: as_u32(req_field(map, "network_domain_revokes")?)?,
        script_budget_updates: as_u32(req_field(map, "script_budget_updates")?)?,
        host_capability_grants: as_u32(req_field(map, "host_capability_grants")?)?,
        host_capability_revokes: as_u32(req_field(map, "host_capability_revokes")?)?,
        dangerous_capability_grants: as_u32(req_field(map, "dangerous_capability_grants")?)?,
    })
}

fn decode_patch_json(value: &JsonValue) -> Result<ModCapabilityPolicyPatch, String> {
    let map = as_object(
        value,
        &[
            "schema_version",
            "logical_patch_version",
            "base_manifest_digest_blake3",
            "target_manifest_digest_blake3",
            "mod_deltas",
            "stats",
            "patch_digest_blake3",
        ],
    )?;
    Ok(ModCapabilityPolicyPatch {
        schema_version: as_u32(req_field(map, "schema_version")?)?,
        logical_patch_version: as_u64(req_field(map, "logical_patch_version")?)?,
        base_manifest_digest_blake3: as_hex32(req_field(map, "base_manifest_digest_blake3")?)?,
        target_manifest_digest_blake3: as_hex32(req_field(map, "target_manifest_digest_blake3")?)?,
        mod_deltas: as_array(req_field(map, "mod_deltas")?)?
            .iter()
            .map(decode_entry_delta_json)
            .collect::<Result<Vec<_>, _>>()?,
        stats: decode_stats_json(req_field(map, "stats")?)?,
        patch_digest_blake3: as_hex32(req_field(map, "patch_digest_blake3")?)?,
    })
}

fn decode_preflight_report_json(
    value: &JsonValue,
) -> Result<ModCapabilityPolicyPreflightReport, String> {
    let map = as_object(
        value,
        &[
            "schema_version",
            "logical_patch_version",
            "base_manifest_digest_blake3",
            "target_manifest_digest_blake3",
            "patch_digest_blake3",
            "passed",
            "summary",
            "diagnostics",
            "report_digest_blake3",
        ],
    )?;
    let summary_map = as_object(
        req_field(map, "summary")?,
        &["error_count", "warning_count"],
    )?;
    let summary = ModPolicyPatchDiagnosticSummary {
        error_count: as_u32(req_field(summary_map, "error_count")?)?,
        warning_count: as_u32(req_field(summary_map, "warning_count")?)?,
    };
    let mut diagnostics = Vec::new();
    for item in as_array(req_field(map, "diagnostics")?)? {
        let dm = as_object(item, &["severity", "code", "mod_id", "field", "detail"])?;
        let mod_id = match req_field(dm, "mod_id")? {
            JsonValue::Null => None,
            other => Some(decode_mod_id(as_str(other)?)?),
        };
        diagnostics.push(ModPolicyPatchDiagnostic {
            severity: ModPolicyPatchDiagnosticSeverity::from_str_exact(as_str(req_field(
                dm, "severity",
            )?)?)?,
            code: ModPolicyPatchDiagnosticCode::from_str_exact(as_str(req_field(dm, "code")?)?)?,
            mod_id,
            field: as_str(req_field(dm, "field")?)?.to_owned(),
            detail: as_str(req_field(dm, "detail")?)?.to_owned(),
        });
    }
    Ok(ModCapabilityPolicyPreflightReport {
        schema_version: as_u32(req_field(map, "schema_version")?)?,
        logical_patch_version: as_u64(req_field(map, "logical_patch_version")?)?,
        base_manifest_digest_blake3: as_hex32(req_field(map, "base_manifest_digest_blake3")?)?,
        target_manifest_digest_blake3: as_hex32(req_field(map, "target_manifest_digest_blake3")?)?,
        patch_digest_blake3: as_hex32(req_field(map, "patch_digest_blake3")?)?,
        passed: as_bool(req_field(map, "passed")?)?,
        summary,
        diagnostics,
        report_digest_blake3: as_hex32(req_field(map, "report_digest_blake3")?)?,
    })
}

fn decode_rollback_plan_json(value: &JsonValue) -> Result<ModCapabilityPolicyRollbackPlan, String> {
    let map = as_object(
        value,
        &[
            "schema_version",
            "logical_patch_version",
            "pre_apply_manifest_digest_blake3",
            "post_apply_manifest_digest_blake3",
            "inverse_patch",
            "rollback_digest_blake3",
        ],
    )?;
    Ok(ModCapabilityPolicyRollbackPlan {
        schema_version: as_u32(req_field(map, "schema_version")?)?,
        logical_patch_version: as_u64(req_field(map, "logical_patch_version")?)?,
        pre_apply_manifest_digest_blake3: as_hex32(req_field(
            map,
            "pre_apply_manifest_digest_blake3",
        )?)?,
        post_apply_manifest_digest_blake3: as_hex32(req_field(
            map,
            "post_apply_manifest_digest_blake3",
        )?)?,
        inverse_patch: decode_patch_json(req_field(map, "inverse_patch")?)?,
        rollback_digest_blake3: as_hex32(req_field(map, "rollback_digest_blake3")?)?,
    })
}
