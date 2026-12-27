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
    EXIT_MOD_CAPABILITY_POLICY_STORE_CORRUPTED, EXIT_MOD_CAPABILITY_POLICY_STORE_FAILED,
    EXIT_MOD_CAPABILITY_POLICY_STORE_NOT_FOUND, EXIT_OK, HubError,
};

pub const MOD_CAPABILITY_POLICY_STORE_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION: u32 = 1;
pub const MOD_CAPABILITY_POLICY_PATCH_STORE_DIR_NAME: &str = "mod_capability_policy_patches";
pub const MOD_CAPABILITY_POLICY_PATCH_ACTIVE_FILE_NAME: &str =
    "active_capability_policy_patch_snapshot.ron";
pub const MOD_CAPABILITY_POLICY_PATCH_HISTORY_DIR_NAME: &str = "history";
pub const MOD_CAPABILITY_POLICY_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
pub const MOD_CAPABILITY_POLICY_PATCH_FILE_EXTENSION: &str = ".cap_policy_patch.ron";
pub const MOD_CAPABILITY_POLICY_PATCH_BACKUP_SUFFIX: &str = ".bak";
pub const MOD_CAPABILITY_POLICY_PATCH_TEMP_SUFFIX: &str = ".tmp";
pub const MOD_CAPABILITY_POLICY_PATCH_QUARANTINE_SUFFIX: &str = ".quarantine";

pub const MOD_CAPABILITY_POLICY_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-capability-policy-patch-payload:v1\0";
pub const MOD_CAPABILITY_POLICY_PATCH_ENVELOPE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-capability-policy-patch-envelope:v1\0";
pub const MOD_CAPABILITY_POLICY_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-capability-policy-patch-diff:v1\0";
pub const MOD_CAPABILITY_POLICY_STORE_CLI_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:mod-capability-policy-store-cli:v1\0";

pub const MOD_CAPABILITY_POLICY_PATCH_MAX_BASELINE_ENTRIES: usize = 2048;
pub const MOD_CAPABILITY_POLICY_PATCH_MAX_OPERATIONS: usize = 2048;
pub const MOD_CAPABILITY_POLICY_PATCH_DEFAULT_MAX_HISTORY: usize = 16;
pub const MOD_CAPABILITY_POLICY_PATCH_MAX_HISTORY_LIMIT: usize = 256;
pub const MOD_CAPABILITY_POLICY_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
pub const MOD_CAPABILITY_POLICY_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
pub const MOD_CAPABILITY_POLICY_PATCH_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_MOD_CAPABILITY_POLICY_PATCH_RON_DEPTH: usize = 64;

pub const MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_OPS_PER_TICK: u64 = 100_000;
pub const MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_HEAP_BYTES: u64 = 16 * 1024 * 1024;
pub const MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_FRAME_BUDGET_US: u64 = 4_000;
pub const MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_CALL_DEPTH: u32 = 64;

const PATCH_ID_MIN_LEN: usize = 2;
const PATCH_ID_MAX_LEN: usize = 64;
const MOD_ID_MIN_LEN: usize = 2;
const MOD_ID_MAX_LEN: usize = 64;
const MAX_AUDITOR_ID_LEN: usize = 128;
const MAX_RATIONALE_LEN: usize = 512;
const MAX_FINDINGS_COUNT: usize = 128;
const MAX_FINDING_LEN: usize = 512;
const MAX_SCOPE_LEN: usize = 256;
const MAX_DOMAIN_LEN: usize = 253;
const MAX_SCOPES_PER_MOD: usize = 256;
const MAX_DOMAINS_PER_MOD: usize = 256;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const DIGEST_HEX_LEN: usize = 64;

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModCapabilityPolicyStoreOutputFormat {
    Text,
    Json,
    Ron,
}

impl ModCapabilityPolicyStoreOutputFormat {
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
pub enum ModCapabilityPolicyStoreIntegrityStatus {
    Healthy,
    Empty,
    Corrupted,
}

impl ModCapabilityPolicyStoreIntegrityStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Empty => "empty",
            Self::Corrupted => "corrupted",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModCapabilityHostApi {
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

impl ModCapabilityHostApi {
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

    pub fn parse_exact(raw: &str) -> Result<Self, String> {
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
            other => Err(format!("unknown ModCapabilityHostApi `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModCapabilityScriptBudget {
    pub max_ops_per_tick: u64,
    pub max_heap_bytes: u64,
    pub max_frame_budget_us: u64,
    pub max_call_depth: u32,
}

impl Default for ModCapabilityScriptBudget {
    fn default() -> Self {
        Self {
            max_ops_per_tick: MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_OPS_PER_TICK,
            max_heap_bytes: MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_HEAP_BYTES,
            max_frame_budget_us: MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_FRAME_BUDGET_US,
            max_call_depth: MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_CALL_DEPTH,
        }
    }
}

impl ModCapabilityScriptBudget {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_ops_per_tick == 0 {
            return Err("invalid script budget: max_ops_per_tick must be >= 1".to_owned());
        }
        if self.max_heap_bytes == 0 {
            return Err("invalid script budget: max_heap_bytes must be >= 1".to_owned());
        }
        if self.max_frame_budget_us == 0 {
            return Err("invalid script budget: max_frame_budget_us must be >= 1".to_owned());
        }
        if self.max_call_depth == 0 {
            return Err("invalid script budget: max_call_depth must be >= 1".to_owned());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyBaselineEntry {
    pub mod_id: String,
    pub fs_read_scopes: BTreeSet<String>,
    pub fs_write_scopes: BTreeSet<String>,
    pub network_domain_allowlist: BTreeSet<String>,
    pub script_budget: ModCapabilityScriptBudget,
    pub host_capabilities: BTreeSet<ModCapabilityHostApi>,
}

impl ModCapabilityPolicyBaselineEntry {
    #[must_use]
    pub fn new(mod_id: impl Into<String>, script_budget: ModCapabilityScriptBudget) -> Self {
        Self {
            mod_id: mod_id.into(),
            fs_read_scopes: BTreeSet::new(),
            fs_write_scopes: BTreeSet::new(),
            network_domain_allowlist: BTreeSet::new(),
            script_budget,
            host_capabilities: BTreeSet::new(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_mod_id(&self.mod_id)?;
        self.script_budget.validate()?;
        if self.fs_read_scopes.len() > MAX_SCOPES_PER_MOD {
            return Err(format!(
                "fs_read_scopes count {} exceeds max {}",
                self.fs_read_scopes.len(),
                MAX_SCOPES_PER_MOD
            ));
        }
        if self.fs_write_scopes.len() > MAX_SCOPES_PER_MOD {
            return Err(format!(
                "fs_write_scopes count {} exceeds max {}",
                self.fs_write_scopes.len(),
                MAX_SCOPES_PER_MOD
            ));
        }
        if self.network_domain_allowlist.len() > MAX_DOMAINS_PER_MOD {
            return Err(format!(
                "network_domain_allowlist count {} exceeds max {}",
                self.network_domain_allowlist.len(),
                MAX_DOMAINS_PER_MOD
            ));
        }
        for scope in &self.fs_read_scopes {
            validate_capability_fs_scope(scope)?;
        }
        for scope in &self.fs_write_scopes {
            validate_capability_fs_scope(scope)?;
        }
        for domain in &self.network_domain_allowlist {
            validate_capability_network_domain(domain)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModCapabilityPatchOpKind {
    Add,
    Remove,
    Modify,
}

impl ModCapabilityPatchOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Remove => "Remove",
            Self::Modify => "Modify",
        }
    }

    pub fn parse_exact(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Remove" => Ok(Self::Remove),
            "Modify" => Ok(Self::Modify),
            other => Err(format!("unknown ModCapabilityPatchOpKind `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModCapabilitySetOpKind {
    Grant,
    Revoke,
}

impl ModCapabilitySetOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Grant => "Grant",
            Self::Revoke => "Revoke",
        }
    }

    pub fn parse_exact(raw: &str) -> Result<Self, String> {
        match raw {
            "Grant" => Ok(Self::Grant),
            "Revoke" => Ok(Self::Revoke),
            other => Err(format!("unknown ModCapabilitySetOpKind `{other}`")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModCapabilityScopeDelta {
    pub op: ModCapabilitySetOpKind,
    pub scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModCapabilityDomainDelta {
    pub op: ModCapabilitySetOpKind,
    pub domain: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModCapabilityHostApiDelta {
    pub op: ModCapabilitySetOpKind,
    pub capability: ModCapabilityHostApi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModCapabilityBudgetDelta {
    pub previous: ModCapabilityScriptBudget,
    pub next: ModCapabilityScriptBudget,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyPatchOp {
    pub mod_id: String,
    pub op_kind: ModCapabilityPatchOpKind,
    pub added_entry: Option<ModCapabilityPolicyBaselineEntry>,
    pub removed_entry: Option<ModCapabilityPolicyBaselineEntry>,
    pub fs_read_deltas: Vec<ModCapabilityScopeDelta>,
    pub fs_write_deltas: Vec<ModCapabilityScopeDelta>,
    pub network_domain_deltas: Vec<ModCapabilityDomainDelta>,
    pub script_budget_delta: Option<ModCapabilityBudgetDelta>,
    pub host_capability_deltas: Vec<ModCapabilityHostApiDelta>,
    pub rationale: String,
}

impl ModCapabilityPolicyPatchOp {
    #[must_use]
    pub fn add(entry: ModCapabilityPolicyBaselineEntry, rationale: impl Into<String>) -> Self {
        let mod_id = entry.mod_id.clone();
        Self {
            mod_id,
            op_kind: ModCapabilityPatchOpKind::Add,
            added_entry: Some(entry),
            removed_entry: None,
            fs_read_deltas: Vec::new(),
            fs_write_deltas: Vec::new(),
            network_domain_deltas: Vec::new(),
            script_budget_delta: None,
            host_capability_deltas: Vec::new(),
            rationale: rationale.into(),
        }
    }

    #[must_use]
    pub fn remove(entry: ModCapabilityPolicyBaselineEntry, rationale: impl Into<String>) -> Self {
        let mod_id = entry.mod_id.clone();
        Self {
            mod_id,
            op_kind: ModCapabilityPatchOpKind::Remove,
            added_entry: None,
            removed_entry: Some(entry),
            fs_read_deltas: Vec::new(),
            fs_write_deltas: Vec::new(),
            network_domain_deltas: Vec::new(),
            script_budget_delta: None,
            host_capability_deltas: Vec::new(),
            rationale: rationale.into(),
        }
    }

    #[must_use]
    pub fn dangerous_grant_count(&self) -> u32 {
        match self.op_kind {
            ModCapabilityPatchOpKind::Add => self
                .added_entry
                .as_ref()
                .map(|entry| {
                    entry
                        .host_capabilities
                        .iter()
                        .filter(|cap| cap.is_dangerous())
                        .count() as u32
                })
                .unwrap_or(0),
            ModCapabilityPatchOpKind::Remove => 0,
            ModCapabilityPatchOpKind::Modify => self
                .host_capability_deltas
                .iter()
                .filter(|d| d.op == ModCapabilitySetOpKind::Grant && d.capability.is_dangerous())
                .count() as u32,
        }
    }

    #[must_use]
    pub fn dangerous_grants(&self) -> BTreeSet<ModCapabilityHostApi> {
        let mut out = BTreeSet::new();
        match self.op_kind {
            ModCapabilityPatchOpKind::Add => {
                if let Some(entry) = &self.added_entry {
                    for &cap in &entry.host_capabilities {
                        if cap.is_dangerous() {
                            out.insert(cap);
                        }
                    }
                }
            }
            ModCapabilityPatchOpKind::Remove => {}
            ModCapabilityPatchOpKind::Modify => {
                for delta in &self.host_capability_deltas {
                    if delta.op == ModCapabilitySetOpKind::Grant && delta.capability.is_dangerous()
                    {
                        out.insert(delta.capability);
                    }
                }
            }
        }
        out
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_mod_id(&self.mod_id)?;
        validate_bounded_text("operation.rationale", &self.rationale, 1, MAX_RATIONALE_LEN)?;
        match self.op_kind {
            ModCapabilityPatchOpKind::Add => {
                let Some(entry) = &self.added_entry else {
                    return Err(format!(
                        "Add operation for `{}` requires added_entry",
                        self.mod_id
                    ));
                };
                if self.removed_entry.is_some()
                    || !self.fs_read_deltas.is_empty()
                    || !self.fs_write_deltas.is_empty()
                    || !self.network_domain_deltas.is_empty()
                    || self.script_budget_delta.is_some()
                    || !self.host_capability_deltas.is_empty()
                {
                    return Err(format!(
                        "Add operation for `{}` cannot carry Remove/Modify fields",
                        self.mod_id
                    ));
                }
                if entry.mod_id != self.mod_id {
                    return Err(format!(
                        "added_entry.mod_id `{}` mismatches operation mod_id `{}`",
                        entry.mod_id, self.mod_id
                    ));
                }
                entry.validate()?;
            }
            ModCapabilityPatchOpKind::Remove => {
                let Some(entry) = &self.removed_entry else {
                    return Err(format!(
                        "Remove operation for `{}` requires removed_entry",
                        self.mod_id
                    ));
                };
                if self.added_entry.is_some()
                    || !self.fs_read_deltas.is_empty()
                    || !self.fs_write_deltas.is_empty()
                    || !self.network_domain_deltas.is_empty()
                    || self.script_budget_delta.is_some()
                    || !self.host_capability_deltas.is_empty()
                {
                    return Err(format!(
                        "Remove operation for `{}` cannot carry Add/Modify fields",
                        self.mod_id
                    ));
                }
                if entry.mod_id != self.mod_id {
                    return Err(format!(
                        "removed_entry.mod_id `{}` mismatches operation mod_id `{}`",
                        entry.mod_id, self.mod_id
                    ));
                }
                entry.validate()?;
            }
            ModCapabilityPatchOpKind::Modify => {
                if self.added_entry.is_some() || self.removed_entry.is_some() {
                    return Err(format!(
                        "Modify operation for `{}` cannot carry added_entry or removed_entry",
                        self.mod_id
                    ));
                }
                if self.fs_read_deltas.is_empty()
                    && self.fs_write_deltas.is_empty()
                    && self.network_domain_deltas.is_empty()
                    && self.script_budget_delta.is_none()
                    && self.host_capability_deltas.is_empty()
                {
                    return Err(format!(
                        "Modify operation for `{}` must contain at least one change",
                        self.mod_id
                    ));
                }
                validate_scope_delta_slice("fs_read_deltas", &self.fs_read_deltas)?;
                validate_scope_delta_slice("fs_write_deltas", &self.fs_write_deltas)?;
                validate_domain_delta_slice(&self.network_domain_deltas)?;
                validate_host_api_delta_slice(&self.host_capability_deltas)?;
                if let Some(budget_delta) = self.script_budget_delta {
                    budget_delta.previous.validate()?;
                    budget_delta.next.validate()?;
                    if budget_delta.previous == budget_delta.next {
                        return Err(format!(
                            "script_budget_delta for `{}` must change at least one field",
                            self.mod_id
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModCapabilityRiskLevel {
    Low,
    Elevated,
    High,
    Blocked,
}

impl ModCapabilityRiskLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Elevated => "Elevated",
            Self::High => "High",
            Self::Blocked => "Blocked",
        }
    }

    pub fn parse_exact(raw: &str) -> Result<Self, String> {
        match raw {
            "Low" => Ok(Self::Low),
            "Elevated" => Ok(Self::Elevated),
            "High" => Ok(Self::High),
            "Blocked" => Ok(Self::Blocked),
            other => Err(format!("unknown ModCapabilityRiskLevel `{other}`")),
        }
    }

    pub fn parse_cli(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "elevated" => Ok(Self::Elevated),
            "high" => Ok(Self::High),
            "blocked" => Ok(Self::Blocked),
            other => Err(format!(
                "unsupported risk level `{other}` (expected `low`, `elevated`, `high`, or `blocked`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModCapabilityApprovalStatus {
    Approved,
    ApprovedWithDangerousGrant,
    PendingReview,
    Rejected,
}

impl ModCapabilityApprovalStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::ApprovedWithDangerousGrant => "ApprovedWithDangerousGrant",
            Self::PendingReview => "PendingReview",
            Self::Rejected => "Rejected",
        }
    }

    pub fn parse_exact(raw: &str) -> Result<Self, String> {
        match raw {
            "Approved" => Ok(Self::Approved),
            "ApprovedWithDangerousGrant" => Ok(Self::ApprovedWithDangerousGrant),
            "PendingReview" => Ok(Self::PendingReview),
            "Rejected" => Ok(Self::Rejected),
            other => Err(format!("unknown ModCapabilityApprovalStatus `{other}`")),
        }
    }

    #[must_use]
    pub const fn is_approved(self) -> bool {
        matches!(self, Self::Approved | Self::ApprovedWithDangerousGrant)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModCapabilityBlockingFinding {
    pub code: String,
    pub mod_id: Option<String>,
    pub field: String,
    pub detail: String,
}

impl ModCapabilityBlockingFinding {
    pub fn validate(&self) -> Result<(), String> {
        validate_bounded_text("blocking_finding.code", &self.code, 1, 128)?;
        if let Some(mod_id) = &self.mod_id {
            validate_mod_id(mod_id)?;
        }
        validate_bounded_text("blocking_finding.field", &self.field, 1, 128)?;
        validate_bounded_text("blocking_finding.detail", &self.detail, 1, MAX_FINDING_LEN)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPreflightAudit {
    pub auditor_id: String,
    pub audit_epoch: u64,
    pub overall_risk: ModCapabilityRiskLevel,
    pub approval_status: ModCapabilityApprovalStatus,
    pub approved_dangerous_grants: BTreeMap<String, BTreeSet<ModCapabilityHostApi>>,
    pub blocking_findings: Vec<ModCapabilityBlockingFinding>,
    pub warnings: Vec<String>,
    pub mods_added: u32,
    pub mods_removed: u32,
    pub mods_modified: u32,
    pub dangerous_grant_count: u32,
    pub blocking_count: u32,
}

impl ModCapabilityPreflightAudit {
    pub fn from_operations(
        auditor_id: impl Into<String>,
        audit_epoch: u64,
        operations: &[ModCapabilityPolicyPatchOp],
        approved_dangerous_grants: BTreeMap<String, BTreeSet<ModCapabilityHostApi>>,
        mut blocking_findings: Vec<ModCapabilityBlockingFinding>,
        warnings: Vec<String>,
        approval_status: ModCapabilityApprovalStatus,
    ) -> Result<Self, String> {
        let mut mods_added = 0_u32;
        let mut mods_removed = 0_u32;
        let mut mods_modified = 0_u32;
        let mut dangerous_grant_count = 0_u32;
        let mut has_elevated_change = false;

        for op in operations {
            match op.op_kind {
                ModCapabilityPatchOpKind::Add => {
                    mods_added += 1;
                    if let Some(entry) = &op.added_entry
                        && (!entry.network_domain_allowlist.is_empty()
                            || !entry.fs_write_scopes.is_empty())
                    {
                        has_elevated_change = true;
                    }
                }
                ModCapabilityPatchOpKind::Remove => {
                    mods_removed += 1;
                }
                ModCapabilityPatchOpKind::Modify => {
                    mods_modified += 1;
                    if !op.fs_write_deltas.is_empty()
                        || !op.network_domain_deltas.is_empty()
                        || op.script_budget_delta.is_some()
                    {
                        has_elevated_change = true;
                    }
                }
            }
            dangerous_grant_count += op.dangerous_grant_count();
        }

        blocking_findings.sort();
        let blocking_count = blocking_findings.len() as u32;
        let overall_risk = if blocking_count > 0 {
            ModCapabilityRiskLevel::Blocked
        } else if dangerous_grant_count > 0 {
            ModCapabilityRiskLevel::High
        } else if has_elevated_change {
            ModCapabilityRiskLevel::Elevated
        } else {
            ModCapabilityRiskLevel::Low
        };

        let audit = Self {
            auditor_id: auditor_id.into(),
            audit_epoch,
            overall_risk,
            approval_status,
            approved_dangerous_grants,
            blocking_findings,
            warnings,
            mods_added,
            mods_removed,
            mods_modified,
            dangerous_grant_count,
            blocking_count,
        };
        audit.validate_against_operations(operations)?;
        Ok(audit)
    }

    pub fn validate_against_operations(
        &self,
        operations: &[ModCapabilityPolicyPatchOp],
    ) -> Result<(), String> {
        validate_bounded_text(
            "preflight_audit.auditor_id",
            &self.auditor_id,
            1,
            MAX_AUDITOR_ID_LEN,
        )?;
        if self.blocking_findings.len() > MAX_FINDINGS_COUNT {
            return Err(format!(
                "preflight_audit.blocking_findings count {} exceeds max {}",
                self.blocking_findings.len(),
                MAX_FINDINGS_COUNT
            ));
        }
        if self.warnings.len() > MAX_FINDINGS_COUNT {
            return Err(format!(
                "preflight_audit.warnings count {} exceeds max {}",
                self.warnings.len(),
                MAX_FINDINGS_COUNT
            ));
        }
        for (mod_id, caps) in &self.approved_dangerous_grants {
            validate_mod_id(mod_id)?;
            if caps.is_empty() {
                return Err(format!(
                    "approved_dangerous_grants for `{mod_id}` must not be an empty set"
                ));
            }
            for &cap in caps {
                if !cap.is_dangerous() {
                    return Err(format!(
                        "capability `{}` in approved_dangerous_grants is not a dangerous capability",
                        cap.as_str()
                    ));
                }
            }
        }
        let mut prev_finding: Option<&ModCapabilityBlockingFinding> = None;
        for finding in &self.blocking_findings {
            finding.validate()?;
            if let Some(prev) = prev_finding
                && prev > finding
            {
                return Err(
                    "blocking_findings must be sorted in canonical ascending order".to_owned(),
                );
            }
            prev_finding = Some(finding);
        }
        for warning in &self.warnings {
            validate_bounded_text("preflight_audit.warnings", warning, 1, MAX_FINDING_LEN)?;
        }

        let mut expected_added = 0_u32;
        let mut expected_removed = 0_u32;
        let mut expected_modified = 0_u32;
        let mut expected_dangerous = 0_u32;
        for op in operations {
            match op.op_kind {
                ModCapabilityPatchOpKind::Add => expected_added += 1,
                ModCapabilityPatchOpKind::Remove => expected_removed += 1,
                ModCapabilityPatchOpKind::Modify => expected_modified += 1,
            }
            expected_dangerous += op.dangerous_grant_count();
        }
        let expected_blocking = self.blocking_findings.len() as u32;

        if self.mods_added != expected_added
            || self.mods_removed != expected_removed
            || self.mods_modified != expected_modified
            || self.dangerous_grant_count != expected_dangerous
            || self.blocking_count != expected_blocking
        {
            return Err(format!(
                "audit stats mismatch: expected added={expected_added}, removed={expected_removed}, modified={expected_modified}, dangerous={expected_dangerous}, blocking={expected_blocking}; found added={}, removed={}, modified={}, dangerous={}, blocking={}",
                self.mods_added,
                self.mods_removed,
                self.mods_modified,
                self.dangerous_grant_count,
                self.blocking_count
            ));
        }

        if self.blocking_count > 0 {
            if self.overall_risk != ModCapabilityRiskLevel::Blocked {
                return Err(
                    "overall_risk must be Blocked when blocking_findings is non-empty".to_owned(),
                );
            }
            if self.approval_status.is_approved() {
                return Err(
                    "patch with blocking findings cannot have Approved approval_status".to_owned(),
                );
            }
        }

        if self.approval_status == ModCapabilityApprovalStatus::Approved
            && self.dangerous_grant_count > 0
        {
            return Err(
                "patch with dangerous capability grants requires ApprovedWithDangerousGrant, PendingReview, or Rejected"
                    .to_owned(),
            );
        }

        if self.approval_status == ModCapabilityApprovalStatus::ApprovedWithDangerousGrant {
            for op in operations {
                for cap in op.dangerous_grants() {
                    let approved = self
                        .approved_dangerous_grants
                        .get(&op.mod_id)
                        .is_some_and(|set| set.contains(&cap));
                    if !approved {
                        return Err(format!(
                            "dangerous grant `{}` for mod `{}` is missing from approved_dangerous_grants",
                            cap.as_str(),
                            op.mod_id
                        ));
                    }
                }
            }
        }

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyPatchSnapshot {
    pub schema_version: u32,
    pub snapshot_seq: u64,
    pub logical_patch_version: u64,
    pub patch_id: String,
    pub base_manifest_blake3_hex: String,
    pub target_manifest_blake3_hex: String,
    pub baseline_entries: BTreeMap<String, ModCapabilityPolicyBaselineEntry>,
    pub operations: Vec<ModCapabilityPolicyPatchOp>,
    pub preflight_audit: ModCapabilityPreflightAudit,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
}

impl ModCapabilityPolicyPatchSnapshot {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        snapshot_seq: u64,
        logical_patch_version: u64,
        patch_id: impl Into<String>,
        base_manifest_blake3_hex: impl Into<String>,
        target_manifest_blake3_hex: impl Into<String>,
        baseline_entries: BTreeMap<String, ModCapabilityPolicyBaselineEntry>,
        operations: Vec<ModCapabilityPolicyPatchOp>,
        preflight_audit: ModCapabilityPreflightAudit,
    ) -> Result<Self, String> {
        Self::with_metadata(
            snapshot_seq,
            logical_patch_version,
            patch_id,
            base_manifest_blake3_hex,
            target_manifest_blake3_hex,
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
        base_manifest_blake3_hex: impl Into<String>,
        target_manifest_blake3_hex: impl Into<String>,
        baseline_entries: BTreeMap<String, ModCapabilityPolicyBaselineEntry>,
        operations: Vec<ModCapabilityPolicyPatchOp>,
        preflight_audit: ModCapabilityPreflightAudit,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        let mut snapshot = Self {
            schema_version: MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION,
            snapshot_seq,
            logical_patch_version,
            patch_id: patch_id.into(),
            base_manifest_blake3_hex: base_manifest_blake3_hex.into(),
            target_manifest_blake3_hex: target_manifest_blake3_hex.into(),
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
    pub fn compute_payload_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_CAPABILITY_POLICY_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.base_manifest_blake3_hex);
        hash_str(&mut hasher, &self.target_manifest_blake3_hex);
        hash_usize(&mut hasher, self.baseline_entries.len());
        for (key, entry) in &self.baseline_entries {
            hash_str(&mut hasher, key);
            hash_baseline_entry(&mut hasher, entry);
        }
        hash_usize(&mut hasher, self.operations.len());
        for op in &self.operations {
            hash_patch_operation(&mut hasher, op);
        }
        hash_preflight_audit(&mut hasher, &self.preflight_audit);
        hash_to_hex(&hasher.finalize())
    }

    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_CAPABILITY_POLICY_PATCH_ENVELOPE_DIGEST_DOMAIN);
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
        hash_to_hex(&hasher.finalize())
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION {
            return Err(format!(
                "unsupported mod_capability_policy_patch_snapshot schema_version {} (expected {})",
                self.schema_version, MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION
            ));
        }
        if self.snapshot_seq == 0 {
            return Err("invalid snapshot_seq 0 (must be >= 1)".to_owned());
        }
        if self.logical_patch_version == 0 {
            return Err("invalid logical_patch_version 0 (must be >= 1)".to_owned());
        }
        validate_capability_policy_patch_id(&self.patch_id)?;
        validate_digest_hex("base_manifest_blake3_hex", &self.base_manifest_blake3_hex)?;
        validate_digest_hex(
            "target_manifest_blake3_hex",
            &self.target_manifest_blake3_hex,
        )?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        if self.baseline_entries.len() > MOD_CAPABILITY_POLICY_PATCH_MAX_BASELINE_ENTRIES {
            return Err(format!(
                "baseline_entries count {} exceeds max {}",
                self.baseline_entries.len(),
                MOD_CAPABILITY_POLICY_PATCH_MAX_BASELINE_ENTRIES
            ));
        }
        if self.operations.len() > MOD_CAPABILITY_POLICY_PATCH_MAX_OPERATIONS {
            return Err(format!(
                "operations count {} exceeds max {}",
                self.operations.len(),
                MOD_CAPABILITY_POLICY_PATCH_MAX_OPERATIONS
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
                "tags count {} exceeds max {}",
                self.tags.len(),
                MAX_TAG_COUNT
            ));
        }
        for tag in &self.tags {
            validate_bounded_text("tags", tag, 1, MAX_TAG_LEN)?;
        }
        if self.metadata.len() > MAX_METADATA_COUNT {
            return Err(format!(
                "metadata count {} exceeds max {}",
                self.metadata.len(),
                MAX_METADATA_COUNT
            ));
        }
        for (key, value) in &self.metadata {
            validate_bounded_text("metadata.key", key, 1, MAX_METADATA_KEY_LEN)?;
            validate_bounded_text("metadata.value", value, 0, MAX_METADATA_VALUE_LEN)?;
        }

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(format!(
                "integrity mismatch in snapshot seq {} payload: expected={expected_payload}, actual={}",
                self.snapshot_seq, self.payload_blake3_hex
            ));
        }

        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(format!(
                "integrity mismatch in snapshot seq {} envelope: expected={expected_content}, actual={}",
                self.snapshot_seq, self.content_blake3_hex
            ));
        }

        Ok(())
    }

    pub fn to_canonical_ron(&self) -> Result<String, String> {
        self.validate()?;
        let mut out = String::with_capacity(1024);
        write_snapshot_ron(&mut out, self);
        Ok(out)
    }

    pub fn to_canonical_json(&self) -> Result<String, String> {
        self.validate()?;
        let mut out = String::with_capacity(1024);
        write_snapshot_json(&mut out, self);
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyPatchSummary {
    pub schema_version: u32,
    pub snapshot_seq: u64,
    pub logical_patch_version: u64,
    pub patch_id: String,
    pub base_manifest_blake3_hex: String,
    pub target_manifest_blake3_hex: String,
    pub baseline_count: usize,
    pub operation_count: usize,
    pub overall_risk: ModCapabilityRiskLevel,
    pub approval_status: ModCapabilityApprovalStatus,
    pub dangerous_grant_count: u32,
    pub blocking_count: u32,
    pub warning_count: usize,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
}

impl ModCapabilityPolicyPatchSummary {
    #[must_use]
    pub fn from_snapshot(snapshot: &ModCapabilityPolicyPatchSnapshot) -> Self {
        Self {
            schema_version: snapshot.schema_version,
            snapshot_seq: snapshot.snapshot_seq,
            logical_patch_version: snapshot.logical_patch_version,
            patch_id: snapshot.patch_id.clone(),
            base_manifest_blake3_hex: snapshot.base_manifest_blake3_hex.clone(),
            target_manifest_blake3_hex: snapshot.target_manifest_blake3_hex.clone(),
            baseline_count: snapshot.baseline_entries.len(),
            operation_count: snapshot.operations.len(),
            overall_risk: snapshot.preflight_audit.overall_risk,
            approval_status: snapshot.preflight_audit.approval_status,
            dangerous_grant_count: snapshot.preflight_audit.dangerous_grant_count,
            blocking_count: snapshot.preflight_audit.blocking_count,
            warning_count: snapshot.preflight_audit.warnings.len(),
            payload_blake3_hex: snapshot.payload_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModCapabilityPolicyPatchDiffKind {
    Added,
    Removed,
    Modified,
}

impl ModCapabilityPolicyPatchDiffKind {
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
pub struct ModCapabilityPolicyOpDiff {
    pub mod_id: String,
    pub kind: ModCapabilityPolicyPatchDiffKind,
    pub before_op: Option<ModCapabilityPatchOpKind>,
    pub after_op: Option<ModCapabilityPatchOpKind>,
    pub before_dangerous_grants: u32,
    pub after_dangerous_grants: u32,
    pub budget_changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyPatchDiff {
    pub from_seq: u64,
    pub to_seq: u64,
    pub from_logical_patch_version: u64,
    pub to_logical_patch_version: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub from_content_blake3_hex: String,
    pub to_content_blake3_hex: String,
    pub approval_status_changed: bool,
    pub before_approval_status: ModCapabilityApprovalStatus,
    pub after_approval_status: ModCapabilityApprovalStatus,
    pub overall_risk_changed: bool,
    pub before_risk: ModCapabilityRiskLevel,
    pub after_risk: ModCapabilityRiskLevel,
    pub blocking_count_delta: i64,
    pub dangerous_grant_delta: i64,
    pub operation_diffs: Vec<ModCapabilityPolicyOpDiff>,
    pub added_tags: BTreeSet<String>,
    pub removed_tags: BTreeSet<String>,
    pub diff_blake3_hex: String,
}

impl ModCapabilityPolicyPatchDiff {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.approval_status_changed
            && !self.overall_risk_changed
            && self.blocking_count_delta == 0
            && self.dangerous_grant_delta == 0
            && self.operation_diffs.is_empty()
            && self.added_tags.is_empty()
            && self.removed_tags.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyStoreHistoryItem {
    pub file_name: String,
    pub file_seq: u64,
    pub valid: bool,
    pub summary: Option<ModCapabilityPolicyPatchSummary>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyStoreInspectOptions {
    pub store_dir: PathBuf,
    pub format: ModCapabilityPolicyStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyStoreInspectReport {
    pub store_dir: String,
    pub integrity_status: ModCapabilityPolicyStoreIntegrityStatus,
    pub active_present: bool,
    pub active_valid: bool,
    pub active_summary: Option<ModCapabilityPolicyPatchSummary>,
    pub active_error: Option<String>,
    pub backup_present: bool,
    pub backup_valid: bool,
    pub backup_error: Option<String>,
    pub history_items: Vec<ModCapabilityPolicyStoreHistoryItem>,
    pub valid_history_count: usize,
    pub corrupted_history_count: usize,
    pub quarantine_files: Vec<String>,
    pub residual_tmp_files: Vec<String>,
    pub issues: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyStoreVerifyOptions {
    pub store_dir: PathBuf,
    pub strict: bool,
    pub target_seq: Option<u64>,
    pub format: ModCapabilityPolicyStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyStoreVerifyReport {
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
pub struct ModCapabilityPolicyStoreDiffOptions {
    pub store_dir: PathBuf,
    pub from_seq: u64,
    pub to_seq: u64,
    pub fail_on_change: bool,
    pub fail_on_risk_escalation: bool,
    pub fail_on_dangerous_grant: bool,
    pub format: ModCapabilityPolicyStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyStoreDiffReport {
    pub store_dir: String,
    pub fail_on_change: bool,
    pub fail_on_risk_escalation: bool,
    pub fail_on_dangerous_grant: bool,
    pub changed: bool,
    pub risk_escalated: bool,
    pub dangerous_grant_increased: bool,
    pub diff: ModCapabilityPolicyPatchDiff,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyStoreAuditTransition {
    pub from_seq: u64,
    pub to_seq: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub from_overall_risk: ModCapabilityRiskLevel,
    pub to_overall_risk: ModCapabilityRiskLevel,
    pub from_approval_status: ModCapabilityApprovalStatus,
    pub to_approval_status: ModCapabilityApprovalStatus,
    pub added_operation_count: usize,
    pub removed_operation_count: usize,
    pub modified_operation_count: usize,
    pub dangerous_grant_delta: i64,
    pub blocking_count_delta: i64,
    pub risk_escalated: bool,
    pub diff_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyStoreAuditOptions {
    pub store_dir: PathBuf,
    pub max_risk: Option<ModCapabilityRiskLevel>,
    pub require_approved: bool,
    pub fail_on_blocked: bool,
    pub fail_on_dangerous_grant: bool,
    pub fail_on_warnings: bool,
    pub format: ModCapabilityPolicyStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyStoreAuditReport {
    pub store_dir: String,
    pub integrity_status: ModCapabilityPolicyStoreIntegrityStatus,
    pub max_risk: Option<ModCapabilityRiskLevel>,
    pub require_approved: bool,
    pub fail_on_blocked: bool,
    pub fail_on_dangerous_grant: bool,
    pub fail_on_warnings: bool,
    pub policy_gate_passed: bool,
    pub active_summary: Option<ModCapabilityPolicyPatchSummary>,
    pub total_history_count: usize,
    pub valid_history_count: usize,
    pub corrupted_history_count: usize,
    pub quarantine_file_count: usize,
    pub transitions: Vec<ModCapabilityPolicyStoreAuditTransition>,
    pub gate_violations: Vec<String>,
    pub issues: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyStorePruneOptions {
    pub store_dir: PathBuf,
    pub max_history: usize,
    pub max_quarantine: usize,
    pub clean_tmp: bool,
    pub dry_run: bool,
    pub format: ModCapabilityPolicyStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyStorePruneReport {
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
pub fn mod_capability_policy_store_usage_text() -> String {
    [
        "unbound-engine-hub mod-capability-policy-store - offline verification, diff, security policy audit, and retention pruning for atomic Mod capability policy patch stores",
        "",
        "USAGE:",
        "  unbound-engine-hub mod-capability-policy-store inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-capability-policy-store verify (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-capability-policy-store diff (<store_dir> | --store <store_dir>) --from <seq> --to <seq> [--fail-on-change] [--fail-on-risk-escalation] [--fail-on-dangerous-grant] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-capability-policy-store audit (<store_dir> | --store <store_dir>) [--max-risk low|elevated|high|blocked] [--require-approved] [--fail-on-blocked] [--fail-on-dangerous-grant] [--fail-on-warnings] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-capability-policy-store prune (<store_dir> | --store <store_dir>) [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
    ]
    .join("\n")
}

#[must_use]
pub fn mod_capability_policy_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}{MOD_CAPABILITY_POLICY_PATCH_FILE_EXTENSION}")
}

#[must_use]
pub fn parse_mod_capability_policy_history_sequence(file_name: &str) -> Option<u64> {
    let rest = file_name.strip_prefix("seq_")?;
    let digits = rest.strip_suffix(MOD_CAPABILITY_POLICY_PATCH_FILE_EXTENSION)?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seq = digits.parse::<u64>().ok()?;
    if seq == 0 { None } else { Some(seq) }
}

pub fn save_mod_capability_policy_patch_snapshot(
    store_dir: &Path,
    snapshot: &ModCapabilityPolicyPatchSnapshot,
) -> Result<(), String> {
    snapshot.validate()?;
    let history_dir = store_dir.join(MOD_CAPABILITY_POLICY_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(MOD_CAPABILITY_POLICY_PATCH_QUARANTINE_DIR_NAME);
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

    let active_path = store_dir.join(MOD_CAPABILITY_POLICY_PATCH_ACTIVE_FILE_NAME);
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
        let existing = parse_mod_capability_policy_patch_snapshot_str(existing_text)?;
        if snapshot.snapshot_seq <= existing.snapshot_seq {
            return Err(format!(
                "non-monotonic snapshot_seq: current={}, proposed={}",
                existing.snapshot_seq, snapshot.snapshot_seq
            ));
        }
        write_report_file_atomic(&backup_path, existing_text)?;
    }

    let canonical = snapshot.to_canonical_ron()?;
    let history_path = history_dir.join(mod_capability_policy_history_file_name(
        snapshot.snapshot_seq,
    ));
    write_report_file_atomic(&history_path, &canonical)?;
    write_report_file_atomic(&active_path, &canonical)?;
    Ok(())
}

pub fn run_mod_capability_policy_store_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some((action, rest)) = args.split_first() else {
        return Err(store_failed_error(
            "MOD_CAPABILITY_POLICY_STORE_MISSING_SUBCOMMAND",
            ModCapabilityPolicyStoreOutputFormat::Text,
            &format!(
                "missing mod-capability-policy-store action\n\n{}",
                mod_capability_policy_store_usage_text()
            ),
        ));
    };

    match action.as_str() {
        "help" | "-h" | "--help" => Ok(mod_capability_policy_store_usage_text()),
        "inspect" => run_inspect_cli(rest),
        "verify" => run_verify_cli(rest),
        "diff" => run_diff_cli(rest),
        "audit" => run_audit_cli(rest),
        "prune" => run_prune_cli(rest),
        other => Err(store_failed_error(
            "MOD_CAPABILITY_POLICY_STORE_UNKNOWN_ACTION",
            detect_requested_format(rest),
            &format!(
                "unknown mod-capability-policy-store action `{other}` (expected `inspect`, `verify`, `diff`, `audit`, or `prune`)"
            ),
        )),
    }
}

pub fn inspect_mod_capability_policy_store_cli(
    options: &ModCapabilityPolicyStoreInspectOptions,
) -> Result<(ModCapabilityPolicyStoreInspectReport, String), HubError> {
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "MOD_CAPABILITY_POLICY_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let report = build_inspect_report(&store_dir).map_err(|msg| {
        store_failed_error("MOD_CAPABILITY_POLICY_STORE_IO_ERROR", options.format, &msg)
    })?;
    let rendered = render_inspect_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "MOD_CAPABILITY_POLICY_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if report.integrity_status == ModCapabilityPolicyStoreIntegrityStatus::Corrupted {
        return Err(HubError::ModCapabilityPolicyStoreCorrupted {
            code: "MOD_CAPABILITY_POLICY_STORE_CORRUPTED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn verify_mod_capability_policy_store_cli(
    options: &ModCapabilityPolicyStoreVerifyOptions,
) -> Result<(ModCapabilityPolicyStoreVerifyReport, String), HubError> {
    if options.target_seq == Some(0) {
        return Err(store_failed_error(
            "MOD_CAPABILITY_POLICY_STORE_INVALID_SEQUENCE",
            options.format,
            "`--seq` must be >= 1",
        ));
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "MOD_CAPABILITY_POLICY_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let (report, missing_target) =
        build_verify_report(&store_dir, options.strict, options.target_seq).map_err(|msg| {
            store_failed_error("MOD_CAPABILITY_POLICY_STORE_IO_ERROR", options.format, &msg)
        })?;
    let rendered = render_verify_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "MOD_CAPABILITY_POLICY_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if missing_target {
        return Err(HubError::ModCapabilityPolicyStoreNotFound {
            code: "MOD_CAPABILITY_POLICY_STORE_SEQ_NOT_FOUND",
            report: rendered,
        });
    }
    if !report.verified {
        return Err(HubError::ModCapabilityPolicyStoreCorrupted {
            code: "MOD_CAPABILITY_POLICY_STORE_VERIFY_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn diff_mod_capability_policy_store_cli(
    options: &ModCapabilityPolicyStoreDiffOptions,
) -> Result<(ModCapabilityPolicyStoreDiffReport, String), HubError> {
    if options.from_seq == 0 || options.to_seq == 0 {
        return Err(store_failed_error(
            "MOD_CAPABILITY_POLICY_STORE_INVALID_SEQUENCE",
            options.format,
            "`--from` and `--to` must both be >= 1",
        ));
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "MOD_CAPABILITY_POLICY_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }

    let before = load_snapshot_for_seq(&store_dir, options.from_seq, options.format)?;
    let after = load_snapshot_for_seq(&store_dir, options.to_seq, options.format)?;
    let diff = compute_mod_capability_policy_patch_diff(&before, &after).map_err(|msg| {
        store_corrupted_error(
            "MOD_CAPABILITY_POLICY_STORE_DIFF_INVALID_SNAPSHOT",
            options.format,
            &msg,
        )
    })?;

    let changed = !diff.is_empty();
    let risk_escalated = diff.after_risk > diff.before_risk;
    let dangerous_grant_increased = diff.dangerous_grant_delta > 0;
    let mut report = ModCapabilityPolicyStoreDiffReport {
        store_dir: normalize_display_path(&store_dir),
        fail_on_change: options.fail_on_change,
        fail_on_risk_escalation: options.fail_on_risk_escalation,
        fail_on_dangerous_grant: options.fail_on_dangerous_grant,
        changed,
        risk_escalated,
        dangerous_grant_increased,
        diff,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_diff_report_digest(&report);
    let rendered = render_diff_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "MOD_CAPABILITY_POLICY_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }

    let failed_change = options.fail_on_change && changed;
    let failed_risk = options.fail_on_risk_escalation && risk_escalated;
    let failed_dangerous = options.fail_on_dangerous_grant && dangerous_grant_increased;
    if failed_change || failed_risk || failed_dangerous {
        return Err(HubError::ModCapabilityPolicyStoreCorrupted {
            code: "MOD_CAPABILITY_POLICY_STORE_DIFF_GATE_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn audit_mod_capability_policy_store_cli(
    options: &ModCapabilityPolicyStoreAuditOptions,
) -> Result<(ModCapabilityPolicyStoreAuditReport, String), HubError> {
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "MOD_CAPABILITY_POLICY_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let report = build_audit_report(&store_dir, options).map_err(|msg| {
        store_failed_error("MOD_CAPABILITY_POLICY_STORE_IO_ERROR", options.format, &msg)
    })?;
    let rendered = render_audit_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "MOD_CAPABILITY_POLICY_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if !report.policy_gate_passed {
        return Err(HubError::ModCapabilityPolicyStoreCorrupted {
            code: "MOD_CAPABILITY_POLICY_STORE_AUDIT_GATE_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn prune_mod_capability_policy_store_cli(
    options: &ModCapabilityPolicyStorePruneOptions,
) -> Result<(ModCapabilityPolicyStorePruneReport, String), HubError> {
    if options.max_history == 0
        || options.max_history > MOD_CAPABILITY_POLICY_PATCH_MAX_HISTORY_LIMIT
    {
        return Err(store_failed_error(
            "MOD_CAPABILITY_POLICY_STORE_INVALID_CONFIG",
            options.format,
            &format!(
                "--max-history must be in 1..={MOD_CAPABILITY_POLICY_PATCH_MAX_HISTORY_LIMIT}, got {}",
                options.max_history
            ),
        ));
    }
    if options.max_quarantine == 0
        || options.max_quarantine > MOD_CAPABILITY_POLICY_PATCH_MAX_QUARANTINE_LIMIT
    {
        return Err(store_failed_error(
            "MOD_CAPABILITY_POLICY_STORE_INVALID_CONFIG",
            options.format,
            &format!(
                "--max-quarantine must be in 1..={MOD_CAPABILITY_POLICY_PATCH_MAX_QUARANTINE_LIMIT}, got {}",
                options.max_quarantine
            ),
        ));
    }

    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "MOD_CAPABILITY_POLICY_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }

    let report = execute_prune(&store_dir, options).map_err(|msg| {
        store_failed_error(
            "MOD_CAPABILITY_POLICY_STORE_PRUNE_FAILED",
            options.format,
            &msg,
        )
    })?;
    let rendered = render_prune_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "MOD_CAPABILITY_POLICY_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    Ok((report, rendered))
}

pub fn compute_mod_capability_policy_patch_diff(
    before: &ModCapabilityPolicyPatchSnapshot,
    after: &ModCapabilityPolicyPatchSnapshot,
) -> Result<ModCapabilityPolicyPatchDiff, String> {
    before.validate()?;
    after.validate()?;

    let before_ops: BTreeMap<&str, &ModCapabilityPolicyPatchOp> = before
        .operations
        .iter()
        .map(|op| (op.mod_id.as_str(), op))
        .collect();
    let after_ops: BTreeMap<&str, &ModCapabilityPolicyPatchOp> = after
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
                operation_diffs.push(ModCapabilityPolicyOpDiff {
                    mod_id: mod_id.to_owned(),
                    kind: ModCapabilityPolicyPatchDiffKind::Added,
                    before_op: None,
                    after_op: Some(after_op.op_kind),
                    before_dangerous_grants: 0,
                    after_dangerous_grants: after_op.dangerous_grant_count(),
                    budget_changed: after_op.script_budget_delta.is_some(),
                });
            }
            (Some(before_op), None) => {
                operation_diffs.push(ModCapabilityPolicyOpDiff {
                    mod_id: mod_id.to_owned(),
                    kind: ModCapabilityPolicyPatchDiffKind::Removed,
                    before_op: Some(before_op.op_kind),
                    after_op: None,
                    before_dangerous_grants: before_op.dangerous_grant_count(),
                    after_dangerous_grants: 0,
                    budget_changed: before_op.script_budget_delta.is_some(),
                });
            }
            (Some(before_op), Some(after_op)) => {
                if before_op != after_op {
                    operation_diffs.push(ModCapabilityPolicyOpDiff {
                        mod_id: mod_id.to_owned(),
                        kind: ModCapabilityPolicyPatchDiffKind::Modified,
                        before_op: Some(before_op.op_kind),
                        after_op: Some(after_op.op_kind),
                        before_dangerous_grants: before_op.dangerous_grant_count(),
                        after_dangerous_grants: after_op.dangerous_grant_count(),
                        budget_changed: before_op.script_budget_delta
                            != after_op.script_budget_delta,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let added_tags: BTreeSet<String> = after.tags.difference(&before.tags).cloned().collect();
    let removed_tags: BTreeSet<String> = before.tags.difference(&after.tags).cloned().collect();

    let approval_status_changed =
        before.preflight_audit.approval_status != after.preflight_audit.approval_status;
    let overall_risk_changed =
        before.preflight_audit.overall_risk != after.preflight_audit.overall_risk;
    let blocking_count_delta = i64::from(after.preflight_audit.blocking_count)
        - i64::from(before.preflight_audit.blocking_count);
    let dangerous_grant_delta = i64::from(after.preflight_audit.dangerous_grant_count)
        - i64::from(before.preflight_audit.dangerous_grant_count);

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_CAPABILITY_POLICY_PATCH_DIFF_DIGEST_DOMAIN);
    hash_u64(&mut hasher, before.snapshot_seq);
    hash_u64(&mut hasher, after.snapshot_seq);
    hash_u64(&mut hasher, before.logical_patch_version);
    hash_u64(&mut hasher, after.logical_patch_version);
    hash_str(&mut hasher, &before.patch_id);
    hash_str(&mut hasher, &after.patch_id);
    hash_str(&mut hasher, &before.content_blake3_hex);
    hash_str(&mut hasher, &after.content_blake3_hex);
    hasher.write_bytes(&[u8::from(approval_status_changed)]);
    hash_str(&mut hasher, before.preflight_audit.approval_status.as_str());
    hash_str(&mut hasher, after.preflight_audit.approval_status.as_str());
    hasher.write_bytes(&[u8::from(overall_risk_changed)]);
    hash_str(&mut hasher, before.preflight_audit.overall_risk.as_str());
    hash_str(&mut hasher, after.preflight_audit.overall_risk.as_str());
    hasher.write_bytes(&blocking_count_delta.to_le_bytes());
    hasher.write_bytes(&dangerous_grant_delta.to_le_bytes());
    hash_usize(&mut hasher, operation_diffs.len());
    for item in &operation_diffs {
        hash_str(&mut hasher, &item.mod_id);
        hash_str(&mut hasher, item.kind.as_str());
        hash_opt_str(
            &mut hasher,
            item.before_op.map(ModCapabilityPatchOpKind::as_str),
        );
        hash_opt_str(
            &mut hasher,
            item.after_op.map(ModCapabilityPatchOpKind::as_str),
        );
        hash_u32(&mut hasher, item.before_dangerous_grants);
        hash_u32(&mut hasher, item.after_dangerous_grants);
        hasher.write_bytes(&[u8::from(item.budget_changed)]);
    }
    hash_usize(&mut hasher, added_tags.len());
    for tag in &added_tags {
        hash_str(&mut hasher, tag);
    }
    hash_usize(&mut hasher, removed_tags.len());
    for tag in &removed_tags {
        hash_str(&mut hasher, tag);
    }
    let diff_blake3_hex = hash_to_hex(&hasher.finalize());

    Ok(ModCapabilityPolicyPatchDiff {
        from_seq: before.snapshot_seq,
        to_seq: after.snapshot_seq,
        from_logical_patch_version: before.logical_patch_version,
        to_logical_patch_version: after.logical_patch_version,
        from_patch_id: before.patch_id.clone(),
        to_patch_id: after.patch_id.clone(),
        from_content_blake3_hex: before.content_blake3_hex.clone(),
        to_content_blake3_hex: after.content_blake3_hex.clone(),
        approval_status_changed,
        before_approval_status: before.preflight_audit.approval_status,
        after_approval_status: after.preflight_audit.approval_status,
        overall_risk_changed,
        before_risk: before.preflight_audit.overall_risk,
        after_risk: after.preflight_audit.overall_risk,
        blocking_count_delta,
        dangerous_grant_delta,
        operation_diffs,
        added_tags,
        removed_tags,
        diff_blake3_hex,
    })
}

pub fn parse_mod_capability_policy_patch_snapshot_str(
    input: &str,
) -> Result<ModCapabilityPolicyPatchSnapshot, String> {
    if input.len() > MOD_CAPABILITY_POLICY_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "snapshot payload size {} exceeds max {} bytes",
            input.len(),
            MOD_CAPABILITY_POLICY_PATCH_MAX_PAYLOAD_BYTES
        ));
    }
    let trimmed = input.trim_start();
    let snapshot = if trimmed.starts_with('{') {
        parse_snapshot_json_str(input)?
    } else {
        parse_snapshot_ron_str(input)?
    };
    snapshot.validate()?;
    Ok(snapshot)
}

fn run_inspect_cli(args: &[String]) -> Result<String, HubError> {
    let format_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut format = ModCapabilityPolicyStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                i += 1;
                let value = require_arg_value(args, i, "--store", format_hint)?;
                set_store_dir(&mut store_dir, value, format_hint)?;
            }
            "--format" => {
                i += 1;
                let value = require_arg_value(args, i, "--format", format_hint)?;
                format = ModCapabilityPolicyStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error(
                        "MOD_CAPABILITY_POLICY_STORE_INVALID_ARGS",
                        format_hint,
                        &msg,
                    )
                })?;
            }
            "--json" => format = ModCapabilityPolicyStoreOutputFormat::Json,
            "--ron" => format = ModCapabilityPolicyStoreOutputFormat::Ron,
            "--out" => {
                i += 1;
                let value = require_arg_value(args, i, "--out", format_hint)?;
                out_path = Some(PathBuf::from(value));
            }
            arg if arg.starts_with('-') => {
                return Err(store_failed_error(
                    "MOD_CAPABILITY_POLICY_STORE_INVALID_ARGS",
                    format_hint,
                    &format!("unknown flag `{arg}` for `mod-capability-policy-store inspect`"),
                ));
            }
            positional => {
                set_store_dir(&mut store_dir, positional, format_hint)?;
            }
        }
        i += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "MOD_CAPABILITY_POLICY_STORE_MISSING_STORE_DIR",
            format,
            "missing required `<store_dir>` or `--store <store_dir>`",
        ));
    };

    let options = ModCapabilityPolicyStoreInspectOptions {
        store_dir,
        format,
        out_path,
    };
    inspect_mod_capability_policy_store_cli(&options).map(|(_, rendered)| rendered)
}

fn run_verify_cli(args: &[String]) -> Result<String, HubError> {
    let format_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut strict = false;
    let mut target_seq: Option<u64> = None;
    let mut format = ModCapabilityPolicyStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                i += 1;
                let value = require_arg_value(args, i, "--store", format_hint)?;
                set_store_dir(&mut store_dir, value, format_hint)?;
            }
            "--strict" => strict = true,
            "--seq" => {
                i += 1;
                let value = require_arg_value(args, i, "--seq", format_hint)?;
                let seq = value.parse::<u64>().map_err(|_| {
                    store_failed_error(
                        "MOD_CAPABILITY_POLICY_STORE_INVALID_ARGS",
                        format_hint,
                        &format!("invalid u64 value `{value}` for `--seq`"),
                    )
                })?;
                target_seq = Some(seq);
            }
            "--format" => {
                i += 1;
                let value = require_arg_value(args, i, "--format", format_hint)?;
                format = ModCapabilityPolicyStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error(
                        "MOD_CAPABILITY_POLICY_STORE_INVALID_ARGS",
                        format_hint,
                        &msg,
                    )
                })?;
            }
            "--json" => format = ModCapabilityPolicyStoreOutputFormat::Json,
            "--ron" => format = ModCapabilityPolicyStoreOutputFormat::Ron,
            "--out" => {
                i += 1;
                let value = require_arg_value(args, i, "--out", format_hint)?;
                out_path = Some(PathBuf::from(value));
            }
            arg if arg.starts_with('-') => {
                return Err(store_failed_error(
                    "MOD_CAPABILITY_POLICY_STORE_INVALID_ARGS",
                    format_hint,
                    &format!("unknown flag `{arg}` for `mod-capability-policy-store verify`"),
                ));
            }
            positional => {
                set_store_dir(&mut store_dir, positional, format_hint)?;
            }
        }
        i += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "MOD_CAPABILITY_POLICY_STORE_MISSING_STORE_DIR",
            format,
            "missing required `<store_dir>` or `--store <store_dir>`",
        ));
    };

    let options = ModCapabilityPolicyStoreVerifyOptions {
        store_dir,
        strict,
        target_seq,
        format,
        out_path,
    };
    verify_mod_capability_policy_store_cli(&options).map(|(_, rendered)| rendered)
}

fn run_diff_cli(args: &[String]) -> Result<String, HubError> {
    let format_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut from_seq: Option<u64> = None;
    let mut to_seq: Option<u64> = None;
    let mut fail_on_change = false;
    let mut fail_on_risk_escalation = false;
    let mut fail_on_dangerous_grant = false;
    let mut format = ModCapabilityPolicyStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                i += 1;
                let value = require_arg_value(args, i, "--store", format_hint)?;
                set_store_dir(&mut store_dir, value, format_hint)?;
            }
            "--from" => {
                i += 1;
                let value = require_arg_value(args, i, "--from", format_hint)?;
                let seq = value.parse::<u64>().map_err(|_| {
                    store_failed_error(
                        "MOD_CAPABILITY_POLICY_STORE_INVALID_ARGS",
                        format_hint,
                        &format!("invalid u64 value `{value}` for `--from`"),
                    )
                })?;
                from_seq = Some(seq);
            }
            "--to" => {
                i += 1;
                let value = require_arg_value(args, i, "--to", format_hint)?;
                let seq = value.parse::<u64>().map_err(|_| {
                    store_failed_error(
                        "MOD_CAPABILITY_POLICY_STORE_INVALID_ARGS",
                        format_hint,
                        &format!("invalid u64 value `{value}` for `--to`"),
                    )
                })?;
                to_seq = Some(seq);
            }
            "--fail-on-change" => fail_on_change = true,
            "--fail-on-risk-escalation" => fail_on_risk_escalation = true,
            "--fail-on-dangerous-grant" => fail_on_dangerous_grant = true,
            "--format" => {
                i += 1;
                let value = require_arg_value(args, i, "--format", format_hint)?;
                format = ModCapabilityPolicyStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error(
                        "MOD_CAPABILITY_POLICY_STORE_INVALID_ARGS",
                        format_hint,
                        &msg,
                    )
                })?;
            }
            "--json" => format = ModCapabilityPolicyStoreOutputFormat::Json,
            "--ron" => format = ModCapabilityPolicyStoreOutputFormat::Ron,
            "--out" => {
                i += 1;
                let value = require_arg_value(args, i, "--out", format_hint)?;
                out_path = Some(PathBuf::from(value));
            }
            arg if arg.starts_with('-') => {
                return Err(store_failed_error(
                    "MOD_CAPABILITY_POLICY_STORE_INVALID_ARGS",
                    format_hint,
                    &format!("unknown flag `{arg}` for `mod-capability-policy-store diff`"),
                ));
            }
            positional => {
                set_store_dir(&mut store_dir, positional, format_hint)?;
            }
        }
        i += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "MOD_CAPABILITY_POLICY_STORE_MISSING_STORE_DIR",
            format,
            "missing required `<store_dir>` or `--store <store_dir>`",
        ));
    };
    let Some(from_seq) = from_seq else {
        return Err(store_failed_error(
            "MOD_CAPABILITY_POLICY_STORE_MISSING_FROM",
            format,
            "missing required `--from <seq>`",
        ));
    };
    let Some(to_seq) = to_seq else {
        return Err(store_failed_error(
            "MOD_CAPABILITY_POLICY_STORE_MISSING_TO",
            format,
            "missing required `--to <seq>`",
        ));
    };

    let options = ModCapabilityPolicyStoreDiffOptions {
        store_dir,
        from_seq,
        to_seq,
        fail_on_change,
        fail_on_risk_escalation,
        fail_on_dangerous_grant,
        format,
        out_path,
    };
    diff_mod_capability_policy_store_cli(&options).map(|(_, rendered)| rendered)
}

fn run_audit_cli(args: &[String]) -> Result<String, HubError> {
    let format_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut max_risk: Option<ModCapabilityRiskLevel> = None;
    let mut require_approved = false;
    let mut fail_on_blocked = false;
    let mut fail_on_dangerous_grant = false;
    let mut fail_on_warnings = false;
    let mut format = ModCapabilityPolicyStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                i += 1;
                let value = require_arg_value(args, i, "--store", format_hint)?;
                set_store_dir(&mut store_dir, value, format_hint)?;
            }
            "--max-risk" => {
                i += 1;
                let value = require_arg_value(args, i, "--max-risk", format_hint)?;
                max_risk = Some(ModCapabilityRiskLevel::parse_cli(value).map_err(|msg| {
                    store_failed_error(
                        "MOD_CAPABILITY_POLICY_STORE_INVALID_ARGS",
                        format_hint,
                        &msg,
                    )
                })?);
            }
            "--require-approved" => require_approved = true,
            "--fail-on-blocked" => fail_on_blocked = true,
            "--fail-on-dangerous-grant" => fail_on_dangerous_grant = true,
            "--fail-on-warnings" => fail_on_warnings = true,
            "--format" => {
                i += 1;
                let value = require_arg_value(args, i, "--format", format_hint)?;
                format = ModCapabilityPolicyStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error(
                        "MOD_CAPABILITY_POLICY_STORE_INVALID_ARGS",
                        format_hint,
                        &msg,
                    )
                })?;
            }
            "--json" => format = ModCapabilityPolicyStoreOutputFormat::Json,
            "--ron" => format = ModCapabilityPolicyStoreOutputFormat::Ron,
            "--out" => {
                i += 1;
                let value = require_arg_value(args, i, "--out", format_hint)?;
                out_path = Some(PathBuf::from(value));
            }
            arg if arg.starts_with('-') => {
                return Err(store_failed_error(
                    "MOD_CAPABILITY_POLICY_STORE_INVALID_ARGS",
                    format_hint,
                    &format!("unknown flag `{arg}` for `mod-capability-policy-store audit`"),
                ));
            }
            positional => {
                set_store_dir(&mut store_dir, positional, format_hint)?;
            }
        }
        i += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "MOD_CAPABILITY_POLICY_STORE_MISSING_STORE_DIR",
            format,
            "missing required `<store_dir>` or `--store <store_dir>`",
        ));
    };

    let options = ModCapabilityPolicyStoreAuditOptions {
        store_dir,
        max_risk,
        require_approved,
        fail_on_blocked,
        fail_on_dangerous_grant,
        fail_on_warnings,
        format,
        out_path,
    };
    audit_mod_capability_policy_store_cli(&options).map(|(_, rendered)| rendered)
}

fn run_prune_cli(args: &[String]) -> Result<String, HubError> {
    let format_hint = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut max_history = MOD_CAPABILITY_POLICY_PATCH_DEFAULT_MAX_HISTORY;
    let mut max_quarantine = MOD_CAPABILITY_POLICY_PATCH_DEFAULT_MAX_QUARANTINE;
    let mut clean_tmp = false;
    let mut dry_run = false;
    let mut format = ModCapabilityPolicyStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                i += 1;
                let value = require_arg_value(args, i, "--store", format_hint)?;
                set_store_dir(&mut store_dir, value, format_hint)?;
            }
            "--max-history" => {
                i += 1;
                let value = require_arg_value(args, i, "--max-history", format_hint)?;
                max_history = value.parse::<usize>().map_err(|_| {
                    store_failed_error(
                        "MOD_CAPABILITY_POLICY_STORE_INVALID_ARGS",
                        format_hint,
                        &format!("invalid usize value `{value}` for `--max-history`"),
                    )
                })?;
            }
            "--max-quarantine" => {
                i += 1;
                let value = require_arg_value(args, i, "--max-quarantine", format_hint)?;
                max_quarantine = value.parse::<usize>().map_err(|_| {
                    store_failed_error(
                        "MOD_CAPABILITY_POLICY_STORE_INVALID_ARGS",
                        format_hint,
                        &format!("invalid usize value `{value}` for `--max-quarantine`"),
                    )
                })?;
            }
            "--clean-tmp" => clean_tmp = true,
            "--dry-run" => dry_run = true,
            "--format" => {
                i += 1;
                let value = require_arg_value(args, i, "--format", format_hint)?;
                format = ModCapabilityPolicyStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error(
                        "MOD_CAPABILITY_POLICY_STORE_INVALID_ARGS",
                        format_hint,
                        &msg,
                    )
                })?;
            }
            "--json" => format = ModCapabilityPolicyStoreOutputFormat::Json,
            "--ron" => format = ModCapabilityPolicyStoreOutputFormat::Ron,
            "--out" => {
                i += 1;
                let value = require_arg_value(args, i, "--out", format_hint)?;
                out_path = Some(PathBuf::from(value));
            }
            arg if arg.starts_with('-') => {
                return Err(store_failed_error(
                    "MOD_CAPABILITY_POLICY_STORE_INVALID_ARGS",
                    format_hint,
                    &format!("unknown flag `{arg}` for `mod-capability-policy-store prune`"),
                ));
            }
            positional => {
                set_store_dir(&mut store_dir, positional, format_hint)?;
            }
        }
        i += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(store_failed_error(
            "MOD_CAPABILITY_POLICY_STORE_MISSING_STORE_DIR",
            format,
            "missing required `<store_dir>` or `--store <store_dir>`",
        ));
    };

    let options = ModCapabilityPolicyStorePruneOptions {
        store_dir,
        max_history,
        max_quarantine,
        clean_tmp,
        dry_run,
        format,
        out_path,
    };
    prune_mod_capability_policy_store_cli(&options).map(|(_, rendered)| rendered)
}

fn require_arg_value<'a>(
    args: &'a [String],
    index: usize,
    flag: &str,
    format: ModCapabilityPolicyStoreOutputFormat,
) -> Result<&'a str, HubError> {
    args.get(index).map(String::as_str).ok_or_else(|| {
        store_failed_error(
            "MOD_CAPABILITY_POLICY_STORE_INVALID_ARGS",
            format,
            &format!("missing value for `{flag}`"),
        )
    })
}

fn set_store_dir(
    slot: &mut Option<PathBuf>,
    raw: &str,
    format: ModCapabilityPolicyStoreOutputFormat,
) -> Result<(), HubError> {
    if slot.is_some() {
        return Err(store_failed_error(
            "MOD_CAPABILITY_POLICY_STORE_INVALID_ARGS",
            format,
            "duplicate store directory argument",
        ));
    }
    *slot = Some(PathBuf::from(raw));
    Ok(())
}

fn detect_requested_format(args: &[String]) -> ModCapabilityPolicyStoreOutputFormat {
    let mut format = ModCapabilityPolicyStoreOutputFormat::Text;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => format = ModCapabilityPolicyStoreOutputFormat::Json,
            "--ron" => format = ModCapabilityPolicyStoreOutputFormat::Ron,
            "--format" => {
                if let Some(next) = args.get(i + 1)
                    && let Ok(parsed) = ModCapabilityPolicyStoreOutputFormat::parse(next)
                {
                    format = parsed;
                }
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    format
}

fn resolve_store_dir(path: &Path) -> PathBuf {
    let nested = path.join(MOD_CAPABILITY_POLICY_PATCH_STORE_DIR_NAME);
    let has_direct_layout = path
        .join(MOD_CAPABILITY_POLICY_PATCH_ACTIVE_FILE_NAME)
        .exists()
        || path
            .join(MOD_CAPABILITY_POLICY_PATCH_HISTORY_DIR_NAME)
            .is_dir()
        || path
            .join(MOD_CAPABILITY_POLICY_PATCH_QUARANTINE_DIR_NAME)
            .is_dir();
    if !has_direct_layout && nested.is_dir() {
        nested
    } else {
        path.to_path_buf()
    }
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_CAPABILITY_POLICY_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn store_corrupted_error(
    code: &'static str,
    format: ModCapabilityPolicyStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::ModCapabilityPolicyStoreCorrupted {
        code,
        report: render_error_report(
            code,
            EXIT_MOD_CAPABILITY_POLICY_STORE_CORRUPTED,
            message,
            format,
        ),
    }
}

fn store_not_found_error(
    code: &'static str,
    format: ModCapabilityPolicyStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::ModCapabilityPolicyStoreNotFound {
        code,
        report: render_error_report(
            code,
            EXIT_MOD_CAPABILITY_POLICY_STORE_NOT_FOUND,
            message,
            format,
        ),
    }
}

fn store_failed_error(
    code: &'static str,
    format: ModCapabilityPolicyStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::ModCapabilityPolicyStoreFailed {
        code,
        report: render_error_report(
            code,
            EXIT_MOD_CAPABILITY_POLICY_STORE_FAILED,
            message,
            format,
        ),
    }
}

fn render_error_report(
    code: &str,
    exit_code: u8,
    message: &str,
    format: ModCapabilityPolicyStoreOutputFormat,
) -> String {
    match format {
        ModCapabilityPolicyStoreOutputFormat::Text => {
            format!("error[{code}] (exit {exit_code}): {message}")
        }
        ModCapabilityPolicyStoreOutputFormat::Json => {
            let mut out = String::with_capacity(256);
            out.push_str("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {},",
                MOD_CAPABILITY_POLICY_STORE_CLI_JSON_SCHEMA_VERSION
            );
            out.push_str("  \"ok\": false,\n");
            let _ = writeln!(out, "  \"exit_code\": {exit_code},");
            out.push_str("  \"error_code\": ");
            write_json_str(&mut out, code);
            out.push_str(",\n");
            out.push_str("  \"message\": ");
            write_json_str(&mut out, message);
            out.push('\n');
            out.push_str("}\n");
            out
        }
        ModCapabilityPolicyStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(256);
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {},",
                MOD_CAPABILITY_POLICY_STORE_CLI_JSON_SCHEMA_VERSION
            );
            out.push_str("    ok: false,\n");
            let _ = writeln!(out, "    exit_code: {exit_code},");
            out.push_str("    error_code: ");
            write_ron_str(&mut out, code);
            out.push_str(",\n");
            out.push_str("    message: ");
            write_ron_str(&mut out, message);
            out.push_str(",\n");
            out.push_str(")\n");
            out
        }
    }
}

fn write_report_file_atomic(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "failed to create parent directory `{}`: {err}",
                normalize_display_path(parent)
            )
        })?;
    }
    let counter = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("report");
    let temp_name =
        format!(".{file_name}.{pid}.{counter}{MOD_CAPABILITY_POLICY_PATCH_TEMP_SUFFIX}");
    let temp_path = path
        .parent()
        .map_or_else(|| PathBuf::from(&temp_name), |p| p.join(&temp_name));

    let mut file = fs::File::create(&temp_path).map_err(|err| {
        format!(
            "failed to create temp file `{}`: {err}",
            normalize_display_path(&temp_path)
        )
    })?;
    if let Err(err) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
    {
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "failed to write temp file `{}`: {err}",
            normalize_display_path(&temp_path)
        ));
    }
    drop(file);

    if let Err(err) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "failed to atomically replace `{}`: {err}",
            normalize_display_path(path)
        ));
    }
    Ok(())
}

struct ScannedStore {
    active_present: bool,
    active_snapshot: Option<ModCapabilityPolicyPatchSnapshot>,
    active_error: Option<String>,
    backup_present: bool,
    backup_valid: bool,
    backup_error: Option<String>,
    history_items: Vec<ModCapabilityPolicyStoreHistoryItem>,
    valid_history_snapshots: BTreeMap<u64, ModCapabilityPolicyPatchSnapshot>,
    quarantine_files: Vec<String>,
    residual_tmp_files: Vec<String>,
    issues: Vec<String>,
}

fn read_snapshot_file(
    path: &Path,
    expected_seq: Option<u64>,
) -> Result<ModCapabilityPolicyPatchSnapshot, String> {
    let bytes = fs::read(path)
        .map_err(|err| format!("failed to read `{}`: {err}", normalize_display_path(path)))?;
    if bytes.len() > MOD_CAPABILITY_POLICY_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "file `{}` size {} exceeds max {} bytes",
            normalize_display_path(path),
            bytes.len(),
            MOD_CAPABILITY_POLICY_PATCH_MAX_PAYLOAD_BYTES
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|err| {
        format!(
            "invalid UTF-8 in `{}` at byte {}: {err}",
            normalize_display_path(path),
            err.valid_up_to()
        )
    })?;
    let snapshot = parse_mod_capability_policy_patch_snapshot_str(text)?;
    if let Some(seq) = expected_seq
        && snapshot.snapshot_seq != seq
    {
        return Err(format!(
            "snapshot_seq mismatch in `{}`: filename expects {seq}, snapshot contains {}",
            normalize_display_path(path),
            snapshot.snapshot_seq
        ));
    }
    Ok(snapshot)
}

fn scan_store(store_dir: &Path) -> Result<ScannedStore, String> {
    let mut issues = Vec::new();

    let active_path = store_dir.join(MOD_CAPABILITY_POLICY_PATCH_ACTIVE_FILE_NAME);
    let active_present = active_path.exists();
    let (active_snapshot, active_error) = if active_present {
        match read_snapshot_file(&active_path, None) {
            Ok(snap) => (Some(snap), None),
            Err(err) => {
                issues.push(format!("active snapshot corrupted: {err}"));
                (None, Some(err))
            }
        }
    } else {
        (None, None)
    };

    let backup_path = backup_path_for(&active_path);
    let backup_present = backup_path.exists();
    let (backup_valid, backup_error) = if backup_present {
        match read_snapshot_file(&backup_path, None) {
            Ok(_) => (true, None),
            Err(err) => {
                issues.push(format!("backup snapshot corrupted: {err}"));
                (false, Some(err))
            }
        }
    } else {
        (false, None)
    };

    let mut history_entries: Vec<(u64, String, PathBuf)> = Vec::new();
    let history_dir = store_dir.join(MOD_CAPABILITY_POLICY_PATCH_HISTORY_DIR_NAME);
    if history_dir.is_dir() {
        let dir_iter = fs::read_dir(&history_dir).map_err(|err| {
            format!(
                "failed to read history directory `{}`: {err}",
                normalize_display_path(&history_dir)
            )
        })?;
        for entry_res in dir_iter {
            let entry = entry_res.map_err(|err| format!("failed to read history entry: {err}"))?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(seq) = parse_mod_capability_policy_history_sequence(&name) {
                history_entries.push((seq, name, path));
            }
        }
    }
    history_entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut history_items = Vec::with_capacity(history_entries.len());
    let mut valid_history_snapshots = BTreeMap::new();
    let mut patch_id_to_seq: BTreeMap<String, u64> = BTreeMap::new();

    for (file_seq, file_name, path) in history_entries {
        match read_snapshot_file(&path, Some(file_seq)) {
            Ok(snap) => {
                if let Some(&prev_seq) = patch_id_to_seq.get(&snap.patch_id) {
                    issues.push(format!(
                        "duplicate patch_id `{}` across history seq {prev_seq} and seq {file_seq}",
                        snap.patch_id
                    ));
                } else {
                    patch_id_to_seq.insert(snap.patch_id.clone(), file_seq);
                }
                let summary = ModCapabilityPolicyPatchSummary::from_snapshot(&snap);
                valid_history_snapshots.insert(file_seq, snap);
                history_items.push(ModCapabilityPolicyStoreHistoryItem {
                    file_name,
                    file_seq,
                    valid: true,
                    summary: Some(summary),
                    error: None,
                });
            }
            Err(err) => {
                issues.push(format!("history snapshot `{file_name}` corrupted: {err}"));
                history_items.push(ModCapabilityPolicyStoreHistoryItem {
                    file_name,
                    file_seq,
                    valid: false,
                    summary: None,
                    error: Some(err),
                });
            }
        }
    }

    if let Some(active) = &active_snapshot
        && let Some(hist) = valid_history_snapshots.get(&active.snapshot_seq)
        && hist.content_blake3_hex != active.content_blake3_hex
    {
        issues.push(format!(
            "active snapshot seq {} digest `{}` mismatches history digest `{}`",
            active.snapshot_seq, active.content_blake3_hex, hist.content_blake3_hex
        ));
    }

    let mut quarantine_files = Vec::new();
    let quarantine_dir = store_dir.join(MOD_CAPABILITY_POLICY_PATCH_QUARANTINE_DIR_NAME);
    if quarantine_dir.is_dir() {
        let dir_iter = fs::read_dir(&quarantine_dir).map_err(|err| {
            format!(
                "failed to read quarantine directory `{}`: {err}",
                normalize_display_path(&quarantine_dir)
            )
        })?;
        for entry_res in dir_iter {
            let entry =
                entry_res.map_err(|err| format!("failed to read quarantine entry: {err}"))?;
            let path = entry.path();
            if path.is_file() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.ends_with(MOD_CAPABILITY_POLICY_PATCH_TEMP_SUFFIX) {
                    quarantine_files.push(name);
                }
            }
        }
    }
    quarantine_files.sort();

    let residual_tmp_files = collect_residual_tmp_files(store_dir)?;

    Ok(ScannedStore {
        active_present,
        active_snapshot,
        active_error,
        backup_present,
        backup_valid,
        backup_error,
        history_items,
        valid_history_snapshots,
        quarantine_files,
        residual_tmp_files,
        issues,
    })
}

fn collect_residual_tmp_files(store_dir: &Path) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    let dirs: [(&str, PathBuf); 3] = [
        ("", store_dir.to_path_buf()),
        (
            MOD_CAPABILITY_POLICY_PATCH_HISTORY_DIR_NAME,
            store_dir.join(MOD_CAPABILITY_POLICY_PATCH_HISTORY_DIR_NAME),
        ),
        (
            MOD_CAPABILITY_POLICY_PATCH_QUARANTINE_DIR_NAME,
            store_dir.join(MOD_CAPABILITY_POLICY_PATCH_QUARANTINE_DIR_NAME),
        ),
    ];
    for (prefix, dir) in dirs {
        if !dir.is_dir() {
            continue;
        }
        let entries = fs::read_dir(&dir).map_err(|err| {
            format!(
                "failed to scan directory `{}` for temp files: {err}",
                normalize_display_path(&dir)
            )
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|err| format!("failed to read dir entry: {err}"))?;
            if entry.path().is_file() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.ends_with(MOD_CAPABILITY_POLICY_PATCH_TEMP_SUFFIX) {
                    if prefix.is_empty() {
                        found.push(name);
                    } else {
                        found.push(format!("{prefix}/{name}"));
                    }
                }
            }
        }
    }
    found.sort();
    Ok(found)
}

fn determine_integrity_status(scanned: &ScannedStore) -> ModCapabilityPolicyStoreIntegrityStatus {
    let has_any_corruption = !scanned.issues.is_empty()
        || (scanned.active_present && scanned.active_snapshot.is_none())
        || (scanned.backup_present && !scanned.backup_valid)
        || scanned.history_items.iter().any(|item| !item.valid);
    if has_any_corruption {
        ModCapabilityPolicyStoreIntegrityStatus::Corrupted
    } else if !scanned.active_present && scanned.history_items.is_empty() {
        ModCapabilityPolicyStoreIntegrityStatus::Empty
    } else {
        ModCapabilityPolicyStoreIntegrityStatus::Healthy
    }
}

fn build_inspect_report(store_dir: &Path) -> Result<ModCapabilityPolicyStoreInspectReport, String> {
    let scanned = scan_store(store_dir)?;
    let integrity_status = determine_integrity_status(&scanned);
    let valid_history_count = scanned.history_items.iter().filter(|i| i.valid).count();
    let corrupted_history_count = scanned.history_items.len() - valid_history_count;
    let active_summary = scanned
        .active_snapshot
        .as_ref()
        .map(ModCapabilityPolicyPatchSummary::from_snapshot);
    let mut report = ModCapabilityPolicyStoreInspectReport {
        store_dir: normalize_display_path(store_dir),
        integrity_status,
        active_present: scanned.active_present,
        active_valid: scanned.active_snapshot.is_some(),
        active_summary,
        active_error: scanned.active_error,
        backup_present: scanned.backup_present,
        backup_valid: scanned.backup_valid,
        backup_error: scanned.backup_error,
        history_items: scanned.history_items,
        valid_history_count,
        corrupted_history_count,
        quarantine_files: scanned.quarantine_files,
        residual_tmp_files: scanned.residual_tmp_files,
        issues: scanned.issues,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_inspect_report_digest(&report);
    Ok(report)
}

fn build_verify_report(
    store_dir: &Path,
    strict: bool,
    target_seq: Option<u64>,
) -> Result<(ModCapabilityPolicyStoreVerifyReport, bool), String> {
    let scanned = scan_store(store_dir)?;
    let mut issues = Vec::new();
    let mut checked_file_count = 0usize;
    let mut valid_file_count = 0usize;
    let mut failed_file_count = 0usize;
    let mut missing_target = false;

    if let Some(seq) = target_seq {
        if let Some(item) = scanned.history_items.iter().find(|i| i.file_seq == seq) {
            checked_file_count += 1;
            if item.valid {
                valid_file_count += 1;
            } else {
                failed_file_count += 1;
                if let Some(err) = &item.error {
                    issues.push(format!("history seq {seq} failed verification: {err}"));
                }
            }
        } else if let Some(active) = &scanned.active_snapshot
            && active.snapshot_seq == seq
        {
            checked_file_count += 1;
            valid_file_count += 1;
        } else {
            missing_target = true;
            issues.push(format!("target snapshot seq {seq} not found in store"));
        }
    } else {
        if scanned.active_present {
            checked_file_count += 1;
            if scanned.active_snapshot.is_some() {
                valid_file_count += 1;
            } else {
                failed_file_count += 1;
            }
        }
        if scanned.backup_present {
            checked_file_count += 1;
            if scanned.backup_valid {
                valid_file_count += 1;
            } else {
                failed_file_count += 1;
            }
        }
        for item in &scanned.history_items {
            checked_file_count += 1;
            if item.valid {
                valid_file_count += 1;
            } else {
                failed_file_count += 1;
            }
        }
        issues.extend(scanned.issues.iter().cloned());
        if strict {
            if !scanned.active_present && scanned.history_items.is_empty() {
                issues.push("strict verification failed: store is empty".to_owned());
            }
            if !scanned.quarantine_files.is_empty() {
                issues.push(format!(
                    "strict verification failed: {} quarantined file(s) present",
                    scanned.quarantine_files.len()
                ));
            }
            if !scanned.residual_tmp_files.is_empty() {
                issues.push(format!(
                    "strict verification failed: {} residual .tmp file(s) present",
                    scanned.residual_tmp_files.len()
                ));
            }
        }
    }

    let verified = !missing_target && failed_file_count == 0 && issues.is_empty();
    let mut report = ModCapabilityPolicyStoreVerifyReport {
        store_dir: normalize_display_path(store_dir),
        strict,
        target_seq,
        verified,
        checked_file_count,
        valid_file_count,
        failed_file_count,
        quarantine_file_count: scanned.quarantine_files.len(),
        residual_tmp_count: scanned.residual_tmp_files.len(),
        issues,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_verify_report_digest(&report);
    Ok((report, missing_target))
}

fn load_snapshot_for_seq(
    store_dir: &Path,
    seq: u64,
    format: ModCapabilityPolicyStoreOutputFormat,
) -> Result<ModCapabilityPolicyPatchSnapshot, HubError> {
    let history_path = store_dir
        .join(MOD_CAPABILITY_POLICY_PATCH_HISTORY_DIR_NAME)
        .join(mod_capability_policy_history_file_name(seq));
    if history_path.exists() {
        return read_snapshot_file(&history_path, Some(seq)).map_err(|msg| {
            store_corrupted_error(
                "MOD_CAPABILITY_POLICY_STORE_SNAPSHOT_CORRUPTED",
                format,
                &msg,
            )
        });
    }
    let active_path = store_dir.join(MOD_CAPABILITY_POLICY_PATCH_ACTIVE_FILE_NAME);
    if active_path.exists()
        && let Ok(active) = read_snapshot_file(&active_path, None)
        && active.snapshot_seq == seq
    {
        return Ok(active);
    }
    Err(store_not_found_error(
        "MOD_CAPABILITY_POLICY_STORE_SEQ_NOT_FOUND",
        format,
        &format!("snapshot seq {seq} not found in store"),
    ))
}

fn build_audit_report(
    store_dir: &Path,
    options: &ModCapabilityPolicyStoreAuditOptions,
) -> Result<ModCapabilityPolicyStoreAuditReport, String> {
    let scanned = scan_store(store_dir)?;
    let integrity_status = determine_integrity_status(&scanned);
    let valid_history_count = scanned.valid_history_snapshots.len();
    let total_history_count = scanned.history_items.len();
    let corrupted_history_count = total_history_count - valid_history_count;

    let mut transitions = Vec::new();
    let valid_list: Vec<&ModCapabilityPolicyPatchSnapshot> =
        scanned.valid_history_snapshots.values().collect();
    for pair in valid_list.windows(2) {
        let before = pair[0];
        let after = pair[1];
        if let Ok(diff) = compute_mod_capability_policy_patch_diff(before, after) {
            let added_operation_count = diff
                .operation_diffs
                .iter()
                .filter(|d| d.kind == ModCapabilityPolicyPatchDiffKind::Added)
                .count();
            let removed_operation_count = diff
                .operation_diffs
                .iter()
                .filter(|d| d.kind == ModCapabilityPolicyPatchDiffKind::Removed)
                .count();
            let modified_operation_count = diff
                .operation_diffs
                .iter()
                .filter(|d| d.kind == ModCapabilityPolicyPatchDiffKind::Modified)
                .count();
            transitions.push(ModCapabilityPolicyStoreAuditTransition {
                from_seq: diff.from_seq,
                to_seq: diff.to_seq,
                from_patch_id: diff.from_patch_id,
                to_patch_id: diff.to_patch_id,
                from_overall_risk: diff.before_risk,
                to_overall_risk: diff.after_risk,
                from_approval_status: diff.before_approval_status,
                to_approval_status: diff.after_approval_status,
                added_operation_count,
                removed_operation_count,
                modified_operation_count,
                dangerous_grant_delta: diff.dangerous_grant_delta,
                blocking_count_delta: diff.blocking_count_delta,
                risk_escalated: diff.after_risk > diff.before_risk,
                diff_blake3_hex: diff.diff_blake3_hex,
            });
        }
    }

    let evaluated_snapshot = scanned
        .active_snapshot
        .as_ref()
        .or_else(|| scanned.valid_history_snapshots.values().next_back());
    let active_summary = evaluated_snapshot.map(ModCapabilityPolicyPatchSummary::from_snapshot);

    let mut gate_violations = Vec::new();
    if integrity_status == ModCapabilityPolicyStoreIntegrityStatus::Corrupted {
        gate_violations.push("store integrity status is corrupted".to_owned());
    }

    if let Some(summary) = &active_summary {
        if let Some(max_risk) = options.max_risk
            && summary.overall_risk > max_risk
        {
            gate_violations.push(format!(
                "overall_risk `{}` exceeds allowed --max-risk `{}`",
                summary.overall_risk.as_str(),
                max_risk.as_str()
            ));
        }
        if options.require_approved && !summary.approval_status.is_approved() {
            gate_violations.push(format!(
                "approval_status `{}` does not satisfy --require-approved",
                summary.approval_status.as_str()
            ));
        }
        if options.fail_on_blocked
            && (summary.overall_risk == ModCapabilityRiskLevel::Blocked
                || summary.blocking_count > 0
                || summary.approval_status == ModCapabilityApprovalStatus::Rejected)
        {
            gate_violations.push(format!(
                "blocked or rejected policy snapshot detected (risk={}, approval={}, blocking_count={})",
                summary.overall_risk.as_str(),
                summary.approval_status.as_str(),
                summary.blocking_count
            ));
        }
        if options.fail_on_dangerous_grant && summary.dangerous_grant_count > 0 {
            gate_violations.push(format!(
                "dangerous_grant_count {} violates --fail-on-dangerous-grant",
                summary.dangerous_grant_count
            ));
        }
        if options.fail_on_warnings && summary.warning_count > 0 {
            gate_violations.push(format!(
                "warning_count {} violates --fail-on-warnings",
                summary.warning_count
            ));
        }
    } else if options.max_risk.is_some()
        || options.require_approved
        || options.fail_on_blocked
        || options.fail_on_dangerous_grant
        || options.fail_on_warnings
    {
        gate_violations.push("no valid snapshot available to evaluate policy gates".to_owned());
    }

    let policy_gate_passed = gate_violations.is_empty();
    let mut report = ModCapabilityPolicyStoreAuditReport {
        store_dir: normalize_display_path(store_dir),
        integrity_status,
        max_risk: options.max_risk,
        require_approved: options.require_approved,
        fail_on_blocked: options.fail_on_blocked,
        fail_on_dangerous_grant: options.fail_on_dangerous_grant,
        fail_on_warnings: options.fail_on_warnings,
        policy_gate_passed,
        active_summary,
        total_history_count,
        valid_history_count,
        corrupted_history_count,
        quarantine_file_count: scanned.quarantine_files.len(),
        transitions,
        gate_violations,
        issues: scanned.issues,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_audit_report_digest(&report);
    Ok(report)
}

fn execute_prune(
    store_dir: &Path,
    options: &ModCapabilityPolicyStorePruneOptions,
) -> Result<ModCapabilityPolicyStorePruneReport, String> {
    let scanned = scan_store(store_dir)?;
    let protected_active_seq = scanned.active_snapshot.as_ref().map(|s| s.snapshot_seq);

    let history_dir = store_dir.join(MOD_CAPABILITY_POLICY_PATCH_HISTORY_DIR_NAME);
    let mut pruned_history_files = Vec::new();
    let total_history = scanned.history_items.len();
    if total_history > options.max_history {
        let mut to_remove = total_history - options.max_history;
        for item in &scanned.history_items {
            if to_remove == 0 {
                break;
            }
            if protected_active_seq == Some(item.file_seq) {
                continue;
            }
            if !options.dry_run {
                let target = history_dir.join(&item.file_name);
                fs::remove_file(&target).map_err(|err| {
                    format!(
                        "failed to remove history file `{}`: {err}",
                        normalize_display_path(&target)
                    )
                })?;
            }
            pruned_history_files.push(item.file_name.clone());
            to_remove -= 1;
        }
    }
    let retained_history_count = total_history - pruned_history_files.len();

    let quarantine_dir = store_dir.join(MOD_CAPABILITY_POLICY_PATCH_QUARANTINE_DIR_NAME);
    let mut pruned_quarantine_files = Vec::new();
    let total_quarantine = scanned.quarantine_files.len();
    if total_quarantine > options.max_quarantine {
        let remove_count = total_quarantine - options.max_quarantine;
        for name in scanned.quarantine_files.iter().take(remove_count) {
            if !options.dry_run {
                let target = quarantine_dir.join(name);
                fs::remove_file(&target).map_err(|err| {
                    format!(
                        "failed to remove quarantine file `{}`: {err}",
                        normalize_display_path(&target)
                    )
                })?;
            }
            pruned_quarantine_files.push(name.clone());
        }
    }
    let retained_quarantine_count = total_quarantine - pruned_quarantine_files.len();

    let mut cleaned_tmp_files = Vec::new();
    if options.clean_tmp {
        for rel in &scanned.residual_tmp_files {
            if !options.dry_run {
                let target = store_dir.join(rel);
                fs::remove_file(&target).map_err(|err| {
                    format!(
                        "failed to remove residual temp file `{}`: {err}",
                        normalize_display_path(&target)
                    )
                })?;
            }
            cleaned_tmp_files.push(rel.clone());
        }
    }

    let mut report = ModCapabilityPolicyStorePruneReport {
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

pub fn validate_mod_id(id: &str) -> Result<(), String> {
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

pub fn validate_capability_policy_patch_id(patch_id: &str) -> Result<(), String> {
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

pub fn validate_capability_fs_scope(scope: &str) -> Result<(), String> {
    if scope.is_empty() || scope.trim() != scope || scope.len() > MAX_SCOPE_LEN {
        return Err(format!(
            "invalid filesystem scope `{scope}`: must be 1..={MAX_SCOPE_LEN} bytes without surrounding whitespace"
        ));
    }
    if scope.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return Err(format!(
            "invalid filesystem scope `{scope}`: contains NUL or control characters"
        ));
    }
    if scope.contains('*') || scope.contains('?') || scope.contains('[') || scope.contains(']') {
        return Err(format!(
            "invalid filesystem scope `{scope}`: wildcard glob syntax is prohibited"
        ));
    }
    if scope.contains('\\')
        || scope.starts_with('/')
        || scope.ends_with('/')
        || scope.contains("//")
        || scope.contains(':')
    {
        return Err(format!(
            "invalid filesystem scope `{scope}`: absolute paths, backslashes, drive prefixes, and empty segments are prohibited"
        ));
    }
    for segment in scope.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(format!(
                "invalid filesystem scope `{scope}`: prohibited path segment `{segment}`"
            ));
        }
    }
    if scope == "engine/internal"
        || scope.starts_with("engine/internal/")
        || scope == "crash-bundle"
        || scope.starts_with("crash-bundle/")
    {
        return Err(format!(
            "invalid filesystem scope `{scope}`: targets a reserved engine namespace"
        ));
    }
    Ok(())
}

pub fn validate_capability_network_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty() || domain.trim() != domain || domain.len() > MAX_DOMAIN_LEN {
        return Err(format!(
            "invalid network domain `{domain}`: must be 1..={MAX_DOMAIN_LEN} bytes without surrounding whitespace"
        ));
    }
    if domain.contains('*') || domain.contains('?') {
        return Err(format!(
            "invalid network domain `{domain}`: wildcard domains are prohibited"
        ));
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
        return Err(format!(
            "invalid network domain `{domain}`: must be a bare hostname"
        ));
    }
    if domain.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(format!(
            "invalid network domain `{domain}`: must be canonical lowercase"
        ));
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err(format!(
            "invalid network domain `{domain}`: must contain at least two DNS labels"
        ));
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(format!(
                "invalid network domain `{domain}`: each DNS label must be 1..=63 characters"
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "invalid network domain `{domain}`: DNS label `{label}` cannot start or end with `-`"
            ));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!(
                "invalid network domain `{domain}`: DNS label `{label}` contains non-hostname characters"
            ));
        }
    }
    if labels
        .iter()
        .all(|label| label.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!(
            "invalid network domain `{domain}`: numeric IPv4 literals are prohibited"
        ));
    }
    if domain == "localhost"
        || domain.ends_with(".localhost")
        || domain.ends_with(".local")
        || domain.ends_with(".internal")
    {
        return Err(format!(
            "invalid network domain `{domain}`: loopback and local/internal domains are prohibited"
        ));
    }
    Ok(())
}

fn validate_digest_hex(field: &str, value: &str) -> Result<(), String> {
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
    field: &str,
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

fn validate_scope_delta_slice(
    context: &str,
    deltas: &[ModCapabilityScopeDelta],
) -> Result<(), String> {
    let mut prev: Option<&str> = None;
    for item in deltas {
        if let Some(prev_scope) = prev
            && prev_scope >= item.scope.as_str()
        {
            return Err(format!(
                "{context} not in strict canonical order: `{prev_scope}` followed by `{}`",
                item.scope
            ));
        }
        prev = Some(item.scope.as_str());
        validate_capability_fs_scope(&item.scope)?;
    }
    Ok(())
}

fn validate_domain_delta_slice(deltas: &[ModCapabilityDomainDelta]) -> Result<(), String> {
    let mut prev: Option<&str> = None;
    for item in deltas {
        if let Some(prev_domain) = prev
            && prev_domain >= item.domain.as_str()
        {
            return Err(format!(
                "network_domain_deltas not in strict canonical order: `{prev_domain}` followed by `{}`",
                item.domain
            ));
        }
        prev = Some(item.domain.as_str());
        validate_capability_network_domain(&item.domain)?;
    }
    Ok(())
}

fn validate_host_api_delta_slice(deltas: &[ModCapabilityHostApiDelta]) -> Result<(), String> {
    let mut prev: Option<ModCapabilityHostApi> = None;
    for item in deltas {
        if let Some(prev_cap) = prev
            && prev_cap >= item.capability
        {
            return Err(format!(
                "host_capability_deltas not in strict canonical order: `{}` followed by `{}`",
                prev_cap.as_str(),
                item.capability.as_str()
            ));
        }
        prev = Some(item.capability);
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
        None => {
            hasher.write_bytes(&[0]);
        }
    }
}

fn hash_script_budget(hasher: &mut Blake3Hasher, budget: &ModCapabilityScriptBudget) {
    hash_u64(hasher, budget.max_ops_per_tick);
    hash_u64(hasher, budget.max_heap_bytes);
    hash_u64(hasher, budget.max_frame_budget_us);
    hash_u32(hasher, budget.max_call_depth);
}

fn hash_baseline_entry(hasher: &mut Blake3Hasher, entry: &ModCapabilityPolicyBaselineEntry) {
    hash_str(hasher, &entry.mod_id);
    hash_usize(hasher, entry.fs_read_scopes.len());
    for scope in &entry.fs_read_scopes {
        hash_str(hasher, scope);
    }
    hash_usize(hasher, entry.fs_write_scopes.len());
    for scope in &entry.fs_write_scopes {
        hash_str(hasher, scope);
    }
    hash_usize(hasher, entry.network_domain_allowlist.len());
    for domain in &entry.network_domain_allowlist {
        hash_str(hasher, domain);
    }
    hash_script_budget(hasher, &entry.script_budget);
    hash_usize(hasher, entry.host_capabilities.len());
    for cap in &entry.host_capabilities {
        hash_str(hasher, cap.as_str());
    }
}

fn hash_patch_operation(hasher: &mut Blake3Hasher, op: &ModCapabilityPolicyPatchOp) {
    hash_str(hasher, &op.mod_id);
    hash_str(hasher, op.op_kind.as_str());
    match &op.added_entry {
        Some(entry) => {
            hasher.write_bytes(&[1]);
            hash_baseline_entry(hasher, entry);
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
    match &op.removed_entry {
        Some(entry) => {
            hasher.write_bytes(&[1]);
            hash_baseline_entry(hasher, entry);
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
    hash_usize(hasher, op.fs_read_deltas.len());
    for delta in &op.fs_read_deltas {
        hash_str(hasher, delta.op.as_str());
        hash_str(hasher, &delta.scope);
    }
    hash_usize(hasher, op.fs_write_deltas.len());
    for delta in &op.fs_write_deltas {
        hash_str(hasher, delta.op.as_str());
        hash_str(hasher, &delta.scope);
    }
    hash_usize(hasher, op.network_domain_deltas.len());
    for delta in &op.network_domain_deltas {
        hash_str(hasher, delta.op.as_str());
        hash_str(hasher, &delta.domain);
    }
    match &op.script_budget_delta {
        Some(bd) => {
            hasher.write_bytes(&[1]);
            hash_script_budget(hasher, &bd.previous);
            hash_script_budget(hasher, &bd.next);
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
    hash_usize(hasher, op.host_capability_deltas.len());
    for delta in &op.host_capability_deltas {
        hash_str(hasher, delta.op.as_str());
        hash_str(hasher, delta.capability.as_str());
    }
    hash_str(hasher, &op.rationale);
}

fn hash_preflight_audit(hasher: &mut Blake3Hasher, audit: &ModCapabilityPreflightAudit) {
    hash_str(hasher, &audit.auditor_id);
    hash_u64(hasher, audit.audit_epoch);
    hash_str(hasher, audit.overall_risk.as_str());
    hash_str(hasher, audit.approval_status.as_str());
    hash_usize(hasher, audit.approved_dangerous_grants.len());
    for (mod_id, caps) in &audit.approved_dangerous_grants {
        hash_str(hasher, mod_id);
        hash_usize(hasher, caps.len());
        for cap in caps {
            hash_str(hasher, cap.as_str());
        }
    }
    hash_usize(hasher, audit.blocking_findings.len());
    for finding in &audit.blocking_findings {
        hash_str(hasher, &finding.code);
        hash_opt_str(hasher, finding.mod_id.as_deref());
        hash_str(hasher, &finding.field);
        hash_str(hasher, &finding.detail);
    }
    hash_usize(hasher, audit.warnings.len());
    for warning in &audit.warnings {
        hash_str(hasher, warning);
    }
    hash_u32(hasher, audit.mods_added);
    hash_u32(hasher, audit.mods_removed);
    hash_u32(hasher, audit.mods_modified);
    hash_u32(hasher, audit.dangerous_grant_count);
    hash_u32(hasher, audit.blocking_count);
}

fn hash_summary(hasher: &mut Blake3Hasher, summary: &ModCapabilityPolicyPatchSummary) {
    hash_u32(hasher, summary.schema_version);
    hash_u64(hasher, summary.snapshot_seq);
    hash_u64(hasher, summary.logical_patch_version);
    hash_str(hasher, &summary.patch_id);
    hash_str(hasher, &summary.base_manifest_blake3_hex);
    hash_str(hasher, &summary.target_manifest_blake3_hex);
    hash_usize(hasher, summary.baseline_count);
    hash_usize(hasher, summary.operation_count);
    hash_str(hasher, summary.overall_risk.as_str());
    hash_str(hasher, summary.approval_status.as_str());
    hash_u32(hasher, summary.dangerous_grant_count);
    hash_u32(hasher, summary.blocking_count);
    hash_usize(hasher, summary.warning_count);
    hash_str(hasher, &summary.payload_blake3_hex);
    hash_str(hasher, &summary.content_blake3_hex);
}

fn compute_inspect_report_digest(report: &ModCapabilityPolicyStoreInspectReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_CAPABILITY_POLICY_STORE_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "inspect");
    hash_str(&mut hasher, report.integrity_status.as_str());
    hasher.write_bytes(&[
        u8::from(report.active_present),
        u8::from(report.active_valid),
    ]);
    if let Some(summary) = &report.active_summary {
        hasher.write_bytes(&[1]);
        hash_summary(&mut hasher, summary);
    } else {
        hasher.write_bytes(&[0]);
    }
    hash_opt_str(&mut hasher, report.active_error.as_deref());
    hasher.write_bytes(&[
        u8::from(report.backup_present),
        u8::from(report.backup_valid),
    ]);
    hash_opt_str(&mut hasher, report.backup_error.as_deref());
    hash_usize(&mut hasher, report.history_items.len());
    for item in &report.history_items {
        hash_str(&mut hasher, &item.file_name);
        hash_u64(&mut hasher, item.file_seq);
        hasher.write_bytes(&[u8::from(item.valid)]);
        if let Some(summary) = &item.summary {
            hasher.write_bytes(&[1]);
            hash_summary(&mut hasher, summary);
        } else {
            hasher.write_bytes(&[0]);
        }
        hash_opt_str(&mut hasher, item.error.as_deref());
    }
    hash_usize(&mut hasher, report.quarantine_files.len());
    for name in &report.quarantine_files {
        hash_str(&mut hasher, name);
    }
    hash_usize(&mut hasher, report.residual_tmp_files.len());
    for name in &report.residual_tmp_files {
        hash_str(&mut hasher, name);
    }
    hash_usize(&mut hasher, report.issues.len());
    for issue in &report.issues {
        hash_str(&mut hasher, issue);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_verify_report_digest(report: &ModCapabilityPolicyStoreVerifyReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_CAPABILITY_POLICY_STORE_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "verify");
    hasher.write_bytes(&[u8::from(report.strict), u8::from(report.verified)]);
    if let Some(seq) = report.target_seq {
        hasher.write_bytes(&[1]);
        hash_u64(&mut hasher, seq);
    } else {
        hasher.write_bytes(&[0]);
    }
    hash_usize(&mut hasher, report.checked_file_count);
    hash_usize(&mut hasher, report.valid_file_count);
    hash_usize(&mut hasher, report.failed_file_count);
    hash_usize(&mut hasher, report.quarantine_file_count);
    hash_usize(&mut hasher, report.residual_tmp_count);
    hash_usize(&mut hasher, report.issues.len());
    for issue in &report.issues {
        hash_str(&mut hasher, issue);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_diff_report_digest(report: &ModCapabilityPolicyStoreDiffReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_CAPABILITY_POLICY_STORE_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "diff");
    hasher.write_bytes(&[
        u8::from(report.fail_on_change),
        u8::from(report.fail_on_risk_escalation),
        u8::from(report.fail_on_dangerous_grant),
        u8::from(report.changed),
        u8::from(report.risk_escalated),
        u8::from(report.dangerous_grant_increased),
    ]);
    hash_str(&mut hasher, &report.diff.diff_blake3_hex);
    hash_to_hex(&hasher.finalize())
}

fn compute_audit_report_digest(report: &ModCapabilityPolicyStoreAuditReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_CAPABILITY_POLICY_STORE_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "audit");
    hash_str(&mut hasher, report.integrity_status.as_str());
    hash_opt_str(
        &mut hasher,
        report.max_risk.map(ModCapabilityRiskLevel::as_str),
    );
    hasher.write_bytes(&[
        u8::from(report.require_approved),
        u8::from(report.fail_on_blocked),
        u8::from(report.fail_on_dangerous_grant),
        u8::from(report.fail_on_warnings),
        u8::from(report.policy_gate_passed),
    ]);
    if let Some(summary) = &report.active_summary {
        hasher.write_bytes(&[1]);
        hash_summary(&mut hasher, summary);
    } else {
        hasher.write_bytes(&[0]);
    }
    hash_usize(&mut hasher, report.total_history_count);
    hash_usize(&mut hasher, report.valid_history_count);
    hash_usize(&mut hasher, report.corrupted_history_count);
    hash_usize(&mut hasher, report.quarantine_file_count);
    hash_usize(&mut hasher, report.transitions.len());
    for tr in &report.transitions {
        hash_u64(&mut hasher, tr.from_seq);
        hash_u64(&mut hasher, tr.to_seq);
        hash_str(&mut hasher, &tr.diff_blake3_hex);
    }
    hash_usize(&mut hasher, report.gate_violations.len());
    for violation in &report.gate_violations {
        hash_str(&mut hasher, violation);
    }
    hash_usize(&mut hasher, report.issues.len());
    for issue in &report.issues {
        hash_str(&mut hasher, issue);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_prune_report_digest(report: &ModCapabilityPolicyStorePruneReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_CAPABILITY_POLICY_STORE_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "prune");
    hasher.write_bytes(&[u8::from(report.dry_run), u8::from(report.clean_tmp)]);
    hash_usize(&mut hasher, report.max_history);
    hash_usize(&mut hasher, report.max_quarantine);
    if let Some(seq) = report.protected_active_seq {
        hasher.write_bytes(&[1]);
        hash_u64(&mut hasher, seq);
    } else {
        hasher.write_bytes(&[0]);
    }
    hash_usize(&mut hasher, report.pruned_history_files.len());
    for name in &report.pruned_history_files {
        hash_str(&mut hasher, name);
    }
    hash_usize(&mut hasher, report.retained_history_count);
    hash_usize(&mut hasher, report.pruned_quarantine_files.len());
    for name in &report.pruned_quarantine_files {
        hash_str(&mut hasher, name);
    }
    hash_usize(&mut hasher, report.retained_quarantine_count);
    hash_usize(&mut hasher, report.cleaned_tmp_files.len());
    for name in &report.cleaned_tmp_files {
        hash_str(&mut hasher, name);
    }
    hash_to_hex(&hasher.finalize())
}

fn write_json_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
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

fn write_ron_str(out: &mut String, value: &str) {
    write_json_str(out, value);
}

fn write_json_str_list(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, item);
    }
    out.push(']');
}

fn write_ron_str_list(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_ron_str(out, item);
    }
    out.push(']');
}

fn write_summary_json(out: &mut String, summary: &ModCapabilityPolicyPatchSummary) {
    out.push('{');
    let _ = write!(
        out,
        "\"schema_version\": {}, \"snapshot_seq\": {}, \"logical_patch_version\": {}, \"patch_id\": ",
        summary.schema_version, summary.snapshot_seq, summary.logical_patch_version
    );
    write_json_str(out, &summary.patch_id);
    out.push_str(", \"base_manifest_blake3_hex\": ");
    write_json_str(out, &summary.base_manifest_blake3_hex);
    out.push_str(", \"target_manifest_blake3_hex\": ");
    write_json_str(out, &summary.target_manifest_blake3_hex);
    let _ = write!(
        out,
        ", \"baseline_count\": {}, \"operation_count\": {}, \"overall_risk\": ",
        summary.baseline_count, summary.operation_count
    );
    write_json_str(out, summary.overall_risk.as_str());
    out.push_str(", \"approval_status\": ");
    write_json_str(out, summary.approval_status.as_str());
    let _ = write!(
        out,
        ", \"dangerous_grant_count\": {}, \"blocking_count\": {}, \"warning_count\": {}, \"payload_blake3_hex\": ",
        summary.dangerous_grant_count, summary.blocking_count, summary.warning_count
    );
    write_json_str(out, &summary.payload_blake3_hex);
    out.push_str(", \"content_blake3_hex\": ");
    write_json_str(out, &summary.content_blake3_hex);
    out.push('}');
}

fn write_summary_ron(out: &mut String, summary: &ModCapabilityPolicyPatchSummary) {
    out.push('(');
    let _ = write!(
        out,
        "schema_version: {}, snapshot_seq: {}, logical_patch_version: {}, patch_id: ",
        summary.schema_version, summary.snapshot_seq, summary.logical_patch_version
    );
    write_ron_str(out, &summary.patch_id);
    out.push_str(", base_manifest_blake3_hex: ");
    write_ron_str(out, &summary.base_manifest_blake3_hex);
    out.push_str(", target_manifest_blake3_hex: ");
    write_ron_str(out, &summary.target_manifest_blake3_hex);
    let _ = write!(
        out,
        ", baseline_count: {}, operation_count: {}, overall_risk: {}, approval_status: {}, dangerous_grant_count: {}, blocking_count: {}, warning_count: {}, payload_blake3_hex: ",
        summary.baseline_count,
        summary.operation_count,
        summary.overall_risk.as_str(),
        summary.approval_status.as_str(),
        summary.dangerous_grant_count,
        summary.blocking_count,
        summary.warning_count
    );
    write_ron_str(out, &summary.payload_blake3_hex);
    out.push_str(", content_blake3_hex: ");
    write_ron_str(out, &summary.content_blake3_hex);
    out.push(')');
}

fn render_inspect_report(
    report: &ModCapabilityPolicyStoreInspectReport,
    format: ModCapabilityPolicyStoreOutputFormat,
) -> String {
    let ok = report.integrity_status != ModCapabilityPolicyStoreIntegrityStatus::Corrupted;
    let exit_code = if ok {
        EXIT_OK
    } else {
        EXIT_MOD_CAPABILITY_POLICY_STORE_CORRUPTED
    };
    match format {
        ModCapabilityPolicyStoreOutputFormat::Text => {
            let mut out = String::with_capacity(512);
            let _ = writeln!(out, "mod-capability-policy-store inspect");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "integrity_status: {}",
                report.integrity_status.as_str()
            );
            let _ = writeln!(
                out,
                "active: present={} valid={}",
                report.active_present, report.active_valid
            );
            if let Some(summary) = &report.active_summary {
                let _ = writeln!(
                    out,
                    "active_snapshot: seq={} version={} patch_id={} risk={} approval={} ops={} dangerous_grants={} blocking={} warnings={} content_blake3={}",
                    summary.snapshot_seq,
                    summary.logical_patch_version,
                    summary.patch_id,
                    summary.overall_risk.as_str(),
                    summary.approval_status.as_str(),
                    summary.operation_count,
                    summary.dangerous_grant_count,
                    summary.blocking_count,
                    summary.warning_count,
                    summary.content_blake3_hex
                );
            }
            if let Some(err) = &report.active_error {
                let _ = writeln!(out, "active_error: {err}");
            }
            let _ = writeln!(
                out,
                "backup: present={} valid={}",
                report.backup_present, report.backup_valid
            );
            let _ = writeln!(
                out,
                "history: total={} valid={} corrupted={}",
                report.history_items.len(),
                report.valid_history_count,
                report.corrupted_history_count
            );
            let _ = writeln!(out, "quarantine_files: {}", report.quarantine_files.len());
            let _ = writeln!(
                out,
                "residual_tmp_files: {}",
                report.residual_tmp_files.len()
            );
            for issue in &report.issues {
                let _ = writeln!(out, "issue: {issue}");
            }
            let _ = writeln!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        ModCapabilityPolicyStoreOutputFormat::Json => {
            let mut out = String::with_capacity(1024);
            out.push_str("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {},",
                MOD_CAPABILITY_POLICY_STORE_CLI_JSON_SCHEMA_VERSION
            );
            out.push_str("  \"command\": \"inspect\",\n");
            let _ = writeln!(out, "  \"ok\": {ok},");
            let _ = writeln!(out, "  \"exit_code\": {exit_code},");
            out.push_str("  \"store_dir\": ");
            write_json_str(&mut out, &report.store_dir);
            out.push_str(",\n");
            out.push_str("  \"integrity_status\": ");
            write_json_str(&mut out, report.integrity_status.as_str());
            out.push_str(",\n");
            let _ = writeln!(out, "  \"active_present\": {},", report.active_present);
            let _ = writeln!(out, "  \"active_valid\": {},", report.active_valid);
            out.push_str("  \"active_summary\": ");
            if let Some(summary) = &report.active_summary {
                write_summary_json(&mut out, summary);
            } else {
                out.push_str("null");
            }
            out.push_str(",\n");
            out.push_str("  \"active_error\": ");
            match &report.active_error {
                Some(e) => write_json_str(&mut out, e),
                None => out.push_str("null"),
            }
            out.push_str(",\n");
            let _ = writeln!(out, "  \"backup_present\": {},", report.backup_present);
            let _ = writeln!(out, "  \"backup_valid\": {},", report.backup_valid);
            out.push_str("  \"backup_error\": ");
            match &report.backup_error {
                Some(e) => write_json_str(&mut out, e),
                None => out.push_str("null"),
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
            out.push_str("  \"history_items\": [");
            for (idx, item) in report.history_items.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                out.push_str("{\"file_name\": ");
                write_json_str(&mut out, &item.file_name);
                let _ = write!(
                    out,
                    ", \"file_seq\": {}, \"valid\": {}, \"summary\": ",
                    item.file_seq, item.valid
                );
                if let Some(summary) = &item.summary {
                    write_summary_json(&mut out, summary);
                } else {
                    out.push_str("null");
                }
                out.push_str(", \"error\": ");
                match &item.error {
                    Some(e) => write_json_str(&mut out, e),
                    None => out.push_str("null"),
                }
                out.push('}');
            }
            out.push_str("],\n");
            out.push_str("  \"quarantine_files\": ");
            write_json_str_list(&mut out, &report.quarantine_files);
            out.push_str(",\n");
            out.push_str("  \"residual_tmp_files\": ");
            write_json_str_list(&mut out, &report.residual_tmp_files);
            out.push_str(",\n");
            out.push_str("  \"issues\": ");
            write_json_str_list(&mut out, &report.issues);
            out.push_str(",\n");
            out.push_str("  \"report_blake3_hex\": ");
            write_json_str(&mut out, &report.report_blake3_hex);
            out.push('\n');
            out.push_str("}\n");
            out
        }
        ModCapabilityPolicyStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(1024);
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {},",
                MOD_CAPABILITY_POLICY_STORE_CLI_JSON_SCHEMA_VERSION
            );
            out.push_str("    command: \"inspect\",\n");
            let _ = writeln!(out, "    ok: {ok},");
            let _ = writeln!(out, "    exit_code: {exit_code},");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &report.store_dir);
            out.push_str(",\n");
            out.push_str("    integrity_status: ");
            write_ron_str(&mut out, report.integrity_status.as_str());
            out.push_str(",\n");
            let _ = writeln!(out, "    active_present: {},", report.active_present);
            let _ = writeln!(out, "    active_valid: {},", report.active_valid);
            out.push_str("    active_summary: ");
            if let Some(summary) = &report.active_summary {
                out.push_str("Some(");
                write_summary_ron(&mut out, summary);
                out.push(')');
            } else {
                out.push_str("None");
            }
            out.push_str(",\n");
            let _ = writeln!(
                out,
                "    valid_history_count: {},",
                report.valid_history_count
            );
            let _ = writeln!(
                out,
                "    corrupted_history_count: {},",
                report.corrupted_history_count
            );
            out.push_str("    quarantine_files: ");
            write_ron_str_list(&mut out, &report.quarantine_files);
            out.push_str(",\n");
            out.push_str("    residual_tmp_files: ");
            write_ron_str_list(&mut out, &report.residual_tmp_files);
            out.push_str(",\n");
            out.push_str("    issues: ");
            write_ron_str_list(&mut out, &report.issues);
            out.push_str(",\n");
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &report.report_blake3_hex);
            out.push_str(",\n");
            out.push_str(")\n");
            out
        }
    }
}

fn render_verify_report(
    report: &ModCapabilityPolicyStoreVerifyReport,
    format: ModCapabilityPolicyStoreOutputFormat,
) -> String {
    let exit_code = if report.verified {
        EXIT_OK
    } else {
        EXIT_MOD_CAPABILITY_POLICY_STORE_CORRUPTED
    };
    match format {
        ModCapabilityPolicyStoreOutputFormat::Text => {
            let mut out = String::with_capacity(512);
            let _ = writeln!(out, "mod-capability-policy-store verify");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(out, "strict: {}", report.strict);
            if let Some(seq) = report.target_seq {
                let _ = writeln!(out, "target_seq: {seq}");
            }
            let _ = writeln!(out, "verified: {}", report.verified);
            let _ = writeln!(
                out,
                "files: checked={} valid={} failed={}",
                report.checked_file_count, report.valid_file_count, report.failed_file_count
            );
            let _ = writeln!(
                out,
                "hygiene: quarantine={} residual_tmp={}",
                report.quarantine_file_count, report.residual_tmp_count
            );
            for issue in &report.issues {
                let _ = writeln!(out, "issue: {issue}");
            }
            let _ = writeln!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        ModCapabilityPolicyStoreOutputFormat::Json => {
            let mut out = String::with_capacity(512);
            out.push_str("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {},",
                MOD_CAPABILITY_POLICY_STORE_CLI_JSON_SCHEMA_VERSION
            );
            out.push_str("  \"command\": \"verify\",\n");
            let _ = writeln!(out, "  \"ok\": {},", report.verified);
            let _ = writeln!(out, "  \"exit_code\": {exit_code},");
            out.push_str("  \"store_dir\": ");
            write_json_str(&mut out, &report.store_dir);
            out.push_str(",\n");
            let _ = writeln!(out, "  \"strict\": {},", report.strict);
            match report.target_seq {
                Some(seq) => {
                    let _ = writeln!(out, "  \"target_seq\": {seq},");
                }
                None => out.push_str("  \"target_seq\": null,\n"),
            }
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
            write_json_str_list(&mut out, &report.issues);
            out.push_str(",\n");
            out.push_str("  \"report_blake3_hex\": ");
            write_json_str(&mut out, &report.report_blake3_hex);
            out.push('\n');
            out.push_str("}\n");
            out
        }
        ModCapabilityPolicyStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(512);
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {},",
                MOD_CAPABILITY_POLICY_STORE_CLI_JSON_SCHEMA_VERSION
            );
            out.push_str("    command: \"verify\",\n");
            let _ = writeln!(out, "    ok: {},", report.verified);
            let _ = writeln!(out, "    exit_code: {exit_code},");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &report.store_dir);
            out.push_str(",\n");
            let _ = writeln!(out, "    strict: {},", report.strict);
            match report.target_seq {
                Some(seq) => {
                    let _ = writeln!(out, "    target_seq: Some({seq}),");
                }
                None => out.push_str("    target_seq: None,\n"),
            }
            let _ = writeln!(out, "    verified: {},", report.verified);
            let _ = writeln!(
                out,
                "    checked_file_count: {},",
                report.checked_file_count
            );
            let _ = writeln!(out, "    valid_file_count: {},", report.valid_file_count);
            let _ = writeln!(out, "    failed_file_count: {},", report.failed_file_count);
            let _ = writeln!(
                out,
                "    quarantine_file_count: {},",
                report.quarantine_file_count
            );
            let _ = writeln!(
                out,
                "    residual_tmp_count: {},",
                report.residual_tmp_count
            );
            out.push_str("    issues: ");
            write_ron_str_list(&mut out, &report.issues);
            out.push_str(",\n");
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &report.report_blake3_hex);
            out.push_str(",\n");
            out.push_str(")\n");
            out
        }
    }
}

fn render_diff_report(
    report: &ModCapabilityPolicyStoreDiffReport,
    format: ModCapabilityPolicyStoreOutputFormat,
) -> String {
    let gate_failed = (report.fail_on_change && report.changed)
        || (report.fail_on_risk_escalation && report.risk_escalated)
        || (report.fail_on_dangerous_grant && report.dangerous_grant_increased);
    let ok = !gate_failed;
    let exit_code = if ok {
        EXIT_OK
    } else {
        EXIT_MOD_CAPABILITY_POLICY_STORE_CORRUPTED
    };
    let added_tags: Vec<String> = report.diff.added_tags.iter().cloned().collect();
    let removed_tags: Vec<String> = report.diff.removed_tags.iter().cloned().collect();

    match format {
        ModCapabilityPolicyStoreOutputFormat::Text => {
            let mut out = String::with_capacity(512);
            let _ = writeln!(out, "mod-capability-policy-store diff");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "range: seq {} ({}) -> seq {} ({})",
                report.diff.from_seq,
                report.diff.from_patch_id,
                report.diff.to_seq,
                report.diff.to_patch_id
            );
            let _ = writeln!(
                out,
                "changed: {} risk_escalated: {} dangerous_grant_increased: {}",
                report.changed, report.risk_escalated, report.dangerous_grant_increased
            );
            let _ = writeln!(
                out,
                "risk: {} -> {} approval: {} -> {}",
                report.diff.before_risk.as_str(),
                report.diff.after_risk.as_str(),
                report.diff.before_approval_status.as_str(),
                report.diff.after_approval_status.as_str()
            );
            let _ = writeln!(
                out,
                "deltas: dangerous_grants={:+} blocking_count={:+} operation_diffs={}",
                report.diff.dangerous_grant_delta,
                report.diff.blocking_count_delta,
                report.diff.operation_diffs.len()
            );
            for item in &report.diff.operation_diffs {
                let _ = writeln!(
                    out,
                    "op_diff: mod={} kind={} dangerous_grants={}->{} budget_changed={}",
                    item.mod_id,
                    item.kind.as_str(),
                    item.before_dangerous_grants,
                    item.after_dangerous_grants,
                    item.budget_changed
                );
            }
            let _ = writeln!(out, "diff_blake3_hex: {}", report.diff.diff_blake3_hex);
            let _ = writeln!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        ModCapabilityPolicyStoreOutputFormat::Json => {
            let mut out = String::with_capacity(1024);
            out.push_str("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {},",
                MOD_CAPABILITY_POLICY_STORE_CLI_JSON_SCHEMA_VERSION
            );
            out.push_str("  \"command\": \"diff\",\n");
            let _ = writeln!(out, "  \"ok\": {ok},");
            let _ = writeln!(out, "  \"exit_code\": {exit_code},");
            out.push_str("  \"store_dir\": ");
            write_json_str(&mut out, &report.store_dir);
            out.push_str(",\n");
            let _ = writeln!(out, "  \"changed\": {},", report.changed);
            let _ = writeln!(out, "  \"risk_escalated\": {},", report.risk_escalated);
            let _ = writeln!(
                out,
                "  \"dangerous_grant_increased\": {},",
                report.dangerous_grant_increased
            );
            let _ = writeln!(out, "  \"from_seq\": {},", report.diff.from_seq);
            let _ = writeln!(out, "  \"to_seq\": {},", report.diff.to_seq);
            out.push_str("  \"from_patch_id\": ");
            write_json_str(&mut out, &report.diff.from_patch_id);
            out.push_str(",\n");
            out.push_str("  \"to_patch_id\": ");
            write_json_str(&mut out, &report.diff.to_patch_id);
            out.push_str(",\n");
            out.push_str("  \"before_risk\": ");
            write_json_str(&mut out, report.diff.before_risk.as_str());
            out.push_str(",\n");
            out.push_str("  \"after_risk\": ");
            write_json_str(&mut out, report.diff.after_risk.as_str());
            out.push_str(",\n");
            out.push_str("  \"before_approval_status\": ");
            write_json_str(&mut out, report.diff.before_approval_status.as_str());
            out.push_str(",\n");
            out.push_str("  \"after_approval_status\": ");
            write_json_str(&mut out, report.diff.after_approval_status.as_str());
            out.push_str(",\n");
            let _ = writeln!(
                out,
                "  \"blocking_count_delta\": {},",
                report.diff.blocking_count_delta
            );
            let _ = writeln!(
                out,
                "  \"dangerous_grant_delta\": {},",
                report.diff.dangerous_grant_delta
            );
            out.push_str("  \"operation_diffs\": [");
            for (idx, item) in report.diff.operation_diffs.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                out.push_str("{\"mod_id\": ");
                write_json_str(&mut out, &item.mod_id);
                out.push_str(", \"kind\": ");
                write_json_str(&mut out, item.kind.as_str());
                let _ = write!(
                    out,
                    ", \"before_dangerous_grants\": {}, \"after_dangerous_grants\": {}, \"budget_changed\": {}}}",
                    item.before_dangerous_grants, item.after_dangerous_grants, item.budget_changed
                );
            }
            out.push_str("],\n");
            out.push_str("  \"added_tags\": ");
            write_json_str_list(&mut out, &added_tags);
            out.push_str(",\n");
            out.push_str("  \"removed_tags\": ");
            write_json_str_list(&mut out, &removed_tags);
            out.push_str(",\n");
            out.push_str("  \"diff_blake3_hex\": ");
            write_json_str(&mut out, &report.diff.diff_blake3_hex);
            out.push_str(",\n");
            out.push_str("  \"report_blake3_hex\": ");
            write_json_str(&mut out, &report.report_blake3_hex);
            out.push('\n');
            out.push_str("}\n");
            out
        }
        ModCapabilityPolicyStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(1024);
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {},",
                MOD_CAPABILITY_POLICY_STORE_CLI_JSON_SCHEMA_VERSION
            );
            out.push_str("    command: \"diff\",\n");
            let _ = writeln!(out, "    ok: {ok},");
            let _ = writeln!(out, "    exit_code: {exit_code},");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &report.store_dir);
            out.push_str(",\n");
            let _ = writeln!(out, "    changed: {},", report.changed);
            let _ = writeln!(out, "    risk_escalated: {},", report.risk_escalated);
            let _ = writeln!(
                out,
                "    dangerous_grant_increased: {},",
                report.dangerous_grant_increased
            );
            let _ = writeln!(out, "    from_seq: {},", report.diff.from_seq);
            let _ = writeln!(out, "    to_seq: {},", report.diff.to_seq);
            let _ = writeln!(
                out,
                "    before_risk: {},",
                report.diff.before_risk.as_str()
            );
            let _ = writeln!(out, "    after_risk: {},", report.diff.after_risk.as_str());
            let _ = writeln!(
                out,
                "    blocking_count_delta: {},",
                report.diff.blocking_count_delta
            );
            let _ = writeln!(
                out,
                "    dangerous_grant_delta: {},",
                report.diff.dangerous_grant_delta
            );
            out.push_str("    added_tags: ");
            write_ron_str_list(&mut out, &added_tags);
            out.push_str(",\n");
            out.push_str("    removed_tags: ");
            write_ron_str_list(&mut out, &removed_tags);
            out.push_str(",\n");
            out.push_str("    diff_blake3_hex: ");
            write_ron_str(&mut out, &report.diff.diff_blake3_hex);
            out.push_str(",\n");
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &report.report_blake3_hex);
            out.push_str(",\n");
            out.push_str(")\n");
            out
        }
    }
}

fn render_audit_report(
    report: &ModCapabilityPolicyStoreAuditReport,
    format: ModCapabilityPolicyStoreOutputFormat,
) -> String {
    let exit_code = if report.policy_gate_passed {
        EXIT_OK
    } else {
        EXIT_MOD_CAPABILITY_POLICY_STORE_CORRUPTED
    };
    match format {
        ModCapabilityPolicyStoreOutputFormat::Text => {
            let mut out = String::with_capacity(512);
            let _ = writeln!(out, "mod-capability-policy-store audit");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "integrity_status: {}",
                report.integrity_status.as_str()
            );
            let _ = writeln!(out, "policy_gate_passed: {}", report.policy_gate_passed);
            let _ = writeln!(
                out,
                "history: total={} valid={} corrupted={} transitions={}",
                report.total_history_count,
                report.valid_history_count,
                report.corrupted_history_count,
                report.transitions.len()
            );
            if let Some(summary) = &report.active_summary {
                let _ = writeln!(
                    out,
                    "active_policy: seq={} patch_id={} risk={} approval={} dangerous_grants={} blocking={} warnings={}",
                    summary.snapshot_seq,
                    summary.patch_id,
                    summary.overall_risk.as_str(),
                    summary.approval_status.as_str(),
                    summary.dangerous_grant_count,
                    summary.blocking_count,
                    summary.warning_count
                );
            }
            for violation in &report.gate_violations {
                let _ = writeln!(out, "gate_violation: {violation}");
            }
            for issue in &report.issues {
                let _ = writeln!(out, "issue: {issue}");
            }
            let _ = writeln!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        ModCapabilityPolicyStoreOutputFormat::Json => {
            let mut out = String::with_capacity(1024);
            out.push_str("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {},",
                MOD_CAPABILITY_POLICY_STORE_CLI_JSON_SCHEMA_VERSION
            );
            out.push_str("  \"command\": \"audit\",\n");
            let _ = writeln!(out, "  \"ok\": {},", report.policy_gate_passed);
            let _ = writeln!(out, "  \"exit_code\": {exit_code},");
            out.push_str("  \"store_dir\": ");
            write_json_str(&mut out, &report.store_dir);
            out.push_str(",\n");
            out.push_str("  \"integrity_status\": ");
            write_json_str(&mut out, report.integrity_status.as_str());
            out.push_str(",\n");
            let _ = writeln!(
                out,
                "  \"policy_gate_passed\": {},",
                report.policy_gate_passed
            );
            out.push_str("  \"active_summary\": ");
            if let Some(summary) = &report.active_summary {
                write_summary_json(&mut out, summary);
            } else {
                out.push_str("null");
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
            out.push_str("  \"transitions\": [");
            for (idx, tr) in report.transitions.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                let _ = write!(
                    out,
                    "{{\"from_seq\": {}, \"to_seq\": {}, \"from_patch_id\": ",
                    tr.from_seq, tr.to_seq
                );
                write_json_str(&mut out, &tr.from_patch_id);
                out.push_str(", \"to_patch_id\": ");
                write_json_str(&mut out, &tr.to_patch_id);
                out.push_str(", \"from_overall_risk\": ");
                write_json_str(&mut out, tr.from_overall_risk.as_str());
                out.push_str(", \"to_overall_risk\": ");
                write_json_str(&mut out, tr.to_overall_risk.as_str());
                let _ = write!(
                    out,
                    ", \"dangerous_grant_delta\": {}, \"blocking_count_delta\": {}, \"risk_escalated\": {}, \"diff_blake3_hex\": ",
                    tr.dangerous_grant_delta, tr.blocking_count_delta, tr.risk_escalated
                );
                write_json_str(&mut out, &tr.diff_blake3_hex);
                out.push('}');
            }
            out.push_str("],\n");
            out.push_str("  \"gate_violations\": ");
            write_json_str_list(&mut out, &report.gate_violations);
            out.push_str(",\n");
            out.push_str("  \"issues\": ");
            write_json_str_list(&mut out, &report.issues);
            out.push_str(",\n");
            out.push_str("  \"report_blake3_hex\": ");
            write_json_str(&mut out, &report.report_blake3_hex);
            out.push('\n');
            out.push_str("}\n");
            out
        }
        ModCapabilityPolicyStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(1024);
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {},",
                MOD_CAPABILITY_POLICY_STORE_CLI_JSON_SCHEMA_VERSION
            );
            out.push_str("    command: \"audit\",\n");
            let _ = writeln!(out, "    ok: {},", report.policy_gate_passed);
            let _ = writeln!(out, "    exit_code: {exit_code},");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &report.store_dir);
            out.push_str(",\n");
            out.push_str("    integrity_status: ");
            write_ron_str(&mut out, report.integrity_status.as_str());
            out.push_str(",\n");
            let _ = writeln!(
                out,
                "    policy_gate_passed: {},",
                report.policy_gate_passed
            );
            let _ = writeln!(
                out,
                "    total_history_count: {},",
                report.total_history_count
            );
            let _ = writeln!(
                out,
                "    valid_history_count: {},",
                report.valid_history_count
            );
            let _ = writeln!(
                out,
                "    corrupted_history_count: {},",
                report.corrupted_history_count
            );
            out.push_str("    gate_violations: ");
            write_ron_str_list(&mut out, &report.gate_violations);
            out.push_str(",\n");
            out.push_str("    issues: ");
            write_ron_str_list(&mut out, &report.issues);
            out.push_str(",\n");
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &report.report_blake3_hex);
            out.push_str(",\n");
            out.push_str(")\n");
            out
        }
    }
}

fn render_prune_report(
    report: &ModCapabilityPolicyStorePruneReport,
    format: ModCapabilityPolicyStoreOutputFormat,
) -> String {
    match format {
        ModCapabilityPolicyStoreOutputFormat::Text => {
            let mut out = String::with_capacity(512);
            let _ = writeln!(out, "mod-capability-policy-store prune");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "dry_run: {} clean_tmp: {} max_history: {} max_quarantine: {}",
                report.dry_run, report.clean_tmp, report.max_history, report.max_quarantine
            );
            if let Some(seq) = report.protected_active_seq {
                let _ = writeln!(out, "protected_active_seq: {seq}");
            }
            let _ = writeln!(
                out,
                "pruned_history: {} retained_history: {}",
                report.pruned_history_files.len(),
                report.retained_history_count
            );
            let _ = writeln!(
                out,
                "pruned_quarantine: {} retained_quarantine: {}",
                report.pruned_quarantine_files.len(),
                report.retained_quarantine_count
            );
            let _ = writeln!(out, "cleaned_tmp: {}", report.cleaned_tmp_files.len());
            let _ = writeln!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        ModCapabilityPolicyStoreOutputFormat::Json => {
            let mut out = String::with_capacity(512);
            out.push_str("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {},",
                MOD_CAPABILITY_POLICY_STORE_CLI_JSON_SCHEMA_VERSION
            );
            out.push_str("  \"command\": \"prune\",\n");
            out.push_str("  \"ok\": true,\n");
            let _ = writeln!(out, "  \"exit_code\": {EXIT_OK},");
            out.push_str("  \"store_dir\": ");
            write_json_str(&mut out, &report.store_dir);
            out.push_str(",\n");
            let _ = writeln!(out, "  \"dry_run\": {},", report.dry_run);
            let _ = writeln!(out, "  \"max_history\": {},", report.max_history);
            let _ = writeln!(out, "  \"max_quarantine\": {},", report.max_quarantine);
            let _ = writeln!(out, "  \"clean_tmp\": {},", report.clean_tmp);
            match report.protected_active_seq {
                Some(seq) => {
                    let _ = writeln!(out, "  \"protected_active_seq\": {seq},");
                }
                None => out.push_str("  \"protected_active_seq\": null,\n"),
            }
            out.push_str("  \"pruned_history_files\": ");
            write_json_str_list(&mut out, &report.pruned_history_files);
            out.push_str(",\n");
            let _ = writeln!(
                out,
                "  \"retained_history_count\": {},",
                report.retained_history_count
            );
            out.push_str("  \"pruned_quarantine_files\": ");
            write_json_str_list(&mut out, &report.pruned_quarantine_files);
            out.push_str(",\n");
            let _ = writeln!(
                out,
                "  \"retained_quarantine_count\": {},",
                report.retained_quarantine_count
            );
            out.push_str("  \"cleaned_tmp_files\": ");
            write_json_str_list(&mut out, &report.cleaned_tmp_files);
            out.push_str(",\n");
            out.push_str("  \"report_blake3_hex\": ");
            write_json_str(&mut out, &report.report_blake3_hex);
            out.push('\n');
            out.push_str("}\n");
            out
        }
        ModCapabilityPolicyStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(512);
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {},",
                MOD_CAPABILITY_POLICY_STORE_CLI_JSON_SCHEMA_VERSION
            );
            out.push_str("    command: \"prune\",\n");
            out.push_str("    ok: true,\n");
            let _ = writeln!(out, "    exit_code: {EXIT_OK},");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &report.store_dir);
            out.push_str(",\n");
            let _ = writeln!(out, "    dry_run: {},", report.dry_run);
            let _ = writeln!(out, "    max_history: {},", report.max_history);
            let _ = writeln!(out, "    max_quarantine: {},", report.max_quarantine);
            let _ = writeln!(out, "    clean_tmp: {},", report.clean_tmp);
            match report.protected_active_seq {
                Some(seq) => {
                    let _ = writeln!(out, "    protected_active_seq: Some({seq}),");
                }
                None => out.push_str("    protected_active_seq: None,\n"),
            }
            out.push_str("    pruned_history_files: ");
            write_ron_str_list(&mut out, &report.pruned_history_files);
            out.push_str(",\n");
            let _ = writeln!(
                out,
                "    retained_history_count: {},",
                report.retained_history_count
            );
            out.push_str("    pruned_quarantine_files: ");
            write_ron_str_list(&mut out, &report.pruned_quarantine_files);
            out.push_str(",\n");
            let _ = writeln!(
                out,
                "    retained_quarantine_count: {},",
                report.retained_quarantine_count
            );
            out.push_str("    cleaned_tmp_files: ");
            write_ron_str_list(&mut out, &report.cleaned_tmp_files);
            out.push_str(",\n");
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &report.report_blake3_hex);
            out.push_str(",\n");
            out.push_str(")\n");
            out
        }
    }
}

fn write_snapshot_ron(out: &mut String, snapshot: &ModCapabilityPolicyPatchSnapshot) {
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", snapshot.schema_version);
    let _ = writeln!(out, "    snapshot_seq: {},", snapshot.snapshot_seq);
    let _ = writeln!(
        out,
        "    logical_patch_version: {},",
        snapshot.logical_patch_version
    );
    out.push_str("    patch_id: ");
    write_ron_str(out, &snapshot.patch_id);
    out.push_str(",\n    base_manifest_blake3_hex: ");
    write_ron_str(out, &snapshot.base_manifest_blake3_hex);
    out.push_str(",\n    target_manifest_blake3_hex: ");
    write_ron_str(out, &snapshot.target_manifest_blake3_hex);
    out.push_str(",\n    baseline_entries: {");
    for (idx, (key, entry)) in snapshot.baseline_entries.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_ron_str(out, key);
        out.push_str(": ");
        write_baseline_entry_ron(out, entry);
    }
    out.push_str("},\n    operations: [");
    for (idx, op) in snapshot.operations.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_patch_op_ron(out, op);
    }
    out.push_str("],\n    preflight_audit: ");
    write_preflight_audit_ron(out, &snapshot.preflight_audit);
    out.push_str(",\n    tags: [");
    for (idx, tag) in snapshot.tags.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_ron_str(out, tag);
    }
    out.push_str("],\n    metadata: {");
    for (idx, (k, v)) in snapshot.metadata.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_ron_str(out, k);
        out.push_str(": ");
        write_ron_str(out, v);
    }
    out.push_str("},\n    payload_blake3_hex: ");
    write_ron_str(out, &snapshot.payload_blake3_hex);
    out.push_str(",\n    content_blake3_hex: ");
    write_ron_str(out, &snapshot.content_blake3_hex);
    out.push_str(",\n)\n");
}

fn write_budget_ron(out: &mut String, budget: &ModCapabilityScriptBudget) {
    let _ = write!(
        out,
        "(max_ops_per_tick: {}, max_heap_bytes: {}, max_frame_budget_us: {}, max_call_depth: {})",
        budget.max_ops_per_tick,
        budget.max_heap_bytes,
        budget.max_frame_budget_us,
        budget.max_call_depth
    );
}

fn write_baseline_entry_ron(out: &mut String, entry: &ModCapabilityPolicyBaselineEntry) {
    out.push_str("(mod_id: ");
    write_ron_str(out, &entry.mod_id);
    out.push_str(", fs_read_scopes: [");
    for (idx, scope) in entry.fs_read_scopes.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_ron_str(out, scope);
    }
    out.push_str("], fs_write_scopes: [");
    for (idx, scope) in entry.fs_write_scopes.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_ron_str(out, scope);
    }
    out.push_str("], network_domain_allowlist: [");
    for (idx, domain) in entry.network_domain_allowlist.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_ron_str(out, domain);
    }
    out.push_str("], script_budget: ");
    write_budget_ron(out, &entry.script_budget);
    out.push_str(", host_capabilities: [");
    for (idx, cap) in entry.host_capabilities.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(cap.as_str());
    }
    out.push_str("])");
}

fn write_patch_op_ron(out: &mut String, op: &ModCapabilityPolicyPatchOp) {
    out.push_str("(mod_id: ");
    write_ron_str(out, &op.mod_id);
    let _ = write!(out, ", op_kind: {}, added_entry: ", op.op_kind.as_str());
    match &op.added_entry {
        Some(entry) => {
            out.push_str("Some(");
            write_baseline_entry_ron(out, entry);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(", removed_entry: ");
    match &op.removed_entry {
        Some(entry) => {
            out.push_str("Some(");
            write_baseline_entry_ron(out, entry);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(", fs_read_deltas: [");
    for (idx, d) in op.fs_read_deltas.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "(op: {}, scope: ", d.op.as_str());
        write_ron_str(out, &d.scope);
        out.push(')');
    }
    out.push_str("], fs_write_deltas: [");
    for (idx, d) in op.fs_write_deltas.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "(op: {}, scope: ", d.op.as_str());
        write_ron_str(out, &d.scope);
        out.push(')');
    }
    out.push_str("], network_domain_deltas: [");
    for (idx, d) in op.network_domain_deltas.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "(op: {}, domain: ", d.op.as_str());
        write_ron_str(out, &d.domain);
        out.push(')');
    }
    out.push_str("], script_budget_delta: ");
    match &op.script_budget_delta {
        Some(bd) => {
            out.push_str("Some((previous: ");
            write_budget_ron(out, &bd.previous);
            out.push_str(", next: ");
            write_budget_ron(out, &bd.next);
            out.push_str("))");
        }
        None => out.push_str("None"),
    }
    out.push_str(", host_capability_deltas: [");
    for (idx, d) in op.host_capability_deltas.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(
            out,
            "(op: {}, capability: {})",
            d.op.as_str(),
            d.capability.as_str()
        );
    }
    out.push_str("], rationale: ");
    write_ron_str(out, &op.rationale);
    out.push(')');
}

fn write_preflight_audit_ron(out: &mut String, audit: &ModCapabilityPreflightAudit) {
    out.push_str("(auditor_id: ");
    write_ron_str(out, &audit.auditor_id);
    let _ = write!(
        out,
        ", audit_epoch: {}, overall_risk: {}, approval_status: {}, approved_dangerous_grants: {{",
        audit.audit_epoch,
        audit.overall_risk.as_str(),
        audit.approval_status.as_str()
    );
    for (idx, (mod_id, caps)) in audit.approved_dangerous_grants.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_ron_str(out, mod_id);
        out.push_str(": [");
        for (c_idx, cap) in caps.iter().enumerate() {
            if c_idx > 0 {
                out.push_str(", ");
            }
            out.push_str(cap.as_str());
        }
        out.push(']');
    }
    out.push_str("}, blocking_findings: [");
    for (idx, f) in audit.blocking_findings.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str("(code: ");
        write_ron_str(out, &f.code);
        out.push_str(", mod_id: ");
        match &f.mod_id {
            Some(m) => {
                out.push_str("Some(");
                write_ron_str(out, m);
                out.push(')');
            }
            None => out.push_str("None"),
        }
        out.push_str(", field: ");
        write_ron_str(out, &f.field);
        out.push_str(", detail: ");
        write_ron_str(out, &f.detail);
        out.push(')');
    }
    out.push_str("], warnings: [");
    for (idx, w) in audit.warnings.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_ron_str(out, w);
    }
    let _ = write!(
        out,
        "], mods_added: {}, mods_removed: {}, mods_modified: {}, dangerous_grant_count: {}, blocking_count: {})",
        audit.mods_added,
        audit.mods_removed,
        audit.mods_modified,
        audit.dangerous_grant_count,
        audit.blocking_count
    );
}

fn write_snapshot_json(out: &mut String, snapshot: &ModCapabilityPolicyPatchSnapshot) {
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", snapshot.schema_version);
    let _ = writeln!(out, "  \"snapshot_seq\": {},", snapshot.snapshot_seq);
    let _ = writeln!(
        out,
        "  \"logical_patch_version\": {},",
        snapshot.logical_patch_version
    );
    out.push_str("  \"patch_id\": ");
    write_json_str(out, &snapshot.patch_id);
    out.push_str(",\n  \"base_manifest_blake3_hex\": ");
    write_json_str(out, &snapshot.base_manifest_blake3_hex);
    out.push_str(",\n  \"target_manifest_blake3_hex\": ");
    write_json_str(out, &snapshot.target_manifest_blake3_hex);
    out.push_str(",\n  \"baseline_entries\": {");
    for (idx, (key, entry)) in snapshot.baseline_entries.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, key);
        out.push_str(": ");
        write_baseline_entry_json(out, entry);
    }
    out.push_str("},\n  \"operations\": [");
    for (idx, op) in snapshot.operations.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_patch_op_json(out, op);
    }
    out.push_str("],\n  \"preflight_audit\": ");
    write_preflight_audit_json(out, &snapshot.preflight_audit);
    out.push_str(",\n  \"tags\": [");
    for (idx, tag) in snapshot.tags.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, tag);
    }
    out.push_str("],\n  \"metadata\": {");
    for (idx, (k, v)) in snapshot.metadata.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, k);
        out.push_str(": ");
        write_json_str(out, v);
    }
    out.push_str("},\n  \"payload_blake3_hex\": ");
    write_json_str(out, &snapshot.payload_blake3_hex);
    out.push_str(",\n  \"content_blake3_hex\": ");
    write_json_str(out, &snapshot.content_blake3_hex);
    out.push_str("\n}\n");
}

fn write_budget_json(out: &mut String, budget: &ModCapabilityScriptBudget) {
    let _ = write!(
        out,
        "{{\"max_ops_per_tick\": {}, \"max_heap_bytes\": {}, \"max_frame_budget_us\": {}, \"max_call_depth\": {}}}",
        budget.max_ops_per_tick,
        budget.max_heap_bytes,
        budget.max_frame_budget_us,
        budget.max_call_depth
    );
}

fn write_baseline_entry_json(out: &mut String, entry: &ModCapabilityPolicyBaselineEntry) {
    out.push_str("{\"mod_id\": ");
    write_json_str(out, &entry.mod_id);
    out.push_str(", \"fs_read_scopes\": [");
    for (idx, scope) in entry.fs_read_scopes.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, scope);
    }
    out.push_str("], \"fs_write_scopes\": [");
    for (idx, scope) in entry.fs_write_scopes.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, scope);
    }
    out.push_str("], \"network_domain_allowlist\": [");
    for (idx, domain) in entry.network_domain_allowlist.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, domain);
    }
    out.push_str("], \"script_budget\": ");
    write_budget_json(out, &entry.script_budget);
    out.push_str(", \"host_capabilities\": [");
    for (idx, cap) in entry.host_capabilities.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, cap.as_str());
    }
    out.push_str("]}");
}

fn write_patch_op_json(out: &mut String, op: &ModCapabilityPolicyPatchOp) {
    out.push_str("{\"mod_id\": ");
    write_json_str(out, &op.mod_id);
    out.push_str(", \"op_kind\": ");
    write_json_str(out, op.op_kind.as_str());
    out.push_str(", \"added_entry\": ");
    match &op.added_entry {
        Some(entry) => write_baseline_entry_json(out, entry),
        None => out.push_str("null"),
    }
    out.push_str(", \"removed_entry\": ");
    match &op.removed_entry {
        Some(entry) => write_baseline_entry_json(out, entry),
        None => out.push_str("null"),
    }
    out.push_str(", \"fs_read_deltas\": [");
    for (idx, d) in op.fs_read_deltas.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str("{\"op\": ");
        write_json_str(out, d.op.as_str());
        out.push_str(", \"scope\": ");
        write_json_str(out, &d.scope);
        out.push('}');
    }
    out.push_str("], \"fs_write_deltas\": [");
    for (idx, d) in op.fs_write_deltas.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str("{\"op\": ");
        write_json_str(out, d.op.as_str());
        out.push_str(", \"scope\": ");
        write_json_str(out, &d.scope);
        out.push('}');
    }
    out.push_str("], \"network_domain_deltas\": [");
    for (idx, d) in op.network_domain_deltas.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str("{\"op\": ");
        write_json_str(out, d.op.as_str());
        out.push_str(", \"domain\": ");
        write_json_str(out, &d.domain);
        out.push('}');
    }
    out.push_str("], \"script_budget_delta\": ");
    match &op.script_budget_delta {
        Some(bd) => {
            out.push_str("{\"previous\": ");
            write_budget_json(out, &bd.previous);
            out.push_str(", \"next\": ");
            write_budget_json(out, &bd.next);
            out.push('}');
        }
        None => out.push_str("null"),
    }
    out.push_str(", \"host_capability_deltas\": [");
    for (idx, d) in op.host_capability_deltas.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str("{\"op\": ");
        write_json_str(out, d.op.as_str());
        out.push_str(", \"capability\": ");
        write_json_str(out, d.capability.as_str());
        out.push('}');
    }
    out.push_str("], \"rationale\": ");
    write_json_str(out, &op.rationale);
    out.push('}');
}

fn write_preflight_audit_json(out: &mut String, audit: &ModCapabilityPreflightAudit) {
    out.push_str("{\"auditor_id\": ");
    write_json_str(out, &audit.auditor_id);
    let _ = write!(
        out,
        ", \"audit_epoch\": {}, \"overall_risk\": ",
        audit.audit_epoch
    );
    write_json_str(out, audit.overall_risk.as_str());
    out.push_str(", \"approval_status\": ");
    write_json_str(out, audit.approval_status.as_str());
    out.push_str(", \"approved_dangerous_grants\": {");
    for (idx, (mod_id, caps)) in audit.approved_dangerous_grants.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, mod_id);
        out.push_str(": [");
        for (c_idx, cap) in caps.iter().enumerate() {
            if c_idx > 0 {
                out.push_str(", ");
            }
            write_json_str(out, cap.as_str());
        }
        out.push(']');
    }
    out.push_str("}, \"blocking_findings\": [");
    for (idx, f) in audit.blocking_findings.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str("{\"code\": ");
        write_json_str(out, &f.code);
        out.push_str(", \"mod_id\": ");
        match &f.mod_id {
            Some(m) => write_json_str(out, m),
            None => out.push_str("null"),
        }
        out.push_str(", \"field\": ");
        write_json_str(out, &f.field);
        out.push_str(", \"detail\": ");
        write_json_str(out, &f.detail);
        out.push('}');
    }
    out.push_str("], \"warnings\": [");
    for (idx, w) in audit.warnings.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, w);
    }
    let _ = write!(
        out,
        "], \"mods_added\": {}, \"mods_removed\": {}, \"mods_modified\": {}, \"dangerous_grant_count\": {}, \"blocking_count\": {}}}",
        audit.mods_added,
        audit.mods_removed,
        audit.mods_modified,
        audit.dangerous_grant_count,
        audit.blocking_count
    );
}

fn parse_snapshot_json_str(input: &str) -> Result<ModCapabilityPolicyPatchSnapshot, String> {
    let parsed = ParsedJson::parse(input).map_err(|err| format!("JSON parse error: {err}"))?;
    let ParsedJson::Object(root) = &parsed else {
        return Err("expected JSON object at root of snapshot".to_owned());
    };
    let expected_keys = [
        "schema_version",
        "snapshot_seq",
        "logical_patch_version",
        "patch_id",
        "base_manifest_blake3_hex",
        "target_manifest_blake3_hex",
        "baseline_entries",
        "operations",
        "preflight_audit",
        "tags",
        "metadata",
        "payload_blake3_hex",
        "content_blake3_hex",
    ];
    ensure_no_unknown_json_keys(root, &expected_keys, "snapshot")?;

    let schema_version = json_req_u32(root, "schema_version")?;
    let snapshot_seq = json_req_u64(root, "snapshot_seq")?;
    let logical_patch_version = json_req_u64(root, "logical_patch_version")?;
    let patch_id = json_req_str(root, "patch_id")?;
    let base_manifest_blake3_hex = json_req_str(root, "base_manifest_blake3_hex")?;
    let target_manifest_blake3_hex = json_req_str(root, "target_manifest_blake3_hex")?;
    let payload_blake3_hex = json_req_str(root, "payload_blake3_hex")?;
    let content_blake3_hex = json_req_str(root, "content_blake3_hex")?;

    let baseline_obj = match root.get("baseline_entries") {
        Some(ParsedJson::Object(obj)) => obj,
        _ => return Err("missing or invalid `baseline_entries` object in JSON".to_owned()),
    };
    let mut baseline_entries = BTreeMap::new();
    for (key, value) in baseline_obj {
        let entry = decode_baseline_entry_json(value)?;
        baseline_entries.insert(key.clone(), entry);
    }

    let ops_arr = match root.get("operations") {
        Some(ParsedJson::Array(arr)) => arr,
        _ => return Err("missing or invalid `operations` array in JSON".to_owned()),
    };
    let mut operations = Vec::with_capacity(ops_arr.len());
    for item in ops_arr {
        operations.push(decode_patch_op_json(item)?);
    }

    let preflight_audit = match root.get("preflight_audit") {
        Some(val) => decode_preflight_audit_json(val)?,
        None => return Err("missing `preflight_audit` in JSON".to_owned()),
    };

    let tags = json_req_str_set(root, "tags")?;
    let metadata_obj = match root.get("metadata") {
        Some(ParsedJson::Object(obj)) => obj,
        _ => return Err("missing or invalid `metadata` object in JSON".to_owned()),
    };
    let mut metadata = BTreeMap::new();
    for (k, v) in metadata_obj {
        let ParsedJson::String(s) = v else {
            return Err(format!("metadata[`{k}`] must be a string"));
        };
        metadata.insert(k.clone(), s.clone());
    }

    Ok(ModCapabilityPolicyPatchSnapshot {
        schema_version,
        snapshot_seq,
        logical_patch_version,
        patch_id,
        base_manifest_blake3_hex,
        target_manifest_blake3_hex,
        baseline_entries,
        operations,
        preflight_audit,
        tags,
        metadata,
        payload_blake3_hex,
        content_blake3_hex,
    })
}

fn ensure_no_unknown_json_keys(
    obj: &BTreeMap<String, ParsedJson>,
    allowed: &[&str],
    context: &str,
) -> Result<(), String> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in JSON {context}"));
        }
    }
    Ok(())
}

fn json_req_str(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<String, String> {
    match obj.get(key) {
        Some(ParsedJson::String(s)) => Ok(s.clone()),
        _ => Err(format!("missing or invalid string field `{key}` in JSON")),
    }
}

fn json_req_u64(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u64, String> {
    match obj.get(key) {
        Some(ParsedJson::Number(raw)) => raw
            .parse::<u64>()
            .map_err(|_| format!("invalid u64 value `{raw}` for `{key}` in JSON")),
        _ => Err(format!("missing or invalid u64 field `{key}` in JSON")),
    }
}

fn json_req_u32(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u32, String> {
    let val = json_req_u64(obj, key)?;
    u32::try_from(val).map_err(|_| format!("u32 overflow for `{key}` in JSON"))
}

fn json_req_str_set(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<BTreeSet<String>, String> {
    let Some(ParsedJson::Array(items)) = obj.get(key) else {
        return Err(format!("missing or invalid string array `{key}` in JSON"));
    };
    let mut set = BTreeSet::new();
    for item in items {
        let ParsedJson::String(s) = item else {
            return Err(format!("element of `{key}` must be a string in JSON"));
        };
        set.insert(s.clone());
    }
    Ok(set)
}

fn decode_budget_json(val: &ParsedJson) -> Result<ModCapabilityScriptBudget, String> {
    let ParsedJson::Object(obj) = val else {
        return Err("script_budget must be a JSON object".to_owned());
    };
    ensure_no_unknown_json_keys(
        obj,
        &[
            "max_ops_per_tick",
            "max_heap_bytes",
            "max_frame_budget_us",
            "max_call_depth",
        ],
        "script_budget",
    )?;
    Ok(ModCapabilityScriptBudget {
        max_ops_per_tick: json_req_u64(obj, "max_ops_per_tick")?,
        max_heap_bytes: json_req_u64(obj, "max_heap_bytes")?,
        max_frame_budget_us: json_req_u64(obj, "max_frame_budget_us")?,
        max_call_depth: json_req_u32(obj, "max_call_depth")?,
    })
}

fn decode_baseline_entry_json(
    val: &ParsedJson,
) -> Result<ModCapabilityPolicyBaselineEntry, String> {
    let ParsedJson::Object(obj) = val else {
        return Err("baseline entry must be a JSON object".to_owned());
    };
    ensure_no_unknown_json_keys(
        obj,
        &[
            "mod_id",
            "fs_read_scopes",
            "fs_write_scopes",
            "network_domain_allowlist",
            "script_budget",
            "host_capabilities",
        ],
        "baseline_entry",
    )?;
    let mod_id = json_req_str(obj, "mod_id")?;
    let fs_read_scopes = json_req_str_set(obj, "fs_read_scopes")?;
    let fs_write_scopes = json_req_str_set(obj, "fs_write_scopes")?;
    let network_domain_allowlist = json_req_str_set(obj, "network_domain_allowlist")?;
    let script_budget = match obj.get("script_budget") {
        Some(v) => decode_budget_json(v)?,
        None => return Err("missing `script_budget` in JSON baseline_entry".to_owned()),
    };
    let Some(ParsedJson::Array(caps_arr)) = obj.get("host_capabilities") else {
        return Err("missing or invalid `host_capabilities` array in JSON".to_owned());
    };
    let mut host_capabilities = BTreeSet::new();
    for item in caps_arr {
        let ParsedJson::String(s) = item else {
            return Err("host_capabilities element must be a string".to_owned());
        };
        host_capabilities.insert(ModCapabilityHostApi::parse_exact(s)?);
    }
    Ok(ModCapabilityPolicyBaselineEntry {
        mod_id,
        fs_read_scopes,
        fs_write_scopes,
        network_domain_allowlist,
        script_budget,
        host_capabilities,
    })
}

fn decode_patch_op_json(val: &ParsedJson) -> Result<ModCapabilityPolicyPatchOp, String> {
    let ParsedJson::Object(obj) = val else {
        return Err("patch operation must be a JSON object".to_owned());
    };
    ensure_no_unknown_json_keys(
        obj,
        &[
            "mod_id",
            "op_kind",
            "added_entry",
            "removed_entry",
            "fs_read_deltas",
            "fs_write_deltas",
            "network_domain_deltas",
            "script_budget_delta",
            "host_capability_deltas",
            "rationale",
        ],
        "operation",
    )?;
    let mod_id = json_req_str(obj, "mod_id")?;
    let op_kind = ModCapabilityPatchOpKind::parse_exact(&json_req_str(obj, "op_kind")?)?;
    let added_entry = match obj.get("added_entry") {
        Some(ParsedJson::Null) | None => None,
        Some(v) => Some(decode_baseline_entry_json(v)?),
    };
    let removed_entry = match obj.get("removed_entry") {
        Some(ParsedJson::Null) | None => None,
        Some(v) => Some(decode_baseline_entry_json(v)?),
    };
    let fs_read_deltas = decode_scope_deltas_json(obj, "fs_read_deltas")?;
    let fs_write_deltas = decode_scope_deltas_json(obj, "fs_write_deltas")?;

    let Some(ParsedJson::Array(dom_arr)) = obj.get("network_domain_deltas") else {
        return Err("missing or invalid `network_domain_deltas` array in JSON".to_owned());
    };
    let mut network_domain_deltas = Vec::with_capacity(dom_arr.len());
    for item in dom_arr {
        let ParsedJson::Object(dobj) = item else {
            return Err("network_domain_delta must be a JSON object".to_owned());
        };
        ensure_no_unknown_json_keys(dobj, &["op", "domain"], "network_domain_delta")?;
        network_domain_deltas.push(ModCapabilityDomainDelta {
            op: ModCapabilitySetOpKind::parse_exact(&json_req_str(dobj, "op")?)?,
            domain: json_req_str(dobj, "domain")?,
        });
    }

    let script_budget_delta = match obj.get("script_budget_delta") {
        Some(ParsedJson::Null) | None => None,
        Some(ParsedJson::Object(bobj)) => {
            ensure_no_unknown_json_keys(bobj, &["previous", "next"], "script_budget_delta")?;
            let previous = match bobj.get("previous") {
                Some(v) => decode_budget_json(v)?,
                None => return Err("missing `previous` in script_budget_delta".to_owned()),
            };
            let next = match bobj.get("next") {
                Some(v) => decode_budget_json(v)?,
                None => return Err("missing `next` in script_budget_delta".to_owned()),
            };
            Some(ModCapabilityBudgetDelta { previous, next })
        }
        _ => return Err("invalid `script_budget_delta` in JSON".to_owned()),
    };

    let Some(ParsedJson::Array(cap_arr)) = obj.get("host_capability_deltas") else {
        return Err("missing or invalid `host_capability_deltas` array in JSON".to_owned());
    };
    let mut host_capability_deltas = Vec::with_capacity(cap_arr.len());
    for item in cap_arr {
        let ParsedJson::Object(cobj) = item else {
            return Err("host_capability_delta must be a JSON object".to_owned());
        };
        ensure_no_unknown_json_keys(cobj, &["op", "capability"], "host_capability_delta")?;
        host_capability_deltas.push(ModCapabilityHostApiDelta {
            op: ModCapabilitySetOpKind::parse_exact(&json_req_str(cobj, "op")?)?,
            capability: ModCapabilityHostApi::parse_exact(&json_req_str(cobj, "capability")?)?,
        });
    }

    let rationale = json_req_str(obj, "rationale")?;
    Ok(ModCapabilityPolicyPatchOp {
        mod_id,
        op_kind,
        added_entry,
        removed_entry,
        fs_read_deltas,
        fs_write_deltas,
        network_domain_deltas,
        script_budget_delta,
        host_capability_deltas,
        rationale,
    })
}

fn decode_scope_deltas_json(
    obj: &BTreeMap<String, ParsedJson>,
    field: &str,
) -> Result<Vec<ModCapabilityScopeDelta>, String> {
    let Some(ParsedJson::Array(arr)) = obj.get(field) else {
        return Err(format!("missing or invalid `{field}` array in JSON"));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let ParsedJson::Object(dobj) = item else {
            return Err(format!("`{field}` item must be a JSON object"));
        };
        ensure_no_unknown_json_keys(dobj, &["op", "scope"], field)?;
        out.push(ModCapabilityScopeDelta {
            op: ModCapabilitySetOpKind::parse_exact(&json_req_str(dobj, "op")?)?,
            scope: json_req_str(dobj, "scope")?,
        });
    }
    Ok(out)
}

fn decode_preflight_audit_json(val: &ParsedJson) -> Result<ModCapabilityPreflightAudit, String> {
    let ParsedJson::Object(obj) = val else {
        return Err("preflight_audit must be a JSON object".to_owned());
    };
    ensure_no_unknown_json_keys(
        obj,
        &[
            "auditor_id",
            "audit_epoch",
            "overall_risk",
            "approval_status",
            "approved_dangerous_grants",
            "blocking_findings",
            "warnings",
            "mods_added",
            "mods_removed",
            "mods_modified",
            "dangerous_grant_count",
            "blocking_count",
        ],
        "preflight_audit",
    )?;
    let auditor_id = json_req_str(obj, "auditor_id")?;
    let audit_epoch = json_req_u64(obj, "audit_epoch")?;
    let overall_risk = ModCapabilityRiskLevel::parse_exact(&json_req_str(obj, "overall_risk")?)?;
    let approval_status =
        ModCapabilityApprovalStatus::parse_exact(&json_req_str(obj, "approval_status")?)?;

    let Some(ParsedJson::Object(grants_obj)) = obj.get("approved_dangerous_grants") else {
        return Err("missing or invalid `approved_dangerous_grants` object in JSON".to_owned());
    };
    let mut approved_dangerous_grants = BTreeMap::new();
    for (mod_id, caps_val) in grants_obj {
        let ParsedJson::Array(caps_arr) = caps_val else {
            return Err(format!(
                "approved_dangerous_grants[`{mod_id}`] must be an array"
            ));
        };
        let mut caps = BTreeSet::new();
        for c in caps_arr {
            let ParsedJson::String(s) = c else {
                return Err("approved_dangerous_grants element must be a string".to_owned());
            };
            caps.insert(ModCapabilityHostApi::parse_exact(s)?);
        }
        approved_dangerous_grants.insert(mod_id.clone(), caps);
    }

    let Some(ParsedJson::Array(findings_arr)) = obj.get("blocking_findings") else {
        return Err("missing or invalid `blocking_findings` array in JSON".to_owned());
    };
    let mut blocking_findings = Vec::with_capacity(findings_arr.len());
    for item in findings_arr {
        let ParsedJson::Object(fobj) = item else {
            return Err("blocking_finding must be a JSON object".to_owned());
        };
        ensure_no_unknown_json_keys(
            fobj,
            &["code", "mod_id", "field", "detail"],
            "blocking_finding",
        )?;
        let mod_id = match fobj.get("mod_id") {
            Some(ParsedJson::Null) | None => None,
            Some(ParsedJson::String(s)) => Some(s.clone()),
            _ => return Err("blocking_finding.mod_id must be string or null".to_owned()),
        };
        blocking_findings.push(ModCapabilityBlockingFinding {
            code: json_req_str(fobj, "code")?,
            mod_id,
            field: json_req_str(fobj, "field")?,
            detail: json_req_str(fobj, "detail")?,
        });
    }

    let Some(ParsedJson::Array(warnings_arr)) = obj.get("warnings") else {
        return Err("missing or invalid `warnings` array in JSON".to_owned());
    };
    let mut warnings = Vec::with_capacity(warnings_arr.len());
    for w in warnings_arr {
        let ParsedJson::String(s) = w else {
            return Err("warning entry must be a string".to_owned());
        };
        warnings.push(s.clone());
    }

    Ok(ModCapabilityPreflightAudit {
        auditor_id,
        audit_epoch,
        overall_risk,
        approval_status,
        approved_dangerous_grants,
        blocking_findings,
        warnings,
        mods_added: json_req_u32(obj, "mods_added")?,
        mods_removed: json_req_u32(obj, "mods_removed")?,
        mods_modified: json_req_u32(obj, "mods_modified")?,
        dangerous_grant_count: json_req_u32(obj, "dangerous_grant_count")?,
        blocking_count: json_req_u32(obj, "blocking_count")?,
    })
}

#[derive(Debug, Clone)]
enum RonVal {
    Struct(BTreeMap<String, RonVal>),
    Map(Vec<(RonVal, RonVal)>),
    List(Vec<RonVal>),
    Some(Box<RonVal>),
    None,
    Ident(String),
    Str(String),
    Int(i128),
    Bool,
}

struct RonParser<'a> {
    src: &'a str,
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.src[self.pos..].starts_with("//") {
                self.pos += 2;
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            if self.src[self.pos..].starts_with("/*") {
                self.pos += 2;
                let mut closed = false;
                while self.pos + 1 < self.src.len() {
                    if &self.src[self.pos..self.pos + 2] == "*/" {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    return Err("unterminated block comment in RON".to_owned());
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn enter_depth(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_MOD_CAPABILITY_POLICY_PATCH_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds max {}",
                MAX_MOD_CAPABILITY_POLICY_PATCH_RON_DEPTH
            ));
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_value(&mut self) -> Result<RonVal, String> {
        self.skip_ws_and_comments()?;
        let Some(b) = self.peek() else {
            return Err("unexpected EOF in RON".to_owned());
        };
        match b {
            b'(' => self.parse_struct(),
            b'{' => self.parse_map(),
            b'[' => self.parse_list(),
            b'"' => self.parse_string().map(RonVal::Str),
            b'-' | b'0'..=b'9' => self.parse_int(),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => self.parse_ident_or_option(),
            other => Err(format!(
                "unexpected byte `{}` at offset {} in RON",
                other as char, self.pos
            )),
        }
    }

    fn parse_struct(&mut self) -> Result<RonVal, String> {
        self.enter_depth()?;
        self.pos += 1; // '('
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            let key = self.parse_raw_ident()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected `:` after field `{key}` at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if fields.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON field `{key}`"));
            }
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b')') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(format!(
                        "expected `,` or `)` in RON struct at offset {}",
                        self.pos
                    ));
                }
            }
        }
        self.leave_depth();
        Ok(RonVal::Struct(fields))
    }

    fn parse_map(&mut self) -> Result<RonVal, String> {
        self.enter_depth()?;
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }
            let k = self.parse_value()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` in RON map at offset {}", self.pos));
            }
            self.pos += 1;
            let v = self.parse_value()?;
            entries.push((k, v));
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(format!(
                        "expected `,` or `}}` in RON map at offset {}",
                        self.pos
                    ));
                }
            }
        }
        self.leave_depth();
        Ok(RonVal::Map(entries))
    }

    fn parse_list(&mut self) -> Result<RonVal, String> {
        self.enter_depth()?;
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(format!(
                        "expected `,` or `]` in RON list at offset {}",
                        self.pos
                    ));
                }
            }
        }
        self.leave_depth();
        Ok(RonVal::List(items))
    }

    fn parse_raw_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected identifier at offset {}", self.pos));
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_ident_or_option(&mut self) -> Result<RonVal, String> {
        let ident = self.parse_raw_ident()?;
        match ident.as_str() {
            "true" | "false" => Ok(RonVal::Bool),
            "None" => Ok(RonVal::None),
            "Some" => {
                self.skip_ws_and_comments()?;
                if self.peek() != Some(b'(') {
                    return Err(format!("expected `(` after `Some` at offset {}", self.pos));
                }
                self.enter_depth()?;
                self.pos += 1;
                let inner = self.parse_value()?;
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b',') {
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                }
                if self.peek() != Some(b')') {
                    return Err(format!(
                        "expected `)` closing `Some` at offset {}",
                        self.pos
                    ));
                }
                self.pos += 1;
                self.leave_depth();
                Ok(RonVal::Some(Box::new(inner)))
            }
            _ => {
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b'(') {
                    self.parse_struct()
                } else {
                    Ok(RonVal::Ident(ident))
                }
            }
        }
    }

    fn parse_int(&mut self) -> Result<RonVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digit_start {
            return Err(format!("invalid integer at offset {start}"));
        }
        let cleaned: String = self.src[start..self.pos]
            .chars()
            .filter(|&c| c != '_')
            .collect();
        cleaned
            .parse::<i128>()
            .map(RonVal::Int)
            .map_err(|_| format!("invalid integer literal `{cleaned}`"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.src.len() {
            let rest = &self.src[self.pos..];
            let ch = rest
                .chars()
                .next()
                .ok_or_else(|| "EOF in string".to_owned())?;
            self.pos += ch.len_utf8();
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    let esc = self.src[self.pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| "unterminated escape in RON string".to_owned())?;
                    self.pos += esc.len_utf8();
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        '0' => out.push('\0'),
                        'u' => {
                            if self.peek() == Some(b'{') {
                                self.pos += 1;
                                let start = self.pos;
                                while let Some(b) = self.peek() {
                                    if b == b'}' {
                                        break;
                                    }
                                    self.pos += 1;
                                }
                                let hex = &self.src[start..self.pos];
                                if self.peek() != Some(b'}') {
                                    return Err("unterminated unicode escape in RON".to_owned());
                                }
                                self.pos += 1;
                                let code = u32::from_str_radix(hex, 16)
                                    .map_err(|_| format!("invalid unicode escape `{hex}`"))?;
                                let decoded = char::from_u32(code)
                                    .ok_or_else(|| format!("invalid unicode scalar `{hex}`"))?;
                                out.push(decoded);
                            } else {
                                if self.pos + 4 > self.src.len() {
                                    return Err("truncated \\uXXXX escape in RON".to_owned());
                                }
                                let hex = &self.src[self.pos..self.pos + 4];
                                self.pos += 4;
                                let code = u32::from_str_radix(hex, 16)
                                    .map_err(|_| format!("invalid unicode escape `{hex}`"))?;
                                let decoded = char::from_u32(code)
                                    .ok_or_else(|| format!("invalid unicode scalar `{hex}`"))?;
                                out.push(decoded);
                            }
                        }
                        other => {
                            return Err(format!("unsupported RON string escape `\\{other}`"));
                        }
                    }
                }
                c => out.push(c),
            }
        }
        Err("unterminated RON string".to_owned())
    }
}

fn ron_take_u64(fields: &mut BTreeMap<String, RonVal>, key: &str) -> Result<u64, String> {
    match fields.remove(key) {
        Some(RonVal::Int(v)) if v >= 0 => {
            u64::try_from(v).map_err(|_| format!("u64 overflow for RON field `{key}`"))
        }
        _ => Err(format!("missing or invalid u64 RON field `{key}`")),
    }
}

fn ron_take_u32(fields: &mut BTreeMap<String, RonVal>, key: &str) -> Result<u32, String> {
    let val = ron_take_u64(fields, key)?;
    u32::try_from(val).map_err(|_| format!("u32 overflow for RON field `{key}`"))
}

fn ron_take_str(fields: &mut BTreeMap<String, RonVal>, key: &str) -> Result<String, String> {
    match fields.remove(key) {
        Some(RonVal::Str(s)) => Ok(s),
        _ => Err(format!("missing or invalid string RON field `{key}`")),
    }
}

fn ron_take_opt_str(
    fields: &mut BTreeMap<String, RonVal>,
    key: &str,
) -> Result<Option<String>, String> {
    match fields.remove(key) {
        Some(RonVal::None) => Ok(None),
        Some(RonVal::Some(inner)) => match *inner {
            RonVal::Str(s) => Ok(Some(s)),
            _ => Err(format!("expected Some(string) for RON field `{key}`")),
        },
        _ => Err(format!(
            "missing or invalid Option<String> RON field `{key}`"
        )),
    }
}

fn ron_take_enum(fields: &mut BTreeMap<String, RonVal>, key: &str) -> Result<String, String> {
    match fields.remove(key) {
        Some(RonVal::Ident(s)) => Ok(s),
        _ => Err(format!("missing or invalid enum RON field `{key}`")),
    }
}

fn ron_take_str_set(
    fields: &mut BTreeMap<String, RonVal>,
    key: &str,
) -> Result<BTreeSet<String>, String> {
    match fields.remove(key) {
        Some(RonVal::List(items)) => {
            let mut set = BTreeSet::new();
            for item in items {
                let RonVal::Str(s) = item else {
                    return Err(format!("RON `{key}` elements must be strings"));
                };
                set.insert(s);
            }
            Ok(set)
        }
        _ => Err(format!("missing or invalid string list RON field `{key}`")),
    }
}

fn ron_take_str_vec(
    fields: &mut BTreeMap<String, RonVal>,
    key: &str,
) -> Result<Vec<String>, String> {
    match fields.remove(key) {
        Some(RonVal::List(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let RonVal::Str(s) = item else {
                    return Err(format!("RON `{key}` elements must be strings"));
                };
                out.push(s);
            }
            Ok(out)
        }
        _ => Err(format!("missing or invalid string list RON field `{key}`")),
    }
}

fn decode_budget_ron(val: RonVal) -> Result<ModCapabilityScriptBudget, String> {
    let RonVal::Struct(mut fields) = val else {
        return Err("script_budget must be a RON struct".to_owned());
    };
    let budget = ModCapabilityScriptBudget {
        max_ops_per_tick: ron_take_u64(&mut fields, "max_ops_per_tick")?,
        max_heap_bytes: ron_take_u64(&mut fields, "max_heap_bytes")?,
        max_frame_budget_us: ron_take_u64(&mut fields, "max_frame_budget_us")?,
        max_call_depth: ron_take_u32(&mut fields, "max_call_depth")?,
    };
    if !fields.is_empty() {
        return Err(format!(
            "unknown field(s) in RON script_budget: {:?}",
            fields.keys().collect::<Vec<_>>()
        ));
    }
    Ok(budget)
}

fn decode_baseline_entry_ron(val: RonVal) -> Result<ModCapabilityPolicyBaselineEntry, String> {
    let RonVal::Struct(mut fields) = val else {
        return Err("baseline entry must be a RON struct".to_owned());
    };
    let mod_id = ron_take_str(&mut fields, "mod_id")?;
    let fs_read_scopes = ron_take_str_set(&mut fields, "fs_read_scopes")?;
    let fs_write_scopes = ron_take_str_set(&mut fields, "fs_write_scopes")?;
    let network_domain_allowlist = ron_take_str_set(&mut fields, "network_domain_allowlist")?;
    let script_budget = match fields.remove("script_budget") {
        Some(v) => decode_budget_ron(v)?,
        None => return Err("missing `script_budget` in RON baseline entry".to_owned()),
    };
    let host_capabilities = match fields.remove("host_capabilities") {
        Some(RonVal::List(items)) => {
            let mut set = BTreeSet::new();
            for item in items {
                let RonVal::Ident(name) = item else {
                    return Err("host_capabilities elements must be enum identifiers".to_owned());
                };
                set.insert(ModCapabilityHostApi::parse_exact(&name)?);
            }
            set
        }
        _ => return Err("missing or invalid `host_capabilities` in RON baseline entry".to_owned()),
    };
    if !fields.is_empty() {
        return Err(format!(
            "unknown field(s) in RON baseline entry: {:?}",
            fields.keys().collect::<Vec<_>>()
        ));
    }
    Ok(ModCapabilityPolicyBaselineEntry {
        mod_id,
        fs_read_scopes,
        fs_write_scopes,
        network_domain_allowlist,
        script_budget,
        host_capabilities,
    })
}

fn decode_scope_deltas_ron(
    fields: &mut BTreeMap<String, RonVal>,
    key: &str,
) -> Result<Vec<ModCapabilityScopeDelta>, String> {
    let Some(RonVal::List(items)) = fields.remove(key) else {
        return Err(format!("missing or invalid `{key}` list in RON"));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let RonVal::Struct(mut dfields) = item else {
            return Err(format!("`{key}` element must be a RON struct"));
        };
        let op = ModCapabilitySetOpKind::parse_exact(&ron_take_enum(&mut dfields, "op")?)?;
        let scope = ron_take_str(&mut dfields, "scope")?;
        if !dfields.is_empty() {
            return Err(format!(
                "unknown field(s) in RON `{key}`: {:?}",
                dfields.keys().collect::<Vec<_>>()
            ));
        }
        out.push(ModCapabilityScopeDelta { op, scope });
    }
    Ok(out)
}

fn decode_patch_op_ron(val: RonVal) -> Result<ModCapabilityPolicyPatchOp, String> {
    let RonVal::Struct(mut fields) = val else {
        return Err("operation entry must be a RON struct".to_owned());
    };
    let mod_id = ron_take_str(&mut fields, "mod_id")?;
    let op_kind = ModCapabilityPatchOpKind::parse_exact(&ron_take_enum(&mut fields, "op_kind")?)?;
    let added_entry = match fields.remove("added_entry") {
        Some(RonVal::None) => None,
        Some(RonVal::Some(inner)) => Some(decode_baseline_entry_ron(*inner)?),
        _ => return Err("missing or invalid `added_entry` in RON operation".to_owned()),
    };
    let removed_entry = match fields.remove("removed_entry") {
        Some(RonVal::None) => None,
        Some(RonVal::Some(inner)) => Some(decode_baseline_entry_ron(*inner)?),
        _ => return Err("missing or invalid `removed_entry` in RON operation".to_owned()),
    };
    let fs_read_deltas = decode_scope_deltas_ron(&mut fields, "fs_read_deltas")?;
    let fs_write_deltas = decode_scope_deltas_ron(&mut fields, "fs_write_deltas")?;
    let network_domain_deltas = match fields.remove("network_domain_deltas") {
        Some(RonVal::List(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let RonVal::Struct(mut dfields) = item else {
                    return Err("network_domain_deltas element must be a RON struct".to_owned());
                };
                let op = ModCapabilitySetOpKind::parse_exact(&ron_take_enum(&mut dfields, "op")?)?;
                let domain = ron_take_str(&mut dfields, "domain")?;
                if !dfields.is_empty() {
                    return Err(format!(
                        "unknown field(s) in RON network_domain_delta: {:?}",
                        dfields.keys().collect::<Vec<_>>()
                    ));
                }
                out.push(ModCapabilityDomainDelta { op, domain });
            }
            out
        }
        _ => return Err("missing or invalid `network_domain_deltas` in RON".to_owned()),
    };
    let script_budget_delta = match fields.remove("script_budget_delta") {
        Some(RonVal::None) => None,
        Some(RonVal::Some(inner)) => {
            let RonVal::Struct(mut bfields) = *inner else {
                return Err("script_budget_delta must be a RON struct".to_owned());
            };
            let previous = match bfields.remove("previous") {
                Some(v) => decode_budget_ron(v)?,
                None => return Err("missing `previous` in RON script_budget_delta".to_owned()),
            };
            let next = match bfields.remove("next") {
                Some(v) => decode_budget_ron(v)?,
                None => return Err("missing `next` in RON script_budget_delta".to_owned()),
            };
            if !bfields.is_empty() {
                return Err(format!(
                    "unknown field(s) in RON script_budget_delta: {:?}",
                    bfields.keys().collect::<Vec<_>>()
                ));
            }
            Some(ModCapabilityBudgetDelta { previous, next })
        }
        _ => return Err("missing or invalid `script_budget_delta` in RON".to_owned()),
    };
    let host_capability_deltas = match fields.remove("host_capability_deltas") {
        Some(RonVal::List(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let RonVal::Struct(mut cfields) = item else {
                    return Err("host_capability_deltas element must be a RON struct".to_owned());
                };
                let op = ModCapabilitySetOpKind::parse_exact(&ron_take_enum(&mut cfields, "op")?)?;
                let capability =
                    ModCapabilityHostApi::parse_exact(&ron_take_enum(&mut cfields, "capability")?)?;
                if !cfields.is_empty() {
                    return Err(format!(
                        "unknown field(s) in RON host_capability_delta: {:?}",
                        cfields.keys().collect::<Vec<_>>()
                    ));
                }
                out.push(ModCapabilityHostApiDelta { op, capability });
            }
            out
        }
        _ => return Err("missing or invalid `host_capability_deltas` in RON".to_owned()),
    };
    let rationale = ron_take_str(&mut fields, "rationale")?;
    if !fields.is_empty() {
        return Err(format!(
            "unknown field(s) in RON operation: {:?}",
            fields.keys().collect::<Vec<_>>()
        ));
    }
    Ok(ModCapabilityPolicyPatchOp {
        mod_id,
        op_kind,
        added_entry,
        removed_entry,
        fs_read_deltas,
        fs_write_deltas,
        network_domain_deltas,
        script_budget_delta,
        host_capability_deltas,
        rationale,
    })
}

fn decode_preflight_audit_ron(val: RonVal) -> Result<ModCapabilityPreflightAudit, String> {
    let RonVal::Struct(mut fields) = val else {
        return Err("preflight_audit must be a RON struct".to_owned());
    };
    let auditor_id = ron_take_str(&mut fields, "auditor_id")?;
    let audit_epoch = ron_take_u64(&mut fields, "audit_epoch")?;
    let overall_risk =
        ModCapabilityRiskLevel::parse_exact(&ron_take_enum(&mut fields, "overall_risk")?)?;
    let approval_status =
        ModCapabilityApprovalStatus::parse_exact(&ron_take_enum(&mut fields, "approval_status")?)?;
    let approved_dangerous_grants = match fields.remove("approved_dangerous_grants") {
        Some(RonVal::Map(entries)) => {
            let mut map = BTreeMap::new();
            for (k_val, v_val) in entries {
                let RonVal::Str(mod_id) = k_val else {
                    return Err("approved_dangerous_grants key must be a string".to_owned());
                };
                let RonVal::List(cap_items) = v_val else {
                    return Err(format!(
                        "approved_dangerous_grants[`{mod_id}`] must be a list"
                    ));
                };
                let mut set = BTreeSet::new();
                for c in cap_items {
                    let RonVal::Ident(name) = c else {
                        return Err(
                            "approved_dangerous_grants element must be an enum ident".to_owned()
                        );
                    };
                    set.insert(ModCapabilityHostApi::parse_exact(&name)?);
                }
                map.insert(mod_id, set);
            }
            map
        }
        _ => return Err("missing or invalid `approved_dangerous_grants` map in RON".to_owned()),
    };
    let blocking_findings = match fields.remove("blocking_findings") {
        Some(RonVal::List(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let RonVal::Struct(mut ffields) = item else {
                    return Err("blocking_finding must be a RON struct".to_owned());
                };
                let code = ron_take_str(&mut ffields, "code")?;
                let mod_id = ron_take_opt_str(&mut ffields, "mod_id")?;
                let field = ron_take_str(&mut ffields, "field")?;
                let detail = ron_take_str(&mut ffields, "detail")?;
                if !ffields.is_empty() {
                    return Err(format!(
                        "unknown field(s) in RON blocking_finding: {:?}",
                        ffields.keys().collect::<Vec<_>>()
                    ));
                }
                out.push(ModCapabilityBlockingFinding {
                    code,
                    mod_id,
                    field,
                    detail,
                });
            }
            out
        }
        _ => return Err("missing or invalid `blocking_findings` list in RON".to_owned()),
    };
    let warnings = ron_take_str_vec(&mut fields, "warnings")?;
    let mods_added = ron_take_u32(&mut fields, "mods_added")?;
    let mods_removed = ron_take_u32(&mut fields, "mods_removed")?;
    let mods_modified = ron_take_u32(&mut fields, "mods_modified")?;
    let dangerous_grant_count = ron_take_u32(&mut fields, "dangerous_grant_count")?;
    let blocking_count = ron_take_u32(&mut fields, "blocking_count")?;
    if !fields.is_empty() {
        return Err(format!(
            "unknown field(s) in RON preflight_audit: {:?}",
            fields.keys().collect::<Vec<_>>()
        ));
    }
    Ok(ModCapabilityPreflightAudit {
        auditor_id,
        audit_epoch,
        overall_risk,
        approval_status,
        approved_dangerous_grants,
        blocking_findings,
        warnings,
        mods_added,
        mods_removed,
        mods_modified,
        dangerous_grant_count,
        blocking_count,
    })
}

fn parse_snapshot_ron_str(input: &str) -> Result<ModCapabilityPolicyPatchSnapshot, String> {
    let mut parser = RonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.src.len() {
        return Err(format!(
            "unexpected trailing content in RON at offset {}",
            parser.pos
        ));
    }
    let RonVal::Struct(mut fields) = val else {
        return Err("expected RON struct at root of snapshot".to_owned());
    };

    let schema_version = ron_take_u32(&mut fields, "schema_version")?;
    let snapshot_seq = ron_take_u64(&mut fields, "snapshot_seq")?;
    let logical_patch_version = ron_take_u64(&mut fields, "logical_patch_version")?;
    let patch_id = ron_take_str(&mut fields, "patch_id")?;
    let base_manifest_blake3_hex = ron_take_str(&mut fields, "base_manifest_blake3_hex")?;
    let target_manifest_blake3_hex = ron_take_str(&mut fields, "target_manifest_blake3_hex")?;
    let payload_blake3_hex = ron_take_str(&mut fields, "payload_blake3_hex")?;
    let content_blake3_hex = ron_take_str(&mut fields, "content_blake3_hex")?;

    let baseline_entries = match fields.remove("baseline_entries") {
        Some(RonVal::Map(entries)) => {
            let mut map = BTreeMap::new();
            for (k_val, v_val) in entries {
                let RonVal::Str(key) = k_val else {
                    return Err("baseline_entries key must be a string".to_owned());
                };
                let entry = decode_baseline_entry_ron(v_val)?;
                if map.insert(key.clone(), entry).is_some() {
                    return Err(format!("duplicate baseline_entries key `{key}`"));
                }
            }
            map
        }
        _ => return Err("missing or invalid `baseline_entries` map in RON".to_owned()),
    };

    let operations = match fields.remove("operations") {
        Some(RonVal::List(items)) => {
            let mut ops = Vec::with_capacity(items.len());
            for item in items {
                ops.push(decode_patch_op_ron(item)?);
            }
            ops
        }
        _ => return Err("missing or invalid `operations` list in RON".to_owned()),
    };

    let preflight_audit = match fields.remove("preflight_audit") {
        Some(v) => decode_preflight_audit_ron(v)?,
        None => return Err("missing `preflight_audit` in RON snapshot".to_owned()),
    };

    let tags = ron_take_str_set(&mut fields, "tags")?;
    let metadata = match fields.remove("metadata") {
        Some(RonVal::Map(entries)) => {
            let mut map = BTreeMap::new();
            for (k_val, v_val) in entries {
                let RonVal::Str(k) = k_val else {
                    return Err("metadata key must be a string".to_owned());
                };
                let RonVal::Str(v) = v_val else {
                    return Err(format!("metadata[`{k}`] value must be a string"));
                };
                map.insert(k, v);
            }
            map
        }
        _ => return Err("missing or invalid `metadata` map in RON".to_owned()),
    };

    if !fields.is_empty() {
        return Err(format!(
            "unknown field(s) in RON snapshot: {:?}",
            fields.keys().collect::<Vec<_>>()
        ));
    }

    Ok(ModCapabilityPolicyPatchSnapshot {
        schema_version,
        snapshot_seq,
        logical_patch_version,
        patch_id,
        base_manifest_blake3_hex,
        target_manifest_blake3_hex,
        baseline_entries,
        operations,
        preflight_audit,
        tags,
        metadata,
        payload_blake3_hex,
        content_blake3_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_digest(seed: u8) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&[seed; 32]);
        hash_to_hex(&hasher.finalize())
    }

    fn sample_low_risk_snapshot(seq: u64, patch_id: &str) -> ModCapabilityPolicyPatchSnapshot {
        let mut entry = ModCapabilityPolicyBaselineEntry::new(
            "mod.alpha",
            ModCapabilityScriptBudget::default(),
        );
        entry
            .fs_read_scopes
            .insert("mods/mod.alpha/assets".to_owned());
        entry
            .host_capabilities
            .insert(ModCapabilityHostApi::ReadVfsAssets);

        let op = ModCapabilityPolicyPatchOp::add(entry, "register low-risk read-only mod");
        let ops = vec![op];
        let audit = ModCapabilityPreflightAudit::from_operations(
            "ci.policy-auditor",
            seq,
            &ops,
            BTreeMap::new(),
            Vec::new(),
            Vec::new(),
            ModCapabilityApprovalStatus::Approved,
        )
        .expect("valid preflight audit");

        ModCapabilityPolicyPatchSnapshot::with_metadata(
            seq,
            seq,
            patch_id,
            hex_digest(1),
            hex_digest(2),
            BTreeMap::new(),
            ops,
            audit,
            BTreeSet::from(["release".to_owned()]),
            BTreeMap::from([("env".to_owned(), "staging".to_owned())]),
        )
        .expect("valid snapshot")
    }

    #[test]
    fn ron_and_json_roundtrip_preserve_dual_layer_blake3_digests() {
        let snap = sample_low_risk_snapshot(1, "cap-patch-001");
        let ron_text = snap.to_canonical_ron().expect("serialize ron");
        let parsed_ron =
            parse_mod_capability_policy_patch_snapshot_str(&ron_text).expect("parse ron");
        assert_eq!(parsed_ron, snap);

        let json_text = snap.to_canonical_json().expect("serialize json");
        let parsed_json =
            parse_mod_capability_policy_patch_snapshot_str(&json_text).expect("parse json");
        assert_eq!(parsed_json, snap);
    }

    #[test]
    fn tampered_payload_or_envelope_digest_is_rejected() {
        let snap = sample_low_risk_snapshot(1, "cap-patch-001");
        let ron_text = snap.to_canonical_ron().expect("serialize ron");
        let tampered = ron_text.replace("register low-risk read-only mod", "tampered rationale");
        let err = parse_mod_capability_policy_patch_snapshot_str(&tampered)
            .expect_err("tampered payload must fail");
        assert!(err.contains("integrity mismatch"));
    }

    #[test]
    fn validators_reject_unsafe_scopes_and_domains() {
        assert!(validate_capability_fs_scope("mods/alpha/assets").is_ok());
        assert!(validate_capability_fs_scope("../escape").is_err());
        assert!(validate_capability_fs_scope("engine/internal/secrets").is_err());
        assert!(validate_capability_fs_scope("mods/*").is_err());

        assert!(validate_capability_network_domain("api.example.com").is_ok());
        assert!(validate_capability_network_domain("*.example.com").is_err());
        assert!(validate_capability_network_domain("127.0.0.1").is_err());
        assert!(validate_capability_network_domain("svc.localhost").is_err());
        assert!(validate_capability_network_domain("API.Example.com").is_err());
    }

    #[test]
    fn diff_digest_is_deterministic_across_repeated_calls() {
        let before = sample_low_risk_snapshot(1, "cap-patch-001");
        let mut after_entry =
            ModCapabilityPolicyBaselineEntry::new("mod.beta", ModCapabilityScriptBudget::default());
        after_entry
            .host_capabilities
            .insert(ModCapabilityHostApi::OutboundNetworkHttp);
        after_entry
            .network_domain_allowlist
            .insert("cdn.example.com".to_owned());
        let ops = vec![ModCapabilityPolicyPatchOp::add(
            after_entry,
            "grant audited outbound http",
        )];
        let approved = BTreeMap::from([(
            "mod.beta".to_owned(),
            BTreeSet::from([ModCapabilityHostApi::OutboundNetworkHttp]),
        )]);
        let audit = ModCapabilityPreflightAudit::from_operations(
            "ci.policy-auditor",
            2,
            &ops,
            approved,
            Vec::new(),
            vec!["monitor outbound http traffic".to_owned()],
            ModCapabilityApprovalStatus::ApprovedWithDangerousGrant,
        )
        .expect("valid dangerous audit");
        let after = ModCapabilityPolicyPatchSnapshot::with_metadata(
            2,
            2,
            "cap-patch-002",
            hex_digest(2),
            hex_digest(3),
            BTreeMap::new(),
            ops,
            audit,
            BTreeSet::from(["release".to_owned(), "network".to_owned()]),
            BTreeMap::new(),
        )
        .expect("valid after snapshot");

        let diff_a = compute_mod_capability_policy_patch_diff(&before, &after).expect("diff a");
        let diff_b = compute_mod_capability_policy_patch_diff(&before, &after).expect("diff b");
        assert_eq!(diff_a, diff_b);
        assert_eq!(diff_a.before_risk, ModCapabilityRiskLevel::Low);
        assert_eq!(diff_a.after_risk, ModCapabilityRiskLevel::High);
        assert_eq!(diff_a.dangerous_grant_delta, 1);
        assert_eq!(diff_a.operation_diffs.len(), 2);
    }
}
