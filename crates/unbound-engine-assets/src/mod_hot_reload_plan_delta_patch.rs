use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_hot_reload_plan::{ModHotReloadPlan, ModHotReloadStrategy};
use crate::mod_manifest::{ModId, is_valid_mod_id};
use crate::uid::normalize_asset_path;

pub const MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION: u32 = 1;
pub const MAX_MOD_HOT_RELOAD_PLAN_DELTA_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_HOT_RELOAD_WORKSPACE_ID_LEN: usize = 128;
pub const MAX_HOT_RELOAD_PLAN_ID_LEN: usize = 128;
pub const MAX_HOT_RELOAD_STAGE_ID_LEN: usize = 128;
pub const MAX_HOT_RELOAD_STEP_ID_LEN: usize = 128;
pub const MAX_HOT_RELOAD_STAGES: usize = 256;
pub const MAX_HOT_RELOAD_STEPS_PER_STAGE: usize = 512;
pub const MAX_HOT_RELOAD_DEPS_PER_STEP: usize = 128;
pub const MAX_HOT_RELOAD_ASSET_PATHS_PER_STEP: usize = 1024;
pub const MAX_HOT_RELOAD_MOUNT_EDGES: usize = 2048;
pub const MAX_HOT_RELOAD_MOUNT_ID_LEN: usize = 128;
pub const MAX_HOT_RELOAD_TAGS: usize = 32;
pub const MAX_HOT_RELOAD_TAG_LEN: usize = 64;
pub const MAX_HOT_RELOAD_METADATA_ENTRIES: usize = 32;
pub const MAX_HOT_RELOAD_METADATA_KEY_LEN: usize = 64;
pub const MAX_HOT_RELOAD_METADATA_VALUE_LEN: usize = 256;
pub const MAX_HOT_RELOAD_APPROVAL_TOKEN_LEN: usize = 128;

pub const MOD_HOT_RELOAD_PLAN_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-hot-reload-plan-snapshot:v1\0";
pub const MOD_HOT_RELOAD_PLAN_DELTA_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-hot-reload-plan-delta-payload:v1\0";
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-hot-reload-plan-delta-patch:v1\0";
pub const MOD_HOT_RELOAD_PLAN_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-hot-reload-plan-delta-rollback:v1\0";
pub const MOD_HOT_RELOAD_PLAN_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-hot-reload-plan-delta-verification:v1\0";
pub const MOD_HOT_RELOAD_PLAN_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-hot-reload-plan-delta-diagnostic:v1\0";
pub const MOD_HOT_RELOAD_PLAN_CONFLICT_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-hot-reload-plan-conflict-report:v1\0";

const MAX_JSON_DEPTH: usize = 64;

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
    buf: &mut String,
) -> Result<(), ModHotReloadPlanDeltaError> {
    buf.clear();
    let raw = ron::ser::to_string_pretty(value, canonical_ron_config()).map_err(|err| {
        ModHotReloadPlanDeltaError::Serialize {
            message: err.to_string(),
        }
    })?;
    if raw.len() + 1 > MAX_MOD_HOT_RELOAD_PLAN_DELTA_BYTES {
        return Err(ModHotReloadPlanDeltaError::SizeLimitExceeded {
            bytes: raw.len() + 1,
            max_bytes: MAX_MOD_HOT_RELOAD_PLAN_DELTA_BYTES,
        });
    }
    for ch in raw.chars() {
        if ch != '\r' {
            buf.push(ch);
        }
    }
    if !buf.ends_with('\n') {
        buf.push('\n');
    }
    Ok(())
}

fn check_input_size(input: &str) -> Result<(), ModHotReloadPlanDeltaError> {
    if input.len() > MAX_MOD_HOT_RELOAD_PLAN_DELTA_BYTES {
        return Err(ModHotReloadPlanDeltaError::SizeLimitExceeded {
            bytes: input.len(),
            max_bytes: MAX_MOD_HOT_RELOAD_PLAN_DELTA_BYTES,
        });
    }
    Ok(())
}

// ============================================================================
// Public Validators
// ============================================================================

pub fn validate_hot_reload_workspace_id(
    workspace_id: &str,
) -> Result<(), ModHotReloadPlanDeltaError> {
    validate_ascii_identifier(
        "workspace_id",
        workspace_id,
        MAX_HOT_RELOAD_WORKSPACE_ID_LEN,
    )
}

pub fn validate_hot_reload_plan_id(plan_id: &str) -> Result<(), ModHotReloadPlanDeltaError> {
    validate_ascii_identifier("plan_id", plan_id, MAX_HOT_RELOAD_PLAN_ID_LEN)
}

pub fn validate_hot_reload_stage_id(stage_id: &str) -> Result<(), ModHotReloadPlanDeltaError> {
    validate_ascii_identifier("stage_id", stage_id, MAX_HOT_RELOAD_STAGE_ID_LEN)
}

pub fn validate_hot_reload_step_id(step_id: &str) -> Result<(), ModHotReloadPlanDeltaError> {
    validate_ascii_identifier("step_id", step_id, MAX_HOT_RELOAD_STEP_ID_LEN)
}

pub fn validate_hot_reload_approval_token(token: &str) -> Result<(), ModHotReloadPlanDeltaError> {
    if token.len() < 8
        || token.len() > MAX_HOT_RELOAD_APPROVAL_TOKEN_LEN
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
    {
        return Err(ModHotReloadPlanDeltaError::InvalidApprovalToken {
            reason: format!(
                "approval token must be 8..={MAX_HOT_RELOAD_APPROVAL_TOKEN_LEN} ASCII [A-Za-z0-9-_:.] characters"
            ),
        });
    }
    Ok(())
}

pub fn validate_hot_reload_digest_hex(
    field: &str,
    hex: &str,
) -> Result<(), ModHotReloadPlanDeltaError> {
    decode_hex32(hex)
        .map(|_| ())
        .map_err(|reason| ModHotReloadPlanDeltaError::InvalidField {
            field: field.to_owned(),
            reason: format!("invalid digest hex '{hex}': {reason}"),
        })
}

fn validate_ascii_identifier(
    field: &str,
    value: &str,
    max_len: usize,
) -> Result<(), ModHotReloadPlanDeltaError> {
    if value.is_empty()
        || value.len() > max_len
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(ModHotReloadPlanDeltaError::InvalidField {
            field: field.to_owned(),
            reason: format!(
                "{field} '{value}' must be 1..={max_len} ASCII [A-Za-z0-9-_.:] characters"
            ),
        });
    }
    Ok(())
}

fn validate_mod_id_field(field: &str, mod_id: &ModId) -> Result<(), ModHotReloadPlanDeltaError> {
    if !is_valid_mod_id(mod_id.as_str()) {
        return Err(ModHotReloadPlanDeltaError::InvalidField {
            field: field.to_owned(),
            reason: format!("invalid mod id '{}'", mod_id.as_str()),
        });
    }
    Ok(())
}

fn validate_normalized_asset_path(
    field: &str,
    path: &str,
) -> Result<(), ModHotReloadPlanDeltaError> {
    let normalized =
        normalize_asset_path(path).map_err(|err| ModHotReloadPlanDeltaError::InvalidField {
            field: field.to_owned(),
            reason: format!("asset path '{path}' failed normalization: {err}"),
        })?;
    if normalized.is_empty() || normalized != path {
        return Err(ModHotReloadPlanDeltaError::InvalidField {
            field: field.to_owned(),
            reason: format!("asset path '{path}' must be non-empty and normalized"),
        });
    }
    Ok(())
}

fn validate_tag(tag: &str) -> Result<(), ModHotReloadPlanDeltaError> {
    if tag.is_empty()
        || tag.len() > MAX_HOT_RELOAD_TAG_LEN
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
    {
        return Err(ModHotReloadPlanDeltaError::InvalidField {
            field: "tags".to_owned(),
            reason: format!(
                "tag '{tag}' must be 1..={MAX_HOT_RELOAD_TAG_LEN} ASCII [A-Za-z0-9-_.:/] characters"
            ),
        });
    }
    Ok(())
}

fn validate_metadata_entry(key: &str, value: &str) -> Result<(), ModHotReloadPlanDeltaError> {
    validate_ascii_identifier("metadata.key", key, MAX_HOT_RELOAD_METADATA_KEY_LEN)?;
    if value.len() > MAX_HOT_RELOAD_METADATA_VALUE_LEN
        || value.bytes().any(|b| b.is_ascii_control())
    {
        return Err(ModHotReloadPlanDeltaError::InvalidField {
            field: format!("metadata.{key}"),
            reason: format!(
                "metadata value must be <= {MAX_HOT_RELOAD_METADATA_VALUE_LEN} bytes without ASCII control characters"
            ),
        });
    }
    Ok(())
}

// ============================================================================
// Domain Types
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadExecutionStrategy {
    HotSwap,
    StageRestart,
    ColdRestartRequired,
}

impl ModHotReloadExecutionStrategy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HotSwap => "HotSwap",
            Self::StageRestart => "StageRestart",
            Self::ColdRestartRequired => "ColdRestartRequired",
        }
    }

    #[must_use]
    pub const fn severity_rank(self) -> u8 {
        match self {
            Self::HotSwap => 1,
            Self::StageRestart => 2,
            Self::ColdRestartRequired => 3,
        }
    }

    #[must_use]
    pub const fn is_hot_reloadable(self) -> bool {
        !matches!(self, Self::ColdRestartRequired)
    }

    #[must_use]
    pub const fn requires_cold_restart(self) -> bool {
        matches!(self, Self::ColdRestartRequired)
    }

    #[must_use]
    pub const fn from_plan_strategy(strategy: ModHotReloadStrategy) -> Self {
        match strategy {
            ModHotReloadStrategy::HotSwap => Self::HotSwap,
            ModHotReloadStrategy::CascadeReload => Self::StageRestart,
            ModHotReloadStrategy::ColdRestartRequired => Self::ColdRestartRequired,
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "HotSwap" => Ok(Self::HotSwap),
            "StageRestart" => Ok(Self::StageRestart),
            "ColdRestartRequired" => Ok(Self::ColdRestartRequired),
            other => Err(format!("unknown ModHotReloadExecutionStrategy '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        self.severity_rank()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadStagePhase {
    PreValidate,
    AssetInvalidate,
    ModRemount,
    ScriptRebind,
    PostCommit,
}

impl ModHotReloadStagePhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreValidate => "PreValidate",
            Self::AssetInvalidate => "AssetInvalidate",
            Self::ModRemount => "ModRemount",
            Self::ScriptRebind => "ScriptRebind",
            Self::PostCommit => "PostCommit",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "PreValidate" => Ok(Self::PreValidate),
            "AssetInvalidate" => Ok(Self::AssetInvalidate),
            "ModRemount" => Ok(Self::ModRemount),
            "ScriptRebind" => Ok(Self::ScriptRebind),
            "PostCommit" => Ok(Self::PostCommit),
            other => Err(format!("unknown ModHotReloadStagePhase '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::PreValidate => 1,
            Self::AssetInvalidate => 2,
            Self::ModRemount => 3,
            Self::ScriptRebind => 4,
            Self::PostCommit => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadStepKind {
    InvalidateAssets,
    ReloadConfigPatch,
    RemountModLayer,
    RebindDependents,
    VerifyCheckpoint,
    ColdRestartBarrier,
}

impl ModHotReloadStepKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidateAssets => "InvalidateAssets",
            Self::ReloadConfigPatch => "ReloadConfigPatch",
            Self::RemountModLayer => "RemountModLayer",
            Self::RebindDependents => "RebindDependents",
            Self::VerifyCheckpoint => "VerifyCheckpoint",
            Self::ColdRestartBarrier => "ColdRestartBarrier",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "InvalidateAssets" => Ok(Self::InvalidateAssets),
            "ReloadConfigPatch" => Ok(Self::ReloadConfigPatch),
            "RemountModLayer" => Ok(Self::RemountModLayer),
            "RebindDependents" => Ok(Self::RebindDependents),
            "VerifyCheckpoint" => Ok(Self::VerifyCheckpoint),
            "ColdRestartBarrier" => Ok(Self::ColdRestartBarrier),
            other => Err(format!("unknown ModHotReloadStepKind '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::InvalidateAssets => 1,
            Self::ReloadConfigPatch => 2,
            Self::RemountModLayer => 3,
            Self::RebindDependents => 4,
            Self::VerifyCheckpoint => 5,
            Self::ColdRestartBarrier => 6,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadStepSpec {
    pub step_id: String,
    pub stage_id: String,
    pub mod_id: ModId,
    pub kind: ModHotReloadStepKind,
    pub strategy: ModHotReloadExecutionStrategy,
    pub depends_on_steps: BTreeSet<String>,
    pub asset_paths: BTreeSet<String>,
    pub rollback_checkpoint_required: bool,
    pub protected: bool,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

impl ModHotReloadStepSpec {
    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaError> {
        validate_hot_reload_step_id(&self.step_id)?;
        validate_hot_reload_stage_id(&self.stage_id)?;
        validate_mod_id_field("step.mod_id", &self.mod_id)?;
        if self.depends_on_steps.len() > MAX_HOT_RELOAD_DEPS_PER_STEP {
            return Err(ModHotReloadPlanDeltaError::InvalidField {
                field: "step.depends_on_steps".to_owned(),
                reason: format!(
                    "step '{}' has {} dependencies (max {MAX_HOT_RELOAD_DEPS_PER_STEP})",
                    self.step_id,
                    self.depends_on_steps.len()
                ),
            });
        }
        for dep in &self.depends_on_steps {
            validate_hot_reload_step_id(dep)?;
            if dep == &self.step_id {
                return Err(ModHotReloadPlanDeltaError::StepDependencyCycle {
                    cycle_steps: vec![self.step_id.clone()],
                    reason: format!("step '{}' cannot depend on itself", self.step_id),
                });
            }
        }
        if self.asset_paths.len() > MAX_HOT_RELOAD_ASSET_PATHS_PER_STEP {
            return Err(ModHotReloadPlanDeltaError::InvalidField {
                field: "step.asset_paths".to_owned(),
                reason: format!(
                    "step '{}' has {} asset paths (max {MAX_HOT_RELOAD_ASSET_PATHS_PER_STEP})",
                    self.step_id,
                    self.asset_paths.len()
                ),
            });
        }
        for path in &self.asset_paths {
            validate_normalized_asset_path("step.asset_paths", path)?;
        }
        if self.tags.len() > MAX_HOT_RELOAD_TAGS {
            return Err(ModHotReloadPlanDeltaError::InvalidField {
                field: "step.tags".to_owned(),
                reason: format!(
                    "step '{}' has {} tags (max {MAX_HOT_RELOAD_TAGS})",
                    self.step_id,
                    self.tags.len()
                ),
            });
        }
        for tag in &self.tags {
            validate_tag(tag)?;
        }
        if self.metadata.len() > MAX_HOT_RELOAD_METADATA_ENTRIES {
            return Err(ModHotReloadPlanDeltaError::InvalidField {
                field: "step.metadata".to_owned(),
                reason: format!(
                    "step '{}' has {} metadata entries (max {MAX_HOT_RELOAD_METADATA_ENTRIES})",
                    self.step_id,
                    self.metadata.len()
                ),
            });
        }
        for (k, v) in &self.metadata {
            validate_metadata_entry(k, v)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadStageSpec {
    pub stage_id: String,
    pub phase: ModHotReloadStagePhase,
    pub order_index: u32,
    pub strategy: ModHotReloadExecutionStrategy,
    pub atomic_checkpoint_barrier: bool,
    pub protected: bool,
    pub steps: BTreeMap<String, ModHotReloadStepSpec>,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

impl ModHotReloadStageSpec {
    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaError> {
        validate_hot_reload_stage_id(&self.stage_id)?;
        if self.steps.len() > MAX_HOT_RELOAD_STEPS_PER_STAGE {
            return Err(ModHotReloadPlanDeltaError::InvalidField {
                field: "stage.steps".to_owned(),
                reason: format!(
                    "stage '{}' has {} steps (max {MAX_HOT_RELOAD_STEPS_PER_STAGE})",
                    self.stage_id,
                    self.steps.len()
                ),
            });
        }
        for (step_key, step) in &self.steps {
            if step_key != &step.step_id {
                return Err(ModHotReloadPlanDeltaError::InvalidField {
                    field: "stage.steps".to_owned(),
                    reason: format!(
                        "step map key '{step_key}' does not match step.step_id '{}'",
                        step.step_id
                    ),
                });
            }
            if step.stage_id != self.stage_id {
                return Err(ModHotReloadPlanDeltaError::InvalidField {
                    field: "stage.steps.stage_id".to_owned(),
                    reason: format!(
                        "step '{}' belongs to stage '{}', expected '{}'",
                        step.step_id, step.stage_id, self.stage_id
                    ),
                });
            }
            step.validate()?;
        }
        if self.tags.len() > MAX_HOT_RELOAD_TAGS {
            return Err(ModHotReloadPlanDeltaError::InvalidField {
                field: "stage.tags".to_owned(),
                reason: format!(
                    "stage '{}' has {} tags (max {MAX_HOT_RELOAD_TAGS})",
                    self.stage_id,
                    self.tags.len()
                ),
            });
        }
        for tag in &self.tags {
            validate_tag(tag)?;
        }
        if self.metadata.len() > MAX_HOT_RELOAD_METADATA_ENTRIES {
            return Err(ModHotReloadPlanDeltaError::InvalidField {
                field: "stage.metadata".to_owned(),
                reason: format!(
                    "stage '{}' has {} metadata entries (max {MAX_HOT_RELOAD_METADATA_ENTRIES})",
                    self.stage_id,
                    self.metadata.len()
                ),
            });
        }
        for (k, v) in &self.metadata {
            validate_metadata_entry(k, v)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadMountEdge {
    pub edge_id: String,
    pub source_mod_id: ModId,
    pub target_mod_id: ModId,
    pub mount_id: String,
    pub asset_path: String,
    pub hard_dependency: bool,
}

impl ModHotReloadMountEdge {
    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaError> {
        validate_ascii_identifier(
            "mount_edge.edge_id",
            &self.edge_id,
            MAX_HOT_RELOAD_STEP_ID_LEN,
        )?;
        validate_mod_id_field("mount_edge.source_mod_id", &self.source_mod_id)?;
        validate_mod_id_field("mount_edge.target_mod_id", &self.target_mod_id)?;
        validate_ascii_identifier(
            "mount_edge.mount_id",
            &self.mount_id,
            MAX_HOT_RELOAD_MOUNT_ID_LEN,
        )?;
        validate_normalized_asset_path("mount_edge.asset_path", &self.asset_path)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadCheckpointPolicy {
    pub require_atomic_checkpoint: bool,
    pub baseline_load_plan_digest_hex: String,
    pub baseline_overlay_digest_hex: String,
    pub expected_checkpoint_digest_hex: Option<String>,
    pub guarded_mod_ids: BTreeSet<ModId>,
    pub rollback_asset_digests: BTreeMap<String, String>,
}

impl ModHotReloadCheckpointPolicy {
    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaError> {
        validate_hot_reload_digest_hex(
            "checkpoint_policy.baseline_load_plan_digest_hex",
            &self.baseline_load_plan_digest_hex,
        )?;
        validate_hot_reload_digest_hex(
            "checkpoint_policy.baseline_overlay_digest_hex",
            &self.baseline_overlay_digest_hex,
        )?;
        if let Some(expected) = &self.expected_checkpoint_digest_hex {
            validate_hot_reload_digest_hex(
                "checkpoint_policy.expected_checkpoint_digest_hex",
                expected,
            )?;
        }
        for mod_id in &self.guarded_mod_ids {
            validate_mod_id_field("checkpoint_policy.guarded_mod_ids", mod_id)?;
        }
        for (path, digest) in &self.rollback_asset_digests {
            validate_normalized_asset_path("checkpoint_policy.rollback_asset_digests", path)?;
            validate_hot_reload_digest_hex(
                &format!("checkpoint_policy.rollback_asset_digests[{path}]"),
                digest,
            )?;
        }
        Ok(())
    }
}

// ============================================================================
// Snapshot, Builder & Audit Summary
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanSnapshot {
    pub schema_version: u32,
    pub workspace_id: String,
    pub plan_id: String,
    pub revision: u64,
    pub effective_strategy: ModHotReloadExecutionStrategy,
    pub stages: BTreeMap<String, ModHotReloadStageSpec>,
    pub mount_edges: BTreeMap<String, ModHotReloadMountEdge>,
    pub checkpoint_policy: ModHotReloadCheckpointPolicy,
    pub protected_mod_ids: BTreeSet<ModId>,
    pub protected_stage_ids: BTreeSet<String>,
    #[serde(with = "hex32_serde")]
    pub snapshot_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanAuditSummary {
    pub workspace_id: String,
    pub plan_id: String,
    pub revision: u64,
    pub effective_strategy: ModHotReloadExecutionStrategy,
    pub total_stages: usize,
    pub protected_stage_count: usize,
    pub checkpoint_barrier_stage_count: usize,
    pub total_steps: usize,
    pub protected_step_count: usize,
    pub hot_swap_step_count: usize,
    pub stage_restart_step_count: usize,
    pub cold_restart_step_count: usize,
    pub total_step_dependency_edges: usize,
    pub total_mount_edges: usize,
    pub total_guarded_mods: usize,
    pub total_rollback_assets: usize,
    pub protected_mod_set_count: usize,
    pub protected_stage_set_count: usize,
    pub snapshot_digest_hex: String,
}

#[derive(Debug, Clone)]
pub struct ModHotReloadPlanSnapshotBuilder {
    workspace_id: String,
    plan_id: String,
    revision: u64,
    effective_strategy: ModHotReloadExecutionStrategy,
    stages: BTreeMap<String, ModHotReloadStageSpec>,
    mount_edges: BTreeMap<String, ModHotReloadMountEdge>,
    checkpoint_policy: ModHotReloadCheckpointPolicy,
    protected_mod_ids: BTreeSet<ModId>,
    protected_stage_ids: BTreeSet<String>,
}

impl ModHotReloadPlanSnapshotBuilder {
    #[must_use]
    pub fn new(
        workspace_id: impl Into<String>,
        plan_id: impl Into<String>,
        revision: u64,
        effective_strategy: ModHotReloadExecutionStrategy,
        checkpoint_policy: ModHotReloadCheckpointPolicy,
    ) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            plan_id: plan_id.into(),
            revision,
            effective_strategy,
            stages: BTreeMap::new(),
            mount_edges: BTreeMap::new(),
            checkpoint_policy,
            protected_mod_ids: BTreeSet::new(),
            protected_stage_ids: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn with_stage(mut self, stage: ModHotReloadStageSpec) -> Self {
        self.stages.insert(stage.stage_id.clone(), stage);
        self
    }

    #[must_use]
    pub fn with_mount_edge(mut self, edge: ModHotReloadMountEdge) -> Self {
        self.mount_edges.insert(edge.edge_id.clone(), edge);
        self
    }

    #[must_use]
    pub fn with_protected_mod(mut self, mod_id: ModId) -> Self {
        self.protected_mod_ids.insert(mod_id);
        self
    }

    #[must_use]
    pub fn with_protected_stage(mut self, stage_id: impl Into<String>) -> Self {
        self.protected_stage_ids.insert(stage_id.into());
        self
    }

    pub fn build(self) -> Result<ModHotReloadPlanSnapshot, ModHotReloadPlanDeltaError> {
        let mut snapshot = ModHotReloadPlanSnapshot {
            schema_version: MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION,
            workspace_id: self.workspace_id,
            plan_id: self.plan_id,
            revision: self.revision,
            effective_strategy: self.effective_strategy,
            stages: self.stages,
            mount_edges: self.mount_edges,
            checkpoint_policy: self.checkpoint_policy,
            protected_mod_ids: self.protected_mod_ids,
            protected_stage_ids: self.protected_stage_ids,
            snapshot_digest_blake3: [0u8; 32],
        };
        snapshot.validate_integrity_without_digest()?;
        snapshot.recompute_digest();
        Ok(snapshot)
    }
}

impl ModHotReloadPlanSnapshot {
    #[must_use]
    pub fn builder(
        workspace_id: impl Into<String>,
        plan_id: impl Into<String>,
        revision: u64,
        effective_strategy: ModHotReloadExecutionStrategy,
        checkpoint_policy: ModHotReloadCheckpointPolicy,
    ) -> ModHotReloadPlanSnapshotBuilder {
        ModHotReloadPlanSnapshotBuilder::new(
            workspace_id,
            plan_id,
            revision,
            effective_strategy,
            checkpoint_policy,
        )
    }

    /// Bridges an existing [`ModHotReloadPlan`] into a deterministic, digest-sealed
    /// [`ModHotReloadPlanSnapshot`] with ordered reload stages, step dependencies,
    /// mount/asset edges, and rollback checkpoint baselines.
    pub fn from_hot_reload_plan(
        workspace_id: impl Into<String>,
        plan_id: impl Into<String>,
        revision: u64,
        plan: &ModHotReloadPlan,
    ) -> Result<Self, ModHotReloadPlanDeltaError> {
        let effective_strategy = ModHotReloadExecutionStrategy::from_plan_strategy(plan.strategy);

        let mut rollback_asset_digests = BTreeMap::new();
        for baseline in &plan.rollback_checkpoint.asset_baselines {
            let normalized = normalize_asset_path(&baseline.path).map_err(|err| {
                ModHotReloadPlanDeltaError::InvalidField {
                    field: "rollback_checkpoint.asset_baselines".to_owned(),
                    reason: format!("asset path '{}' failed normalization: {err}", baseline.path),
                }
            })?;
            rollback_asset_digests.insert(normalized, baseline.content_blake3.clone());
        }

        let guarded_mod_ids: BTreeSet<ModId> = plan
            .rollback_checkpoint
            .guarded_mods
            .iter()
            .cloned()
            .collect();

        let checkpoint_policy = ModHotReloadCheckpointPolicy {
            require_atomic_checkpoint: true,
            baseline_load_plan_digest_hex: encode_hex32(
                &plan.rollback_checkpoint.baseline_load_plan_digest_blake3,
            ),
            baseline_overlay_digest_hex: encode_hex32(
                &plan.rollback_checkpoint.baseline_overlay_digest_blake3,
            ),
            expected_checkpoint_digest_hex: Some(plan.rollback_checkpoint.checkpoint_digest_hex()),
            guarded_mod_ids,
            rollback_asset_digests,
        };

        let mut builder = Self::builder(
            workspace_id,
            plan_id,
            revision,
            effective_strategy,
            checkpoint_policy,
        );

        // Group invalidation assets by owner mod id.
        let mut assets_by_mod: BTreeMap<ModId, BTreeSet<String>> = BTreeMap::new();
        for entry in &plan.invalidation_assets {
            if let Some(owner) = &entry.owner_mod_id
                && let Ok(norm) = normalize_asset_path(&entry.path)
                && !norm.is_empty()
            {
                assets_by_mod.entry(owner.clone()).or_default().insert(norm);
            }
        }

        // Build primary invalidation/remount stage from affected mods.
        let mut invalidate_steps = BTreeMap::new();
        let mut step_id_by_mod: BTreeMap<ModId, String> = BTreeMap::new();
        for record in &plan.affected_mods {
            let sid = format!("step_reload_{}", record.mod_id.as_str());
            step_id_by_mod.insert(record.mod_id.clone(), sid);
        }

        let cold_mod_set: BTreeSet<ModId> = plan
            .cold_restart_reasons
            .iter()
            .map(|r| r.mod_id.clone())
            .collect();

        let mut mount_edges: Vec<ModHotReloadMountEdge> = Vec::new();

        for record in &plan.affected_mods {
            let step_id = format!("step_reload_{}", record.mod_id.as_str());
            let mut depends_on_steps = BTreeSet::new();
            for trigger in &record.triggered_by {
                if let Some(dep_step_id) = step_id_by_mod.get(trigger)
                    && dep_step_id != &step_id
                {
                    depends_on_steps.insert(dep_step_id.clone());
                }
            }

            let asset_paths = assets_by_mod
                .get(&record.mod_id)
                .cloned()
                .unwrap_or_default();

            let step_strategy = if cold_mod_set.contains(&record.mod_id) {
                ModHotReloadExecutionStrategy::ColdRestartRequired
            } else if record.depth > 0 {
                ModHotReloadExecutionStrategy::StageRestart
            } else {
                effective_strategy
            };

            let step_kind = if cold_mod_set.contains(&record.mod_id) {
                ModHotReloadStepKind::ColdRestartBarrier
            } else if record.depth > 0 {
                ModHotReloadStepKind::RebindDependents
            } else {
                ModHotReloadStepKind::InvalidateAssets
            };

            // Add mount edges for each triggered_by -> mod_id relation.
            for trigger in &record.triggered_by {
                let representative_path = asset_paths
                    .iter()
                    .next()
                    .cloned()
                    .unwrap_or_else(|| format!("mods/{}/manifest.ron", record.mod_id.as_str()));
                let edge_id = format!("edge_{}_to_{}", trigger.as_str(), record.mod_id.as_str());
                mount_edges.push(ModHotReloadMountEdge {
                    edge_id,
                    source_mod_id: trigger.clone(),
                    target_mod_id: record.mod_id.clone(),
                    mount_id: record.mod_id.mount_id(),
                    asset_path: representative_path,
                    hard_dependency: true,
                });
            }

            invalidate_steps.insert(
                step_id.clone(),
                ModHotReloadStepSpec {
                    step_id,
                    stage_id: "stage_reload_execution".to_owned(),
                    mod_id: record.mod_id.clone(),
                    kind: step_kind,
                    strategy: step_strategy,
                    depends_on_steps,
                    asset_paths,
                    rollback_checkpoint_required: true,
                    protected: false,
                    tags: BTreeSet::from(["bridged".to_owned()]),
                    metadata: BTreeMap::new(),
                },
            );
        }

        builder = builder.with_stage(ModHotReloadStageSpec {
            stage_id: "stage_reload_execution".to_owned(),
            phase: ModHotReloadStagePhase::AssetInvalidate,
            order_index: 0,
            strategy: effective_strategy,
            atomic_checkpoint_barrier: true,
            protected: false,
            steps: invalidate_steps,
            tags: BTreeSet::from(["bridged".to_owned()]),
            metadata: BTreeMap::from([("source_plan_digest".to_owned(), plan.plan_digest_hex())]),
        });

        for edge in mount_edges {
            builder = builder.with_mount_edge(edge);
        }

        builder.build()
    }

    pub fn recompute_digest(&mut self) {
        let mut buf = Vec::new();
        self.encode_canonical_bytes_into(&mut buf);
        self.snapshot_digest_blake3 =
            blake3_domain_digest(MOD_HOT_RELOAD_PLAN_SNAPSHOT_DIGEST_DOMAIN, &buf);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        self.encode_canonical_bytes_into(scratch);
        blake3_domain_digest(MOD_HOT_RELOAD_PLAN_SNAPSHOT_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn snapshot_digest_hex(&self) -> String {
        encode_hex32(&self.snapshot_digest_blake3)
    }

    pub fn verify_self_digest(&self) -> Result<(), ModHotReloadPlanDeltaError> {
        let mut scratch = Vec::new();
        let actual = self.compute_digest_blake3_into(&mut scratch);
        if actual != self.snapshot_digest_blake3 {
            return Err(ModHotReloadPlanDeltaError::SnapshotDigestMismatch {
                expected_hex: encode_hex32(&self.snapshot_digest_blake3),
                actual_hex: encode_hex32(&actual),
            });
        }
        Ok(())
    }

    pub fn validate_integrity_without_digest(&self) -> Result<(), ModHotReloadPlanDeltaError> {
        if self.schema_version != MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION {
            return Err(ModHotReloadPlanDeltaError::UnsupportedSchemaVersion {
                expected: MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        validate_hot_reload_workspace_id(&self.workspace_id)?;
        validate_hot_reload_plan_id(&self.plan_id)?;
        self.checkpoint_policy.validate()?;

        if self.stages.len() > MAX_HOT_RELOAD_STAGES {
            return Err(ModHotReloadPlanDeltaError::InvalidField {
                field: "stages".to_owned(),
                reason: format!(
                    "snapshot has {} stages (max {MAX_HOT_RELOAD_STAGES})",
                    self.stages.len()
                ),
            });
        }

        let mut global_step_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (stage_key, stage) in &self.stages {
            if stage_key != &stage.stage_id {
                return Err(ModHotReloadPlanDeltaError::InvalidField {
                    field: "stages".to_owned(),
                    reason: format!(
                        "stage map key '{stage_key}' does not match stage.stage_id '{}'",
                        stage.stage_id
                    ),
                });
            }
            stage.validate()?;
            for (step_id, step) in &stage.steps {
                if global_step_deps
                    .insert(step_id.clone(), step.depends_on_steps.clone())
                    .is_some()
                {
                    return Err(ModHotReloadPlanDeltaError::InvalidField {
                        field: "stages.steps".to_owned(),
                        reason: format!("duplicate step_id '{step_id}' across stages"),
                    });
                }
            }
        }

        // Validate dangling step dependencies and acyclicity across all stages.
        validate_step_dependency_graph(&global_step_deps)?;

        if self.mount_edges.len() > MAX_HOT_RELOAD_MOUNT_EDGES {
            return Err(ModHotReloadPlanDeltaError::InvalidField {
                field: "mount_edges".to_owned(),
                reason: format!(
                    "snapshot has {} mount edges (max {MAX_HOT_RELOAD_MOUNT_EDGES})",
                    self.mount_edges.len()
                ),
            });
        }
        for (edge_key, edge) in &self.mount_edges {
            if edge_key != &edge.edge_id {
                return Err(ModHotReloadPlanDeltaError::InvalidField {
                    field: "mount_edges".to_owned(),
                    reason: format!(
                        "mount_edge map key '{edge_key}' does not match edge.edge_id '{}'",
                        edge.edge_id
                    ),
                });
            }
            edge.validate()?;
        }

        for mod_id in &self.protected_mod_ids {
            validate_mod_id_field("protected_mod_ids", mod_id)?;
        }
        for stage_id in &self.protected_stage_ids {
            validate_hot_reload_stage_id(stage_id)?;
        }

        Ok(())
    }

    pub fn validate_integrity(&self) -> Result<(), ModHotReloadPlanDeltaError> {
        self.validate_integrity_without_digest()?;
        self.verify_self_digest()
    }

    #[must_use]
    pub fn audit_summary(&self) -> ModHotReloadPlanAuditSummary {
        let mut protected_stage_count = 0usize;
        let mut checkpoint_barrier_stage_count = 0usize;
        let mut total_steps = 0usize;
        let mut protected_step_count = 0usize;
        let mut hot_swap_step_count = 0usize;
        let mut stage_restart_step_count = 0usize;
        let mut cold_restart_step_count = 0usize;
        let mut total_step_dependency_edges = 0usize;

        for stage in self.stages.values() {
            if stage.protected || self.protected_stage_ids.contains(&stage.stage_id) {
                protected_stage_count += 1;
            }
            if stage.atomic_checkpoint_barrier {
                checkpoint_barrier_stage_count += 1;
            }
            for step in stage.steps.values() {
                total_steps += 1;
                if step.protected || self.protected_mod_ids.contains(&step.mod_id) {
                    protected_step_count += 1;
                }
                match step.strategy {
                    ModHotReloadExecutionStrategy::HotSwap => hot_swap_step_count += 1,
                    ModHotReloadExecutionStrategy::StageRestart => stage_restart_step_count += 1,
                    ModHotReloadExecutionStrategy::ColdRestartRequired => {
                        cold_restart_step_count += 1;
                    }
                }
                total_step_dependency_edges += step.depends_on_steps.len();
            }
        }

        ModHotReloadPlanAuditSummary {
            workspace_id: self.workspace_id.clone(),
            plan_id: self.plan_id.clone(),
            revision: self.revision,
            effective_strategy: self.effective_strategy,
            total_stages: self.stages.len(),
            protected_stage_count,
            checkpoint_barrier_stage_count,
            total_steps,
            protected_step_count,
            hot_swap_step_count,
            stage_restart_step_count,
            cold_restart_step_count,
            total_step_dependency_edges,
            total_mount_edges: self.mount_edges.len(),
            total_guarded_mods: self.checkpoint_policy.guarded_mod_ids.len(),
            total_rollback_assets: self.checkpoint_policy.rollback_asset_digests.len(),
            protected_mod_set_count: self.protected_mod_ids.len(),
            protected_stage_set_count: self.protected_stage_ids.len(),
            snapshot_digest_hex: self.snapshot_digest_hex(),
        }
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.schema_version.to_le_bytes());
        encode_str(out, &self.workspace_id);
        encode_str(out, &self.plan_id);
        out.extend_from_slice(&self.revision.to_le_bytes());
        out.push(self.effective_strategy.tag_byte());

        out.extend_from_slice(&(self.stages.len() as u64).to_le_bytes());
        for (stage_id, stage) in &self.stages {
            encode_str(out, stage_id);
            encode_stage(out, stage);
        }

        out.extend_from_slice(&(self.mount_edges.len() as u64).to_le_bytes());
        for (edge_id, edge) in &self.mount_edges {
            encode_str(out, edge_id);
            encode_mount_edge(out, edge);
        }

        encode_checkpoint_policy(out, &self.checkpoint_policy);

        out.extend_from_slice(&(self.protected_mod_ids.len() as u64).to_le_bytes());
        for mod_id in &self.protected_mod_ids {
            encode_str(out, mod_id.as_str());
        }

        out.extend_from_slice(&(self.protected_stage_ids.len() as u64).to_le_bytes());
        for stage_id in &self.protected_stage_ids {
            encode_str(out, stage_id);
        }
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModHotReloadPlanDeltaError> {
        let mut buf = String::new();
        self.to_canonical_ron_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_canonical_ron_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModHotReloadPlanDeltaError> {
        serialize_canonical_ron_into(self, buf)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModHotReloadPlanDeltaError> {
        check_input_size(raw)?;
        let snapshot: Self =
            ron::from_str(raw).map_err(|err| ModHotReloadPlanDeltaError::Deserialize {
                message: err.to_string(),
            })?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }

    pub fn to_deterministic_json(&self) -> Result<String, ModHotReloadPlanDeltaError> {
        let mut buf = String::new();
        self.to_deterministic_json_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_deterministic_json_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModHotReloadPlanDeltaError> {
        buf.clear();
        let mut w = JsonWriter::new(buf);
        w.write_snapshot(self);
        buf.push('\n');
        if buf.len() > MAX_MOD_HOT_RELOAD_PLAN_DELTA_BYTES {
            return Err(ModHotReloadPlanDeltaError::SizeLimitExceeded {
                bytes: buf.len(),
                max_bytes: MAX_MOD_HOT_RELOAD_PLAN_DELTA_BYTES,
            });
        }
        Ok(())
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModHotReloadPlanDeltaError> {
        check_input_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let snapshot = parser.parse_snapshot()?;
        parser.expect_eof()?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }
}

impl ModHotReloadPlanAuditSummary {
    pub fn to_canonical_ron(&self) -> Result<String, ModHotReloadPlanDeltaError> {
        let mut buf = String::new();
        self.to_canonical_ron_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_canonical_ron_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModHotReloadPlanDeltaError> {
        serialize_canonical_ron_into(self, buf)
    }

    pub fn to_deterministic_json(&self) -> Result<String, ModHotReloadPlanDeltaError> {
        let mut buf = String::new();
        self.to_deterministic_json_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_deterministic_json_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModHotReloadPlanDeltaError> {
        buf.clear();
        let mut w = JsonWriter::new(buf);
        w.write_audit_summary(self);
        buf.push('\n');
        Ok(())
    }
}

fn validate_step_dependency_graph(
    deps_map: &BTreeMap<String, BTreeSet<String>>,
) -> Result<(), ModHotReloadPlanDeltaError> {
    let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();

    for step_id in deps_map.keys() {
        indegree.insert(step_id.as_str(), 0);
    }

    for (step_id, deps) in deps_map {
        for dep in deps {
            if !deps_map.contains_key(dep) {
                return Err(ModHotReloadPlanDeltaError::DanglingStepDependency {
                    step_id: step_id.clone(),
                    dependency_step_id: dep.clone(),
                });
            }
            if let Some(deg) = indegree.get_mut(step_id.as_str()) {
                *deg += 1;
            }
            dependents
                .entry(dep.as_str())
                .or_default()
                .insert(step_id.as_str());
        }
    }

    let mut ready: BTreeSet<&str> = indegree
        .iter()
        .filter_map(|(&id, &deg)| if deg == 0 { Some(id) } else { None })
        .collect();
    let mut visited = 0usize;

    while let Some(current) = ready.pop_first() {
        visited += 1;
        if let Some(children) = dependents.get(current) {
            for &child in children {
                if let Some(deg) = indegree.get_mut(child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(child);
                    }
                }
            }
        }
    }

    if visited != deps_map.len() {
        let cycle_steps: Vec<String> = indegree
            .into_iter()
            .filter_map(|(id, deg)| if deg > 0 { Some(id.to_owned()) } else { None })
            .collect();
        return Err(ModHotReloadPlanDeltaError::StepDependencyCycle {
            cycle_steps,
            reason: "hot reload step dependency graph contains a cycle".to_owned(),
        });
    }

    Ok(())
}

// ============================================================================
// Delta Patch & Rollback Plan Types
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadPlanDeltaOpKind {
    Add,
    Update,
    Remove,
}

impl ModHotReloadPlanDeltaOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Update => "Update",
            Self::Remove => "Remove",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Update" => Ok(Self::Update),
            "Remove" => Ok(Self::Remove),
            other => Err(format!("unknown ModHotReloadPlanDeltaOpKind '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Update => 2,
            Self::Remove => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadStrategyDelta {
    pub before: ModHotReloadExecutionStrategy,
    pub after: ModHotReloadExecutionStrategy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadCheckpointPolicyDelta {
    pub before: ModHotReloadCheckpointPolicy,
    pub after: ModHotReloadCheckpointPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadStageDelta {
    pub stage_id: String,
    pub op: ModHotReloadPlanDeltaOpKind,
    pub before: Option<ModHotReloadStageSpec>,
    pub after: Option<ModHotReloadStageSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadMountEdgeDelta {
    pub edge_id: String,
    pub op: ModHotReloadPlanDeltaOpKind,
    pub before: Option<ModHotReloadMountEdge>,
    pub after: Option<ModHotReloadMountEdge>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadProtectedModDelta {
    pub mod_id: ModId,
    pub op: ModHotReloadPlanDeltaOpKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadProtectedStageDelta {
    pub stage_id: String,
    pub op: ModHotReloadPlanDeltaOpKind,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaStats {
    pub stages_added: usize,
    pub stages_updated: usize,
    pub stages_removed: usize,
    pub mount_edges_added: usize,
    pub mount_edges_updated: usize,
    pub mount_edges_removed: usize,
    pub protected_mods_added: usize,
    pub protected_mods_removed: usize,
    pub protected_stages_added: usize,
    pub protected_stages_removed: usize,
    pub strategy_changed: bool,
    pub checkpoint_policy_changed: bool,
    pub total_operations: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPatch {
    pub schema_version: u32,
    pub workspace_id: String,
    pub plan_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_digest_blake3: [u8; 32],
    pub strategy_delta: Option<ModHotReloadStrategyDelta>,
    pub checkpoint_policy_delta: Option<ModHotReloadCheckpointPolicyDelta>,
    pub stage_deltas: Vec<ModHotReloadStageDelta>,
    pub mount_edge_deltas: Vec<ModHotReloadMountEdgeDelta>,
    pub protected_mod_deltas: Vec<ModHotReloadProtectedModDelta>,
    pub protected_stage_deltas: Vec<ModHotReloadProtectedStageDelta>,
    pub stats: ModHotReloadPlanDeltaStats,
    #[serde(with = "hex32_serde")]
    pub payload_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

impl ModHotReloadPlanDeltaPatch {
    #[must_use]
    pub fn compute_stats(&self) -> ModHotReloadPlanDeltaStats {
        let mut stats = ModHotReloadPlanDeltaStats::default();
        for delta in &self.stage_deltas {
            match delta.op {
                ModHotReloadPlanDeltaOpKind::Add => stats.stages_added += 1,
                ModHotReloadPlanDeltaOpKind::Update => stats.stages_updated += 1,
                ModHotReloadPlanDeltaOpKind::Remove => stats.stages_removed += 1,
            }
        }
        for delta in &self.mount_edge_deltas {
            match delta.op {
                ModHotReloadPlanDeltaOpKind::Add => stats.mount_edges_added += 1,
                ModHotReloadPlanDeltaOpKind::Update => stats.mount_edges_updated += 1,
                ModHotReloadPlanDeltaOpKind::Remove => stats.mount_edges_removed += 1,
            }
        }
        for delta in &self.protected_mod_deltas {
            match delta.op {
                ModHotReloadPlanDeltaOpKind::Add => stats.protected_mods_added += 1,
                ModHotReloadPlanDeltaOpKind::Remove => stats.protected_mods_removed += 1,
                ModHotReloadPlanDeltaOpKind::Update => {}
            }
        }
        for delta in &self.protected_stage_deltas {
            match delta.op {
                ModHotReloadPlanDeltaOpKind::Add => stats.protected_stages_added += 1,
                ModHotReloadPlanDeltaOpKind::Remove => stats.protected_stages_removed += 1,
                ModHotReloadPlanDeltaOpKind::Update => {}
            }
        }
        stats.strategy_changed = self.strategy_delta.is_some();
        stats.checkpoint_policy_changed = self.checkpoint_policy_delta.is_some();
        stats.total_operations = self.stage_deltas.len()
            + self.mount_edge_deltas.len()
            + self.protected_mod_deltas.len()
            + self.protected_stage_deltas.len()
            + usize::from(stats.strategy_changed)
            + usize::from(stats.checkpoint_policy_changed);
        stats
    }

    pub fn recompute_stats_and_digests(&mut self) {
        self.stats = self.compute_stats();
        let mut scratch = Vec::new();
        self.payload_digest_blake3 = self.compute_payload_digest_blake3_into(&mut scratch);
        self.patch_digest_blake3 = self.compute_patch_digest_blake3_into(&mut scratch);
    }

    pub fn compute_payload_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        encode_patch_payload(scratch, self);
        blake3_domain_digest(MOD_HOT_RELOAD_PLAN_DELTA_PAYLOAD_DIGEST_DOMAIN, scratch)
    }

    pub fn compute_patch_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        encode_patch_envelope(scratch, self);
        blake3_domain_digest(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn payload_digest_hex(&self) -> String {
        encode_hex32(&self.payload_digest_blake3)
    }

    #[must_use]
    pub fn patch_digest_hex(&self) -> String {
        encode_hex32(&self.patch_digest_blake3)
    }

    pub fn verify_self_digest(&self) -> Result<(), ModHotReloadPlanDeltaError> {
        let mut scratch = Vec::new();
        let actual_payload = self.compute_payload_digest_blake3_into(&mut scratch);
        if actual_payload != self.payload_digest_blake3 {
            return Err(ModHotReloadPlanDeltaError::PayloadDigestMismatch {
                expected_hex: encode_hex32(&self.payload_digest_blake3),
                actual_hex: encode_hex32(&actual_payload),
            });
        }
        let actual_patch = self.compute_patch_digest_blake3_into(&mut scratch);
        if actual_patch != self.patch_digest_blake3 {
            return Err(ModHotReloadPlanDeltaError::PatchDigestMismatch {
                expected_hex: encode_hex32(&self.patch_digest_blake3),
                actual_hex: encode_hex32(&actual_patch),
            });
        }
        Ok(())
    }

    pub fn validate_integrity(&self) -> Result<(), ModHotReloadPlanDeltaError> {
        if self.schema_version != MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION {
            return Err(ModHotReloadPlanDeltaError::UnsupportedSchemaVersion {
                expected: MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        validate_hot_reload_workspace_id(&self.workspace_id)?;
        validate_hot_reload_plan_id(&self.plan_id)?;

        if let Some(sd) = &self.strategy_delta
            && sd.before == sd.after
        {
            return Err(ModHotReloadPlanDeltaError::InvalidField {
                field: "strategy_delta".to_owned(),
                reason: "strategy_delta before and after must differ".to_owned(),
            });
        }

        if let Some(cp) = &self.checkpoint_policy_delta {
            if cp.before == cp.after {
                return Err(ModHotReloadPlanDeltaError::InvalidField {
                    field: "checkpoint_policy_delta".to_owned(),
                    reason: "checkpoint_policy_delta before and after must differ".to_owned(),
                });
            }
            cp.before.validate()?;
            cp.after.validate()?;
        }

        let mut prev_stage: Option<&str> = None;
        for delta in &self.stage_deltas {
            validate_hot_reload_stage_id(&delta.stage_id)?;
            if let Some(prev) = prev_stage
                && delta.stage_id.as_str() <= prev
            {
                return Err(ModHotReloadPlanDeltaError::NonCanonicalOrder {
                    message: format!(
                        "stage_deltas must be strictly sorted by stage_id without duplicates (saw '{}' after '{prev}')",
                        delta.stage_id
                    ),
                });
            }
            prev_stage = Some(delta.stage_id.as_str());
            match delta.op {
                ModHotReloadPlanDeltaOpKind::Add => {
                    if delta.before.is_some() {
                        return Err(ModHotReloadPlanDeltaError::InvalidField {
                            field: "stage_deltas.before".to_owned(),
                            reason: "Add stage delta must not carry `before`".to_owned(),
                        });
                    }
                    let Some(after) = &delta.after else {
                        return Err(ModHotReloadPlanDeltaError::InvalidField {
                            field: "stage_deltas.after".to_owned(),
                            reason: "Add stage delta must carry `after`".to_owned(),
                        });
                    };
                    if after.stage_id != delta.stage_id {
                        return Err(ModHotReloadPlanDeltaError::InvalidField {
                            field: "stage_deltas.after.stage_id".to_owned(),
                            reason: "after.stage_id does not match delta.stage_id".to_owned(),
                        });
                    }
                    after.validate()?;
                }
                ModHotReloadPlanDeltaOpKind::Update => {
                    let (Some(before), Some(after)) = (&delta.before, &delta.after) else {
                        return Err(ModHotReloadPlanDeltaError::InvalidField {
                            field: "stage_deltas".to_owned(),
                            reason: "Update stage delta must carry both `before` and `after`"
                                .to_owned(),
                        });
                    };
                    if before.stage_id != delta.stage_id || after.stage_id != delta.stage_id {
                        return Err(ModHotReloadPlanDeltaError::InvalidField {
                            field: "stage_deltas".to_owned(),
                            reason: "before/after stage_id must match delta.stage_id".to_owned(),
                        });
                    }
                    if before == after {
                        return Err(ModHotReloadPlanDeltaError::InvalidField {
                            field: "stage_deltas".to_owned(),
                            reason: format!(
                                "Update delta for stage '{}' has identical before and after",
                                delta.stage_id
                            ),
                        });
                    }
                    before.validate()?;
                    after.validate()?;
                }
                ModHotReloadPlanDeltaOpKind::Remove => {
                    let Some(before) = &delta.before else {
                        return Err(ModHotReloadPlanDeltaError::InvalidField {
                            field: "stage_deltas.before".to_owned(),
                            reason: "Remove stage delta must carry `before`".to_owned(),
                        });
                    };
                    if delta.after.is_some() {
                        return Err(ModHotReloadPlanDeltaError::InvalidField {
                            field: "stage_deltas.after".to_owned(),
                            reason: "Remove stage delta must not carry `after`".to_owned(),
                        });
                    }
                    if before.stage_id != delta.stage_id {
                        return Err(ModHotReloadPlanDeltaError::InvalidField {
                            field: "stage_deltas.before.stage_id".to_owned(),
                            reason: "before.stage_id does not match delta.stage_id".to_owned(),
                        });
                    }
                    before.validate()?;
                }
            }
        }

        let mut prev_edge: Option<&str> = None;
        for delta in &self.mount_edge_deltas {
            validate_ascii_identifier(
                "mount_edge_deltas.edge_id",
                &delta.edge_id,
                MAX_HOT_RELOAD_STEP_ID_LEN,
            )?;
            if let Some(prev) = prev_edge
                && delta.edge_id.as_str() <= prev
            {
                return Err(ModHotReloadPlanDeltaError::NonCanonicalOrder {
                    message: format!(
                        "mount_edge_deltas must be strictly sorted by edge_id without duplicates (saw '{}' after '{prev}')",
                        delta.edge_id
                    ),
                });
            }
            prev_edge = Some(delta.edge_id.as_str());
            match delta.op {
                ModHotReloadPlanDeltaOpKind::Add => {
                    if delta.before.is_some() {
                        return Err(ModHotReloadPlanDeltaError::InvalidField {
                            field: "mount_edge_deltas.before".to_owned(),
                            reason: "Add mount edge delta must not carry `before`".to_owned(),
                        });
                    }
                    let Some(after) = &delta.after else {
                        return Err(ModHotReloadPlanDeltaError::InvalidField {
                            field: "mount_edge_deltas.after".to_owned(),
                            reason: "Add mount edge delta must carry `after`".to_owned(),
                        });
                    };
                    if after.edge_id != delta.edge_id {
                        return Err(ModHotReloadPlanDeltaError::InvalidField {
                            field: "mount_edge_deltas.after.edge_id".to_owned(),
                            reason: "after.edge_id does not match delta.edge_id".to_owned(),
                        });
                    }
                    after.validate()?;
                }
                ModHotReloadPlanDeltaOpKind::Update => {
                    let (Some(before), Some(after)) = (&delta.before, &delta.after) else {
                        return Err(ModHotReloadPlanDeltaError::InvalidField {
                            field: "mount_edge_deltas".to_owned(),
                            reason: "Update mount edge delta must carry both `before` and `after`"
                                .to_owned(),
                        });
                    };
                    if before.edge_id != delta.edge_id || after.edge_id != delta.edge_id {
                        return Err(ModHotReloadPlanDeltaError::InvalidField {
                            field: "mount_edge_deltas".to_owned(),
                            reason: "before/after edge_id must match delta.edge_id".to_owned(),
                        });
                    }
                    if before == after {
                        return Err(ModHotReloadPlanDeltaError::InvalidField {
                            field: "mount_edge_deltas".to_owned(),
                            reason: format!(
                                "Update delta for edge '{}' has identical before and after",
                                delta.edge_id
                            ),
                        });
                    }
                    before.validate()?;
                    after.validate()?;
                }
                ModHotReloadPlanDeltaOpKind::Remove => {
                    let Some(before) = &delta.before else {
                        return Err(ModHotReloadPlanDeltaError::InvalidField {
                            field: "mount_edge_deltas.before".to_owned(),
                            reason: "Remove mount edge delta must carry `before`".to_owned(),
                        });
                    };
                    if delta.after.is_some() {
                        return Err(ModHotReloadPlanDeltaError::InvalidField {
                            field: "mount_edge_deltas.after".to_owned(),
                            reason: "Remove mount edge delta must not carry `after`".to_owned(),
                        });
                    }
                    if before.edge_id != delta.edge_id {
                        return Err(ModHotReloadPlanDeltaError::InvalidField {
                            field: "mount_edge_deltas.before.edge_id".to_owned(),
                            reason: "before.edge_id does not match delta.edge_id".to_owned(),
                        });
                    }
                    before.validate()?;
                }
            }
        }

        let mut prev_prot_mod: Option<&ModId> = None;
        for delta in &self.protected_mod_deltas {
            validate_mod_id_field("protected_mod_deltas.mod_id", &delta.mod_id)?;
            if delta.op == ModHotReloadPlanDeltaOpKind::Update {
                return Err(ModHotReloadPlanDeltaError::InvalidField {
                    field: "protected_mod_deltas.op".to_owned(),
                    reason: "protected_mod_deltas only permits Add or Remove".to_owned(),
                });
            }
            if let Some(prev) = prev_prot_mod
                && &delta.mod_id <= prev
            {
                return Err(ModHotReloadPlanDeltaError::NonCanonicalOrder {
                    message: format!(
                        "protected_mod_deltas must be strictly sorted by mod_id without duplicates (saw '{}' after '{}')",
                        delta.mod_id.as_str(),
                        prev.as_str()
                    ),
                });
            }
            prev_prot_mod = Some(&delta.mod_id);
        }

        let mut prev_prot_stage: Option<&str> = None;
        for delta in &self.protected_stage_deltas {
            validate_hot_reload_stage_id(&delta.stage_id)?;
            if delta.op == ModHotReloadPlanDeltaOpKind::Update {
                return Err(ModHotReloadPlanDeltaError::InvalidField {
                    field: "protected_stage_deltas.op".to_owned(),
                    reason: "protected_stage_deltas only permits Add or Remove".to_owned(),
                });
            }
            if let Some(prev) = prev_prot_stage
                && delta.stage_id.as_str() <= prev
            {
                return Err(ModHotReloadPlanDeltaError::NonCanonicalOrder {
                    message: format!(
                        "protected_stage_deltas must be strictly sorted by stage_id without duplicates (saw '{}' after '{prev}')",
                        delta.stage_id
                    ),
                });
            }
            prev_prot_stage = Some(delta.stage_id.as_str());
        }

        let expected_stats = self.compute_stats();
        if self.stats != expected_stats {
            return Err(ModHotReloadPlanDeltaError::StatsMismatch {
                message: format!(
                    "patch stats mismatch: recorded total_operations={}, computed total_operations={}",
                    self.stats.total_operations, expected_stats.total_operations
                ),
            });
        }

        self.verify_self_digest()
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModHotReloadPlanDeltaError> {
        let mut buf = String::new();
        self.to_canonical_ron_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_canonical_ron_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModHotReloadPlanDeltaError> {
        serialize_canonical_ron_into(self, buf)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModHotReloadPlanDeltaError> {
        check_input_size(raw)?;
        let patch: Self =
            ron::from_str(raw).map_err(|err| ModHotReloadPlanDeltaError::Deserialize {
                message: err.to_string(),
            })?;
        patch.validate_integrity()?;
        Ok(patch)
    }

    pub fn to_deterministic_json(&self) -> Result<String, ModHotReloadPlanDeltaError> {
        let mut buf = String::new();
        self.to_deterministic_json_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_deterministic_json_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModHotReloadPlanDeltaError> {
        buf.clear();
        let mut w = JsonWriter::new(buf);
        w.write_patch(self);
        buf.push('\n');
        if buf.len() > MAX_MOD_HOT_RELOAD_PLAN_DELTA_BYTES {
            return Err(ModHotReloadPlanDeltaError::SizeLimitExceeded {
                bytes: buf.len(),
                max_bytes: MAX_MOD_HOT_RELOAD_PLAN_DELTA_BYTES,
            });
        }
        Ok(())
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModHotReloadPlanDeltaError> {
        check_input_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let patch = parser.parse_patch()?;
        parser.expect_eof()?;
        patch.validate_integrity()?;
        Ok(patch)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaRollbackPlan {
    pub schema_version: u32,
    pub workspace_id: String,
    pub plan_id: String,
    pub from_revision: u64,
    pub to_revision: u64,
    #[serde(with = "hex32_serde")]
    pub expected_current_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub restored_digest_blake3: [u8; 32],
    pub inverse_patch: ModHotReloadPlanDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest_blake3: [u8; 32],
}

impl ModHotReloadPlanDeltaRollbackPlan {
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        scratch.extend_from_slice(&self.schema_version.to_le_bytes());
        encode_str(scratch, &self.workspace_id);
        encode_str(scratch, &self.plan_id);
        scratch.extend_from_slice(&self.from_revision.to_le_bytes());
        scratch.extend_from_slice(&self.to_revision.to_le_bytes());
        scratch.extend_from_slice(&self.expected_current_digest_blake3);
        scratch.extend_from_slice(&self.restored_digest_blake3);
        scratch.extend_from_slice(&self.inverse_patch.patch_digest_blake3);
        blake3_domain_digest(MOD_HOT_RELOAD_PLAN_DELTA_ROLLBACK_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn rollback_digest_hex(&self) -> String {
        encode_hex32(&self.rollback_digest_blake3)
    }

    pub fn verify_self_digest(&self) -> Result<(), ModHotReloadPlanDeltaError> {
        self.inverse_patch.validate_integrity()?;
        let mut scratch = Vec::new();
        let actual = self.compute_digest_blake3_into(&mut scratch);
        if actual != self.rollback_digest_blake3 {
            return Err(ModHotReloadPlanDeltaError::RollbackDigestMismatch {
                expected_hex: encode_hex32(&self.rollback_digest_blake3),
                actual_hex: encode_hex32(&actual),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModHotReloadPlanDeltaError> {
        let mut buf = String::new();
        self.to_canonical_ron_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_canonical_ron_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModHotReloadPlanDeltaError> {
        serialize_canonical_ron_into(self, buf)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModHotReloadPlanDeltaError> {
        check_input_size(raw)?;
        let plan: Self =
            ron::from_str(raw).map_err(|err| ModHotReloadPlanDeltaError::Deserialize {
                message: err.to_string(),
            })?;
        plan.verify_self_digest()?;
        Ok(plan)
    }

    pub fn to_deterministic_json(&self) -> Result<String, ModHotReloadPlanDeltaError> {
        let mut buf = String::new();
        self.to_deterministic_json_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_deterministic_json_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModHotReloadPlanDeltaError> {
        buf.clear();
        let mut w = JsonWriter::new(buf);
        w.write_rollback_plan(self);
        buf.push('\n');
        Ok(())
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModHotReloadPlanDeltaError> {
        check_input_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let plan = parser.parse_rollback_plan()?;
        parser.expect_eof()?;
        plan.verify_self_digest()?;
        Ok(plan)
    }
}

// ============================================================================
// Preflight Options, Diagnostics, Verification, Conflict & Apply Outcome
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPreflightOptions {
    pub allow_noop_replay: bool,
    pub allow_revision_rollback: bool,
    pub allow_protected_downgrade_or_removal: bool,
    pub allow_cold_restart_downgrade: bool,
    pub approval_token: Option<String>,
    pub require_atomic_checkpoint_integrity: bool,
    pub strict_dependency_acyclic_check: bool,
}

impl Default for ModHotReloadPlanDeltaPreflightOptions {
    fn default() -> Self {
        Self {
            allow_noop_replay: true,
            allow_revision_rollback: false,
            allow_protected_downgrade_or_removal: false,
            allow_cold_restart_downgrade: false,
            approval_token: None,
            require_atomic_checkpoint_integrity: true,
            strict_dependency_acyclic_check: true,
        }
    }
}

impl ModHotReloadPlanDeltaPreflightOptions {
    #[must_use]
    pub fn for_rollback() -> Self {
        Self {
            allow_noop_replay: true,
            allow_revision_rollback: true,
            allow_protected_downgrade_or_removal: true,
            allow_cold_restart_downgrade: true,
            approval_token: Some("rollback-plan-authorized".to_owned()),
            require_atomic_checkpoint_integrity: true,
            strict_dependency_acyclic_check: true,
        }
    }

    #[must_use]
    pub fn with_approval_token(mut self, token: impl Into<String>) -> Self {
        self.allow_protected_downgrade_or_removal = true;
        self.approval_token = Some(token.into());
        self
    }

    #[must_use]
    pub fn with_cold_restart_downgrade_approval(mut self, token: impl Into<String>) -> Self {
        self.allow_cold_restart_downgrade = true;
        self.approval_token = Some(token.into());
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadPlanDeltaDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl ModHotReloadPlanDeltaDiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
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
pub enum ModHotReloadPlanDeltaDiagnosticCode {
    SchemaVersionMismatch,
    WorkspaceIdMismatch,
    PlanIdMismatch,
    SnapshotDigestTampered,
    PayloadDigestTampered,
    PatchDigestTampered,
    BaselineDigestDrift,
    RevisionConflict,
    IdempotentReplayDetected,
    EntryPreconditionMismatch,
    StepDependencyCycleDetected,
    DanglingStepDependencyReference,
    ProtectedModMutationDenied,
    ProtectedStageMutationDenied,
    ProtectedModSetRemovalDenied,
    ProtectedStageSetRemovalDenied,
    ColdRestartDowngradeDenied,
    AtomicCheckpointPolicyViolation,
    InvalidApprovalToken,
    TargetDigestMismatch,
    PatchIntegrityInvalid,
}

impl ModHotReloadPlanDeltaDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SchemaVersionMismatch => "SchemaVersionMismatch",
            Self::WorkspaceIdMismatch => "WorkspaceIdMismatch",
            Self::PlanIdMismatch => "PlanIdMismatch",
            Self::SnapshotDigestTampered => "SnapshotDigestTampered",
            Self::PayloadDigestTampered => "PayloadDigestTampered",
            Self::PatchDigestTampered => "PatchDigestTampered",
            Self::BaselineDigestDrift => "BaselineDigestDrift",
            Self::RevisionConflict => "RevisionConflict",
            Self::IdempotentReplayDetected => "IdempotentReplayDetected",
            Self::EntryPreconditionMismatch => "EntryPreconditionMismatch",
            Self::StepDependencyCycleDetected => "StepDependencyCycleDetected",
            Self::DanglingStepDependencyReference => "DanglingStepDependencyReference",
            Self::ProtectedModMutationDenied => "ProtectedModMutationDenied",
            Self::ProtectedStageMutationDenied => "ProtectedStageMutationDenied",
            Self::ProtectedModSetRemovalDenied => "ProtectedModSetRemovalDenied",
            Self::ProtectedStageSetRemovalDenied => "ProtectedStageSetRemovalDenied",
            Self::ColdRestartDowngradeDenied => "ColdRestartDowngradeDenied",
            Self::AtomicCheckpointPolicyViolation => "AtomicCheckpointPolicyViolation",
            Self::InvalidApprovalToken => "InvalidApprovalToken",
            Self::TargetDigestMismatch => "TargetDigestMismatch",
            Self::PatchIntegrityInvalid => "PatchIntegrityInvalid",
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::SchemaVersionMismatch => 1,
            Self::WorkspaceIdMismatch => 2,
            Self::PlanIdMismatch => 3,
            Self::SnapshotDigestTampered => 4,
            Self::PayloadDigestTampered => 5,
            Self::PatchDigestTampered => 6,
            Self::BaselineDigestDrift => 7,
            Self::RevisionConflict => 8,
            Self::IdempotentReplayDetected => 9,
            Self::EntryPreconditionMismatch => 10,
            Self::StepDependencyCycleDetected => 11,
            Self::DanglingStepDependencyReference => 12,
            Self::ProtectedModMutationDenied => 13,
            Self::ProtectedStageMutationDenied => 14,
            Self::ProtectedModSetRemovalDenied => 15,
            Self::ProtectedStageSetRemovalDenied => 16,
            Self::ColdRestartDowngradeDenied => 17,
            Self::AtomicCheckpointPolicyViolation => 18,
            Self::InvalidApprovalToken => 19,
            Self::TargetDigestMismatch => 20,
            Self::PatchIntegrityInvalid => 21,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaDiagnostic {
    pub severity: ModHotReloadPlanDeltaDiagnosticSeverity,
    pub code: ModHotReloadPlanDeltaDiagnosticCode,
    pub subject: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaDiagnosticSummary {
    pub total: usize,
    pub info_count: usize,
    pub warning_count: usize,
    pub error_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaDiagnosticReport {
    pub schema_version: u32,
    pub workspace_id: String,
    pub plan_id: String,
    pub passed: bool,
    pub idempotent_replay: bool,
    pub summary: ModHotReloadPlanDeltaDiagnosticSummary,
    pub diagnostics: Vec<ModHotReloadPlanDeltaDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModHotReloadPlanDeltaDiagnosticReport {
    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        encode_hex32(&self.report_digest_blake3)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModHotReloadPlanDeltaError> {
        let mut buf = String::new();
        self.to_canonical_ron_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_canonical_ron_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModHotReloadPlanDeltaError> {
        serialize_canonical_ron_into(self, buf)
    }

    pub fn to_deterministic_json(&self) -> Result<String, ModHotReloadPlanDeltaError> {
        let mut buf = String::new();
        self.to_deterministic_json_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_deterministic_json_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModHotReloadPlanDeltaError> {
        buf.clear();
        let mut w = JsonWriter::new(buf);
        w.write_diagnostic_report(self);
        buf.push('\n');
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaVerificationReport {
    pub schema_version: u32,
    pub workspace_id: String,
    pub plan_id: String,
    pub valid: bool,
    pub idempotent_replay: bool,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    pub diagnostic_summary: ModHotReloadPlanDeltaDiagnosticSummary,
    pub diagnostics: Vec<ModHotReloadPlanDeltaDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub verification_digest_blake3: [u8; 32],
}

impl ModHotReloadPlanDeltaVerificationReport {
    #[must_use]
    pub fn verification_digest_hex(&self) -> String {
        encode_hex32(&self.verification_digest_blake3)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModHotReloadPlanDeltaError> {
        let mut buf = String::new();
        self.to_canonical_ron_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_canonical_ron_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModHotReloadPlanDeltaError> {
        serialize_canonical_ron_into(self, buf)
    }

    pub fn to_deterministic_json(&self) -> Result<String, ModHotReloadPlanDeltaError> {
        let mut buf = String::new();
        self.to_deterministic_json_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_deterministic_json_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModHotReloadPlanDeltaError> {
        buf.clear();
        let mut w = JsonWriter::new(buf);
        w.write_verification_report(self);
        buf.push('\n');
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadPlanConflictKind {
    WorkspaceMismatch,
    PlanIdMismatch,
    BaselineDivergence,
    StrategyConflict,
    CheckpointPolicyConflict,
    StageConcurrentMutation,
    MountEdgeConcurrentMutation,
    ProtectedModConcurrentMutation,
    ProtectedStageConcurrentMutation,
}

impl ModHotReloadPlanConflictKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WorkspaceMismatch => "WorkspaceMismatch",
            Self::PlanIdMismatch => "PlanIdMismatch",
            Self::BaselineDivergence => "BaselineDivergence",
            Self::StrategyConflict => "StrategyConflict",
            Self::CheckpointPolicyConflict => "CheckpointPolicyConflict",
            Self::StageConcurrentMutation => "StageConcurrentMutation",
            Self::MountEdgeConcurrentMutation => "MountEdgeConcurrentMutation",
            Self::ProtectedModConcurrentMutation => "ProtectedModConcurrentMutation",
            Self::ProtectedStageConcurrentMutation => "ProtectedStageConcurrentMutation",
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::WorkspaceMismatch => 1,
            Self::PlanIdMismatch => 2,
            Self::BaselineDivergence => 3,
            Self::StrategyConflict => 4,
            Self::CheckpointPolicyConflict => 5,
            Self::StageConcurrentMutation => 6,
            Self::MountEdgeConcurrentMutation => 7,
            Self::ProtectedModConcurrentMutation => 8,
            Self::ProtectedStageConcurrentMutation => 9,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanConflictItem {
    pub kind: ModHotReloadPlanConflictKind,
    pub subject: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanConflictReport {
    pub schema_version: u32,
    pub workspace_id: String,
    pub plan_id: String,
    pub has_conflicts: bool,
    #[serde(with = "hex32_serde")]
    pub left_patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub right_patch_digest_blake3: [u8; 32],
    pub conflicts: Vec<ModHotReloadPlanConflictItem>,
    #[serde(with = "hex32_serde")]
    pub conflict_report_digest_blake3: [u8; 32],
}

impl ModHotReloadPlanConflictReport {
    #[must_use]
    pub fn conflict_report_digest_hex(&self) -> String {
        encode_hex32(&self.conflict_report_digest_blake3)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModHotReloadPlanDeltaError> {
        let mut buf = String::new();
        self.to_canonical_ron_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_canonical_ron_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModHotReloadPlanDeltaError> {
        serialize_canonical_ron_into(self, buf)
    }

    pub fn to_deterministic_json(&self) -> Result<String, ModHotReloadPlanDeltaError> {
        let mut buf = String::new();
        self.to_deterministic_json_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_deterministic_json_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModHotReloadPlanDeltaError> {
        buf.clear();
        let mut w = JsonWriter::new(buf);
        w.write_conflict_report(self);
        buf.push('\n');
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaApplyOutcome {
    pub workspace_id: String,
    pub plan_id: String,
    pub previous_revision: u64,
    pub new_revision: u64,
    pub idempotent_replay: bool,
    #[serde(with = "hex32_serde")]
    pub previous_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub new_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    pub stats: ModHotReloadPlanDeltaStats,
    pub audit_summary: ModHotReloadPlanAuditSummary,
}

// ============================================================================
// Errors
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModHotReloadPlanDeltaError {
    UnsupportedSchemaVersion {
        expected: u32,
        actual: u32,
    },
    SizeLimitExceeded {
        bytes: usize,
        max_bytes: usize,
    },
    InvalidField {
        field: String,
        reason: String,
    },
    InvalidApprovalToken {
        reason: String,
    },
    StepDependencyCycle {
        cycle_steps: Vec<String>,
        reason: String,
    },
    DanglingStepDependency {
        step_id: String,
        dependency_step_id: String,
    },
    WorkspaceMismatch {
        expected: String,
        actual: String,
    },
    PlanIdMismatch {
        expected: String,
        actual: String,
    },
    RevisionConflict {
        base_revision: u64,
        target_revision: u64,
        reason: String,
    },
    SnapshotDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    PayloadDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    PatchDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    RollbackDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    NonCanonicalOrder {
        message: String,
    },
    StatsMismatch {
        message: String,
    },
    PreflightRejected {
        report: Box<ModHotReloadPlanDeltaDiagnosticReport>,
    },
    Serialize {
        message: String,
    },
    Deserialize {
        message: String,
    },
}

impl fmt::Display for ModHotReloadPlanDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported mod hot reload plan delta schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "mod hot reload plan delta payload size {bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::InvalidField { field, reason } => {
                write!(f, "invalid field '{field}': {reason}")
            }
            Self::InvalidApprovalToken { reason } => {
                write!(f, "invalid approval token: {reason}")
            }
            Self::StepDependencyCycle {
                cycle_steps,
                reason,
            } => write!(
                f,
                "step dependency cycle involving {:?}: {reason}",
                cycle_steps
            ),
            Self::DanglingStepDependency {
                step_id,
                dependency_step_id,
            } => write!(
                f,
                "step '{step_id}' references missing dependency step '{dependency_step_id}'"
            ),
            Self::WorkspaceMismatch { expected, actual } => write!(
                f,
                "workspace mismatch: expected '{expected}', got '{actual}'"
            ),
            Self::PlanIdMismatch { expected, actual } => {
                write!(f, "plan_id mismatch: expected '{expected}', got '{actual}'")
            }
            Self::RevisionConflict {
                base_revision,
                target_revision,
                reason,
            } => write!(
                f,
                "revision conflict (base={base_revision}, target={target_revision}): {reason}"
            ),
            Self::SnapshotDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "snapshot digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::PayloadDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "patch payload digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::PatchDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "patch envelope digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::RollbackDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "rollback plan digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::NonCanonicalOrder { message } => write!(f, "non-canonical ordering: {message}"),
            Self::StatsMismatch { message } => write!(f, "{message}"),
            Self::PreflightRejected { report } => write!(
                f,
                "preflight rejected mod hot reload plan delta for '{}/{}' with {} error(s)",
                report.workspace_id, report.plan_id, report.summary.error_count
            ),
            Self::Serialize { message } => write!(f, "serialization error: {message}"),
            Self::Deserialize { message } => write!(f, "deserialization error: {message}"),
        }
    }
}

impl std::error::Error for ModHotReloadPlanDeltaError {}

impl From<ModHotReloadPlanDeltaError> for AssetError {
    fn from(err: ModHotReloadPlanDeltaError) -> Self {
        Self::Serialize {
            message: err.to_string(),
        }
    }
}

// ============================================================================
// Planning, Rollback, Conflict Detection, Preflight, Verification, Apply
// ============================================================================

pub fn plan_mod_hot_reload_plan_delta(
    base: &ModHotReloadPlanSnapshot,
    target: &ModHotReloadPlanSnapshot,
) -> Result<ModHotReloadPlanDeltaPatch, ModHotReloadPlanDeltaError> {
    base.validate_integrity()?;
    target.validate_integrity()?;
    if base.workspace_id != target.workspace_id {
        return Err(ModHotReloadPlanDeltaError::WorkspaceMismatch {
            expected: base.workspace_id.clone(),
            actual: target.workspace_id.clone(),
        });
    }
    if base.plan_id != target.plan_id {
        return Err(ModHotReloadPlanDeltaError::PlanIdMismatch {
            expected: base.plan_id.clone(),
            actual: target.plan_id.clone(),
        });
    }
    if target.revision <= base.revision {
        return Err(ModHotReloadPlanDeltaError::RevisionConflict {
            base_revision: base.revision,
            target_revision: target.revision,
            reason: "target revision must strictly advance beyond base revision".to_owned(),
        });
    }

    let strategy_delta = if base.effective_strategy != target.effective_strategy {
        Some(ModHotReloadStrategyDelta {
            before: base.effective_strategy,
            after: target.effective_strategy,
        })
    } else {
        None
    };

    let checkpoint_policy_delta = if base.checkpoint_policy != target.checkpoint_policy {
        Some(ModHotReloadCheckpointPolicyDelta {
            before: base.checkpoint_policy.clone(),
            after: target.checkpoint_policy.clone(),
        })
    } else {
        None
    };

    let mut all_stage_ids = BTreeSet::new();
    for id in base.stages.keys() {
        all_stage_ids.insert(id.clone());
    }
    for id in target.stages.keys() {
        all_stage_ids.insert(id.clone());
    }

    let mut stage_deltas = Vec::new();
    for stage_id in all_stage_ids {
        match (base.stages.get(&stage_id), target.stages.get(&stage_id)) {
            (None, Some(after)) => {
                stage_deltas.push(ModHotReloadStageDelta {
                    stage_id,
                    op: ModHotReloadPlanDeltaOpKind::Add,
                    before: None,
                    after: Some(after.clone()),
                });
            }
            (Some(before), Some(after)) if before != after => {
                stage_deltas.push(ModHotReloadStageDelta {
                    stage_id,
                    op: ModHotReloadPlanDeltaOpKind::Update,
                    before: Some(before.clone()),
                    after: Some(after.clone()),
                });
            }
            (Some(before), None) => {
                stage_deltas.push(ModHotReloadStageDelta {
                    stage_id,
                    op: ModHotReloadPlanDeltaOpKind::Remove,
                    before: Some(before.clone()),
                    after: None,
                });
            }
            _ => {}
        }
    }

    let mut all_edge_ids = BTreeSet::new();
    for id in base.mount_edges.keys() {
        all_edge_ids.insert(id.clone());
    }
    for id in target.mount_edges.keys() {
        all_edge_ids.insert(id.clone());
    }

    let mut mount_edge_deltas = Vec::new();
    for edge_id in all_edge_ids {
        match (
            base.mount_edges.get(&edge_id),
            target.mount_edges.get(&edge_id),
        ) {
            (None, Some(after)) => {
                mount_edge_deltas.push(ModHotReloadMountEdgeDelta {
                    edge_id,
                    op: ModHotReloadPlanDeltaOpKind::Add,
                    before: None,
                    after: Some(after.clone()),
                });
            }
            (Some(before), Some(after)) if before != after => {
                mount_edge_deltas.push(ModHotReloadMountEdgeDelta {
                    edge_id,
                    op: ModHotReloadPlanDeltaOpKind::Update,
                    before: Some(before.clone()),
                    after: Some(after.clone()),
                });
            }
            (Some(before), None) => {
                mount_edge_deltas.push(ModHotReloadMountEdgeDelta {
                    edge_id,
                    op: ModHotReloadPlanDeltaOpKind::Remove,
                    before: Some(before.clone()),
                    after: None,
                });
            }
            _ => {}
        }
    }

    let mut all_prot_mods = BTreeSet::new();
    for id in &base.protected_mod_ids {
        all_prot_mods.insert(id.clone());
    }
    for id in &target.protected_mod_ids {
        all_prot_mods.insert(id.clone());
    }
    let mut protected_mod_deltas = Vec::new();
    for mod_id in all_prot_mods {
        let in_base = base.protected_mod_ids.contains(&mod_id);
        let in_target = target.protected_mod_ids.contains(&mod_id);
        if !in_base && in_target {
            protected_mod_deltas.push(ModHotReloadProtectedModDelta {
                mod_id,
                op: ModHotReloadPlanDeltaOpKind::Add,
            });
        } else if in_base && !in_target {
            protected_mod_deltas.push(ModHotReloadProtectedModDelta {
                mod_id,
                op: ModHotReloadPlanDeltaOpKind::Remove,
            });
        }
    }

    let mut all_prot_stages = BTreeSet::new();
    for id in &base.protected_stage_ids {
        all_prot_stages.insert(id.clone());
    }
    for id in &target.protected_stage_ids {
        all_prot_stages.insert(id.clone());
    }
    let mut protected_stage_deltas = Vec::new();
    for stage_id in all_prot_stages {
        let in_base = base.protected_stage_ids.contains(&stage_id);
        let in_target = target.protected_stage_ids.contains(&stage_id);
        if !in_base && in_target {
            protected_stage_deltas.push(ModHotReloadProtectedStageDelta {
                stage_id,
                op: ModHotReloadPlanDeltaOpKind::Add,
            });
        } else if in_base && !in_target {
            protected_stage_deltas.push(ModHotReloadProtectedStageDelta {
                stage_id,
                op: ModHotReloadPlanDeltaOpKind::Remove,
            });
        }
    }

    let mut patch = ModHotReloadPlanDeltaPatch {
        schema_version: MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        plan_id: base.plan_id.clone(),
        base_revision: base.revision,
        target_revision: target.revision,
        base_digest_blake3: base.snapshot_digest_blake3,
        target_digest_blake3: target.snapshot_digest_blake3,
        strategy_delta,
        checkpoint_policy_delta,
        stage_deltas,
        mount_edge_deltas,
        protected_mod_deltas,
        protected_stage_deltas,
        stats: ModHotReloadPlanDeltaStats::default(),
        payload_digest_blake3: [0u8; 32],
        patch_digest_blake3: [0u8; 32],
    };
    patch.recompute_stats_and_digests();
    Ok(patch)
}

pub fn build_mod_hot_reload_plan_rollback_plan(
    base: &ModHotReloadPlanSnapshot,
    patch: &ModHotReloadPlanDeltaPatch,
) -> Result<ModHotReloadPlanDeltaRollbackPlan, ModHotReloadPlanDeltaError> {
    base.validate_integrity()?;
    patch.validate_integrity()?;
    if base.workspace_id != patch.workspace_id {
        return Err(ModHotReloadPlanDeltaError::WorkspaceMismatch {
            expected: base.workspace_id.clone(),
            actual: patch.workspace_id.clone(),
        });
    }
    if base.plan_id != patch.plan_id {
        return Err(ModHotReloadPlanDeltaError::PlanIdMismatch {
            expected: base.plan_id.clone(),
            actual: patch.plan_id.clone(),
        });
    }
    if base.snapshot_digest_blake3 != patch.base_digest_blake3 {
        return Err(ModHotReloadPlanDeltaError::SnapshotDigestMismatch {
            expected_hex: encode_hex32(&patch.base_digest_blake3),
            actual_hex: encode_hex32(&base.snapshot_digest_blake3),
        });
    }

    let inv_strategy = patch
        .strategy_delta
        .as_ref()
        .map(|s| ModHotReloadStrategyDelta {
            before: s.after,
            after: s.before,
        });

    let inv_checkpoint =
        patch
            .checkpoint_policy_delta
            .as_ref()
            .map(|c| ModHotReloadCheckpointPolicyDelta {
                before: c.after.clone(),
                after: c.before.clone(),
            });

    let inv_stages: Vec<ModHotReloadStageDelta> = patch
        .stage_deltas
        .iter()
        .map(|d| match d.op {
            ModHotReloadPlanDeltaOpKind::Add => ModHotReloadStageDelta {
                stage_id: d.stage_id.clone(),
                op: ModHotReloadPlanDeltaOpKind::Remove,
                before: d.after.clone(),
                after: None,
            },
            ModHotReloadPlanDeltaOpKind::Update => ModHotReloadStageDelta {
                stage_id: d.stage_id.clone(),
                op: ModHotReloadPlanDeltaOpKind::Update,
                before: d.after.clone(),
                after: d.before.clone(),
            },
            ModHotReloadPlanDeltaOpKind::Remove => ModHotReloadStageDelta {
                stage_id: d.stage_id.clone(),
                op: ModHotReloadPlanDeltaOpKind::Add,
                before: None,
                after: d.before.clone(),
            },
        })
        .collect();

    let inv_edges: Vec<ModHotReloadMountEdgeDelta> = patch
        .mount_edge_deltas
        .iter()
        .map(|d| match d.op {
            ModHotReloadPlanDeltaOpKind::Add => ModHotReloadMountEdgeDelta {
                edge_id: d.edge_id.clone(),
                op: ModHotReloadPlanDeltaOpKind::Remove,
                before: d.after.clone(),
                after: None,
            },
            ModHotReloadPlanDeltaOpKind::Update => ModHotReloadMountEdgeDelta {
                edge_id: d.edge_id.clone(),
                op: ModHotReloadPlanDeltaOpKind::Update,
                before: d.after.clone(),
                after: d.before.clone(),
            },
            ModHotReloadPlanDeltaOpKind::Remove => ModHotReloadMountEdgeDelta {
                edge_id: d.edge_id.clone(),
                op: ModHotReloadPlanDeltaOpKind::Add,
                before: None,
                after: d.before.clone(),
            },
        })
        .collect();

    let inv_prot_mods: Vec<ModHotReloadProtectedModDelta> = patch
        .protected_mod_deltas
        .iter()
        .map(|d| ModHotReloadProtectedModDelta {
            mod_id: d.mod_id.clone(),
            op: match d.op {
                ModHotReloadPlanDeltaOpKind::Add => ModHotReloadPlanDeltaOpKind::Remove,
                ModHotReloadPlanDeltaOpKind::Remove => ModHotReloadPlanDeltaOpKind::Add,
                ModHotReloadPlanDeltaOpKind::Update => ModHotReloadPlanDeltaOpKind::Update,
            },
        })
        .collect();

    let inv_prot_stages: Vec<ModHotReloadProtectedStageDelta> = patch
        .protected_stage_deltas
        .iter()
        .map(|d| ModHotReloadProtectedStageDelta {
            stage_id: d.stage_id.clone(),
            op: match d.op {
                ModHotReloadPlanDeltaOpKind::Add => ModHotReloadPlanDeltaOpKind::Remove,
                ModHotReloadPlanDeltaOpKind::Remove => ModHotReloadPlanDeltaOpKind::Add,
                ModHotReloadPlanDeltaOpKind::Update => ModHotReloadPlanDeltaOpKind::Update,
            },
        })
        .collect();

    let mut inverse_patch = ModHotReloadPlanDeltaPatch {
        schema_version: MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION,
        workspace_id: patch.workspace_id.clone(),
        plan_id: patch.plan_id.clone(),
        base_revision: patch.target_revision,
        target_revision: patch.base_revision,
        base_digest_blake3: patch.target_digest_blake3,
        target_digest_blake3: patch.base_digest_blake3,
        strategy_delta: inv_strategy,
        checkpoint_policy_delta: inv_checkpoint,
        stage_deltas: inv_stages,
        mount_edge_deltas: inv_edges,
        protected_mod_deltas: inv_prot_mods,
        protected_stage_deltas: inv_prot_stages,
        stats: ModHotReloadPlanDeltaStats::default(),
        payload_digest_blake3: [0u8; 32],
        patch_digest_blake3: [0u8; 32],
    };
    inverse_patch.recompute_stats_and_digests();

    let mut plan = ModHotReloadPlanDeltaRollbackPlan {
        schema_version: MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION,
        workspace_id: patch.workspace_id.clone(),
        plan_id: patch.plan_id.clone(),
        from_revision: patch.target_revision,
        to_revision: patch.base_revision,
        expected_current_digest_blake3: patch.target_digest_blake3,
        restored_digest_blake3: patch.base_digest_blake3,
        inverse_patch,
        rollback_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::new();
    plan.rollback_digest_blake3 = plan.compute_digest_blake3_into(&mut scratch);
    Ok(plan)
}

pub fn plan_mod_hot_reload_plan_delta_with_rollback(
    base: &ModHotReloadPlanSnapshot,
    target: &ModHotReloadPlanSnapshot,
) -> Result<
    (
        ModHotReloadPlanDeltaPatch,
        ModHotReloadPlanDeltaRollbackPlan,
    ),
    ModHotReloadPlanDeltaError,
> {
    let patch = plan_mod_hot_reload_plan_delta(base, target)?;
    let rollback = build_mod_hot_reload_plan_rollback_plan(base, &patch)?;
    Ok((patch, rollback))
}

pub fn detect_mod_hot_reload_plan_patch_conflicts(
    left: &ModHotReloadPlanDeltaPatch,
    right: &ModHotReloadPlanDeltaPatch,
) -> Result<ModHotReloadPlanConflictReport, ModHotReloadPlanDeltaError> {
    left.validate_integrity()?;
    right.validate_integrity()?;

    let mut conflicts = Vec::new();

    if left.workspace_id != right.workspace_id {
        conflicts.push(ModHotReloadPlanConflictItem {
            kind: ModHotReloadPlanConflictKind::WorkspaceMismatch,
            subject: "workspace_id".to_owned(),
            message: format!(
                "left patch workspace '{}' differs from right patch workspace '{}'",
                left.workspace_id, right.workspace_id
            ),
        });
    }

    if left.plan_id != right.plan_id {
        conflicts.push(ModHotReloadPlanConflictItem {
            kind: ModHotReloadPlanConflictKind::PlanIdMismatch,
            subject: "plan_id".to_owned(),
            message: format!(
                "left patch plan_id '{}' differs from right patch plan_id '{}'",
                left.plan_id, right.plan_id
            ),
        });
    }

    if left.base_revision != right.base_revision
        || left.base_digest_blake3 != right.base_digest_blake3
    {
        conflicts.push(ModHotReloadPlanConflictItem {
            kind: ModHotReloadPlanConflictKind::BaselineDivergence,
            subject: "baseline".to_owned(),
            message: format!(
                "patches target different baselines (left rev {} / {}, right rev {} / {})",
                left.base_revision,
                encode_hex32(&left.base_digest_blake3),
                right.base_revision,
                encode_hex32(&right.base_digest_blake3),
            ),
        });
    }

    if let (Some(ls), Some(rs)) = (&left.strategy_delta, &right.strategy_delta)
        && ls.after != rs.after
    {
        conflicts.push(ModHotReloadPlanConflictItem {
            kind: ModHotReloadPlanConflictKind::StrategyConflict,
            subject: "effective_strategy".to_owned(),
            message: format!(
                "concurrent effective_strategy updates: left -> {}, right -> {}",
                ls.after.as_str(),
                rs.after.as_str()
            ),
        });
    }

    if let (Some(lc), Some(rc)) = (
        &left.checkpoint_policy_delta,
        &right.checkpoint_policy_delta,
    ) && lc.after != rc.after
    {
        conflicts.push(ModHotReloadPlanConflictItem {
            kind: ModHotReloadPlanConflictKind::CheckpointPolicyConflict,
            subject: "checkpoint_policy".to_owned(),
            message: "concurrent conflicting mutations on checkpoint_policy".to_owned(),
        });
    }

    let left_stages: BTreeMap<&str, &ModHotReloadStageDelta> = left
        .stage_deltas
        .iter()
        .map(|d| (d.stage_id.as_str(), d))
        .collect();
    for r_delta in &right.stage_deltas {
        if let Some(l_delta) = left_stages.get(r_delta.stage_id.as_str())
            && (l_delta.op != r_delta.op || l_delta.after != r_delta.after)
        {
            conflicts.push(ModHotReloadPlanConflictItem {
                kind: ModHotReloadPlanConflictKind::StageConcurrentMutation,
                subject: r_delta.stage_id.clone(),
                message: format!(
                    "concurrent mutation on stage '{}': left {:?}, right {:?}",
                    r_delta.stage_id, l_delta.op, r_delta.op
                ),
            });
        }
    }

    let left_edges: BTreeMap<&str, &ModHotReloadMountEdgeDelta> = left
        .mount_edge_deltas
        .iter()
        .map(|d| (d.edge_id.as_str(), d))
        .collect();
    for r_delta in &right.mount_edge_deltas {
        if let Some(l_delta) = left_edges.get(r_delta.edge_id.as_str())
            && (l_delta.op != r_delta.op || l_delta.after != r_delta.after)
        {
            conflicts.push(ModHotReloadPlanConflictItem {
                kind: ModHotReloadPlanConflictKind::MountEdgeConcurrentMutation,
                subject: r_delta.edge_id.clone(),
                message: format!(
                    "concurrent mutation on mount edge '{}': left {:?}, right {:?}",
                    r_delta.edge_id, l_delta.op, r_delta.op
                ),
            });
        }
    }

    let left_prot_mods: BTreeMap<&ModId, ModHotReloadPlanDeltaOpKind> = left
        .protected_mod_deltas
        .iter()
        .map(|d| (&d.mod_id, d.op))
        .collect();
    for r_delta in &right.protected_mod_deltas {
        if let Some(&l_op) = left_prot_mods.get(&r_delta.mod_id)
            && l_op != r_delta.op
        {
            conflicts.push(ModHotReloadPlanConflictItem {
                kind: ModHotReloadPlanConflictKind::ProtectedModConcurrentMutation,
                subject: r_delta.mod_id.as_str().to_owned(),
                message: format!(
                    "concurrent protected_mod_ids mutation on '{}': left {:?}, right {:?}",
                    r_delta.mod_id.as_str(),
                    l_op,
                    r_delta.op
                ),
            });
        }
    }

    let left_prot_stages: BTreeMap<&str, ModHotReloadPlanDeltaOpKind> = left
        .protected_stage_deltas
        .iter()
        .map(|d| (d.stage_id.as_str(), d.op))
        .collect();
    for r_delta in &right.protected_stage_deltas {
        if let Some(&l_op) = left_prot_stages.get(r_delta.stage_id.as_str())
            && l_op != r_delta.op
        {
            conflicts.push(ModHotReloadPlanConflictItem {
                kind: ModHotReloadPlanConflictKind::ProtectedStageConcurrentMutation,
                subject: r_delta.stage_id.clone(),
                message: format!(
                    "concurrent protected_stage_ids mutation on '{}': left {:?}, right {:?}",
                    r_delta.stage_id, l_op, r_delta.op
                ),
            });
        }
    }

    let has_conflicts = !conflicts.is_empty();
    let mut report = ModHotReloadPlanConflictReport {
        schema_version: MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION,
        workspace_id: left.workspace_id.clone(),
        plan_id: left.plan_id.clone(),
        has_conflicts,
        left_patch_digest_blake3: left.patch_digest_blake3,
        right_patch_digest_blake3: right.patch_digest_blake3,
        conflicts,
        conflict_report_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::new();
    encode_conflict_report(&mut scratch, &report);
    report.conflict_report_digest_blake3 =
        blake3_domain_digest(MOD_HOT_RELOAD_PLAN_CONFLICT_REPORT_DIGEST_DOMAIN, &scratch);
    Ok(report)
}

pub fn preflight_mod_hot_reload_plan_delta(
    current: &ModHotReloadPlanSnapshot,
    patch: &ModHotReloadPlanDeltaPatch,
) -> ModHotReloadPlanDeltaDiagnosticReport {
    preflight_mod_hot_reload_plan_delta_with_options(
        current,
        patch,
        &ModHotReloadPlanDeltaPreflightOptions::default(),
    )
}

pub fn preflight_mod_hot_reload_plan_delta_with_options(
    current: &ModHotReloadPlanSnapshot,
    patch: &ModHotReloadPlanDeltaPatch,
    options: &ModHotReloadPlanDeltaPreflightOptions,
) -> ModHotReloadPlanDeltaDiagnosticReport {
    let (report, _) = evaluate_preflight(current, patch, options);
    report
}

pub fn diagnose_mod_hot_reload_plan_delta(
    current: &ModHotReloadPlanSnapshot,
    patch: &ModHotReloadPlanDeltaPatch,
) -> ModHotReloadPlanDeltaDiagnosticReport {
    preflight_mod_hot_reload_plan_delta(current, patch)
}

pub fn diagnose_mod_hot_reload_plan_delta_with_options(
    current: &ModHotReloadPlanSnapshot,
    patch: &ModHotReloadPlanDeltaPatch,
    options: &ModHotReloadPlanDeltaPreflightOptions,
) -> ModHotReloadPlanDeltaDiagnosticReport {
    preflight_mod_hot_reload_plan_delta_with_options(current, patch, options)
}

pub fn verify_mod_hot_reload_plan_delta(
    current: &ModHotReloadPlanSnapshot,
    patch: &ModHotReloadPlanDeltaPatch,
) -> ModHotReloadPlanDeltaVerificationReport {
    verify_mod_hot_reload_plan_delta_with_options(
        current,
        patch,
        &ModHotReloadPlanDeltaPreflightOptions::default(),
    )
}

pub fn verify_mod_hot_reload_plan_delta_with_options(
    current: &ModHotReloadPlanSnapshot,
    patch: &ModHotReloadPlanDeltaPatch,
    options: &ModHotReloadPlanDeltaPreflightOptions,
) -> ModHotReloadPlanDeltaVerificationReport {
    let (diag_report, _) = evaluate_preflight(current, patch, options);
    let mut report = ModHotReloadPlanDeltaVerificationReport {
        schema_version: MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION,
        workspace_id: current.workspace_id.clone(),
        plan_id: current.plan_id.clone(),
        valid: diag_report.passed,
        idempotent_replay: diag_report.idempotent_replay,
        base_revision: patch.base_revision,
        target_revision: patch.target_revision,
        base_digest_blake3: patch.base_digest_blake3,
        target_digest_blake3: patch.target_digest_blake3,
        patch_digest_blake3: patch.patch_digest_blake3,
        diagnostic_summary: diag_report.summary,
        diagnostics: diag_report.diagnostics,
        verification_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::new();
    encode_verification_report(&mut scratch, &report);
    report.verification_digest_blake3 = blake3_domain_digest(
        MOD_HOT_RELOAD_PLAN_DELTA_VERIFICATION_DIGEST_DOMAIN,
        &scratch,
    );
    report
}

pub fn apply_mod_hot_reload_plan_delta(
    current: &mut ModHotReloadPlanSnapshot,
    patch: &ModHotReloadPlanDeltaPatch,
) -> Result<ModHotReloadPlanDeltaApplyOutcome, ModHotReloadPlanDeltaError> {
    apply_mod_hot_reload_plan_delta_with_options(
        current,
        patch,
        &ModHotReloadPlanDeltaPreflightOptions::default(),
    )
}

pub fn apply_mod_hot_reload_plan_delta_with_options(
    current: &mut ModHotReloadPlanSnapshot,
    patch: &ModHotReloadPlanDeltaPatch,
    options: &ModHotReloadPlanDeltaPreflightOptions,
) -> Result<ModHotReloadPlanDeltaApplyOutcome, ModHotReloadPlanDeltaError> {
    let (report, candidate_opt) = evaluate_preflight(current, patch, options);
    if !report.passed {
        return Err(ModHotReloadPlanDeltaError::PreflightRejected {
            report: Box::new(report),
        });
    }

    let previous_revision = current.revision;
    let previous_digest_blake3 = current.snapshot_digest_blake3;

    if report.idempotent_replay {
        return Ok(ModHotReloadPlanDeltaApplyOutcome {
            workspace_id: current.workspace_id.clone(),
            plan_id: current.plan_id.clone(),
            previous_revision,
            new_revision: current.revision,
            idempotent_replay: true,
            previous_digest_blake3,
            new_digest_blake3: current.snapshot_digest_blake3,
            patch_digest_blake3: patch.patch_digest_blake3,
            stats: patch.stats.clone(),
            audit_summary: current.audit_summary(),
        });
    }

    let Some(candidate) = candidate_opt else {
        return Err(ModHotReloadPlanDeltaError::PreflightRejected {
            report: Box::new(report),
        });
    };

    // Atomic swap: `current` is only mutated after all checks & target digest verification pass.
    *current = candidate;

    Ok(ModHotReloadPlanDeltaApplyOutcome {
        workspace_id: current.workspace_id.clone(),
        plan_id: current.plan_id.clone(),
        previous_revision,
        new_revision: current.revision,
        idempotent_replay: false,
        previous_digest_blake3,
        new_digest_blake3: current.snapshot_digest_blake3,
        patch_digest_blake3: patch.patch_digest_blake3,
        stats: patch.stats.clone(),
        audit_summary: current.audit_summary(),
    })
}

pub fn apply_mod_hot_reload_plan_delta_cloned(
    current: &ModHotReloadPlanSnapshot,
    patch: &ModHotReloadPlanDeltaPatch,
) -> Result<(ModHotReloadPlanSnapshot, ModHotReloadPlanDeltaApplyOutcome), ModHotReloadPlanDeltaError>
{
    apply_mod_hot_reload_plan_delta_cloned_with_options(
        current,
        patch,
        &ModHotReloadPlanDeltaPreflightOptions::default(),
    )
}

pub fn apply_mod_hot_reload_plan_delta_cloned_with_options(
    current: &ModHotReloadPlanSnapshot,
    patch: &ModHotReloadPlanDeltaPatch,
    options: &ModHotReloadPlanDeltaPreflightOptions,
) -> Result<(ModHotReloadPlanSnapshot, ModHotReloadPlanDeltaApplyOutcome), ModHotReloadPlanDeltaError>
{
    let mut cloned = current.clone();
    let outcome = apply_mod_hot_reload_plan_delta_with_options(&mut cloned, patch, options)?;
    Ok((cloned, outcome))
}

pub fn apply_mod_hot_reload_plan_delta_rollback(
    current: &mut ModHotReloadPlanSnapshot,
    rollback_plan: &ModHotReloadPlanDeltaRollbackPlan,
) -> Result<ModHotReloadPlanDeltaApplyOutcome, ModHotReloadPlanDeltaError> {
    rollback_plan.verify_self_digest()?;
    apply_mod_hot_reload_plan_delta_with_options(
        current,
        &rollback_plan.inverse_patch,
        &ModHotReloadPlanDeltaPreflightOptions::for_rollback(),
    )
}

pub fn apply_mod_hot_reload_plan_delta_rollback_cloned(
    current: &ModHotReloadPlanSnapshot,
    rollback_plan: &ModHotReloadPlanDeltaRollbackPlan,
) -> Result<(ModHotReloadPlanSnapshot, ModHotReloadPlanDeltaApplyOutcome), ModHotReloadPlanDeltaError>
{
    let mut cloned = current.clone();
    let outcome = apply_mod_hot_reload_plan_delta_rollback(&mut cloned, rollback_plan)?;
    Ok((cloned, outcome))
}

// ============================================================================
// Internal Preflight Evaluation Engine
// ============================================================================

fn evaluate_preflight(
    current: &ModHotReloadPlanSnapshot,
    patch: &ModHotReloadPlanDeltaPatch,
    options: &ModHotReloadPlanDeltaPreflightOptions,
) -> (
    ModHotReloadPlanDeltaDiagnosticReport,
    Option<ModHotReloadPlanSnapshot>,
) {
    let mut diagnostics = Vec::new();

    if current.schema_version != MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION
        || patch.schema_version != MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION
    {
        diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
            severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
            code: ModHotReloadPlanDeltaDiagnosticCode::SchemaVersionMismatch,
            subject: "schema_version".to_owned(),
            message: format!(
                "schema version mismatch (snapshot={}, patch={}, expected={})",
                current.schema_version,
                patch.schema_version,
                MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION
            ),
        });
    }

    if current.workspace_id != patch.workspace_id {
        diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
            severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
            code: ModHotReloadPlanDeltaDiagnosticCode::WorkspaceIdMismatch,
            subject: "workspace_id".to_owned(),
            message: format!(
                "workspace mismatch: snapshot '{}', patch '{}'",
                current.workspace_id, patch.workspace_id
            ),
        });
    }

    if current.plan_id != patch.plan_id {
        diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
            severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
            code: ModHotReloadPlanDeltaDiagnosticCode::PlanIdMismatch,
            subject: "plan_id".to_owned(),
            message: format!(
                "plan_id mismatch: snapshot '{}', patch '{}'",
                current.plan_id, patch.plan_id
            ),
        });
    }

    if let Err(err) = current.verify_self_digest() {
        diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
            severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
            code: ModHotReloadPlanDeltaDiagnosticCode::SnapshotDigestTampered,
            subject: "snapshot_digest_blake3".to_owned(),
            message: err.to_string(),
        });
    }

    let mut scratch = Vec::new();
    let actual_payload = patch.compute_payload_digest_blake3_into(&mut scratch);
    if actual_payload != patch.payload_digest_blake3 {
        diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
            severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
            code: ModHotReloadPlanDeltaDiagnosticCode::PayloadDigestTampered,
            subject: "payload_digest_blake3".to_owned(),
            message: format!(
                "patch payload digest mismatch: expected {}, computed {}",
                encode_hex32(&patch.payload_digest_blake3),
                encode_hex32(&actual_payload)
            ),
        });
    }

    let actual_patch = patch.compute_patch_digest_blake3_into(&mut scratch);
    if actual_patch != patch.patch_digest_blake3 {
        diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
            severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
            code: ModHotReloadPlanDeltaDiagnosticCode::PatchDigestTampered,
            subject: "patch_digest_blake3".to_owned(),
            message: format!(
                "patch envelope digest mismatch: expected {}, computed {}",
                encode_hex32(&patch.patch_digest_blake3),
                encode_hex32(&actual_patch)
            ),
        });
    }

    let expected_stats = patch.compute_stats();
    if patch.stats != expected_stats {
        diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
            severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
            code: ModHotReloadPlanDeltaDiagnosticCode::PatchIntegrityInvalid,
            subject: "stats".to_owned(),
            message: format!(
                "patch stats mismatch: recorded {}, computed {}",
                patch.stats.total_operations, expected_stats.total_operations
            ),
        });
    }

    let has_structural_errors = diagnostics
        .iter()
        .any(|d| d.severity == ModHotReloadPlanDeltaDiagnosticSeverity::Error);

    // Idempotent replay detection.
    if !has_structural_errors
        && current.snapshot_digest_blake3 == patch.target_digest_blake3
        && current.revision == patch.target_revision
    {
        if options.allow_noop_replay {
            diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                severity: ModHotReloadPlanDeltaDiagnosticSeverity::Info,
                code: ModHotReloadPlanDeltaDiagnosticCode::IdempotentReplayDetected,
                subject: "snapshot".to_owned(),
                message: format!(
                    "snapshot already at target revision {} ({}); idempotent replay accepted",
                    patch.target_revision,
                    encode_hex32(&patch.target_digest_blake3)
                ),
            });
            return (
                build_diagnostic_report(&current.workspace_id, &current.plan_id, true, diagnostics),
                None,
            );
        }
        diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
            severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
            code: ModHotReloadPlanDeltaDiagnosticCode::IdempotentReplayDetected,
            subject: "snapshot".to_owned(),
            message: format!(
                "snapshot already at target revision {} and allow_noop_replay=false",
                patch.target_revision
            ),
        });
        return (
            build_diagnostic_report(&current.workspace_id, &current.plan_id, true, diagnostics),
            None,
        );
    }

    if current.snapshot_digest_blake3 != patch.base_digest_blake3 {
        diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
            severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
            code: ModHotReloadPlanDeltaDiagnosticCode::BaselineDigestDrift,
            subject: "base_digest_blake3".to_owned(),
            message: format!(
                "baseline digest drift: patch expects {}, current snapshot is {}",
                encode_hex32(&patch.base_digest_blake3),
                encode_hex32(&current.snapshot_digest_blake3)
            ),
        });
    }

    if current.revision != patch.base_revision {
        diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
            severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
            code: ModHotReloadPlanDeltaDiagnosticCode::RevisionConflict,
            subject: "base_revision".to_owned(),
            message: format!(
                "base revision mismatch: patch expects {}, current snapshot is {}",
                patch.base_revision, current.revision
            ),
        });
    }

    if !options.allow_revision_rollback && patch.target_revision <= patch.base_revision {
        diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
            severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
            code: ModHotReloadPlanDeltaDiagnosticCode::RevisionConflict,
            subject: "target_revision".to_owned(),
            message: format!(
                "target revision {} does not advance beyond base revision {} (rollback disallowed)",
                patch.target_revision, patch.base_revision
            ),
        });
    }

    let (protected_authorized, cold_downgrade_authorized) =
        evaluate_approval_tokens(options, &mut diagnostics);

    // Check top-level strategy downgrade from ColdRestartRequired.
    if let Some(sd) = &patch.strategy_delta {
        if current.effective_strategy != sd.before {
            diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                code: ModHotReloadPlanDeltaDiagnosticCode::EntryPreconditionMismatch,
                subject: "effective_strategy".to_owned(),
                message: format!(
                    "effective_strategy precondition mismatch: expected {}, actual {}",
                    sd.before.as_str(),
                    current.effective_strategy.as_str()
                ),
            });
        }
        if sd.before == ModHotReloadExecutionStrategy::ColdRestartRequired
            && sd.after != ModHotReloadExecutionStrategy::ColdRestartRequired
            && !cold_downgrade_authorized
        {
            diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                code: ModHotReloadPlanDeltaDiagnosticCode::ColdRestartDowngradeDenied,
                subject: "effective_strategy".to_owned(),
                message: format!(
                    "unauthorized downgrade from ColdRestartRequired to {}; explicit cold-restart downgrade approval required",
                    sd.after.as_str()
                ),
            });
        }
    }

    // Check checkpoint policy preconditions & atomic checkpoint integrity gate.
    if let Some(cp) = &patch.checkpoint_policy_delta {
        if current.checkpoint_policy != cp.before {
            diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                code: ModHotReloadPlanDeltaDiagnosticCode::EntryPreconditionMismatch,
                subject: "checkpoint_policy".to_owned(),
                message: "checkpoint_policy precondition differs from current snapshot".to_owned(),
            });
        }
        if options.require_atomic_checkpoint_integrity
            && cp.before.require_atomic_checkpoint
            && !cp.after.require_atomic_checkpoint
            && !protected_authorized
        {
            diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                code: ModHotReloadPlanDeltaDiagnosticCode::AtomicCheckpointPolicyViolation,
                subject: "checkpoint_policy.require_atomic_checkpoint".to_owned(),
                message: "disabling require_atomic_checkpoint requires explicit approval token"
                    .to_owned(),
            });
        }
    }

    // Check stage deltas, step-level protected mod gates, and cold-restart downgrades.
    for delta in &patch.stage_deltas {
        let existing = current.stages.get(&delta.stage_id);
        let stage_in_protected_set = current.protected_stage_ids.contains(&delta.stage_id);
        match delta.op {
            ModHotReloadPlanDeltaOpKind::Add => {
                if existing.is_some() {
                    diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                        severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                        code: ModHotReloadPlanDeltaDiagnosticCode::EntryPreconditionMismatch,
                        subject: delta.stage_id.clone(),
                        message: format!(
                            "Add precondition failed: stage '{}' already exists",
                            delta.stage_id
                        ),
                    });
                }
            }
            ModHotReloadPlanDeltaOpKind::Update => match (existing, &delta.before, &delta.after) {
                (Some(cur), Some(expected_before), Some(after)) => {
                    if cur != expected_before {
                        diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                            severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                            code: ModHotReloadPlanDeltaDiagnosticCode::EntryPreconditionMismatch,
                            subject: delta.stage_id.clone(),
                            message: format!(
                                "Update precondition failed: current stage '{}' differs from patch `before`",
                                delta.stage_id
                            ),
                        });
                    }
                    let stage_protected = cur.protected || stage_in_protected_set;
                    let stage_strategy_downgraded =
                        after.strategy.severity_rank() < cur.strategy.severity_rank();
                    if cur.strategy == ModHotReloadExecutionStrategy::ColdRestartRequired
                        && after.strategy != ModHotReloadExecutionStrategy::ColdRestartRequired
                        && !cold_downgrade_authorized
                    {
                        diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                            severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                            code: ModHotReloadPlanDeltaDiagnosticCode::ColdRestartDowngradeDenied,
                            subject: delta.stage_id.clone(),
                            message: format!(
                                "unauthorized ColdRestartRequired downgrade on stage '{}' ({} -> {})",
                                delta.stage_id,
                                cur.strategy.as_str(),
                                after.strategy.as_str()
                            ),
                        });
                    }
                    if stage_protected
                        && (stage_strategy_downgraded
                            || (cur.protected && !after.protected)
                            || (cur.atomic_checkpoint_barrier && !after.atomic_checkpoint_barrier))
                        && !protected_authorized
                    {
                        diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                            severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                            code: ModHotReloadPlanDeltaDiagnosticCode::ProtectedStageMutationDenied,
                            subject: delta.stage_id.clone(),
                            message: format!(
                                "unauthorized protection/strategy/checkpoint downgrade on protected stage '{}'",
                                delta.stage_id
                            ),
                        });
                    }
                    evaluate_stage_step_gates(
                        cur,
                        after,
                        &current.protected_mod_ids,
                        protected_authorized,
                        cold_downgrade_authorized,
                        &mut diagnostics,
                    );
                }
                _ => {
                    diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                        severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                        code: ModHotReloadPlanDeltaDiagnosticCode::EntryPreconditionMismatch,
                        subject: delta.stage_id.clone(),
                        message: format!(
                            "Update precondition failed: stage '{}' missing or delta incomplete",
                            delta.stage_id
                        ),
                    });
                }
            },
            ModHotReloadPlanDeltaOpKind::Remove => match (existing, &delta.before) {
                (Some(cur), Some(expected_before)) => {
                    if cur != expected_before {
                        diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                            severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                            code: ModHotReloadPlanDeltaDiagnosticCode::EntryPreconditionMismatch,
                            subject: delta.stage_id.clone(),
                            message: format!(
                                "Remove precondition failed: current stage '{}' differs from patch `before`",
                                delta.stage_id
                            ),
                        });
                    }
                    if (cur.protected || stage_in_protected_set) && !protected_authorized {
                        diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                            severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                            code: ModHotReloadPlanDeltaDiagnosticCode::ProtectedStageMutationDenied,
                            subject: delta.stage_id.clone(),
                            message: format!(
                                "unauthorized removal of protected stage '{}'",
                                delta.stage_id
                            ),
                        });
                    }
                    for step in cur.steps.values() {
                        if (step.protected || current.protected_mod_ids.contains(&step.mod_id))
                            && !protected_authorized
                        {
                            diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                                severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                                code:
                                    ModHotReloadPlanDeltaDiagnosticCode::ProtectedModMutationDenied,
                                subject: step.step_id.clone(),
                                message: format!(
                                    "unauthorized removal of protected step '{}' (mod '{}') via stage removal",
                                    step.step_id,
                                    step.mod_id.as_str()
                                ),
                            });
                        }
                    }
                }
                _ => {
                    diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                        severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                        code: ModHotReloadPlanDeltaDiagnosticCode::EntryPreconditionMismatch,
                        subject: delta.stage_id.clone(),
                        message: format!(
                            "Remove precondition failed: stage '{}' is absent from snapshot",
                            delta.stage_id
                        ),
                    });
                }
            },
        }
    }

    // Check mount_edge_deltas preconditions.
    for delta in &patch.mount_edge_deltas {
        let existing = current.mount_edges.get(&delta.edge_id);
        match delta.op {
            ModHotReloadPlanDeltaOpKind::Add => {
                if existing.is_some() {
                    diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                        severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                        code: ModHotReloadPlanDeltaDiagnosticCode::EntryPreconditionMismatch,
                        subject: delta.edge_id.clone(),
                        message: format!(
                            "Add precondition failed: mount edge '{}' already exists",
                            delta.edge_id
                        ),
                    });
                }
            }
            ModHotReloadPlanDeltaOpKind::Update => match (existing, &delta.before) {
                (Some(cur), Some(expected_before)) if cur == expected_before => {}
                _ => {
                    diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                        severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                        code: ModHotReloadPlanDeltaDiagnosticCode::EntryPreconditionMismatch,
                        subject: delta.edge_id.clone(),
                        message: format!(
                            "Update precondition failed for mount edge '{}'",
                            delta.edge_id
                        ),
                    });
                }
            },
            ModHotReloadPlanDeltaOpKind::Remove => match (existing, &delta.before) {
                (Some(cur), Some(expected_before)) if cur == expected_before => {}
                _ => {
                    diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                        severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                        code: ModHotReloadPlanDeltaDiagnosticCode::EntryPreconditionMismatch,
                        subject: delta.edge_id.clone(),
                        message: format!(
                            "Remove precondition failed for mount edge '{}'",
                            delta.edge_id
                        ),
                    });
                }
            },
        }
    }

    // Check protected_mod_deltas.
    for delta in &patch.protected_mod_deltas {
        let present = current.protected_mod_ids.contains(&delta.mod_id);
        match delta.op {
            ModHotReloadPlanDeltaOpKind::Add => {
                if present {
                    diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                        severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                        code: ModHotReloadPlanDeltaDiagnosticCode::EntryPreconditionMismatch,
                        subject: delta.mod_id.as_str().to_owned(),
                        message: format!(
                            "protected_mod_ids Add failed: '{}' is already protected",
                            delta.mod_id.as_str()
                        ),
                    });
                }
            }
            ModHotReloadPlanDeltaOpKind::Remove => {
                if !present {
                    diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                        severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                        code: ModHotReloadPlanDeltaDiagnosticCode::EntryPreconditionMismatch,
                        subject: delta.mod_id.as_str().to_owned(),
                        message: format!(
                            "protected_mod_ids Remove failed: '{}' is not protected",
                            delta.mod_id.as_str()
                        ),
                    });
                } else if !protected_authorized {
                    diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                        severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                        code: ModHotReloadPlanDeltaDiagnosticCode::ProtectedModSetRemovalDenied,
                        subject: delta.mod_id.as_str().to_owned(),
                        message: format!(
                            "unauthorized removal of '{}' from protected_mod_ids; explicit approval token required",
                            delta.mod_id.as_str()
                        ),
                    });
                }
            }
            ModHotReloadPlanDeltaOpKind::Update => {}
        }
    }

    // Check protected_stage_deltas.
    for delta in &patch.protected_stage_deltas {
        let present = current.protected_stage_ids.contains(&delta.stage_id);
        match delta.op {
            ModHotReloadPlanDeltaOpKind::Add => {
                if present {
                    diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                        severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                        code: ModHotReloadPlanDeltaDiagnosticCode::EntryPreconditionMismatch,
                        subject: delta.stage_id.clone(),
                        message: format!(
                            "protected_stage_ids Add failed: '{}' is already protected",
                            delta.stage_id
                        ),
                    });
                }
            }
            ModHotReloadPlanDeltaOpKind::Remove => {
                if !present {
                    diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                        severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                        code: ModHotReloadPlanDeltaDiagnosticCode::EntryPreconditionMismatch,
                        subject: delta.stage_id.clone(),
                        message: format!(
                            "protected_stage_ids Remove failed: '{}' is not protected",
                            delta.stage_id
                        ),
                    });
                } else if !protected_authorized {
                    diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                        severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                        code: ModHotReloadPlanDeltaDiagnosticCode::ProtectedStageSetRemovalDenied,
                        subject: delta.stage_id.clone(),
                        message: format!(
                            "unauthorized removal of '{}' from protected_stage_ids; explicit approval token required",
                            delta.stage_id
                        ),
                    });
                }
            }
            ModHotReloadPlanDeltaOpKind::Update => {}
        }
    }

    if diagnostics
        .iter()
        .any(|d| d.severity == ModHotReloadPlanDeltaDiagnosticSeverity::Error)
    {
        return (
            build_diagnostic_report(&current.workspace_id, &current.plan_id, false, diagnostics),
            None,
        );
    }

    // Construct candidate on a clone (zero side effects on `current`).
    let mut candidate = current.clone();
    candidate.revision = patch.target_revision;
    if let Some(sd) = &patch.strategy_delta {
        candidate.effective_strategy = sd.after;
    }
    if let Some(cp) = &patch.checkpoint_policy_delta {
        candidate.checkpoint_policy = cp.after.clone();
    }
    for delta in &patch.stage_deltas {
        match delta.op {
            ModHotReloadPlanDeltaOpKind::Add | ModHotReloadPlanDeltaOpKind::Update => {
                if let Some(after) = &delta.after {
                    candidate
                        .stages
                        .insert(delta.stage_id.clone(), after.clone());
                }
            }
            ModHotReloadPlanDeltaOpKind::Remove => {
                candidate.stages.remove(&delta.stage_id);
            }
        }
    }
    for delta in &patch.mount_edge_deltas {
        match delta.op {
            ModHotReloadPlanDeltaOpKind::Add | ModHotReloadPlanDeltaOpKind::Update => {
                if let Some(after) = &delta.after {
                    candidate
                        .mount_edges
                        .insert(delta.edge_id.clone(), after.clone());
                }
            }
            ModHotReloadPlanDeltaOpKind::Remove => {
                candidate.mount_edges.remove(&delta.edge_id);
            }
        }
    }
    for delta in &patch.protected_mod_deltas {
        match delta.op {
            ModHotReloadPlanDeltaOpKind::Add => {
                candidate.protected_mod_ids.insert(delta.mod_id.clone());
            }
            ModHotReloadPlanDeltaOpKind::Remove => {
                candidate.protected_mod_ids.remove(&delta.mod_id);
            }
            ModHotReloadPlanDeltaOpKind::Update => {}
        }
    }
    for delta in &patch.protected_stage_deltas {
        match delta.op {
            ModHotReloadPlanDeltaOpKind::Add => {
                candidate.protected_stage_ids.insert(delta.stage_id.clone());
            }
            ModHotReloadPlanDeltaOpKind::Remove => {
                candidate.protected_stage_ids.remove(&delta.stage_id);
            }
            ModHotReloadPlanDeltaOpKind::Update => {}
        }
    }

    validate_candidate_post_merge(&candidate, options, &mut diagnostics);

    candidate.recompute_digest();
    if candidate.snapshot_digest_blake3 != patch.target_digest_blake3 {
        diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
            severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
            code: ModHotReloadPlanDeltaDiagnosticCode::TargetDigestMismatch,
            subject: "target_digest_blake3".to_owned(),
            message: format!(
                "post-merge snapshot digest mismatch: patch expects {}, computed {}",
                encode_hex32(&patch.target_digest_blake3),
                encode_hex32(&candidate.snapshot_digest_blake3)
            ),
        });
    }

    let report =
        build_diagnostic_report(&current.workspace_id, &current.plan_id, false, diagnostics);
    let candidate_out = if report.passed { Some(candidate) } else { None };
    (report, candidate_out)
}

fn evaluate_approval_tokens(
    options: &ModHotReloadPlanDeltaPreflightOptions,
    diagnostics: &mut Vec<ModHotReloadPlanDeltaDiagnostic>,
) -> (bool, bool) {
    let needs_token =
        options.allow_protected_downgrade_or_removal || options.allow_cold_restart_downgrade;
    if !needs_token {
        return (false, false);
    }
    let token_valid = match &options.approval_token {
        Some(token) => match validate_hot_reload_approval_token(token) {
            Ok(()) => true,
            Err(err) => {
                diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                    severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                    code: ModHotReloadPlanDeltaDiagnosticCode::InvalidApprovalToken,
                    subject: "approval_token".to_owned(),
                    message: err.to_string(),
                });
                false
            }
        },
        None => {
            diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                code: ModHotReloadPlanDeltaDiagnosticCode::InvalidApprovalToken,
                subject: "approval_token".to_owned(),
                message: "privileged downgrade/removal option requires a valid approval_token"
                    .to_owned(),
            });
            false
        }
    };
    (
        options.allow_protected_downgrade_or_removal && token_valid,
        options.allow_cold_restart_downgrade && token_valid,
    )
}

fn evaluate_stage_step_gates(
    before_stage: &ModHotReloadStageSpec,
    after_stage: &ModHotReloadStageSpec,
    protected_mod_ids: &BTreeSet<ModId>,
    protected_authorized: bool,
    cold_downgrade_authorized: bool,
    diagnostics: &mut Vec<ModHotReloadPlanDeltaDiagnostic>,
) {
    for (step_id, before_step) in &before_stage.steps {
        let step_protected =
            before_step.protected || protected_mod_ids.contains(&before_step.mod_id);
        match after_stage.steps.get(step_id) {
            None => {
                if step_protected && !protected_authorized {
                    diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                        severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                        code: ModHotReloadPlanDeltaDiagnosticCode::ProtectedModMutationDenied,
                        subject: step_id.clone(),
                        message: format!(
                            "unauthorized removal of protected step '{step_id}' (mod '{}')",
                            before_step.mod_id.as_str()
                        ),
                    });
                }
            }
            Some(after_step) => {
                if before_step.strategy == ModHotReloadExecutionStrategy::ColdRestartRequired
                    && after_step.strategy != ModHotReloadExecutionStrategy::ColdRestartRequired
                    && !cold_downgrade_authorized
                {
                    diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                        severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                        code: ModHotReloadPlanDeltaDiagnosticCode::ColdRestartDowngradeDenied,
                        subject: step_id.clone(),
                        message: format!(
                            "unauthorized ColdRestartRequired downgrade on step '{step_id}' ({} -> {})",
                            before_step.strategy.as_str(),
                            after_step.strategy.as_str()
                        ),
                    });
                }
                let downgraded =
                    after_step.strategy.severity_rank() < before_step.strategy.severity_rank();
                let weakened = (before_step.protected && !after_step.protected)
                    || (before_step.rollback_checkpoint_required
                        && !after_step.rollback_checkpoint_required);
                if step_protected && (downgraded || weakened) && !protected_authorized {
                    diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                        severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                        code: ModHotReloadPlanDeltaDiagnosticCode::ProtectedModMutationDenied,
                        subject: step_id.clone(),
                        message: format!(
                            "unauthorized downgrade/weakening of protected step '{step_id}' (mod '{}')",
                            before_step.mod_id.as_str()
                        ),
                    });
                }
            }
        }
    }
}

fn validate_candidate_post_merge(
    candidate: &ModHotReloadPlanSnapshot,
    options: &ModHotReloadPlanDeltaPreflightOptions,
    diagnostics: &mut Vec<ModHotReloadPlanDeltaDiagnostic>,
) {
    if options.strict_dependency_acyclic_check {
        let mut global_step_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for stage in candidate.stages.values() {
            for (step_id, step) in &stage.steps {
                if global_step_deps
                    .insert(step_id.clone(), step.depends_on_steps.clone())
                    .is_some()
                {
                    diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                        severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                        code: ModHotReloadPlanDeltaDiagnosticCode::PatchIntegrityInvalid,
                        subject: step_id.clone(),
                        message: format!("duplicate step_id '{step_id}' across stages"),
                    });
                }
            }
        }
        match validate_step_dependency_graph(&global_step_deps) {
            Ok(()) => {}
            Err(ModHotReloadPlanDeltaError::DanglingStepDependency {
                step_id,
                dependency_step_id,
            }) => {
                diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                    severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                    code: ModHotReloadPlanDeltaDiagnosticCode::DanglingStepDependencyReference,
                    subject: step_id.clone(),
                    message: format!(
                        "step '{step_id}' depends on missing step '{dependency_step_id}'"
                    ),
                });
            }
            Err(ModHotReloadPlanDeltaError::StepDependencyCycle {
                cycle_steps,
                reason,
            }) => {
                diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                    severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                    code: ModHotReloadPlanDeltaDiagnosticCode::StepDependencyCycleDetected,
                    subject: cycle_steps.join(","),
                    message: reason,
                });
            }
            Err(other) => {
                diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                    severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                    code: ModHotReloadPlanDeltaDiagnosticCode::PatchIntegrityInvalid,
                    subject: "step_graph".to_owned(),
                    message: other.to_string(),
                });
            }
        }
    }

    if options.require_atomic_checkpoint_integrity
        && candidate.checkpoint_policy.require_atomic_checkpoint
    {
        for stage in candidate.stages.values() {
            if (stage.protected || candidate.protected_stage_ids.contains(&stage.stage_id))
                && !stage.atomic_checkpoint_barrier
            {
                diagnostics.push(ModHotReloadPlanDeltaDiagnostic {
                    severity: ModHotReloadPlanDeltaDiagnosticSeverity::Error,
                    code: ModHotReloadPlanDeltaDiagnosticCode::AtomicCheckpointPolicyViolation,
                    subject: stage.stage_id.clone(),
                    message: format!(
                        "protected stage '{}' must enable atomic_checkpoint_barrier when checkpoint_policy.require_atomic_checkpoint=true",
                        stage.stage_id
                    ),
                });
            }
        }
    }
}

fn build_diagnostic_report(
    workspace_id: &str,
    plan_id: &str,
    idempotent_replay: bool,
    diagnostics: Vec<ModHotReloadPlanDeltaDiagnostic>,
) -> ModHotReloadPlanDeltaDiagnosticReport {
    let mut summary = ModHotReloadPlanDeltaDiagnosticSummary {
        total: diagnostics.len(),
        info_count: 0,
        warning_count: 0,
        error_count: 0,
    };
    for diag in &diagnostics {
        match diag.severity {
            ModHotReloadPlanDeltaDiagnosticSeverity::Info => summary.info_count += 1,
            ModHotReloadPlanDeltaDiagnosticSeverity::Warning => summary.warning_count += 1,
            ModHotReloadPlanDeltaDiagnosticSeverity::Error => summary.error_count += 1,
        }
    }
    let passed = summary.error_count == 0;
    let mut report = ModHotReloadPlanDeltaDiagnosticReport {
        schema_version: MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION,
        workspace_id: workspace_id.to_owned(),
        plan_id: plan_id.to_owned(),
        passed,
        idempotent_replay,
        summary,
        diagnostics,
        report_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::new();
    encode_diagnostic_report(&mut scratch, &report);
    report.report_digest_blake3 =
        blake3_domain_digest(MOD_HOT_RELOAD_PLAN_DELTA_DIAGNOSTIC_DIGEST_DOMAIN, &scratch);
    report
}

// ============================================================================
// Canonical Binary Encoders for BLAKE3 Domain Digests
// ============================================================================

fn encode_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u64).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn encode_opt_str(out: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(s) => {
            out.push(1);
            encode_str(out, s);
        }
        None => out.push(0),
    }
}

fn encode_step(out: &mut Vec<u8>, step: &ModHotReloadStepSpec) {
    encode_str(out, &step.step_id);
    encode_str(out, &step.stage_id);
    encode_str(out, step.mod_id.as_str());
    out.push(step.kind.tag_byte());
    out.push(step.strategy.tag_byte());

    out.extend_from_slice(&(step.depends_on_steps.len() as u64).to_le_bytes());
    for dep in &step.depends_on_steps {
        encode_str(out, dep);
    }

    out.extend_from_slice(&(step.asset_paths.len() as u64).to_le_bytes());
    for path in &step.asset_paths {
        encode_str(out, path);
    }

    out.push(u8::from(step.rollback_checkpoint_required));
    out.push(u8::from(step.protected));

    out.extend_from_slice(&(step.tags.len() as u64).to_le_bytes());
    for tag in &step.tags {
        encode_str(out, tag);
    }

    out.extend_from_slice(&(step.metadata.len() as u64).to_le_bytes());
    for (k, v) in &step.metadata {
        encode_str(out, k);
        encode_str(out, v);
    }
}

fn encode_stage(out: &mut Vec<u8>, stage: &ModHotReloadStageSpec) {
    encode_str(out, &stage.stage_id);
    out.push(stage.phase.tag_byte());
    out.extend_from_slice(&stage.order_index.to_le_bytes());
    out.push(stage.strategy.tag_byte());
    out.push(u8::from(stage.atomic_checkpoint_barrier));
    out.push(u8::from(stage.protected));

    out.extend_from_slice(&(stage.steps.len() as u64).to_le_bytes());
    for (step_id, step) in &stage.steps {
        encode_str(out, step_id);
        encode_step(out, step);
    }

    out.extend_from_slice(&(stage.tags.len() as u64).to_le_bytes());
    for tag in &stage.tags {
        encode_str(out, tag);
    }

    out.extend_from_slice(&(stage.metadata.len() as u64).to_le_bytes());
    for (k, v) in &stage.metadata {
        encode_str(out, k);
        encode_str(out, v);
    }
}

fn encode_opt_stage(out: &mut Vec<u8>, opt: Option<&ModHotReloadStageSpec>) {
    match opt {
        Some(stage) => {
            out.push(1);
            encode_stage(out, stage);
        }
        None => out.push(0),
    }
}

fn encode_mount_edge(out: &mut Vec<u8>, edge: &ModHotReloadMountEdge) {
    encode_str(out, &edge.edge_id);
    encode_str(out, edge.source_mod_id.as_str());
    encode_str(out, edge.target_mod_id.as_str());
    encode_str(out, &edge.mount_id);
    encode_str(out, &edge.asset_path);
    out.push(u8::from(edge.hard_dependency));
}

fn encode_opt_mount_edge(out: &mut Vec<u8>, opt: Option<&ModHotReloadMountEdge>) {
    match opt {
        Some(edge) => {
            out.push(1);
            encode_mount_edge(out, edge);
        }
        None => out.push(0),
    }
}

fn encode_checkpoint_policy(out: &mut Vec<u8>, policy: &ModHotReloadCheckpointPolicy) {
    out.push(u8::from(policy.require_atomic_checkpoint));
    encode_str(out, &policy.baseline_load_plan_digest_hex);
    encode_str(out, &policy.baseline_overlay_digest_hex);
    encode_opt_str(out, policy.expected_checkpoint_digest_hex.as_deref());

    out.extend_from_slice(&(policy.guarded_mod_ids.len() as u64).to_le_bytes());
    for mod_id in &policy.guarded_mod_ids {
        encode_str(out, mod_id.as_str());
    }

    out.extend_from_slice(&(policy.rollback_asset_digests.len() as u64).to_le_bytes());
    for (path, digest) in &policy.rollback_asset_digests {
        encode_str(out, path);
        encode_str(out, digest);
    }
}

fn encode_patch_payload(out: &mut Vec<u8>, patch: &ModHotReloadPlanDeltaPatch) {
    match &patch.strategy_delta {
        Some(sd) => {
            out.push(1);
            out.push(sd.before.tag_byte());
            out.push(sd.after.tag_byte());
        }
        None => out.push(0),
    }
    match &patch.checkpoint_policy_delta {
        Some(cp) => {
            out.push(1);
            encode_checkpoint_policy(out, &cp.before);
            encode_checkpoint_policy(out, &cp.after);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&(patch.stage_deltas.len() as u64).to_le_bytes());
    for delta in &patch.stage_deltas {
        encode_str(out, &delta.stage_id);
        out.push(delta.op.tag_byte());
        encode_opt_stage(out, delta.before.as_ref());
        encode_opt_stage(out, delta.after.as_ref());
    }
    out.extend_from_slice(&(patch.mount_edge_deltas.len() as u64).to_le_bytes());
    for delta in &patch.mount_edge_deltas {
        encode_str(out, &delta.edge_id);
        out.push(delta.op.tag_byte());
        encode_opt_mount_edge(out, delta.before.as_ref());
        encode_opt_mount_edge(out, delta.after.as_ref());
    }
    out.extend_from_slice(&(patch.protected_mod_deltas.len() as u64).to_le_bytes());
    for delta in &patch.protected_mod_deltas {
        encode_str(out, delta.mod_id.as_str());
        out.push(delta.op.tag_byte());
    }
    out.extend_from_slice(&(patch.protected_stage_deltas.len() as u64).to_le_bytes());
    for delta in &patch.protected_stage_deltas {
        encode_str(out, &delta.stage_id);
        out.push(delta.op.tag_byte());
    }
}

fn encode_patch_envelope(out: &mut Vec<u8>, patch: &ModHotReloadPlanDeltaPatch) {
    out.extend_from_slice(&patch.schema_version.to_le_bytes());
    encode_str(out, &patch.workspace_id);
    encode_str(out, &patch.plan_id);
    out.extend_from_slice(&patch.base_revision.to_le_bytes());
    out.extend_from_slice(&patch.target_revision.to_le_bytes());
    out.extend_from_slice(&patch.base_digest_blake3);
    out.extend_from_slice(&patch.target_digest_blake3);
    out.extend_from_slice(&(patch.stats.stages_added as u64).to_le_bytes());
    out.extend_from_slice(&(patch.stats.stages_updated as u64).to_le_bytes());
    out.extend_from_slice(&(patch.stats.stages_removed as u64).to_le_bytes());
    out.extend_from_slice(&(patch.stats.mount_edges_added as u64).to_le_bytes());
    out.extend_from_slice(&(patch.stats.mount_edges_updated as u64).to_le_bytes());
    out.extend_from_slice(&(patch.stats.mount_edges_removed as u64).to_le_bytes());
    out.extend_from_slice(&(patch.stats.protected_mods_added as u64).to_le_bytes());
    out.extend_from_slice(&(patch.stats.protected_mods_removed as u64).to_le_bytes());
    out.extend_from_slice(&(patch.stats.protected_stages_added as u64).to_le_bytes());
    out.extend_from_slice(&(patch.stats.protected_stages_removed as u64).to_le_bytes());
    out.push(u8::from(patch.stats.strategy_changed));
    out.push(u8::from(patch.stats.checkpoint_policy_changed));
    out.extend_from_slice(&(patch.stats.total_operations as u64).to_le_bytes());
    out.extend_from_slice(&patch.payload_digest_blake3);
}

fn encode_diagnostic_report(out: &mut Vec<u8>, report: &ModHotReloadPlanDeltaDiagnosticReport) {
    out.extend_from_slice(&report.schema_version.to_le_bytes());
    encode_str(out, &report.workspace_id);
    encode_str(out, &report.plan_id);
    out.push(u8::from(report.passed));
    out.push(u8::from(report.idempotent_replay));
    out.extend_from_slice(&(report.summary.total as u64).to_le_bytes());
    out.extend_from_slice(&(report.summary.info_count as u64).to_le_bytes());
    out.extend_from_slice(&(report.summary.warning_count as u64).to_le_bytes());
    out.extend_from_slice(&(report.summary.error_count as u64).to_le_bytes());
    out.extend_from_slice(&(report.diagnostics.len() as u64).to_le_bytes());
    for diag in &report.diagnostics {
        out.push(diag.severity.tag_byte());
        out.push(diag.code.tag_byte());
        encode_str(out, &diag.subject);
        encode_str(out, &diag.message);
    }
}

fn encode_verification_report(out: &mut Vec<u8>, report: &ModHotReloadPlanDeltaVerificationReport) {
    out.extend_from_slice(&report.schema_version.to_le_bytes());
    encode_str(out, &report.workspace_id);
    encode_str(out, &report.plan_id);
    out.push(u8::from(report.valid));
    out.push(u8::from(report.idempotent_replay));
    out.extend_from_slice(&report.base_revision.to_le_bytes());
    out.extend_from_slice(&report.target_revision.to_le_bytes());
    out.extend_from_slice(&report.base_digest_blake3);
    out.extend_from_slice(&report.target_digest_blake3);
    out.extend_from_slice(&report.patch_digest_blake3);
    out.extend_from_slice(&(report.diagnostics.len() as u64).to_le_bytes());
    for diag in &report.diagnostics {
        out.push(diag.severity.tag_byte());
        out.push(diag.code.tag_byte());
        encode_str(out, &diag.subject);
        encode_str(out, &diag.message);
    }
}

fn encode_conflict_report(out: &mut Vec<u8>, report: &ModHotReloadPlanConflictReport) {
    out.extend_from_slice(&report.schema_version.to_le_bytes());
    encode_str(out, &report.workspace_id);
    encode_str(out, &report.plan_id);
    out.push(u8::from(report.has_conflicts));
    out.extend_from_slice(&report.left_patch_digest_blake3);
    out.extend_from_slice(&report.right_patch_digest_blake3);
    out.extend_from_slice(&(report.conflicts.len() as u64).to_le_bytes());
    for item in &report.conflicts {
        out.push(item.kind.tag_byte());
        encode_str(out, &item.subject);
        encode_str(out, &item.message);
    }
}

// ============================================================================
// Deterministic JSON Writer
// ============================================================================

struct JsonWriter<'a> {
    out: &'a mut String,
}

impl<'a> JsonWriter<'a> {
    fn new(out: &'a mut String) -> Self {
        Self { out }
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

    fn write_opt_str(&mut self, opt: Option<&str>) {
        match opt {
            Some(s) => self.write_str(s),
            None => self.out.push_str("null"),
        }
    }

    fn write_bool(&mut self, value: bool) {
        self.out.push_str(if value { "true" } else { "false" });
    }

    fn write_u64(&mut self, value: u64) {
        let _ = write!(self.out, "{value}");
    }

    fn write_hex32(&mut self, bytes: &[u8; 32]) {
        self.write_str(&encode_hex32(bytes));
    }

    fn write_str_set(&mut self, set: &BTreeSet<String>) {
        self.out.push('[');
        for (idx, item) in set.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.write_str(item);
        }
        self.out.push(']');
    }

    fn write_str_map(&mut self, map: &BTreeMap<String, String>) {
        self.out.push('{');
        for (idx, (k, v)) in map.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.write_str(k);
            self.out.push(':');
            self.write_str(v);
        }
        self.out.push('}');
    }

    fn write_step(&mut self, step: &ModHotReloadStepSpec) {
        self.out.push_str("{\"asset_paths\":");
        self.write_str_set(&step.asset_paths);
        self.out.push_str(",\"depends_on_steps\":");
        self.write_str_set(&step.depends_on_steps);
        self.out.push_str(",\"kind\":");
        self.write_str(step.kind.as_str());
        self.out.push_str(",\"metadata\":");
        self.write_str_map(&step.metadata);
        self.out.push_str(",\"mod_id\":");
        self.write_str(step.mod_id.as_str());
        self.out.push_str(",\"protected\":");
        self.write_bool(step.protected);
        self.out.push_str(",\"rollback_checkpoint_required\":");
        self.write_bool(step.rollback_checkpoint_required);
        self.out.push_str(",\"stage_id\":");
        self.write_str(&step.stage_id);
        self.out.push_str(",\"step_id\":");
        self.write_str(&step.step_id);
        self.out.push_str(",\"strategy\":");
        self.write_str(step.strategy.as_str());
        self.out.push_str(",\"tags\":");
        self.write_str_set(&step.tags);
        self.out.push('}');
    }

    fn write_stage(&mut self, stage: &ModHotReloadStageSpec) {
        self.out.push_str("{\"atomic_checkpoint_barrier\":");
        self.write_bool(stage.atomic_checkpoint_barrier);
        self.out.push_str(",\"metadata\":");
        self.write_str_map(&stage.metadata);
        self.out.push_str(",\"order_index\":");
        self.write_u64(u64::from(stage.order_index));
        self.out.push_str(",\"phase\":");
        self.write_str(stage.phase.as_str());
        self.out.push_str(",\"protected\":");
        self.write_bool(stage.protected);
        self.out.push_str(",\"stage_id\":");
        self.write_str(&stage.stage_id);
        self.out.push_str(",\"steps\":{");
        for (idx, (k, step)) in stage.steps.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.write_str(k);
            self.out.push(':');
            self.write_step(step);
        }
        self.out.push_str("},\"strategy\":");
        self.write_str(stage.strategy.as_str());
        self.out.push_str(",\"tags\":");
        self.write_str_set(&stage.tags);
        self.out.push('}');
    }

    fn write_opt_stage(&mut self, opt: Option<&ModHotReloadStageSpec>) {
        match opt {
            Some(s) => self.write_stage(s),
            None => self.out.push_str("null"),
        }
    }

    fn write_mount_edge(&mut self, edge: &ModHotReloadMountEdge) {
        self.out.push_str("{\"asset_path\":");
        self.write_str(&edge.asset_path);
        self.out.push_str(",\"edge_id\":");
        self.write_str(&edge.edge_id);
        self.out.push_str(",\"hard_dependency\":");
        self.write_bool(edge.hard_dependency);
        self.out.push_str(",\"mount_id\":");
        self.write_str(&edge.mount_id);
        self.out.push_str(",\"source_mod_id\":");
        self.write_str(edge.source_mod_id.as_str());
        self.out.push_str(",\"target_mod_id\":");
        self.write_str(edge.target_mod_id.as_str());
        self.out.push('}');
    }

    fn write_opt_mount_edge(&mut self, opt: Option<&ModHotReloadMountEdge>) {
        match opt {
            Some(e) => self.write_mount_edge(e),
            None => self.out.push_str("null"),
        }
    }

    fn write_checkpoint_policy(&mut self, p: &ModHotReloadCheckpointPolicy) {
        self.out.push_str("{\"baseline_load_plan_digest_hex\":");
        self.write_str(&p.baseline_load_plan_digest_hex);
        self.out.push_str(",\"baseline_overlay_digest_hex\":");
        self.write_str(&p.baseline_overlay_digest_hex);
        self.out.push_str(",\"expected_checkpoint_digest_hex\":");
        self.write_opt_str(p.expected_checkpoint_digest_hex.as_deref());
        self.out.push_str(",\"guarded_mod_ids\":[");
        for (idx, mod_id) in p.guarded_mod_ids.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.write_str(mod_id.as_str());
        }
        self.out.push_str("],\"require_atomic_checkpoint\":");
        self.write_bool(p.require_atomic_checkpoint);
        self.out.push_str(",\"rollback_asset_digests\":");
        self.write_str_map(&p.rollback_asset_digests);
        self.out.push('}');
    }

    fn write_snapshot(&mut self, s: &ModHotReloadPlanSnapshot) {
        self.out.push_str("{\"checkpoint_policy\":");
        self.write_checkpoint_policy(&s.checkpoint_policy);
        self.out.push_str(",\"effective_strategy\":");
        self.write_str(s.effective_strategy.as_str());
        self.out.push_str(",\"mount_edges\":{");
        for (idx, (k, edge)) in s.mount_edges.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.write_str(k);
            self.out.push(':');
            self.write_mount_edge(edge);
        }
        self.out.push_str("},\"plan_id\":");
        self.write_str(&s.plan_id);
        self.out.push_str(",\"protected_mod_ids\":[");
        for (idx, mod_id) in s.protected_mod_ids.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.write_str(mod_id.as_str());
        }
        self.out.push_str("],\"protected_stage_ids\":");
        self.write_str_set(&s.protected_stage_ids);
        self.out.push_str(",\"revision\":");
        self.write_u64(s.revision);
        self.out.push_str(",\"schema_version\":");
        self.write_u64(u64::from(s.schema_version));
        self.out.push_str(",\"snapshot_digest_blake3\":");
        self.write_hex32(&s.snapshot_digest_blake3);
        self.out.push_str(",\"stages\":{");
        for (idx, (k, stage)) in s.stages.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.write_str(k);
            self.out.push(':');
            self.write_stage(stage);
        }
        self.out.push_str("},\"workspace_id\":");
        self.write_str(&s.workspace_id);
        self.out.push('}');
    }

    fn write_stats(&mut self, st: &ModHotReloadPlanDeltaStats) {
        self.out.push_str("{\"checkpoint_policy_changed\":");
        self.write_bool(st.checkpoint_policy_changed);
        self.out.push_str(",\"mount_edges_added\":");
        self.write_u64(st.mount_edges_added as u64);
        self.out.push_str(",\"mount_edges_removed\":");
        self.write_u64(st.mount_edges_removed as u64);
        self.out.push_str(",\"mount_edges_updated\":");
        self.write_u64(st.mount_edges_updated as u64);
        self.out.push_str(",\"protected_mods_added\":");
        self.write_u64(st.protected_mods_added as u64);
        self.out.push_str(",\"protected_mods_removed\":");
        self.write_u64(st.protected_mods_removed as u64);
        self.out.push_str(",\"protected_stages_added\":");
        self.write_u64(st.protected_stages_added as u64);
        self.out.push_str(",\"protected_stages_removed\":");
        self.write_u64(st.protected_stages_removed as u64);
        self.out.push_str(",\"stages_added\":");
        self.write_u64(st.stages_added as u64);
        self.out.push_str(",\"stages_removed\":");
        self.write_u64(st.stages_removed as u64);
        self.out.push_str(",\"stages_updated\":");
        self.write_u64(st.stages_updated as u64);
        self.out.push_str(",\"strategy_changed\":");
        self.write_bool(st.strategy_changed);
        self.out.push_str(",\"total_operations\":");
        self.write_u64(st.total_operations as u64);
        self.out.push('}');
    }

    fn write_patch(&mut self, p: &ModHotReloadPlanDeltaPatch) {
        self.out.push_str("{\"base_digest_blake3\":");
        self.write_hex32(&p.base_digest_blake3);
        self.out.push_str(",\"base_revision\":");
        self.write_u64(p.base_revision);
        self.out.push_str(",\"checkpoint_policy_delta\":");
        match &p.checkpoint_policy_delta {
            Some(cp) => {
                self.out.push_str("{\"after\":");
                self.write_checkpoint_policy(&cp.after);
                self.out.push_str(",\"before\":");
                self.write_checkpoint_policy(&cp.before);
                self.out.push('}');
            }
            None => self.out.push_str("null"),
        }
        self.out.push_str(",\"mount_edge_deltas\":[");
        for (idx, d) in p.mount_edge_deltas.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"after\":");
            self.write_opt_mount_edge(d.after.as_ref());
            self.out.push_str(",\"before\":");
            self.write_opt_mount_edge(d.before.as_ref());
            self.out.push_str(",\"edge_id\":");
            self.write_str(&d.edge_id);
            self.out.push_str(",\"op\":");
            self.write_str(d.op.as_str());
            self.out.push('}');
        }
        self.out.push_str("],\"patch_digest_blake3\":");
        self.write_hex32(&p.patch_digest_blake3);
        self.out.push_str(",\"payload_digest_blake3\":");
        self.write_hex32(&p.payload_digest_blake3);
        self.out.push_str(",\"plan_id\":");
        self.write_str(&p.plan_id);
        self.out.push_str(",\"protected_mod_deltas\":[");
        for (idx, d) in p.protected_mod_deltas.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"mod_id\":");
            self.write_str(d.mod_id.as_str());
            self.out.push_str(",\"op\":");
            self.write_str(d.op.as_str());
            self.out.push('}');
        }
        self.out.push_str("],\"protected_stage_deltas\":[");
        for (idx, d) in p.protected_stage_deltas.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"op\":");
            self.write_str(d.op.as_str());
            self.out.push_str(",\"stage_id\":");
            self.write_str(&d.stage_id);
            self.out.push('}');
        }
        self.out.push_str("],\"schema_version\":");
        self.write_u64(u64::from(p.schema_version));
        self.out.push_str(",\"stage_deltas\":[");
        for (idx, d) in p.stage_deltas.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"after\":");
            self.write_opt_stage(d.after.as_ref());
            self.out.push_str(",\"before\":");
            self.write_opt_stage(d.before.as_ref());
            self.out.push_str(",\"op\":");
            self.write_str(d.op.as_str());
            self.out.push_str(",\"stage_id\":");
            self.write_str(&d.stage_id);
            self.out.push('}');
        }
        self.out.push_str("],\"stats\":");
        self.write_stats(&p.stats);
        self.out.push_str(",\"strategy_delta\":");
        match &p.strategy_delta {
            Some(sd) => {
                self.out.push_str("{\"after\":");
                self.write_str(sd.after.as_str());
                self.out.push_str(",\"before\":");
                self.write_str(sd.before.as_str());
                self.out.push('}');
            }
            None => self.out.push_str("null"),
        }
        self.out.push_str(",\"target_digest_blake3\":");
        self.write_hex32(&p.target_digest_blake3);
        self.out.push_str(",\"target_revision\":");
        self.write_u64(p.target_revision);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&p.workspace_id);
        self.out.push('}');
    }

    fn write_rollback_plan(&mut self, r: &ModHotReloadPlanDeltaRollbackPlan) {
        self.out.push_str("{\"expected_current_digest_blake3\":");
        self.write_hex32(&r.expected_current_digest_blake3);
        self.out.push_str(",\"from_revision\":");
        self.write_u64(r.from_revision);
        self.out.push_str(",\"inverse_patch\":");
        self.write_patch(&r.inverse_patch);
        self.out.push_str(",\"plan_id\":");
        self.write_str(&r.plan_id);
        self.out.push_str(",\"restored_digest_blake3\":");
        self.write_hex32(&r.restored_digest_blake3);
        self.out.push_str(",\"rollback_digest_blake3\":");
        self.write_hex32(&r.rollback_digest_blake3);
        self.out.push_str(",\"schema_version\":");
        self.write_u64(u64::from(r.schema_version));
        self.out.push_str(",\"to_revision\":");
        self.write_u64(r.to_revision);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&r.workspace_id);
        self.out.push('}');
    }

    fn write_audit_summary(&mut self, a: &ModHotReloadPlanAuditSummary) {
        self.out.push_str("{\"checkpoint_barrier_stage_count\":");
        self.write_u64(a.checkpoint_barrier_stage_count as u64);
        self.out.push_str(",\"cold_restart_step_count\":");
        self.write_u64(a.cold_restart_step_count as u64);
        self.out.push_str(",\"effective_strategy\":");
        self.write_str(a.effective_strategy.as_str());
        self.out.push_str(",\"hot_swap_step_count\":");
        self.write_u64(a.hot_swap_step_count as u64);
        self.out.push_str(",\"plan_id\":");
        self.write_str(&a.plan_id);
        self.out.push_str(",\"protected_mod_set_count\":");
        self.write_u64(a.protected_mod_set_count as u64);
        self.out.push_str(",\"protected_stage_count\":");
        self.write_u64(a.protected_stage_count as u64);
        self.out.push_str(",\"protected_stage_set_count\":");
        self.write_u64(a.protected_stage_set_count as u64);
        self.out.push_str(",\"protected_step_count\":");
        self.write_u64(a.protected_step_count as u64);
        self.out.push_str(",\"revision\":");
        self.write_u64(a.revision);
        self.out.push_str(",\"snapshot_digest_hex\":");
        self.write_str(&a.snapshot_digest_hex);
        self.out.push_str(",\"stage_restart_step_count\":");
        self.write_u64(a.stage_restart_step_count as u64);
        self.out.push_str(",\"total_guarded_mods\":");
        self.write_u64(a.total_guarded_mods as u64);
        self.out.push_str(",\"total_mount_edges\":");
        self.write_u64(a.total_mount_edges as u64);
        self.out.push_str(",\"total_rollback_assets\":");
        self.write_u64(a.total_rollback_assets as u64);
        self.out.push_str(",\"total_stages\":");
        self.write_u64(a.total_stages as u64);
        self.out.push_str(",\"total_step_dependency_edges\":");
        self.write_u64(a.total_step_dependency_edges as u64);
        self.out.push_str(",\"total_steps\":");
        self.write_u64(a.total_steps as u64);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&a.workspace_id);
        self.out.push('}');
    }

    fn write_diagnostics(&mut self, diags: &[ModHotReloadPlanDeltaDiagnostic]) {
        self.out.push('[');
        for (idx, d) in diags.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"code\":");
            self.write_str(d.code.as_str());
            self.out.push_str(",\"message\":");
            self.write_str(&d.message);
            self.out.push_str(",\"severity\":");
            self.write_str(d.severity.as_str());
            self.out.push_str(",\"subject\":");
            self.write_str(&d.subject);
            self.out.push('}');
        }
        self.out.push(']');
    }

    fn write_diagnostic_summary(&mut self, s: &ModHotReloadPlanDeltaDiagnosticSummary) {
        self.out.push_str("{\"error_count\":");
        self.write_u64(s.error_count as u64);
        self.out.push_str(",\"info_count\":");
        self.write_u64(s.info_count as u64);
        self.out.push_str(",\"total\":");
        self.write_u64(s.total as u64);
        self.out.push_str(",\"warning_count\":");
        self.write_u64(s.warning_count as u64);
        self.out.push('}');
    }

    fn write_diagnostic_report(&mut self, r: &ModHotReloadPlanDeltaDiagnosticReport) {
        self.out.push_str("{\"diagnostics\":");
        self.write_diagnostics(&r.diagnostics);
        self.out.push_str(",\"idempotent_replay\":");
        self.write_bool(r.idempotent_replay);
        self.out.push_str(",\"passed\":");
        self.write_bool(r.passed);
        self.out.push_str(",\"plan_id\":");
        self.write_str(&r.plan_id);
        self.out.push_str(",\"report_digest_blake3\":");
        self.write_hex32(&r.report_digest_blake3);
        self.out.push_str(",\"schema_version\":");
        self.write_u64(u64::from(r.schema_version));
        self.out.push_str(",\"summary\":");
        self.write_diagnostic_summary(&r.summary);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&r.workspace_id);
        self.out.push('}');
    }

    fn write_verification_report(&mut self, r: &ModHotReloadPlanDeltaVerificationReport) {
        self.out.push_str("{\"base_digest_blake3\":");
        self.write_hex32(&r.base_digest_blake3);
        self.out.push_str(",\"base_revision\":");
        self.write_u64(r.base_revision);
        self.out.push_str(",\"diagnostic_summary\":");
        self.write_diagnostic_summary(&r.diagnostic_summary);
        self.out.push_str(",\"diagnostics\":");
        self.write_diagnostics(&r.diagnostics);
        self.out.push_str(",\"idempotent_replay\":");
        self.write_bool(r.idempotent_replay);
        self.out.push_str(",\"patch_digest_blake3\":");
        self.write_hex32(&r.patch_digest_blake3);
        self.out.push_str(",\"plan_id\":");
        self.write_str(&r.plan_id);
        self.out.push_str(",\"schema_version\":");
        self.write_u64(u64::from(r.schema_version));
        self.out.push_str(",\"target_digest_blake3\":");
        self.write_hex32(&r.target_digest_blake3);
        self.out.push_str(",\"target_revision\":");
        self.write_u64(r.target_revision);
        self.out.push_str(",\"valid\":");
        self.write_bool(r.valid);
        self.out.push_str(",\"verification_digest_blake3\":");
        self.write_hex32(&r.verification_digest_blake3);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&r.workspace_id);
        self.out.push('}');
    }

    fn write_conflict_report(&mut self, r: &ModHotReloadPlanConflictReport) {
        self.out.push_str("{\"conflict_report_digest_blake3\":");
        self.write_hex32(&r.conflict_report_digest_blake3);
        self.out.push_str(",\"conflicts\":[");
        for (idx, item) in r.conflicts.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"kind\":");
            self.write_str(item.kind.as_str());
            self.out.push_str(",\"message\":");
            self.write_str(&item.message);
            self.out.push_str(",\"subject\":");
            self.write_str(&item.subject);
            self.out.push('}');
        }
        self.out.push_str("],\"has_conflicts\":");
        self.write_bool(r.has_conflicts);
        self.out.push_str(",\"left_patch_digest_blake3\":");
        self.write_hex32(&r.left_patch_digest_blake3);
        self.out.push_str(",\"plan_id\":");
        self.write_str(&r.plan_id);
        self.out.push_str(",\"right_patch_digest_blake3\":");
        self.write_hex32(&r.right_patch_digest_blake3);
        self.out.push_str(",\"schema_version\":");
        self.write_u64(u64::from(r.schema_version));
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&r.workspace_id);
        self.out.push('}');
    }
}

// ============================================================================
// Strict Deterministic JSON Parser (Rejects Unknown Fields, Dup Keys, Floats)
// ============================================================================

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

    fn err(&self, message: impl Into<String>) -> ModHotReloadPlanDeltaError {
        ModHotReloadPlanDeltaError::Deserialize {
            message: format!("JSON parse error at byte {}: {}", self.pos, message.into()),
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

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), ModHotReloadPlanDeltaError> {
        self.skip_ws();
        match self.bytes.get(self.pos) {
            Some(&b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(&b) => Err(self.err(format!(
                "expected '{}', found '{}'",
                char::from(expected),
                char::from(b)
            ))),
            None => Err(self.err(format!(
                "unexpected EOF, expected '{}'",
                char::from(expected)
            ))),
        }
    }

    fn expect_eof(&mut self) -> Result<(), ModHotReloadPlanDeltaError> {
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing bytes after JSON value"));
        }
        Ok(())
    }

    fn enter_depth(&mut self) -> Result<(), ModHotReloadPlanDeltaError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(self.err(format!("JSON nesting depth exceeds {MAX_JSON_DEPTH}")));
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn try_consume_null(&mut self) -> Result<bool, ModHotReloadPlanDeltaError> {
        if self.peek() == Some(b'n') {
            if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
                self.pos += 4;
                return Ok(true);
            }
            return Err(self.err("invalid literal starting with 'n'"));
        }
        Ok(false)
    }

    fn parse_bool(&mut self) -> Result<bool, ModHotReloadPlanDeltaError> {
        self.skip_ws();
        if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(self.err("expected boolean literal"))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, ModHotReloadPlanDeltaError> {
        self.skip_ws();
        let start = self.pos;
        match self.bytes.get(self.pos) {
            Some(b'-') => return Err(self.err("negative integer not allowed for unsigned field")),
            Some(b'0') => {
                self.pos += 1;
                if let Some(&next) = self.bytes.get(self.pos) {
                    if next.is_ascii_digit() {
                        return Err(self.err("leading zeros are not allowed in JSON numbers"));
                    }
                    if matches!(next, b'.' | b'e' | b'E') {
                        return Err(self.err("floating-point numbers are strictly rejected"));
                    }
                }
                return Ok(0);
            }
            Some(b'1'..=b'9') => {
                while let Some(&b) = self.bytes.get(self.pos) {
                    if b.is_ascii_digit() {
                        self.pos += 1;
                    } else if matches!(b, b'.' | b'e' | b'E') {
                        return Err(self.err("floating-point numbers are strictly rejected"));
                    } else {
                        break;
                    }
                }
            }
            _ => return Err(self.err("expected unsigned integer")),
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|err| self.err(err.to_string()))?;
        slice
            .parse::<u64>()
            .map_err(|err| self.err(format!("invalid u64 '{slice}': {err}")))
    }

    fn parse_u32(&mut self) -> Result<u32, ModHotReloadPlanDeltaError> {
        let val = self.parse_u64()?;
        u32::try_from(val).map_err(|_| self.err(format!("value {val} exceeds u32::MAX")))
    }

    fn parse_usize(&mut self) -> Result<usize, ModHotReloadPlanDeltaError> {
        let val = self.parse_u64()?;
        usize::try_from(val).map_err(|_| self.err(format!("value {val} exceeds usize::MAX")))
    }

    fn parse_string(&mut self) -> Result<String, ModHotReloadPlanDeltaError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(self.err("unterminated string escape"));
                    };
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
                            let code = self.parse_u16_hex()?;
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| self.err("invalid unicode scalar escape"))?;
                            out.push(ch);
                        }
                        other => {
                            return Err(self.err(format!(
                                "invalid escape sequence '\\{}'",
                                char::from(other)
                            )));
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(self.err("unescaped control character in JSON string"));
                }
                _ => {
                    let ch_start = self.pos - 1;
                    let remaining = std::str::from_utf8(&self.bytes[ch_start..])
                        .map_err(|err| self.err(format!("invalid UTF-8: {err}")))?;
                    let Some(ch) = remaining.chars().next() else {
                        return Err(self.err("unexpected EOF in string"));
                    };
                    out.push(ch);
                    self.pos = ch_start + ch.len_utf8();
                }
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_u16_hex(&mut self) -> Result<u16, ModHotReloadPlanDeltaError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(self.err("incomplete \\uXXXX escape"));
        };
        self.pos += 4;
        let s = std::str::from_utf8(slice).map_err(|err| self.err(err.to_string()))?;
        u16::from_str_radix(s, 16).map_err(|err| self.err(format!("invalid \\u escape: {err}")))
    }

    fn parse_opt_string(&mut self) -> Result<Option<String>, ModHotReloadPlanDeltaError> {
        if self.try_consume_null()? {
            Ok(None)
        } else {
            Ok(Some(self.parse_string()?))
        }
    }

    fn parse_hex32(&mut self) -> Result<[u8; 32], ModHotReloadPlanDeltaError> {
        let s = self.parse_string()?;
        decode_hex32(&s).map_err(|e| self.err(e))
    }

    fn parse_mod_id(&mut self) -> Result<ModId, ModHotReloadPlanDeltaError> {
        let raw = self.parse_string()?;
        ModId::parse(raw).map_err(|err| self.err(err))
    }

    fn parse_object<F>(&mut self, mut visit: F) -> Result<(), ModHotReloadPlanDeltaError>
    where
        F: FnMut(&mut Self, &str) -> Result<(), ModHotReloadPlanDeltaError>,
    {
        self.enter_depth()?;
        self.expect_byte(b'{')?;
        let mut seen = BTreeSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.leave_depth();
            return Ok(());
        }
        loop {
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(self.err(format!("duplicate JSON object key '{key}'")));
            }
            self.expect_byte(b':')?;
            visit(self, &key)?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("expected ',' or '}' in JSON object")),
            }
        }
        self.leave_depth();
        Ok(())
    }

    fn parse_array<F>(&mut self, mut visit: F) -> Result<(), ModHotReloadPlanDeltaError>
    where
        F: FnMut(&mut Self) -> Result<(), ModHotReloadPlanDeltaError>,
    {
        self.enter_depth()?;
        self.expect_byte(b'[')?;
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.leave_depth();
            return Ok(());
        }
        loop {
            visit(self)?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("expected ',' or ']' in JSON array")),
            }
        }
        self.leave_depth();
        Ok(())
    }

    fn parse_str_set(&mut self) -> Result<BTreeSet<String>, ModHotReloadPlanDeltaError> {
        let mut set = BTreeSet::new();
        self.parse_array(|p| {
            set.insert(p.parse_string()?);
            Ok(())
        })?;
        Ok(set)
    }

    fn parse_str_map(&mut self) -> Result<BTreeMap<String, String>, ModHotReloadPlanDeltaError> {
        let mut map = BTreeMap::new();
        self.parse_object(|p, k| {
            let v = p.parse_string()?;
            map.insert(k.to_owned(), v);
            Ok(())
        })?;
        Ok(map)
    }

    fn parse_step(&mut self) -> Result<ModHotReloadStepSpec, ModHotReloadPlanDeltaError> {
        let mut step_id = None;
        let mut stage_id = None;
        let mut mod_id = None;
        let mut kind = None;
        let mut strategy = None;
        let mut depends_on_steps = None;
        let mut asset_paths = None;
        let mut rollback_checkpoint_required = None;
        let mut protected = None;
        let mut tags = None;
        let mut metadata = None;

        self.parse_object(|p, key| match key {
            "step_id" => {
                step_id = Some(p.parse_string()?);
                Ok(())
            }
            "stage_id" => {
                stage_id = Some(p.parse_string()?);
                Ok(())
            }
            "mod_id" => {
                mod_id = Some(p.parse_mod_id()?);
                Ok(())
            }
            "kind" => {
                let raw = p.parse_string()?;
                kind = Some(ModHotReloadStepKind::from_str_strict(&raw).map_err(|e| p.err(e))?);
                Ok(())
            }
            "strategy" => {
                let raw = p.parse_string()?;
                strategy = Some(
                    ModHotReloadExecutionStrategy::from_str_strict(&raw).map_err(|e| p.err(e))?,
                );
                Ok(())
            }
            "depends_on_steps" => {
                depends_on_steps = Some(p.parse_str_set()?);
                Ok(())
            }
            "asset_paths" => {
                asset_paths = Some(p.parse_str_set()?);
                Ok(())
            }
            "rollback_checkpoint_required" => {
                rollback_checkpoint_required = Some(p.parse_bool()?);
                Ok(())
            }
            "protected" => {
                protected = Some(p.parse_bool()?);
                Ok(())
            }
            "tags" => {
                tags = Some(p.parse_str_set()?);
                Ok(())
            }
            "metadata" => {
                metadata = Some(p.parse_str_map()?);
                Ok(())
            }
            other => Err(p.err(format!("unknown ModHotReloadStepSpec field '{other}'"))),
        })?;

        Ok(ModHotReloadStepSpec {
            step_id: step_id.ok_or_else(|| self.err("missing field 'step_id'"))?,
            stage_id: stage_id.ok_or_else(|| self.err("missing field 'stage_id'"))?,
            mod_id: mod_id.ok_or_else(|| self.err("missing field 'mod_id'"))?,
            kind: kind.ok_or_else(|| self.err("missing field 'kind'"))?,
            strategy: strategy.ok_or_else(|| self.err("missing field 'strategy'"))?,
            depends_on_steps: depends_on_steps
                .ok_or_else(|| self.err("missing field 'depends_on_steps'"))?,
            asset_paths: asset_paths.ok_or_else(|| self.err("missing field 'asset_paths'"))?,
            rollback_checkpoint_required: rollback_checkpoint_required
                .ok_or_else(|| self.err("missing field 'rollback_checkpoint_required'"))?,
            protected: protected.ok_or_else(|| self.err("missing field 'protected'"))?,
            tags: tags.ok_or_else(|| self.err("missing field 'tags'"))?,
            metadata: metadata.ok_or_else(|| self.err("missing field 'metadata'"))?,
        })
    }

    fn parse_stage(&mut self) -> Result<ModHotReloadStageSpec, ModHotReloadPlanDeltaError> {
        let mut stage_id = None;
        let mut phase = None;
        let mut order_index = None;
        let mut strategy = None;
        let mut atomic_checkpoint_barrier = None;
        let mut protected = None;
        let mut steps = None;
        let mut tags = None;
        let mut metadata = None;

        self.parse_object(|p, key| match key {
            "stage_id" => {
                stage_id = Some(p.parse_string()?);
                Ok(())
            }
            "phase" => {
                let raw = p.parse_string()?;
                phase = Some(ModHotReloadStagePhase::from_str_strict(&raw).map_err(|e| p.err(e))?);
                Ok(())
            }
            "order_index" => {
                order_index = Some(p.parse_u32()?);
                Ok(())
            }
            "strategy" => {
                let raw = p.parse_string()?;
                strategy = Some(
                    ModHotReloadExecutionStrategy::from_str_strict(&raw).map_err(|e| p.err(e))?,
                );
                Ok(())
            }
            "atomic_checkpoint_barrier" => {
                atomic_checkpoint_barrier = Some(p.parse_bool()?);
                Ok(())
            }
            "protected" => {
                protected = Some(p.parse_bool()?);
                Ok(())
            }
            "steps" => {
                let mut map = BTreeMap::new();
                p.parse_object(|p2, k| {
                    let step = p2.parse_step()?;
                    map.insert(k.to_owned(), step);
                    Ok(())
                })?;
                steps = Some(map);
                Ok(())
            }
            "tags" => {
                tags = Some(p.parse_str_set()?);
                Ok(())
            }
            "metadata" => {
                metadata = Some(p.parse_str_map()?);
                Ok(())
            }
            other => Err(p.err(format!("unknown ModHotReloadStageSpec field '{other}'"))),
        })?;

        Ok(ModHotReloadStageSpec {
            stage_id: stage_id.ok_or_else(|| self.err("missing field 'stage_id'"))?,
            phase: phase.ok_or_else(|| self.err("missing field 'phase'"))?,
            order_index: order_index.ok_or_else(|| self.err("missing field 'order_index'"))?,
            strategy: strategy.ok_or_else(|| self.err("missing field 'strategy'"))?,
            atomic_checkpoint_barrier: atomic_checkpoint_barrier
                .ok_or_else(|| self.err("missing field 'atomic_checkpoint_barrier'"))?,
            protected: protected.ok_or_else(|| self.err("missing field 'protected'"))?,
            steps: steps.ok_or_else(|| self.err("missing field 'steps'"))?,
            tags: tags.ok_or_else(|| self.err("missing field 'tags'"))?,
            metadata: metadata.ok_or_else(|| self.err("missing field 'metadata'"))?,
        })
    }

    fn parse_opt_stage(
        &mut self,
    ) -> Result<Option<ModHotReloadStageSpec>, ModHotReloadPlanDeltaError> {
        if self.try_consume_null()? {
            Ok(None)
        } else {
            Ok(Some(self.parse_stage()?))
        }
    }

    fn parse_mount_edge(&mut self) -> Result<ModHotReloadMountEdge, ModHotReloadPlanDeltaError> {
        let mut edge_id = None;
        let mut source_mod_id = None;
        let mut target_mod_id = None;
        let mut mount_id = None;
        let mut asset_path = None;
        let mut hard_dependency = None;

        self.parse_object(|p, key| match key {
            "edge_id" => {
                edge_id = Some(p.parse_string()?);
                Ok(())
            }
            "source_mod_id" => {
                source_mod_id = Some(p.parse_mod_id()?);
                Ok(())
            }
            "target_mod_id" => {
                target_mod_id = Some(p.parse_mod_id()?);
                Ok(())
            }
            "mount_id" => {
                mount_id = Some(p.parse_string()?);
                Ok(())
            }
            "asset_path" => {
                asset_path = Some(p.parse_string()?);
                Ok(())
            }
            "hard_dependency" => {
                hard_dependency = Some(p.parse_bool()?);
                Ok(())
            }
            other => Err(p.err(format!("unknown ModHotReloadMountEdge field '{other}'"))),
        })?;

        Ok(ModHotReloadMountEdge {
            edge_id: edge_id.ok_or_else(|| self.err("missing field 'edge_id'"))?,
            source_mod_id: source_mod_id
                .ok_or_else(|| self.err("missing field 'source_mod_id'"))?,
            target_mod_id: target_mod_id
                .ok_or_else(|| self.err("missing field 'target_mod_id'"))?,
            mount_id: mount_id.ok_or_else(|| self.err("missing field 'mount_id'"))?,
            asset_path: asset_path.ok_or_else(|| self.err("missing field 'asset_path'"))?,
            hard_dependency: hard_dependency
                .ok_or_else(|| self.err("missing field 'hard_dependency'"))?,
        })
    }

    fn parse_opt_mount_edge(
        &mut self,
    ) -> Result<Option<ModHotReloadMountEdge>, ModHotReloadPlanDeltaError> {
        if self.try_consume_null()? {
            Ok(None)
        } else {
            Ok(Some(self.parse_mount_edge()?))
        }
    }

    fn parse_checkpoint_policy(
        &mut self,
    ) -> Result<ModHotReloadCheckpointPolicy, ModHotReloadPlanDeltaError> {
        let mut require_atomic_checkpoint = None;
        let mut baseline_load_plan_digest_hex = None;
        let mut baseline_overlay_digest_hex = None;
        let mut expected_checkpoint_digest_hex = None;
        let mut guarded_mod_ids = None;
        let mut rollback_asset_digests = None;

        self.parse_object(|p, key| match key {
            "require_atomic_checkpoint" => {
                require_atomic_checkpoint = Some(p.parse_bool()?);
                Ok(())
            }
            "baseline_load_plan_digest_hex" => {
                baseline_load_plan_digest_hex = Some(p.parse_string()?);
                Ok(())
            }
            "baseline_overlay_digest_hex" => {
                baseline_overlay_digest_hex = Some(p.parse_string()?);
                Ok(())
            }
            "expected_checkpoint_digest_hex" => {
                expected_checkpoint_digest_hex = Some(p.parse_opt_string()?);
                Ok(())
            }
            "guarded_mod_ids" => {
                let mut set = BTreeSet::new();
                p.parse_array(|p2| {
                    set.insert(p2.parse_mod_id()?);
                    Ok(())
                })?;
                guarded_mod_ids = Some(set);
                Ok(())
            }
            "rollback_asset_digests" => {
                rollback_asset_digests = Some(p.parse_str_map()?);
                Ok(())
            }
            other => Err(p.err(format!(
                "unknown ModHotReloadCheckpointPolicy field '{other}'"
            ))),
        })?;

        Ok(ModHotReloadCheckpointPolicy {
            require_atomic_checkpoint: require_atomic_checkpoint
                .ok_or_else(|| self.err("missing field 'require_atomic_checkpoint'"))?,
            baseline_load_plan_digest_hex: baseline_load_plan_digest_hex
                .ok_or_else(|| self.err("missing field 'baseline_load_plan_digest_hex'"))?,
            baseline_overlay_digest_hex: baseline_overlay_digest_hex
                .ok_or_else(|| self.err("missing field 'baseline_overlay_digest_hex'"))?,
            expected_checkpoint_digest_hex: expected_checkpoint_digest_hex
                .ok_or_else(|| self.err("missing field 'expected_checkpoint_digest_hex'"))?,
            guarded_mod_ids: guarded_mod_ids
                .ok_or_else(|| self.err("missing field 'guarded_mod_ids'"))?,
            rollback_asset_digests: rollback_asset_digests
                .ok_or_else(|| self.err("missing field 'rollback_asset_digests'"))?,
        })
    }

    fn parse_snapshot(&mut self) -> Result<ModHotReloadPlanSnapshot, ModHotReloadPlanDeltaError> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut plan_id = None;
        let mut revision = None;
        let mut effective_strategy = None;
        let mut stages = None;
        let mut mount_edges = None;
        let mut checkpoint_policy = None;
        let mut protected_mod_ids = None;
        let mut protected_stage_ids = None;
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
            "plan_id" => {
                plan_id = Some(p.parse_string()?);
                Ok(())
            }
            "revision" => {
                revision = Some(p.parse_u64()?);
                Ok(())
            }
            "effective_strategy" => {
                let raw = p.parse_string()?;
                effective_strategy = Some(
                    ModHotReloadExecutionStrategy::from_str_strict(&raw).map_err(|e| p.err(e))?,
                );
                Ok(())
            }
            "stages" => {
                let mut map = BTreeMap::new();
                p.parse_object(|p2, k| {
                    let st = p2.parse_stage()?;
                    map.insert(k.to_owned(), st);
                    Ok(())
                })?;
                stages = Some(map);
                Ok(())
            }
            "mount_edges" => {
                let mut map = BTreeMap::new();
                p.parse_object(|p2, k| {
                    let edge = p2.parse_mount_edge()?;
                    map.insert(k.to_owned(), edge);
                    Ok(())
                })?;
                mount_edges = Some(map);
                Ok(())
            }
            "checkpoint_policy" => {
                checkpoint_policy = Some(p.parse_checkpoint_policy()?);
                Ok(())
            }
            "protected_mod_ids" => {
                let mut set = BTreeSet::new();
                p.parse_array(|p2| {
                    set.insert(p2.parse_mod_id()?);
                    Ok(())
                })?;
                protected_mod_ids = Some(set);
                Ok(())
            }
            "protected_stage_ids" => {
                protected_stage_ids = Some(p.parse_str_set()?);
                Ok(())
            }
            "snapshot_digest_blake3" => {
                snapshot_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(p.err(format!("unknown ModHotReloadPlanSnapshot field '{other}'"))),
        })?;

        Ok(ModHotReloadPlanSnapshot {
            schema_version: schema_version
                .ok_or_else(|| self.err("missing field 'schema_version'"))?,
            workspace_id: workspace_id.ok_or_else(|| self.err("missing field 'workspace_id'"))?,
            plan_id: plan_id.ok_or_else(|| self.err("missing field 'plan_id'"))?,
            revision: revision.ok_or_else(|| self.err("missing field 'revision'"))?,
            effective_strategy: effective_strategy
                .ok_or_else(|| self.err("missing field 'effective_strategy'"))?,
            stages: stages.ok_or_else(|| self.err("missing field 'stages'"))?,
            mount_edges: mount_edges.ok_or_else(|| self.err("missing field 'mount_edges'"))?,
            checkpoint_policy: checkpoint_policy
                .ok_or_else(|| self.err("missing field 'checkpoint_policy'"))?,
            protected_mod_ids: protected_mod_ids
                .ok_or_else(|| self.err("missing field 'protected_mod_ids'"))?,
            protected_stage_ids: protected_stage_ids
                .ok_or_else(|| self.err("missing field 'protected_stage_ids'"))?,
            snapshot_digest_blake3: snapshot_digest_blake3
                .ok_or_else(|| self.err("missing field 'snapshot_digest_blake3'"))?,
        })
    }

    fn parse_stats(&mut self) -> Result<ModHotReloadPlanDeltaStats, ModHotReloadPlanDeltaError> {
        let mut stages_added = None;
        let mut stages_updated = None;
        let mut stages_removed = None;
        let mut mount_edges_added = None;
        let mut mount_edges_updated = None;
        let mut mount_edges_removed = None;
        let mut protected_mods_added = None;
        let mut protected_mods_removed = None;
        let mut protected_stages_added = None;
        let mut protected_stages_removed = None;
        let mut strategy_changed = None;
        let mut checkpoint_policy_changed = None;
        let mut total_operations = None;

        self.parse_object(|p, key| match key {
            "stages_added" => {
                stages_added = Some(p.parse_usize()?);
                Ok(())
            }
            "stages_updated" => {
                stages_updated = Some(p.parse_usize()?);
                Ok(())
            }
            "stages_removed" => {
                stages_removed = Some(p.parse_usize()?);
                Ok(())
            }
            "mount_edges_added" => {
                mount_edges_added = Some(p.parse_usize()?);
                Ok(())
            }
            "mount_edges_updated" => {
                mount_edges_updated = Some(p.parse_usize()?);
                Ok(())
            }
            "mount_edges_removed" => {
                mount_edges_removed = Some(p.parse_usize()?);
                Ok(())
            }
            "protected_mods_added" => {
                protected_mods_added = Some(p.parse_usize()?);
                Ok(())
            }
            "protected_mods_removed" => {
                protected_mods_removed = Some(p.parse_usize()?);
                Ok(())
            }
            "protected_stages_added" => {
                protected_stages_added = Some(p.parse_usize()?);
                Ok(())
            }
            "protected_stages_removed" => {
                protected_stages_removed = Some(p.parse_usize()?);
                Ok(())
            }
            "strategy_changed" => {
                strategy_changed = Some(p.parse_bool()?);
                Ok(())
            }
            "checkpoint_policy_changed" => {
                checkpoint_policy_changed = Some(p.parse_bool()?);
                Ok(())
            }
            "total_operations" => {
                total_operations = Some(p.parse_usize()?);
                Ok(())
            }
            other => Err(p.err(format!(
                "unknown ModHotReloadPlanDeltaStats field '{other}'"
            ))),
        })?;

        Ok(ModHotReloadPlanDeltaStats {
            stages_added: stages_added.ok_or_else(|| self.err("missing field 'stages_added'"))?,
            stages_updated: stages_updated
                .ok_or_else(|| self.err("missing field 'stages_updated'"))?,
            stages_removed: stages_removed
                .ok_or_else(|| self.err("missing field 'stages_removed'"))?,
            mount_edges_added: mount_edges_added
                .ok_or_else(|| self.err("missing field 'mount_edges_added'"))?,
            mount_edges_updated: mount_edges_updated
                .ok_or_else(|| self.err("missing field 'mount_edges_updated'"))?,
            mount_edges_removed: mount_edges_removed
                .ok_or_else(|| self.err("missing field 'mount_edges_removed'"))?,
            protected_mods_added: protected_mods_added
                .ok_or_else(|| self.err("missing field 'protected_mods_added'"))?,
            protected_mods_removed: protected_mods_removed
                .ok_or_else(|| self.err("missing field 'protected_mods_removed'"))?,
            protected_stages_added: protected_stages_added
                .ok_or_else(|| self.err("missing field 'protected_stages_added'"))?,
            protected_stages_removed: protected_stages_removed
                .ok_or_else(|| self.err("missing field 'protected_stages_removed'"))?,
            strategy_changed: strategy_changed
                .ok_or_else(|| self.err("missing field 'strategy_changed'"))?,
            checkpoint_policy_changed: checkpoint_policy_changed
                .ok_or_else(|| self.err("missing field 'checkpoint_policy_changed'"))?,
            total_operations: total_operations
                .ok_or_else(|| self.err("missing field 'total_operations'"))?,
        })
    }

    fn parse_patch(&mut self) -> Result<ModHotReloadPlanDeltaPatch, ModHotReloadPlanDeltaError> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut plan_id = None;
        let mut base_revision = None;
        let mut target_revision = None;
        let mut base_digest_blake3 = None;
        let mut target_digest_blake3 = None;
        let mut strategy_delta = None;
        let mut checkpoint_policy_delta = None;
        let mut stage_deltas = None;
        let mut mount_edge_deltas = None;
        let mut protected_mod_deltas = None;
        let mut protected_stage_deltas = None;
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
            "plan_id" => {
                plan_id = Some(p.parse_string()?);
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
            "strategy_delta" => {
                if p.try_consume_null()? {
                    strategy_delta = Some(None);
                } else {
                    let mut before = None;
                    let mut after = None;
                    p.parse_object(|p2, k| match k {
                        "before" => {
                            let raw = p2.parse_string()?;
                            before = Some(
                                ModHotReloadExecutionStrategy::from_str_strict(&raw)
                                    .map_err(|e| p2.err(e))?,
                            );
                            Ok(())
                        }
                        "after" => {
                            let raw = p2.parse_string()?;
                            after = Some(
                                ModHotReloadExecutionStrategy::from_str_strict(&raw)
                                    .map_err(|e| p2.err(e))?,
                            );
                            Ok(())
                        }
                        other => {
                            Err(p2
                                .err(format!("unknown ModHotReloadStrategyDelta field '{other}'")))
                        }
                    })?;
                    strategy_delta = Some(Some(ModHotReloadStrategyDelta {
                        before: before.ok_or_else(|| p.err("missing field 'before'"))?,
                        after: after.ok_or_else(|| p.err("missing field 'after'"))?,
                    }));
                }
                Ok(())
            }
            "checkpoint_policy_delta" => {
                if p.try_consume_null()? {
                    checkpoint_policy_delta = Some(None);
                } else {
                    let mut before = None;
                    let mut after = None;
                    p.parse_object(|p2, k| match k {
                        "before" => {
                            before = Some(p2.parse_checkpoint_policy()?);
                            Ok(())
                        }
                        "after" => {
                            after = Some(p2.parse_checkpoint_policy()?);
                            Ok(())
                        }
                        other => Err(p2.err(format!(
                            "unknown ModHotReloadCheckpointPolicyDelta field '{other}'"
                        ))),
                    })?;
                    checkpoint_policy_delta = Some(Some(ModHotReloadCheckpointPolicyDelta {
                        before: before.ok_or_else(|| p.err("missing field 'before'"))?,
                        after: after.ok_or_else(|| p.err("missing field 'after'"))?,
                    }));
                }
                Ok(())
            }
            "stage_deltas" => {
                let mut list = Vec::new();
                p.parse_array(|p2| {
                    let mut stage_id = None;
                    let mut op = None;
                    let mut before = None;
                    let mut after = None;
                    p2.parse_object(|p3, k| match k {
                        "stage_id" => {
                            stage_id = Some(p3.parse_string()?);
                            Ok(())
                        }
                        "op" => {
                            let raw = p3.parse_string()?;
                            op = Some(
                                ModHotReloadPlanDeltaOpKind::from_str_strict(&raw)
                                    .map_err(|e| p3.err(e))?,
                            );
                            Ok(())
                        }
                        "before" => {
                            before = Some(p3.parse_opt_stage()?);
                            Ok(())
                        }
                        "after" => {
                            after = Some(p3.parse_opt_stage()?);
                            Ok(())
                        }
                        other => {
                            Err(p3.err(format!("unknown ModHotReloadStageDelta field '{other}'")))
                        }
                    })?;
                    list.push(ModHotReloadStageDelta {
                        stage_id: stage_id.ok_or_else(|| p2.err("missing field 'stage_id'"))?,
                        op: op.ok_or_else(|| p2.err("missing field 'op'"))?,
                        before: before.ok_or_else(|| p2.err("missing field 'before'"))?,
                        after: after.ok_or_else(|| p2.err("missing field 'after'"))?,
                    });
                    Ok(())
                })?;
                stage_deltas = Some(list);
                Ok(())
            }
            "mount_edge_deltas" => {
                let mut list = Vec::new();
                p.parse_array(|p2| {
                    let mut edge_id = None;
                    let mut op = None;
                    let mut before = None;
                    let mut after = None;
                    p2.parse_object(|p3, k| match k {
                        "edge_id" => {
                            edge_id = Some(p3.parse_string()?);
                            Ok(())
                        }
                        "op" => {
                            let raw = p3.parse_string()?;
                            op = Some(
                                ModHotReloadPlanDeltaOpKind::from_str_strict(&raw)
                                    .map_err(|e| p3.err(e))?,
                            );
                            Ok(())
                        }
                        "before" => {
                            before = Some(p3.parse_opt_mount_edge()?);
                            Ok(())
                        }
                        "after" => {
                            after = Some(p3.parse_opt_mount_edge()?);
                            Ok(())
                        }
                        other => Err(p3.err(format!(
                            "unknown ModHotReloadMountEdgeDelta field '{other}'"
                        ))),
                    })?;
                    list.push(ModHotReloadMountEdgeDelta {
                        edge_id: edge_id.ok_or_else(|| p2.err("missing field 'edge_id'"))?,
                        op: op.ok_or_else(|| p2.err("missing field 'op'"))?,
                        before: before.ok_or_else(|| p2.err("missing field 'before'"))?,
                        after: after.ok_or_else(|| p2.err("missing field 'after'"))?,
                    });
                    Ok(())
                })?;
                mount_edge_deltas = Some(list);
                Ok(())
            }
            "protected_mod_deltas" => {
                let mut list = Vec::new();
                p.parse_array(|p2| {
                    let mut mod_id = None;
                    let mut op = None;
                    p2.parse_object(|p3, k| match k {
                        "mod_id" => {
                            mod_id = Some(p3.parse_mod_id()?);
                            Ok(())
                        }
                        "op" => {
                            let raw = p3.parse_string()?;
                            op = Some(
                                ModHotReloadPlanDeltaOpKind::from_str_strict(&raw)
                                    .map_err(|e| p3.err(e))?,
                            );
                            Ok(())
                        }
                        other => Err(p3.err(format!(
                            "unknown ModHotReloadProtectedModDelta field '{other}'"
                        ))),
                    })?;
                    list.push(ModHotReloadProtectedModDelta {
                        mod_id: mod_id.ok_or_else(|| p2.err("missing field 'mod_id'"))?,
                        op: op.ok_or_else(|| p2.err("missing field 'op'"))?,
                    });
                    Ok(())
                })?;
                protected_mod_deltas = Some(list);
                Ok(())
            }
            "protected_stage_deltas" => {
                let mut list = Vec::new();
                p.parse_array(|p2| {
                    let mut stage_id = None;
                    let mut op = None;
                    p2.parse_object(|p3, k| match k {
                        "stage_id" => {
                            stage_id = Some(p3.parse_string()?);
                            Ok(())
                        }
                        "op" => {
                            let raw = p3.parse_string()?;
                            op = Some(
                                ModHotReloadPlanDeltaOpKind::from_str_strict(&raw)
                                    .map_err(|e| p3.err(e))?,
                            );
                            Ok(())
                        }
                        other => Err(p3.err(format!(
                            "unknown ModHotReloadProtectedStageDelta field '{other}'"
                        ))),
                    })?;
                    list.push(ModHotReloadProtectedStageDelta {
                        stage_id: stage_id.ok_or_else(|| p2.err("missing field 'stage_id'"))?,
                        op: op.ok_or_else(|| p2.err("missing field 'op'"))?,
                    });
                    Ok(())
                })?;
                protected_stage_deltas = Some(list);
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
            other => Err(p.err(format!(
                "unknown ModHotReloadPlanDeltaPatch field '{other}'"
            ))),
        })?;

        Ok(ModHotReloadPlanDeltaPatch {
            schema_version: schema_version
                .ok_or_else(|| self.err("missing field 'schema_version'"))?,
            workspace_id: workspace_id.ok_or_else(|| self.err("missing field 'workspace_id'"))?,
            plan_id: plan_id.ok_or_else(|| self.err("missing field 'plan_id'"))?,
            base_revision: base_revision
                .ok_or_else(|| self.err("missing field 'base_revision'"))?,
            target_revision: target_revision
                .ok_or_else(|| self.err("missing field 'target_revision'"))?,
            base_digest_blake3: base_digest_blake3
                .ok_or_else(|| self.err("missing field 'base_digest_blake3'"))?,
            target_digest_blake3: target_digest_blake3
                .ok_or_else(|| self.err("missing field 'target_digest_blake3'"))?,
            strategy_delta: strategy_delta
                .ok_or_else(|| self.err("missing field 'strategy_delta'"))?,
            checkpoint_policy_delta: checkpoint_policy_delta
                .ok_or_else(|| self.err("missing field 'checkpoint_policy_delta'"))?,
            stage_deltas: stage_deltas.ok_or_else(|| self.err("missing field 'stage_deltas'"))?,
            mount_edge_deltas: mount_edge_deltas
                .ok_or_else(|| self.err("missing field 'mount_edge_deltas'"))?,
            protected_mod_deltas: protected_mod_deltas
                .ok_or_else(|| self.err("missing field 'protected_mod_deltas'"))?,
            protected_stage_deltas: protected_stage_deltas
                .ok_or_else(|| self.err("missing field 'protected_stage_deltas'"))?,
            stats: stats.ok_or_else(|| self.err("missing field 'stats'"))?,
            payload_digest_blake3: payload_digest_blake3
                .ok_or_else(|| self.err("missing field 'payload_digest_blake3'"))?,
            patch_digest_blake3: patch_digest_blake3
                .ok_or_else(|| self.err("missing field 'patch_digest_blake3'"))?,
        })
    }

    fn parse_rollback_plan(
        &mut self,
    ) -> Result<ModHotReloadPlanDeltaRollbackPlan, ModHotReloadPlanDeltaError> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut plan_id = None;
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
            "plan_id" => {
                plan_id = Some(p.parse_string()?);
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
            other => Err(p.err(format!(
                "unknown ModHotReloadPlanDeltaRollbackPlan field '{other}'"
            ))),
        })?;

        Ok(ModHotReloadPlanDeltaRollbackPlan {
            schema_version: schema_version
                .ok_or_else(|| self.err("missing field 'schema_version'"))?,
            workspace_id: workspace_id.ok_or_else(|| self.err("missing field 'workspace_id'"))?,
            plan_id: plan_id.ok_or_else(|| self.err("missing field 'plan_id'"))?,
            from_revision: from_revision
                .ok_or_else(|| self.err("missing field 'from_revision'"))?,
            to_revision: to_revision.ok_or_else(|| self.err("missing field 'to_revision'"))?,
            expected_current_digest_blake3: expected_current_digest_blake3
                .ok_or_else(|| self.err("missing field 'expected_current_digest_blake3'"))?,
            restored_digest_blake3: restored_digest_blake3
                .ok_or_else(|| self.err("missing field 'restored_digest_blake3'"))?,
            inverse_patch: inverse_patch
                .ok_or_else(|| self.err("missing field 'inverse_patch'"))?,
            rollback_digest_blake3: rollback_digest_blake3
                .ok_or_else(|| self.err("missing field 'rollback_digest_blake3'"))?,
        })
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_seed(seed: &str) -> String {
        encode_hex32(blake3::hash(seed.as_bytes()).as_bytes())
    }

    fn make_mod_id(raw: &str) -> ModId {
        ModId::parse(raw.to_owned()).expect("valid mod id")
    }

    fn make_checkpoint_policy() -> ModHotReloadCheckpointPolicy {
        ModHotReloadCheckpointPolicy {
            require_atomic_checkpoint: true,
            baseline_load_plan_digest_hex: hex_seed("load-plan-v1"),
            baseline_overlay_digest_hex: hex_seed("overlay-v1"),
            expected_checkpoint_digest_hex: Some(hex_seed("ckpt-v1")),
            guarded_mod_ids: BTreeSet::from([make_mod_id("core-lib")]),
            rollback_asset_digests: BTreeMap::from([(
                "textures/hero.png".to_owned(),
                hex_seed("hero-v1"),
            )]),
        }
    }

    fn make_step(
        step_id: &str,
        stage_id: &str,
        mod_id: &str,
        strategy: ModHotReloadExecutionStrategy,
        deps: &[&str],
        protected: bool,
    ) -> ModHotReloadStepSpec {
        ModHotReloadStepSpec {
            step_id: step_id.to_owned(),
            stage_id: stage_id.to_owned(),
            mod_id: make_mod_id(mod_id),
            kind: ModHotReloadStepKind::InvalidateAssets,
            strategy,
            depends_on_steps: deps.iter().map(|s| (*s).to_owned()).collect(),
            asset_paths: BTreeSet::from([format!("assets/{mod_id}/data.ron")]),
            rollback_checkpoint_required: true,
            protected,
            tags: BTreeSet::from(["unit".to_owned()]),
            metadata: BTreeMap::from([("owner".to_owned(), mod_id.to_owned())]),
        }
    }

    fn make_stage(
        stage_id: &str,
        order_index: u32,
        strategy: ModHotReloadExecutionStrategy,
        protected: bool,
        steps: Vec<ModHotReloadStepSpec>,
    ) -> ModHotReloadStageSpec {
        let mut step_map = BTreeMap::new();
        for s in steps {
            step_map.insert(s.step_id.clone(), s);
        }
        ModHotReloadStageSpec {
            stage_id: stage_id.to_owned(),
            phase: ModHotReloadStagePhase::AssetInvalidate,
            order_index,
            strategy,
            atomic_checkpoint_barrier: true,
            protected,
            steps: step_map,
            tags: BTreeSet::from(["pipeline".to_owned()]),
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn plan_apply_idempotent_replay_and_rollback_roundtrip() {
        let s1 = make_stage(
            "stage_core",
            0,
            ModHotReloadExecutionStrategy::StageRestart,
            true,
            vec![make_step(
                "step_core",
                "stage_core",
                "core-lib",
                ModHotReloadExecutionStrategy::StageRestart,
                &[],
                true,
            )],
        );

        let base = ModHotReloadPlanSnapshot::builder(
            "ws-hr-01",
            "plan-main",
            1,
            ModHotReloadExecutionStrategy::StageRestart,
            make_checkpoint_policy(),
        )
        .with_stage(s1.clone())
        .with_protected_mod(make_mod_id("core-lib"))
        .with_protected_stage("stage_core")
        .build()
        .expect("build base");

        let s2 = make_stage(
            "stage_leaf",
            1,
            ModHotReloadExecutionStrategy::HotSwap,
            false,
            vec![make_step(
                "step_leaf",
                "stage_leaf",
                "leaf-hud",
                ModHotReloadExecutionStrategy::HotSwap,
                &["step_core"],
                false,
            )],
        );
        let edge = ModHotReloadMountEdge {
            edge_id: "edge_core_to_leaf".to_owned(),
            source_mod_id: make_mod_id("core-lib"),
            target_mod_id: make_mod_id("leaf-hud"),
            mount_id: "mod:leaf-hud".to_owned(),
            asset_path: "assets/leaf-hud/data.ron".to_owned(),
            hard_dependency: true,
        };

        let target = ModHotReloadPlanSnapshot::builder(
            "ws-hr-01",
            "plan-main",
            2,
            ModHotReloadExecutionStrategy::StageRestart,
            make_checkpoint_policy(),
        )
        .with_stage(s1)
        .with_stage(s2)
        .with_mount_edge(edge)
        .with_protected_mod(make_mod_id("core-lib"))
        .with_protected_stage("stage_core")
        .build()
        .expect("build target");

        let (patch, rollback) =
            plan_mod_hot_reload_plan_delta_with_rollback(&base, &target).expect("plan");
        assert_eq!(patch.stats.stages_added, 1);
        assert_eq!(patch.stats.mount_edges_added, 1);

        let mut working = base.clone();
        let outcome = apply_mod_hot_reload_plan_delta(&mut working, &patch).expect("apply");
        assert!(!outcome.idempotent_replay);
        assert_eq!(working, target);

        let replay = apply_mod_hot_reload_plan_delta(&mut working, &patch).expect("replay");
        assert!(replay.idempotent_replay);
        assert_eq!(working, target);

        let rb = apply_mod_hot_reload_plan_delta_rollback(&mut working, &rollback).expect("rb");
        assert!(!rb.idempotent_replay);
        assert_eq!(working, base);
    }

    #[test]
    fn rejects_cold_restart_downgrade_and_protected_stage_removal_zero_side_effects() {
        let s1 = make_stage(
            "stage_critical",
            0,
            ModHotReloadExecutionStrategy::ColdRestartRequired,
            true,
            vec![make_step(
                "step_critical",
                "stage_critical",
                "core-kernel",
                ModHotReloadExecutionStrategy::ColdRestartRequired,
                &[],
                true,
            )],
        );

        let base = ModHotReloadPlanSnapshot::builder(
            "ws-hr-02",
            "plan-sec",
            1,
            ModHotReloadExecutionStrategy::ColdRestartRequired,
            make_checkpoint_policy(),
        )
        .with_stage(s1)
        .with_protected_mod(make_mod_id("core-kernel"))
        .with_protected_stage("stage_critical")
        .build()
        .expect("base");

        let downgraded = make_stage(
            "stage_critical",
            0,
            ModHotReloadExecutionStrategy::HotSwap,
            true,
            vec![make_step(
                "step_critical",
                "stage_critical",
                "core-kernel",
                ModHotReloadExecutionStrategy::HotSwap,
                &[],
                true,
            )],
        );

        let target = ModHotReloadPlanSnapshot::builder(
            "ws-hr-02",
            "plan-sec",
            2,
            ModHotReloadExecutionStrategy::HotSwap,
            make_checkpoint_policy(),
        )
        .with_stage(downgraded)
        .with_protected_mod(make_mod_id("core-kernel"))
        .with_protected_stage("stage_critical")
        .build()
        .expect("target");

        let patch = plan_mod_hot_reload_plan_delta(&base, &target).expect("plan");
        let mut working = base.clone();
        let err = apply_mod_hot_reload_plan_delta(&mut working, &patch)
            .expect_err("must reject unauthorized cold restart downgrade");
        assert_eq!(
            working, base,
            "rejected merge must leave snapshot untouched"
        );
        match err {
            ModHotReloadPlanDeltaError::PreflightRejected { report } => {
                assert!(report.diagnostics.iter().any(|d| {
                    d.code == ModHotReloadPlanDeltaDiagnosticCode::ColdRestartDowngradeDenied
                }));
                assert!(report.diagnostics.iter().any(|d| {
                    d.code == ModHotReloadPlanDeltaDiagnosticCode::ProtectedStageMutationDenied
                }));
            }
            other => panic!("unexpected error: {other}"),
        }

        // Explicitly approving both protected mutation and cold-restart downgrade allows merge.
        let opts = ModHotReloadPlanDeltaPreflightOptions {
            allow_protected_downgrade_or_removal: true,
            allow_cold_restart_downgrade: true,
            approval_token: Some("APPROVE-COLD-RELOAD-2026".to_owned()),
            ..ModHotReloadPlanDeltaPreflightOptions::default()
        };
        let outcome = apply_mod_hot_reload_plan_delta_with_options(&mut working, &patch, &opts)
            .expect("approved merge");
        assert_eq!(outcome.new_revision, 2);
        assert_eq!(working, target);
    }

    #[test]
    fn rejects_step_dependency_cycles_and_dangling_references() {
        let cyclic_stage = make_stage(
            "stage_cycle",
            0,
            ModHotReloadExecutionStrategy::HotSwap,
            false,
            vec![
                make_step(
                    "step_a",
                    "stage_cycle",
                    "mod-a",
                    ModHotReloadExecutionStrategy::HotSwap,
                    &["step_b"],
                    false,
                ),
                make_step(
                    "step_b",
                    "stage_cycle",
                    "mod-b",
                    ModHotReloadExecutionStrategy::HotSwap,
                    &["step_a"],
                    false,
                ),
            ],
        );
        let cycle_err = ModHotReloadPlanSnapshot::builder(
            "ws-hr-03",
            "plan-cycle",
            1,
            ModHotReloadExecutionStrategy::HotSwap,
            make_checkpoint_policy(),
        )
        .with_stage(cyclic_stage)
        .build()
        .expect_err("cycle must be rejected");
        assert!(matches!(
            cycle_err,
            ModHotReloadPlanDeltaError::StepDependencyCycle { .. }
        ));

        let dangling_stage = make_stage(
            "stage_dangling",
            0,
            ModHotReloadExecutionStrategy::HotSwap,
            false,
            vec![make_step(
                "step_x",
                "stage_dangling",
                "mod-x",
                ModHotReloadExecutionStrategy::HotSwap,
                &["step_missing"],
                false,
            )],
        );
        let dangling_err = ModHotReloadPlanSnapshot::builder(
            "ws-hr-03",
            "plan-dangling",
            1,
            ModHotReloadExecutionStrategy::HotSwap,
            make_checkpoint_policy(),
        )
        .with_stage(dangling_stage)
        .build()
        .expect_err("dangling dep must be rejected");
        assert!(matches!(
            dangling_err,
            ModHotReloadPlanDeltaError::DanglingStepDependency { .. }
        ));
    }

    #[test]
    fn canonical_ron_and_strict_json_roundtrip_with_tamper_and_float_rejection() {
        let base = ModHotReloadPlanSnapshot::builder(
            "ws-hr-04",
            "plan-codec",
            1,
            ModHotReloadExecutionStrategy::HotSwap,
            make_checkpoint_policy(),
        )
        .with_stage(make_stage(
            "stage_a",
            0,
            ModHotReloadExecutionStrategy::HotSwap,
            false,
            vec![make_step(
                "step_a",
                "stage_a",
                "mod-a",
                ModHotReloadExecutionStrategy::HotSwap,
                &[],
                false,
            )],
        ))
        .build()
        .expect("base");

        let target = ModHotReloadPlanSnapshot::builder(
            "ws-hr-04",
            "plan-codec",
            2,
            ModHotReloadExecutionStrategy::StageRestart,
            make_checkpoint_policy(),
        )
        .with_stage(make_stage(
            "stage_a",
            0,
            ModHotReloadExecutionStrategy::StageRestart,
            false,
            vec![make_step(
                "step_a",
                "stage_a",
                "mod-a",
                ModHotReloadExecutionStrategy::StageRestart,
                &[],
                false,
            )],
        ))
        .build()
        .expect("target");

        let mut patch = plan_mod_hot_reload_plan_delta(&base, &target).expect("plan");

        let mut buf = String::from("stale\r\ncontent");
        patch.to_canonical_ron_into(&mut buf).expect("ron");
        assert!(buf.ends_with('\n') && !buf.contains('\r'));
        assert_eq!(
            ModHotReloadPlanDeltaPatch::from_ron_str(&buf).expect("ron rt"),
            patch
        );

        patch.to_deterministic_json_into(&mut buf).expect("json");
        assert!(buf.ends_with('\n'));
        assert_eq!(
            ModHotReloadPlanDeltaPatch::from_json_str(&buf).expect("json rt"),
            patch
        );

        // Reject unknown field, duplicate key, and float.
        let unknown = buf.replace("\"plan_id\":", "\"rogue\":1,\"plan_id\":");
        assert!(ModHotReloadPlanDeltaPatch::from_json_str(&unknown).is_err());

        let dup = buf.replace(
            "\"base_revision\":1,",
            "\"base_revision\":1,\"base_revision\":1,",
        );
        assert!(ModHotReloadPlanDeltaPatch::from_json_str(&dup).is_err());

        let float_val = buf.replace("\"base_revision\":1,", "\"base_revision\":1.5,");
        assert!(ModHotReloadPlanDeltaPatch::from_json_str(&float_val).is_err());

        // Tamper inner payload digest.
        patch.payload_digest_blake3[0] ^= 0xff;
        let report = preflight_mod_hot_reload_plan_delta(&base, &patch);
        assert!(!report.passed);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| { d.code == ModHotReloadPlanDeltaDiagnosticCode::PayloadDigestTampered })
        );
    }

    #[test]
    fn detects_concurrent_patch_conflicts() {
        let base = ModHotReloadPlanSnapshot::builder(
            "ws-hr-05",
            "plan-conflict",
            1,
            ModHotReloadExecutionStrategy::HotSwap,
            make_checkpoint_policy(),
        )
        .with_stage(make_stage(
            "stage_shared",
            0,
            ModHotReloadExecutionStrategy::HotSwap,
            false,
            vec![make_step(
                "step_shared",
                "stage_shared",
                "mod-shared",
                ModHotReloadExecutionStrategy::HotSwap,
                &[],
                false,
            )],
        ))
        .build()
        .expect("base");

        let left_target = ModHotReloadPlanSnapshot::builder(
            "ws-hr-05",
            "plan-conflict",
            2,
            ModHotReloadExecutionStrategy::StageRestart,
            make_checkpoint_policy(),
        )
        .with_stage(make_stage(
            "stage_shared",
            0,
            ModHotReloadExecutionStrategy::StageRestart,
            false,
            vec![make_step(
                "step_shared",
                "stage_shared",
                "mod-shared",
                ModHotReloadExecutionStrategy::StageRestart,
                &[],
                false,
            )],
        ))
        .build()
        .expect("left");

        let right_target = ModHotReloadPlanSnapshot::builder(
            "ws-hr-05",
            "plan-conflict",
            2,
            ModHotReloadExecutionStrategy::ColdRestartRequired,
            make_checkpoint_policy(),
        )
        .with_stage(make_stage(
            "stage_shared",
            0,
            ModHotReloadExecutionStrategy::ColdRestartRequired,
            false,
            vec![make_step(
                "step_shared",
                "stage_shared",
                "mod-shared",
                ModHotReloadExecutionStrategy::ColdRestartRequired,
                &[],
                false,
            )],
        ))
        .build()
        .expect("right");

        let left_patch = plan_mod_hot_reload_plan_delta(&base, &left_target).expect("left patch");
        let right_patch =
            plan_mod_hot_reload_plan_delta(&base, &right_target).expect("right patch");

        let conflict =
            detect_mod_hot_reload_plan_patch_conflicts(&left_patch, &right_patch).expect("cmp");
        assert!(conflict.has_conflicts);
        assert!(
            conflict
                .conflicts
                .iter()
                .any(|c| c.kind == ModHotReloadPlanConflictKind::StrategyConflict)
        );
        assert!(conflict.conflicts.iter().any(|c| {
            c.kind == ModHotReloadPlanConflictKind::StageConcurrentMutation
                && c.subject == "stage_shared"
        }));
    }
}
