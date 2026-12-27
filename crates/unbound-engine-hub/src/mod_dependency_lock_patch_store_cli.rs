use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_CORRUPTED, EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_FAILED,
    EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_NOT_FOUND, EXIT_OK, HubError,
};

pub const MOD_DEPENDENCY_LOCK_PATCH_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION: u32 = 1;
pub const MOD_DEPENDENCY_LOCK_PATCH_STORE_DIR_NAME: &str = "mod_dependency_lock_patches";
pub const MOD_DEPENDENCY_LOCK_PATCH_ACTIVE_FILE_NAME: &str =
    "active_dependency_lock_patch_snapshot.ron";
pub const MOD_DEPENDENCY_LOCK_PATCH_HISTORY_DIR_NAME: &str = "history";
pub const MOD_DEPENDENCY_LOCK_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
pub const MOD_DEPENDENCY_LOCK_PATCH_FILE_EXTENSION: &str = ".dep_lock_patch.ron";
pub const MOD_DEPENDENCY_LOCK_PATCH_BACKUP_SUFFIX: &str = ".bak";
pub const MOD_DEPENDENCY_LOCK_PATCH_TEMP_SUFFIX: &str = ".tmp";
pub const MOD_DEPENDENCY_LOCK_PATCH_QUARANTINE_SUFFIX: &str = ".quarantine";

pub const MOD_DEPENDENCY_LOCK_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-dependency-lock-patch-payload:v1\0";
pub const MOD_DEPENDENCY_LOCK_PATCH_ENVELOPE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-dependency-lock-patch-envelope:v1\0";
pub const MOD_DEPENDENCY_LOCK_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-dependency-lock-patch-diff:v1\0";
pub const MOD_DEPENDENCY_LOCK_PATCH_CLI_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:mod-dependency-lock-patch-store-cli:v1\0";

pub const MOD_DEPENDENCY_LOCK_PATCH_MAX_BASELINE_ENTRIES: usize = 2048;
pub const MOD_DEPENDENCY_LOCK_PATCH_MAX_OPERATIONS: usize = 2048;
pub const MOD_DEPENDENCY_LOCK_PATCH_DEFAULT_MAX_HISTORY: usize = 16;
pub const MOD_DEPENDENCY_LOCK_PATCH_MAX_HISTORY_LIMIT: usize = 256;
pub const MOD_DEPENDENCY_LOCK_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
pub const MOD_DEPENDENCY_LOCK_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
pub const MOD_DEPENDENCY_LOCK_PATCH_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_MOD_DEPENDENCY_LOCK_PATCH_RON_DEPTH: usize = 64;

const PATCH_ID_MIN_LEN: usize = 2;
const PATCH_ID_MAX_LEN: usize = 64;
const MOD_ID_MIN_LEN: usize = 2;
const MOD_ID_MAX_LEN: usize = 64;
const MAX_AUDITOR_ID_LEN: usize = 128;
const MAX_RATIONALE_LEN: usize = 512;
const MAX_FINDINGS_COUNT: usize = 64;
const MAX_FINDING_LEN: usize = 512;
const MAX_REQUIRED_BY_COUNT: usize = 128;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const DIGEST_HEX_LEN: usize = 64;

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModDependencyLockPatchStoreOutputFormat {
    Text,
    Json,
    Ron,
}

impl ModDependencyLockPatchStoreOutputFormat {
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
pub enum ModDependencyLockPatchStoreIntegrityStatus {
    Healthy,
    Empty,
    Corrupted,
}

impl ModDependencyLockPatchStoreIntegrityStatus {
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
pub enum ModDependencyPatchOpKind {
    Add,
    Upgrade,
    Downgrade,
    Pin,
    Remove,
}

impl ModDependencyPatchOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Upgrade => "Upgrade",
            Self::Downgrade => "Downgrade",
            Self::Pin => "Pin",
            Self::Remove => "Remove",
        }
    }

    #[must_use]
    pub const fn digest_tag(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Upgrade => 2,
            Self::Downgrade => 3,
            Self::Pin => 4,
            Self::Remove => 5,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Upgrade" => Ok(Self::Upgrade),
            "Downgrade" => Ok(Self::Downgrade),
            "Pin" => Ok(Self::Pin),
            "Remove" => Ok(Self::Remove),
            other => Err(format!("unknown ModDependencyPatchOpKind `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModDependencyRiskLevel {
    Compatible,
    MinorUpgrade,
    BreakingRisk,
    Blocked,
}

impl ModDependencyRiskLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compatible => "Compatible",
            Self::MinorUpgrade => "MinorUpgrade",
            Self::BreakingRisk => "BreakingRisk",
            Self::Blocked => "Blocked",
        }
    }

    #[must_use]
    pub const fn digest_tag(self) -> u8 {
        match self {
            Self::Compatible => 1,
            Self::MinorUpgrade => 2,
            Self::BreakingRisk => 3,
            Self::Blocked => 4,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Compatible" => Ok(Self::Compatible),
            "MinorUpgrade" => Ok(Self::MinorUpgrade),
            "BreakingRisk" => Ok(Self::BreakingRisk),
            "Blocked" => Ok(Self::Blocked),
            other => Err(format!("unknown ModDependencyRiskLevel `{other}`")),
        }
    }

    pub fn parse_cli(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "compatible" => Ok(Self::Compatible),
            "minor-upgrade" | "minor_upgrade" | "minorupgrade" => Ok(Self::MinorUpgrade),
            "breaking-risk" | "breaking_risk" | "breakingrisk" => Ok(Self::BreakingRisk),
            "blocked" => Ok(Self::Blocked),
            other => Err(format!(
                "invalid risk level `{other}` (expected `compatible`, `minor-upgrade`, `breaking-risk`, or `blocked`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModDependencyUpgradeVerdict {
    Approve,
    ApproveWithWarnings,
    RequireManualReview,
    Reject,
}

impl ModDependencyUpgradeVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "Approve",
            Self::ApproveWithWarnings => "ApproveWithWarnings",
            Self::RequireManualReview => "RequireManualReview",
            Self::Reject => "Reject",
        }
    }

    #[must_use]
    pub const fn digest_tag(self) -> u8 {
        match self {
            Self::Approve => 1,
            Self::ApproveWithWarnings => 2,
            Self::RequireManualReview => 3,
            Self::Reject => 4,
        }
    }

    #[must_use]
    pub const fn is_auto_applicable(self) -> bool {
        matches!(self, Self::Approve | Self::ApproveWithWarnings)
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Approve" => Ok(Self::Approve),
            "ApproveWithWarnings" => Ok(Self::ApproveWithWarnings),
            "RequireManualReview" => Ok(Self::RequireManualReview),
            "Reject" => Ok(Self::Reject),
            other => Err(format!("unknown ModDependencyUpgradeVerdict `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModDependencyLockPatchDiffKind {
    Added,
    Removed,
    Modified,
}

impl ModDependencyLockPatchDiffKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Modified => "Modified",
        }
    }

    #[must_use]
    pub const fn digest_tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockEntry {
    pub mod_id: String,
    pub version: String,
    pub artifact_blake3_hex: String,
    pub pinned: bool,
    pub required_by: BTreeSet<String>,
}

impl ModDependencyLockEntry {
    pub fn new(
        mod_id: impl Into<String>,
        version: impl Into<String>,
        artifact_blake3_hex: impl Into<String>,
        pinned: bool,
        required_by: BTreeSet<String>,
    ) -> Result<Self, String> {
        let entry = Self {
            mod_id: mod_id.into(),
            version: version.into(),
            artifact_blake3_hex: artifact_blake3_hex.into(),
            pinned,
            required_by,
        };
        entry.validate()?;
        Ok(entry)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_mod_id(&self.mod_id)?;
        validate_mod_version(&self.version)?;
        validate_digest_hex(&self.artifact_blake3_hex, "artifact_blake3_hex")?;
        if self.required_by.len() > MAX_REQUIRED_BY_COUNT {
            return Err(format!(
                "mod `{}` required_by count {} exceeds limit {MAX_REQUIRED_BY_COUNT}",
                self.mod_id,
                self.required_by.len()
            ));
        }
        for dependent in &self.required_by {
            validate_mod_id(dependent)?;
            if dependent == &self.mod_id {
                return Err(format!(
                    "mod `{}` cannot list itself in required_by",
                    self.mod_id
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyPatchOperation {
    pub mod_id: String,
    pub op_kind: ModDependencyPatchOpKind,
    pub from_version: Option<String>,
    pub to_version: Option<String>,
    pub from_artifact_blake3_hex: Option<String>,
    pub to_artifact_blake3_hex: Option<String>,
    pub risk_level: ModDependencyRiskLevel,
    pub rationale: String,
}

impl ModDependencyPatchOperation {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mod_id: impl Into<String>,
        op_kind: ModDependencyPatchOpKind,
        from_version: Option<String>,
        to_version: Option<String>,
        from_artifact_blake3_hex: Option<String>,
        to_artifact_blake3_hex: Option<String>,
        risk_level: ModDependencyRiskLevel,
        rationale: impl Into<String>,
    ) -> Result<Self, String> {
        let op = Self {
            mod_id: mod_id.into(),
            op_kind,
            from_version,
            to_version,
            from_artifact_blake3_hex,
            to_artifact_blake3_hex,
            risk_level,
            rationale: rationale.into(),
        };
        op.validate()?;
        Ok(op)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_mod_id(&self.mod_id)?;
        if let Some(ref version) = self.from_version {
            validate_mod_version(version)?;
        }
        if let Some(ref version) = self.to_version {
            validate_mod_version(version)?;
        }
        if let Some(ref digest) = self.from_artifact_blake3_hex {
            validate_digest_hex(digest, "from_artifact_blake3_hex")?;
        }
        if let Some(ref digest) = self.to_artifact_blake3_hex {
            validate_digest_hex(digest, "to_artifact_blake3_hex")?;
        }
        validate_non_empty_text(&self.rationale, MAX_RATIONALE_LEN, "rationale")?;

        match self.op_kind {
            ModDependencyPatchOpKind::Add => {
                if self.from_version.is_some() || self.from_artifact_blake3_hex.is_some() {
                    return Err(format!(
                        "Add operation for `{}` must not specify from_version or from_artifact_blake3_hex",
                        self.mod_id
                    ));
                }
                if self.to_version.is_none() || self.to_artifact_blake3_hex.is_none() {
                    return Err(format!(
                        "Add operation for `{}` requires both to_version and to_artifact_blake3_hex",
                        self.mod_id
                    ));
                }
            }
            ModDependencyPatchOpKind::Upgrade | ModDependencyPatchOpKind::Downgrade => {
                let (Some(from_ver), Some(to_ver)) = (&self.from_version, &self.to_version) else {
                    return Err(format!(
                        "{:?} operation for `{}` requires both from_version and to_version",
                        self.op_kind, self.mod_id
                    ));
                };
                if from_ver == to_ver {
                    return Err(format!(
                        "{:?} operation for `{}` cannot have identical from_version and to_version (`{from_ver}`)",
                        self.op_kind, self.mod_id
                    ));
                }
                if self.from_artifact_blake3_hex.is_none() || self.to_artifact_blake3_hex.is_none()
                {
                    return Err(format!(
                        "{:?} operation for `{}` requires both from_artifact_blake3_hex and to_artifact_blake3_hex",
                        self.op_kind, self.mod_id
                    ));
                }
            }
            ModDependencyPatchOpKind::Pin => {
                let (Some(from_ver), Some(to_ver)) = (&self.from_version, &self.to_version) else {
                    return Err(format!(
                        "Pin operation for `{}` requires both from_version and to_version",
                        self.mod_id
                    ));
                };
                if from_ver != to_ver {
                    return Err(format!(
                        "Pin operation for `{}` must keep version unchanged (`{from_ver}` != `{to_ver}`)",
                        self.mod_id
                    ));
                }
                if self.from_artifact_blake3_hex.is_none() || self.to_artifact_blake3_hex.is_none()
                {
                    return Err(format!(
                        "Pin operation for `{}` requires both from_artifact_blake3_hex and to_artifact_blake3_hex",
                        self.mod_id
                    ));
                }
            }
            ModDependencyPatchOpKind::Remove => {
                if self.from_version.is_none() || self.from_artifact_blake3_hex.is_none() {
                    return Err(format!(
                        "Remove operation for `{}` requires both from_version and from_artifact_blake3_hex",
                        self.mod_id
                    ));
                }
                if self.to_version.is_some() || self.to_artifact_blake3_hex.is_some() {
                    return Err(format!(
                        "Remove operation for `{}` must not specify to_version or to_artifact_blake3_hex",
                        self.mod_id
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyUpgradeAudit {
    pub auditor_id: String,
    pub audit_epoch: u64,
    pub overall_risk: ModDependencyRiskLevel,
    pub verdict: ModDependencyUpgradeVerdict,
    pub compatible_count: u32,
    pub minor_upgrade_count: u32,
    pub breaking_risk_count: u32,
    pub blocked_count: u32,
    pub findings: Vec<String>,
}

impl ModDependencyUpgradeAudit {
    pub fn from_operations(
        auditor_id: impl Into<String>,
        audit_epoch: u64,
        operations: &[ModDependencyPatchOperation],
        verdict: ModDependencyUpgradeVerdict,
        findings: Vec<String>,
    ) -> Result<Self, String> {
        let mut compatible_count = 0u32;
        let mut minor_upgrade_count = 0u32;
        let mut breaking_risk_count = 0u32;
        let mut blocked_count = 0u32;
        let mut overall_risk = ModDependencyRiskLevel::Compatible;

        for op in operations {
            match op.risk_level {
                ModDependencyRiskLevel::Compatible => compatible_count += 1,
                ModDependencyRiskLevel::MinorUpgrade => minor_upgrade_count += 1,
                ModDependencyRiskLevel::BreakingRisk => breaking_risk_count += 1,
                ModDependencyRiskLevel::Blocked => blocked_count += 1,
            }
            if op.risk_level > overall_risk {
                overall_risk = op.risk_level;
            }
        }

        let audit = Self {
            auditor_id: auditor_id.into(),
            audit_epoch,
            overall_risk,
            verdict,
            compatible_count,
            minor_upgrade_count,
            breaking_risk_count,
            blocked_count,
            findings,
        };
        audit.validate_against_operations(operations)?;
        Ok(audit)
    }

    pub fn validate_against_operations(
        &self,
        operations: &[ModDependencyPatchOperation],
    ) -> Result<(), String> {
        validate_non_empty_text(&self.auditor_id, MAX_AUDITOR_ID_LEN, "auditor_id")?;
        if self.findings.len() > MAX_FINDINGS_COUNT {
            return Err(format!(
                "audit findings count {} exceeds limit {MAX_FINDINGS_COUNT}",
                self.findings.len()
            ));
        }
        for finding in &self.findings {
            validate_non_empty_text(finding, MAX_FINDING_LEN, "audit finding")?;
        }

        let mut compatible_count = 0u32;
        let mut minor_upgrade_count = 0u32;
        let mut breaking_risk_count = 0u32;
        let mut blocked_count = 0u32;
        let mut expected_overall = ModDependencyRiskLevel::Compatible;

        for op in operations {
            match op.risk_level {
                ModDependencyRiskLevel::Compatible => compatible_count += 1,
                ModDependencyRiskLevel::MinorUpgrade => minor_upgrade_count += 1,
                ModDependencyRiskLevel::BreakingRisk => breaking_risk_count += 1,
                ModDependencyRiskLevel::Blocked => blocked_count += 1,
            }
            if op.risk_level > expected_overall {
                expected_overall = op.risk_level;
            }
        }

        if self.compatible_count != compatible_count
            || self.minor_upgrade_count != minor_upgrade_count
            || self.breaking_risk_count != breaking_risk_count
            || self.blocked_count != blocked_count
        {
            return Err(format!(
                "upgrade_audit risk counts mismatch: stored ({}, {}, {}, {}), computed ({compatible_count}, {minor_upgrade_count}, {breaking_risk_count}, {blocked_count})",
                self.compatible_count,
                self.minor_upgrade_count,
                self.breaking_risk_count,
                self.blocked_count
            ));
        }
        if self.overall_risk != expected_overall {
            return Err(format!(
                "upgrade_audit overall_risk `{}` mismatches computed `{}`",
                self.overall_risk.as_str(),
                expected_overall.as_str()
            ));
        }
        if self.overall_risk == ModDependencyRiskLevel::Blocked
            && self.verdict != ModDependencyUpgradeVerdict::Reject
        {
            return Err(format!(
                "upgrade_audit overall_risk `Blocked` requires verdict `Reject`, got `{}`",
                self.verdict.as_str()
            ));
        }
        if self.overall_risk == ModDependencyRiskLevel::BreakingRisk
            && self.verdict == ModDependencyUpgradeVerdict::Approve
        {
            return Err(
                "upgrade_audit overall_risk `BreakingRisk` cannot use verdict `Approve`".to_owned(),
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockPatchSnapshot {
    pub schema_version: u32,
    pub snapshot_seq: u64,
    pub patch_id: String,
    pub baseline_lock_version: String,
    pub baseline_lock_blake3_hex: String,
    pub baseline_entries: BTreeMap<String, ModDependencyLockEntry>,
    pub operations: Vec<ModDependencyPatchOperation>,
    pub upgrade_audit: ModDependencyUpgradeAudit,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
}

impl ModDependencyLockPatchSnapshot {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        snapshot_seq: u64,
        patch_id: impl Into<String>,
        baseline_lock_version: impl Into<String>,
        baseline_lock_blake3_hex: impl Into<String>,
        baseline_entries: BTreeMap<String, ModDependencyLockEntry>,
        mut operations: Vec<ModDependencyPatchOperation>,
        upgrade_audit: ModDependencyUpgradeAudit,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        operations.sort_by(|lhs, rhs| lhs.mod_id.cmp(&rhs.mod_id));
        let mut snapshot = Self {
            schema_version: MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION,
            snapshot_seq,
            patch_id: patch_id.into(),
            baseline_lock_version: baseline_lock_version.into(),
            baseline_lock_blake3_hex: baseline_lock_blake3_hex.into(),
            baseline_entries,
            operations,
            upgrade_audit,
            tags,
            metadata,
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.validate_structure()?;
        snapshot.payload_blake3_hex = snapshot.compute_payload_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        Ok(snapshot)
    }

    pub fn validate(&self) -> Result<(), String> {
        self.validate_structure()?;
        validate_digest_hex(&self.payload_blake3_hex, "payload_blake3_hex")?;
        validate_digest_hex(&self.content_blake3_hex, "content_blake3_hex")?;

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(format!(
                "payload_blake3_hex mismatch: stored `{}`, computed `{expected_payload}`",
                self.payload_blake3_hex
            ));
        }
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(format!(
                "content_blake3_hex mismatch: stored `{}`, computed `{expected_content}`",
                self.content_blake3_hex
            ));
        }
        Ok(())
    }

    fn validate_structure(&self) -> Result<(), String> {
        if self.schema_version != MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version {} (expected {MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if self.snapshot_seq == 0 {
            return Err("snapshot_seq must be >= 1".to_owned());
        }
        validate_patch_id(&self.patch_id)?;
        validate_mod_version(&self.baseline_lock_version)?;
        validate_digest_hex(&self.baseline_lock_blake3_hex, "baseline_lock_blake3_hex")?;

        if self.baseline_entries.len() > MOD_DEPENDENCY_LOCK_PATCH_MAX_BASELINE_ENTRIES {
            return Err(format!(
                "baseline_entries count {} exceeds limit {MOD_DEPENDENCY_LOCK_PATCH_MAX_BASELINE_ENTRIES}",
                self.baseline_entries.len()
            ));
        }
        for (key, entry) in &self.baseline_entries {
            entry.validate()?;
            if key != &entry.mod_id {
                return Err(format!(
                    "baseline_entries key `{key}` mismatches entry.mod_id `{}`",
                    entry.mod_id
                ));
            }
        }

        if self.operations.len() > MOD_DEPENDENCY_LOCK_PATCH_MAX_OPERATIONS {
            return Err(format!(
                "operations count {} exceeds limit {MOD_DEPENDENCY_LOCK_PATCH_MAX_OPERATIONS}",
                self.operations.len()
            ));
        }

        let mut prev_mod_id: Option<&str> = None;
        for op in &self.operations {
            op.validate()?;
            if let Some(prev) = prev_mod_id {
                if op.mod_id.as_str() == prev {
                    return Err(format!("duplicate patch operation for mod `{}`", op.mod_id));
                }
                if op.mod_id.as_str() < prev {
                    return Err(format!(
                        "operations must be strictly sorted by mod_id (`{}` appeared after `{prev}`)",
                        op.mod_id
                    ));
                }
            }
            prev_mod_id = Some(op.mod_id.as_str());

            match op.op_kind {
                ModDependencyPatchOpKind::Add => {
                    if self.baseline_entries.contains_key(&op.mod_id) {
                        return Err(format!(
                            "Add operation targets mod `{}` which already exists in baseline_entries",
                            op.mod_id
                        ));
                    }
                }
                ModDependencyPatchOpKind::Upgrade
                | ModDependencyPatchOpKind::Downgrade
                | ModDependencyPatchOpKind::Pin
                | ModDependencyPatchOpKind::Remove => {
                    let Some(baseline) = self.baseline_entries.get(&op.mod_id) else {
                        return Err(format!(
                            "{:?} operation targets mod `{}` which is missing from baseline_entries",
                            op.op_kind, op.mod_id
                        ));
                    };
                    if op.from_version.as_deref() != Some(baseline.version.as_str()) {
                        return Err(format!(
                            "{:?} operation for `{}` has from_version {:?} which mismatches baseline version `{}`",
                            op.op_kind, op.mod_id, op.from_version, baseline.version
                        ));
                    }
                    if op.from_artifact_blake3_hex.as_deref()
                        != Some(baseline.artifact_blake3_hex.as_str())
                    {
                        return Err(format!(
                            "{:?} operation for `{}` has from_artifact_blake3_hex mismatching baseline",
                            op.op_kind, op.mod_id
                        ));
                    }
                }
            }
        }

        self.upgrade_audit
            .validate_against_operations(&self.operations)?;

        if self.tags.len() > MAX_TAG_COUNT {
            return Err(format!(
                "tags count {} exceeds limit {MAX_TAG_COUNT}",
                self.tags.len()
            ));
        }
        for tag in &self.tags {
            validate_non_empty_text(tag, MAX_TAG_LEN, "tag")?;
        }
        if self.metadata.len() > MAX_METADATA_COUNT {
            return Err(format!(
                "metadata count {} exceeds limit {MAX_METADATA_COUNT}",
                self.metadata.len()
            ));
        }
        for (key, value) in &self.metadata {
            validate_non_empty_text(key, MAX_METADATA_KEY_LEN, "metadata key")?;
            validate_non_empty_text(value, MAX_METADATA_VALUE_LEN, "metadata value")?;
        }
        Ok(())
    }

    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_DEPENDENCY_LOCK_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.patch_id);
        hash_str(&mut hasher, &self.baseline_lock_version);
        hash_str(&mut hasher, &self.baseline_lock_blake3_hex);

        hash_len(&mut hasher, self.baseline_entries.len());
        for (key, entry) in &self.baseline_entries {
            hash_str(&mut hasher, key);
            hash_str(&mut hasher, &entry.mod_id);
            hash_str(&mut hasher, &entry.version);
            hash_str(&mut hasher, &entry.artifact_blake3_hex);
            hasher.write_bytes(&[u8::from(entry.pinned)]);
            hash_len(&mut hasher, entry.required_by.len());
            for req in &entry.required_by {
                hash_str(&mut hasher, req);
            }
        }

        hash_len(&mut hasher, self.operations.len());
        for op in &self.operations {
            hash_operation(&mut hasher, op);
        }

        hash_str(&mut hasher, &self.upgrade_audit.auditor_id);
        hasher.write_bytes(&self.upgrade_audit.audit_epoch.to_le_bytes());
        hasher.write_bytes(&[self.upgrade_audit.overall_risk.digest_tag()]);
        hasher.write_bytes(&[self.upgrade_audit.verdict.digest_tag()]);
        hasher.write_bytes(&self.upgrade_audit.compatible_count.to_le_bytes());
        hasher.write_bytes(&self.upgrade_audit.minor_upgrade_count.to_le_bytes());
        hasher.write_bytes(&self.upgrade_audit.breaking_risk_count.to_le_bytes());
        hasher.write_bytes(&self.upgrade_audit.blocked_count.to_le_bytes());
        hash_len(&mut hasher, self.upgrade_audit.findings.len());
        for finding in &self.upgrade_audit.findings {
            hash_str(&mut hasher, finding);
        }

        hash_to_hex(&hasher.finalize())
    }

    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let payload_hex = if self.payload_blake3_hex.is_empty() {
            self.compute_payload_blake3_hex()
        } else {
            self.payload_blake3_hex.clone()
        };
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_DEPENDENCY_LOCK_PATCH_ENVELOPE_DIGEST_DOMAIN);
        hasher.write_bytes(&self.schema_version.to_le_bytes());
        hasher.write_bytes(&self.snapshot_seq.to_le_bytes());
        hash_str(&mut hasher, &self.patch_id);
        hash_str(&mut hasher, &payload_hex);

        hash_len(&mut hasher, self.tags.len());
        for tag in &self.tags {
            hash_str(&mut hasher, tag);
        }
        hash_len(&mut hasher, self.metadata.len());
        for (key, value) in &self.metadata {
            hash_str(&mut hasher, key);
            hash_str(&mut hasher, value);
        }
        hash_to_hex(&hasher.finalize())
    }

    #[must_use]
    pub fn summary(&self) -> ModDependencyLockPatchSummary {
        ModDependencyLockPatchSummary {
            snapshot_seq: self.snapshot_seq,
            patch_id: self.patch_id.clone(),
            baseline_lock_version: self.baseline_lock_version.clone(),
            baseline_lock_blake3_hex: self.baseline_lock_blake3_hex.clone(),
            baseline_entry_count: self.baseline_entries.len(),
            operation_count: self.operations.len(),
            overall_risk: self.upgrade_audit.overall_risk,
            verdict: self.upgrade_audit.verdict,
            auto_applicable: self.upgrade_audit.verdict.is_auto_applicable(),
            compatible_count: self.upgrade_audit.compatible_count,
            minor_upgrade_count: self.upgrade_audit.minor_upgrade_count,
            breaking_risk_count: self.upgrade_audit.breaking_risk_count,
            blocked_count: self.upgrade_audit.blocked_count,
            finding_count: self.upgrade_audit.findings.len(),
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "(");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(out, "    snapshot_seq: {},", self.snapshot_seq);
        let _ = writeln!(out, "    patch_id: {},", ron_string(&self.patch_id));
        let _ = writeln!(
            out,
            "    baseline_lock_version: {},",
            ron_string(&self.baseline_lock_version)
        );
        let _ = writeln!(
            out,
            "    baseline_lock_blake3_hex: {},",
            ron_string(&self.baseline_lock_blake3_hex)
        );
        if self.baseline_entries.is_empty() {
            let _ = writeln!(out, "    baseline_entries: {{}},");
        } else {
            let _ = writeln!(out, "    baseline_entries: {{");
            for (key, entry) in &self.baseline_entries {
                let _ = writeln!(out, "        {}: (", ron_string(key));
                let _ = writeln!(out, "            mod_id: {},", ron_string(&entry.mod_id));
                let _ = writeln!(out, "            version: {},", ron_string(&entry.version));
                let _ = writeln!(
                    out,
                    "            artifact_blake3_hex: {},",
                    ron_string(&entry.artifact_blake3_hex)
                );
                let _ = writeln!(out, "            pinned: {},", entry.pinned);
                if entry.required_by.is_empty() {
                    let _ = writeln!(out, "            required_by: [],");
                } else {
                    let _ = writeln!(out, "            required_by: [");
                    for req in &entry.required_by {
                        let _ = writeln!(out, "                {},", ron_string(req));
                    }
                    let _ = writeln!(out, "            ],");
                }
                let _ = writeln!(out, "        ),");
            }
            let _ = writeln!(out, "    }},");
        }
        if self.operations.is_empty() {
            let _ = writeln!(out, "    operations: [],");
        } else {
            let _ = writeln!(out, "    operations: [");
            for op in &self.operations {
                let _ = writeln!(out, "        (");
                let _ = writeln!(out, "            mod_id: {},", ron_string(&op.mod_id));
                let _ = writeln!(out, "            op_kind: {},", op.op_kind.as_str());
                let _ = writeln!(
                    out,
                    "            from_version: {},",
                    ron_opt_string(op.from_version.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            to_version: {},",
                    ron_opt_string(op.to_version.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            from_artifact_blake3_hex: {},",
                    ron_opt_string(op.from_artifact_blake3_hex.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            to_artifact_blake3_hex: {},",
                    ron_opt_string(op.to_artifact_blake3_hex.as_deref())
                );
                let _ = writeln!(out, "            risk_level: {},", op.risk_level.as_str());
                let _ = writeln!(out, "            rationale: {},", ron_string(&op.rationale));
                let _ = writeln!(out, "        ),");
            }
            let _ = writeln!(out, "    ],");
        }
        let _ = writeln!(out, "    upgrade_audit: (");
        let _ = writeln!(
            out,
            "        auditor_id: {},",
            ron_string(&self.upgrade_audit.auditor_id)
        );
        let _ = writeln!(
            out,
            "        audit_epoch: {},",
            self.upgrade_audit.audit_epoch
        );
        let _ = writeln!(
            out,
            "        overall_risk: {},",
            self.upgrade_audit.overall_risk.as_str()
        );
        let _ = writeln!(
            out,
            "        verdict: {},",
            self.upgrade_audit.verdict.as_str()
        );
        let _ = writeln!(
            out,
            "        compatible_count: {},",
            self.upgrade_audit.compatible_count
        );
        let _ = writeln!(
            out,
            "        minor_upgrade_count: {},",
            self.upgrade_audit.minor_upgrade_count
        );
        let _ = writeln!(
            out,
            "        breaking_risk_count: {},",
            self.upgrade_audit.breaking_risk_count
        );
        let _ = writeln!(
            out,
            "        blocked_count: {},",
            self.upgrade_audit.blocked_count
        );
        if self.upgrade_audit.findings.is_empty() {
            let _ = writeln!(out, "        findings: [],");
        } else {
            let _ = writeln!(out, "        findings: [");
            for finding in &self.upgrade_audit.findings {
                let _ = writeln!(out, "            {},", ron_string(finding));
            }
            let _ = writeln!(out, "        ],");
        }
        let _ = writeln!(out, "    ),");
        if self.tags.is_empty() {
            let _ = writeln!(out, "    tags: [],");
        } else {
            let _ = writeln!(out, "    tags: [");
            for tag in &self.tags {
                let _ = writeln!(out, "        {},", ron_string(tag));
            }
            let _ = writeln!(out, "    ],");
        }
        if self.metadata.is_empty() {
            let _ = writeln!(out, "    metadata: {{}},");
        } else {
            let _ = writeln!(out, "    metadata: {{");
            for (key, value) in &self.metadata {
                let _ = writeln!(out, "        {}: {},", ron_string(key), ron_string(value));
            }
            let _ = writeln!(out, "    }},");
        }
        let _ = writeln!(
            out,
            "    payload_blake3_hex: {},",
            ron_string(&self.payload_blake3_hex)
        );
        let _ = writeln!(
            out,
            "    content_blake3_hex: {},",
            ron_string(&self.content_blake3_hex)
        );
        out.push_str(")\n");
        out
    }

    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        let mut baseline_map = BTreeMap::new();
        for (key, entry) in &self.baseline_entries {
            let mut obj = BTreeMap::new();
            obj.insert(
                "artifact_blake3_hex".to_owned(),
                JsonValue::String(entry.artifact_blake3_hex.clone()),
            );
            obj.insert("mod_id".to_owned(), JsonValue::String(entry.mod_id.clone()));
            obj.insert("pinned".to_owned(), JsonValue::Bool(entry.pinned));
            obj.insert(
                "required_by".to_owned(),
                JsonValue::Array(
                    entry
                        .required_by
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
            obj.insert(
                "version".to_owned(),
                JsonValue::String(entry.version.clone()),
            );
            baseline_map.insert(key.clone(), JsonValue::Object(obj));
        }

        let ops_arr = self
            .operations
            .iter()
            .map(operation_to_json_value)
            .collect();

        let mut audit_obj = BTreeMap::new();
        audit_obj.insert(
            "audit_epoch".to_owned(),
            JsonValue::U64(self.upgrade_audit.audit_epoch),
        );
        audit_obj.insert(
            "auditor_id".to_owned(),
            JsonValue::String(self.upgrade_audit.auditor_id.clone()),
        );
        audit_obj.insert(
            "blocked_count".to_owned(),
            JsonValue::U64(u64::from(self.upgrade_audit.blocked_count)),
        );
        audit_obj.insert(
            "breaking_risk_count".to_owned(),
            JsonValue::U64(u64::from(self.upgrade_audit.breaking_risk_count)),
        );
        audit_obj.insert(
            "compatible_count".to_owned(),
            JsonValue::U64(u64::from(self.upgrade_audit.compatible_count)),
        );
        audit_obj.insert(
            "findings".to_owned(),
            JsonValue::Array(
                self.upgrade_audit
                    .findings
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        audit_obj.insert(
            "minor_upgrade_count".to_owned(),
            JsonValue::U64(u64::from(self.upgrade_audit.minor_upgrade_count)),
        );
        audit_obj.insert(
            "overall_risk".to_owned(),
            JsonValue::String(self.upgrade_audit.overall_risk.as_str().to_owned()),
        );
        audit_obj.insert(
            "verdict".to_owned(),
            JsonValue::String(self.upgrade_audit.verdict.as_str().to_owned()),
        );

        let mut meta_obj = BTreeMap::new();
        for (k, v) in &self.metadata {
            meta_obj.insert(k.clone(), JsonValue::String(v.clone()));
        }

        let mut root = BTreeMap::new();
        root.insert(
            "baseline_entries".to_owned(),
            JsonValue::Object(baseline_map),
        );
        root.insert(
            "baseline_lock_blake3_hex".to_owned(),
            JsonValue::String(self.baseline_lock_blake3_hex.clone()),
        );
        root.insert(
            "baseline_lock_version".to_owned(),
            JsonValue::String(self.baseline_lock_version.clone()),
        );
        root.insert(
            "content_blake3_hex".to_owned(),
            JsonValue::String(self.content_blake3_hex.clone()),
        );
        root.insert("metadata".to_owned(), JsonValue::Object(meta_obj));
        root.insert("operations".to_owned(), JsonValue::Array(ops_arr));
        root.insert(
            "patch_id".to_owned(),
            JsonValue::String(self.patch_id.clone()),
        );
        root.insert(
            "payload_blake3_hex".to_owned(),
            JsonValue::String(self.payload_blake3_hex.clone()),
        );
        root.insert(
            "schema_version".to_owned(),
            JsonValue::U64(u64::from(self.schema_version)),
        );
        root.insert("snapshot_seq".to_owned(), JsonValue::U64(self.snapshot_seq));
        root.insert(
            "tags".to_owned(),
            JsonValue::Array(self.tags.iter().cloned().map(JsonValue::String).collect()),
        );
        root.insert("upgrade_audit".to_owned(), JsonValue::Object(audit_obj));
        JsonValue::Object(root).to_pretty_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockPatchSummary {
    pub snapshot_seq: u64,
    pub patch_id: String,
    pub baseline_lock_version: String,
    pub baseline_lock_blake3_hex: String,
    pub baseline_entry_count: usize,
    pub operation_count: usize,
    pub overall_risk: ModDependencyRiskLevel,
    pub verdict: ModDependencyUpgradeVerdict,
    pub auto_applicable: bool,
    pub compatible_count: u32,
    pub minor_upgrade_count: u32,
    pub breaking_risk_count: u32,
    pub blocked_count: u32,
    pub finding_count: usize,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyPatchOperationDiff {
    pub mod_id: String,
    pub kind: ModDependencyLockPatchDiffKind,
    pub before: Option<ModDependencyPatchOperation>,
    pub after: Option<ModDependencyPatchOperation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockPatchDiff {
    pub from_seq: u64,
    pub to_seq: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub from_payload_blake3_hex: String,
    pub to_payload_blake3_hex: String,
    pub from_overall_risk: ModDependencyRiskLevel,
    pub to_overall_risk: ModDependencyRiskLevel,
    pub from_verdict: ModDependencyUpgradeVerdict,
    pub to_verdict: ModDependencyUpgradeVerdict,
    pub added_operation_count: usize,
    pub removed_operation_count: usize,
    pub modified_operation_count: usize,
    pub unchanged_operation_count: usize,
    pub operation_diffs: Vec<ModDependencyPatchOperationDiff>,
    pub diff_blake3_hex: String,
}

impl ModDependencyLockPatchDiff {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.operation_diffs.is_empty()
            && self.from_payload_blake3_hex == self.to_payload_blake3_hex
            && self.from_overall_risk == self.to_overall_risk
            && self.from_verdict == self.to_verdict
    }

    #[must_use]
    pub fn has_risk_escalation(&self) -> bool {
        self.to_overall_risk > self.from_overall_risk
            || (self.from_verdict.is_auto_applicable() && !self.to_verdict.is_auto_applicable())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockPatchStoreHistoryItem {
    pub file_name: String,
    pub file_seq: u64,
    pub valid: bool,
    pub summary: Option<ModDependencyLockPatchSummary>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockPatchStoreInspectOptions {
    pub store_dir: PathBuf,
    pub format: ModDependencyLockPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockPatchStoreInspectReport {
    pub store_dir: String,
    pub integrity_status: ModDependencyLockPatchStoreIntegrityStatus,
    pub active_present: bool,
    pub active_valid: bool,
    pub active_summary: Option<ModDependencyLockPatchSummary>,
    pub active_error: Option<String>,
    pub backup_present: bool,
    pub backup_valid: bool,
    pub backup_error: Option<String>,
    pub history_items: Vec<ModDependencyLockPatchStoreHistoryItem>,
    pub valid_history_count: usize,
    pub corrupted_history_count: usize,
    pub quarantine_files: Vec<String>,
    pub residual_tmp_files: Vec<String>,
    pub issues: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockPatchStoreVerifyOptions {
    pub store_dir: PathBuf,
    pub strict: bool,
    pub target_seq: Option<u64>,
    pub format: ModDependencyLockPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockPatchStoreVerifyReport {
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
pub struct ModDependencyLockPatchStoreDiffOptions {
    pub store_dir: PathBuf,
    pub from_seq: u64,
    pub to_seq: u64,
    pub fail_on_change: bool,
    pub fail_on_risk_escalation: bool,
    pub format: ModDependencyLockPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockPatchStoreDiffReport {
    pub store_dir: String,
    pub fail_on_change: bool,
    pub fail_on_risk_escalation: bool,
    pub changed: bool,
    pub risk_escalated: bool,
    pub diff: ModDependencyLockPatchDiff,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockPatchStoreAuditTransition {
    pub from_seq: u64,
    pub to_seq: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub from_overall_risk: ModDependencyRiskLevel,
    pub to_overall_risk: ModDependencyRiskLevel,
    pub from_verdict: ModDependencyUpgradeVerdict,
    pub to_verdict: ModDependencyUpgradeVerdict,
    pub added_operation_count: usize,
    pub removed_operation_count: usize,
    pub modified_operation_count: usize,
    pub risk_escalated: bool,
    pub diff_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockPatchStoreAuditOptions {
    pub store_dir: PathBuf,
    pub max_risk: Option<ModDependencyRiskLevel>,
    pub require_auto_applicable: bool,
    pub fail_on_blocked: bool,
    pub format: ModDependencyLockPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockPatchStoreAuditReport {
    pub store_dir: String,
    pub integrity_status: ModDependencyLockPatchStoreIntegrityStatus,
    pub max_risk: Option<ModDependencyRiskLevel>,
    pub require_auto_applicable: bool,
    pub fail_on_blocked: bool,
    pub policy_gate_passed: bool,
    pub active_summary: Option<ModDependencyLockPatchSummary>,
    pub total_history_count: usize,
    pub valid_history_count: usize,
    pub corrupted_history_count: usize,
    pub quarantine_file_count: usize,
    pub transitions: Vec<ModDependencyLockPatchStoreAuditTransition>,
    pub gate_violations: Vec<String>,
    pub issues: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockPatchStorePruneOptions {
    pub store_dir: PathBuf,
    pub max_history: usize,
    pub max_quarantine: usize,
    pub clean_tmp: bool,
    pub dry_run: bool,
    pub format: ModDependencyLockPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockPatchStorePruneReport {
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
pub fn mod_dependency_lock_patch_store_usage_text() -> String {
    [
        "unbound-engine-hub mod-dependency-lock-patch-store - offline verification, diff, safe upgrade audit, and retention pruning for atomic Mod dependency lock patch stores",
        "",
        "USAGE:",
        "  unbound-engine-hub mod-dependency-lock-patch-store inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-dependency-lock-patch-store verify (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-dependency-lock-patch-store diff (<store_dir> | --store <store_dir>) --from <seq> --to <seq> [--fail-on-change] [--fail-on-risk-escalation] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-dependency-lock-patch-store audit (<store_dir> | --store <store_dir>) [--max-risk compatible|minor-upgrade|breaking-risk|blocked] [--require-auto-applicable] [--fail-on-blocked] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-dependency-lock-patch-store prune (<store_dir> | --store <store_dir>) [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
    ]
    .join("\n")
}

#[must_use]
pub fn mod_dependency_lock_patch_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}{MOD_DEPENDENCY_LOCK_PATCH_FILE_EXTENSION}")
}

#[must_use]
pub fn parse_mod_dependency_lock_patch_history_sequence(file_name: &str) -> Option<u64> {
    let rest = file_name.strip_prefix("seq_")?;
    let digits = rest.strip_suffix(MOD_DEPENDENCY_LOCK_PATCH_FILE_EXTENSION)?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seq = digits.parse::<u64>().ok()?;
    (seq > 0).then_some(seq)
}

pub fn save_mod_dependency_lock_patch_snapshot(
    root_or_store_dir: &Path,
    snapshot: &ModDependencyLockPatchSnapshot,
    max_history: usize,
) -> Result<PathBuf, String> {
    if max_history == 0 || max_history > MOD_DEPENDENCY_LOCK_PATCH_MAX_HISTORY_LIMIT {
        return Err(format!(
            "max_history must be in 1..={MOD_DEPENDENCY_LOCK_PATCH_MAX_HISTORY_LIMIT}, got {max_history}"
        ));
    }
    snapshot.validate()?;
    let store_dir = resolve_store_dir(root_or_store_dir);
    let history_dir = store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&history_dir).map_err(|e| {
        format!(
            "failed to create `{}`: {e}",
            normalize_display_path(&history_dir)
        )
    })?;
    fs::create_dir_all(&quarantine_dir).map_err(|e| {
        format!(
            "failed to create `{}`: {e}",
            normalize_display_path(&quarantine_dir)
        )
    })?;

    let encoded = snapshot.to_canonical_ron();
    let active_path = store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_ACTIVE_FILE_NAME);
    let backup_path = store_dir.join(format!(
        "{MOD_DEPENDENCY_LOCK_PATCH_ACTIVE_FILE_NAME}{MOD_DEPENDENCY_LOCK_PATCH_BACKUP_SUFFIX}"
    ));
    if active_path.exists() {
        let prev = fs::read_to_string(&active_path).map_err(|e| {
            format!(
                "failed to read previous active snapshot `{}`: {e}",
                normalize_display_path(&active_path)
            )
        })?;
        write_file_atomic(&backup_path, prev.as_bytes())?;
    }

    let history_path = history_dir.join(mod_dependency_lock_patch_history_file_name(
        snapshot.snapshot_seq,
    ));
    write_file_atomic(&history_path, encoded.as_bytes())?;
    write_file_atomic(&active_path, encoded.as_bytes())?;

    let mut history_files = list_history_entries(&history_dir)?;
    if history_files.len() > max_history {
        history_files.sort_by_key(|(seq, _)| *seq);
        let drop_count = history_files.len() - max_history;
        for (seq, path) in history_files.into_iter().take(drop_count) {
            if seq != snapshot.snapshot_seq {
                let _ = fs::remove_file(path);
            }
        }
    }
    Ok(store_dir)
}

pub fn run_mod_dependency_lock_patch_store_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(store_failed_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_SUBCOMMAND",
            ModDependencyLockPatchStoreOutputFormat::Text,
            &format!(
                "missing subcommand for `mod-dependency-lock-patch-store` (expected `inspect`, `verify`, `diff`, `audit`, or `prune`)\n\n{}",
                mod_dependency_lock_patch_store_usage_text()
            ),
        ));
    };

    match first {
        "help" | "--help" | "-h" => Ok(mod_dependency_lock_patch_store_usage_text()),
        "inspect" => run_inspect_cli(&args[1..]),
        "verify" => run_verify_cli(&args[1..]),
        "diff" => run_diff_cli(&args[1..]),
        "audit" => run_audit_cli(&args[1..]),
        "prune" => run_prune_cli(&args[1..]),
        other => Err(store_failed_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_UNKNOWN_SUBCOMMAND",
            detect_requested_format(&args[1..]),
            &format!(
                "unknown `mod-dependency-lock-patch-store` subcommand `{other}` (expected `inspect`, `verify`, `diff`, `audit`, or `prune`)"
            ),
        )),
    }
}

pub fn inspect_mod_dependency_lock_patch_store_cli(
    options: &ModDependencyLockPatchStoreInspectOptions,
) -> Result<(ModDependencyLockPatchStoreInspectReport, String), HubError> {
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let report = build_inspect_report(&store_dir).map_err(|msg| {
        store_failed_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_IO_ERROR",
            options.format,
            &msg,
        )
    })?;
    let rendered = render_inspect_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "MOD_DEPENDENCY_LOCK_PATCH_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if report.integrity_status == ModDependencyLockPatchStoreIntegrityStatus::Corrupted {
        return Err(HubError::ModDependencyLockPatchStoreCorrupted {
            code: "MOD_DEPENDENCY_LOCK_PATCH_STORE_CORRUPTED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn verify_mod_dependency_lock_patch_store_cli(
    options: &ModDependencyLockPatchStoreVerifyOptions,
) -> Result<(ModDependencyLockPatchStoreVerifyReport, String), HubError> {
    if options.target_seq == Some(0) {
        return Err(store_failed_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_INVALID_SEQUENCE",
            options.format,
            "`--seq` must be >= 1",
        ));
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_DIR_NOT_FOUND",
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
                "MOD_DEPENDENCY_LOCK_PATCH_STORE_IO_ERROR",
                options.format,
                &msg,
            )
        })?;
    let rendered = render_verify_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "MOD_DEPENDENCY_LOCK_PATCH_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if missing_target {
        return Err(HubError::ModDependencyLockPatchStoreNotFound {
            code: "MOD_DEPENDENCY_LOCK_PATCH_STORE_SEQ_NOT_FOUND",
            report: rendered,
        });
    }
    if !report.verified {
        return Err(HubError::ModDependencyLockPatchStoreCorrupted {
            code: "MOD_DEPENDENCY_LOCK_PATCH_STORE_VERIFY_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn diff_mod_dependency_lock_patch_store_cli(
    options: &ModDependencyLockPatchStoreDiffOptions,
) -> Result<(ModDependencyLockPatchStoreDiffReport, String), HubError> {
    if options.from_seq == 0 || options.to_seq == 0 {
        return Err(store_failed_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_INVALID_SEQUENCE",
            options.format,
            "diff requires --from and --to sequence numbers >= 1",
        ));
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let before = load_snapshot_for_seq(&store_dir, options.from_seq, options.format)?;
    let after = load_snapshot_for_seq(&store_dir, options.to_seq, options.format)?;
    let diff = compute_mod_dependency_lock_patch_diff(&before, &after).map_err(|msg| {
        store_corrupted_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_DIFF_INVALID",
            options.format,
            &msg,
        )
    })?;
    let changed = !diff.is_empty();
    let risk_escalated = diff.has_risk_escalation();
    let mut report = ModDependencyLockPatchStoreDiffReport {
        store_dir: normalize_display_path(&store_dir),
        fail_on_change: options.fail_on_change,
        fail_on_risk_escalation: options.fail_on_risk_escalation,
        changed,
        risk_escalated,
        diff,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_diff_report_digest(&report);
    let rendered = render_diff_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "MOD_DEPENDENCY_LOCK_PATCH_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if options.fail_on_change && report.changed {
        return Err(HubError::ModDependencyLockPatchStoreCorrupted {
            code: "MOD_DEPENDENCY_LOCK_PATCH_STORE_DIFF_CHANGED",
            report: rendered,
        });
    }
    if options.fail_on_risk_escalation && report.risk_escalated {
        return Err(HubError::ModDependencyLockPatchStoreCorrupted {
            code: "MOD_DEPENDENCY_LOCK_PATCH_STORE_RISK_ESCALATION",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn audit_mod_dependency_lock_patch_store_cli(
    options: &ModDependencyLockPatchStoreAuditOptions,
) -> Result<(ModDependencyLockPatchStoreAuditReport, String), HubError> {
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let report = build_audit_report(
        &store_dir,
        options.max_risk,
        options.require_auto_applicable,
        options.fail_on_blocked,
    )
    .map_err(|msg| {
        store_failed_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_IO_ERROR",
            options.format,
            &msg,
        )
    })?;
    let rendered = render_audit_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "MOD_DEPENDENCY_LOCK_PATCH_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if report.integrity_status == ModDependencyLockPatchStoreIntegrityStatus::Corrupted
        || !report.policy_gate_passed
    {
        return Err(HubError::ModDependencyLockPatchStoreCorrupted {
            code: "MOD_DEPENDENCY_LOCK_PATCH_STORE_AUDIT_BLOCKED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn prune_mod_dependency_lock_patch_store_cli(
    options: &ModDependencyLockPatchStorePruneOptions,
) -> Result<(ModDependencyLockPatchStorePruneReport, String), HubError> {
    if options.max_history == 0 || options.max_history > MOD_DEPENDENCY_LOCK_PATCH_MAX_HISTORY_LIMIT
    {
        return Err(store_failed_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_INVALID_CONFIG",
            options.format,
            &format!(
                "--max-history must be in 1..={MOD_DEPENDENCY_LOCK_PATCH_MAX_HISTORY_LIMIT}, got {}",
                options.max_history
            ),
        ));
    }
    if options.max_quarantine == 0
        || options.max_quarantine > MOD_DEPENDENCY_LOCK_PATCH_MAX_QUARANTINE_LIMIT
    {
        return Err(store_failed_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_INVALID_CONFIG",
            options.format,
            &format!(
                "--max-quarantine must be in 1..={MOD_DEPENDENCY_LOCK_PATCH_MAX_QUARANTINE_LIMIT}, got {}",
                options.max_quarantine
            ),
        ));
    }

    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }

    let report = execute_prune(&store_dir, options).map_err(|msg| {
        store_failed_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_PRUNE_FAILED",
            options.format,
            &msg,
        )
    })?;
    let rendered = render_prune_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "MOD_DEPENDENCY_LOCK_PATCH_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    Ok((report, rendered))
}

pub fn compute_mod_dependency_lock_patch_diff(
    before: &ModDependencyLockPatchSnapshot,
    after: &ModDependencyLockPatchSnapshot,
) -> Result<ModDependencyLockPatchDiff, String> {
    before.validate()?;
    after.validate()?;

    let before_map: BTreeMap<&str, &ModDependencyPatchOperation> = before
        .operations
        .iter()
        .map(|op| (op.mod_id.as_str(), op))
        .collect();
    let after_map: BTreeMap<&str, &ModDependencyPatchOperation> = after
        .operations
        .iter()
        .map(|op| (op.mod_id.as_str(), op))
        .collect();

    let mut all_ids = BTreeSet::new();
    for id in before_map.keys() {
        all_ids.insert(*id);
    }
    for id in after_map.keys() {
        all_ids.insert(*id);
    }

    let mut added_operation_count = 0usize;
    let mut removed_operation_count = 0usize;
    let mut modified_operation_count = 0usize;
    let mut unchanged_operation_count = 0usize;
    let mut operation_diffs = Vec::new();

    for mod_id in all_ids {
        match (before_map.get(mod_id), after_map.get(mod_id)) {
            (None, Some(after_op)) => {
                added_operation_count += 1;
                operation_diffs.push(ModDependencyPatchOperationDiff {
                    mod_id: mod_id.to_owned(),
                    kind: ModDependencyLockPatchDiffKind::Added,
                    before: None,
                    after: Some((*after_op).clone()),
                });
            }
            (Some(before_op), None) => {
                removed_operation_count += 1;
                operation_diffs.push(ModDependencyPatchOperationDiff {
                    mod_id: mod_id.to_owned(),
                    kind: ModDependencyLockPatchDiffKind::Removed,
                    before: Some((*before_op).clone()),
                    after: None,
                });
            }
            (Some(before_op), Some(after_op)) => {
                if before_op == after_op {
                    unchanged_operation_count += 1;
                } else {
                    modified_operation_count += 1;
                    operation_diffs.push(ModDependencyPatchOperationDiff {
                        mod_id: mod_id.to_owned(),
                        kind: ModDependencyLockPatchDiffKind::Modified,
                        before: Some((*before_op).clone()),
                        after: Some((*after_op).clone()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_DEPENDENCY_LOCK_PATCH_DIFF_DIGEST_DOMAIN);
    hasher.write_bytes(&before.snapshot_seq.to_le_bytes());
    hasher.write_bytes(&after.snapshot_seq.to_le_bytes());
    hash_str(&mut hasher, &before.patch_id);
    hash_str(&mut hasher, &after.patch_id);
    hash_str(&mut hasher, &before.payload_blake3_hex);
    hash_str(&mut hasher, &after.payload_blake3_hex);
    hasher.write_bytes(&[before.upgrade_audit.overall_risk.digest_tag()]);
    hasher.write_bytes(&[after.upgrade_audit.overall_risk.digest_tag()]);
    hasher.write_bytes(&[before.upgrade_audit.verdict.digest_tag()]);
    hasher.write_bytes(&[after.upgrade_audit.verdict.digest_tag()]);
    hash_len(&mut hasher, added_operation_count);
    hash_len(&mut hasher, removed_operation_count);
    hash_len(&mut hasher, modified_operation_count);
    hash_len(&mut hasher, unchanged_operation_count);
    hash_len(&mut hasher, operation_diffs.len());
    for item in &operation_diffs {
        hash_str(&mut hasher, &item.mod_id);
        hasher.write_bytes(&[item.kind.digest_tag()]);
        hash_opt_operation(&mut hasher, item.before.as_ref());
        hash_opt_operation(&mut hasher, item.after.as_ref());
    }
    let diff_blake3_hex = hash_to_hex(&hasher.finalize());

    Ok(ModDependencyLockPatchDiff {
        from_seq: before.snapshot_seq,
        to_seq: after.snapshot_seq,
        from_patch_id: before.patch_id.clone(),
        to_patch_id: after.patch_id.clone(),
        from_payload_blake3_hex: before.payload_blake3_hex.clone(),
        to_payload_blake3_hex: after.payload_blake3_hex.clone(),
        from_overall_risk: before.upgrade_audit.overall_risk,
        to_overall_risk: after.upgrade_audit.overall_risk,
        from_verdict: before.upgrade_audit.verdict,
        to_verdict: after.upgrade_audit.verdict,
        added_operation_count,
        removed_operation_count,
        modified_operation_count,
        unchanged_operation_count,
        operation_diffs,
        diff_blake3_hex,
    })
}

pub fn parse_mod_dependency_lock_patch_snapshot_str(
    input: &str,
) -> Result<ModDependencyLockPatchSnapshot, String> {
    if input.len() > MOD_DEPENDENCY_LOCK_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "snapshot payload size {} exceeds limit {MOD_DEPENDENCY_LOCK_PATCH_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let trimmed = input.trim_start();
    let snapshot = if trimmed.starts_with('{') {
        parse_snapshot_json_str(trimmed)?
    } else {
        parse_snapshot_ron_str(trimmed)?
    };
    snapshot.validate()?;
    Ok(snapshot)
}

fn run_inspect_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut format = ModDependencyLockPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(mod_dependency_lock_patch_store_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--store`",
                    )
                })?;
                store_dir = Some(PathBuf::from(value));
            }
            "--format" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--format`",
                    )
                })?;
                format = ModDependencyLockPatchStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_INVALID_FORMAT",
                        format,
                        &msg,
                    )
                })?;
            }
            "--json" => format = ModDependencyLockPatchStoreOutputFormat::Json,
            "--ron" => format = ModDependencyLockPatchStoreOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(store_failed_error(
                    "MOD_DEPENDENCY_LOCK_PATCH_STORE_UNKNOWN_FLAG",
                    format,
                    &format!(
                        "unknown flag `{other}` for `mod-dependency-lock-patch-store inspect`"
                    ),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_UNEXPECTED_ARG",
                        format,
                        &format!("unexpected positional argument `{positional}`"),
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    let store_dir = store_dir.ok_or_else(|| {
        store_failed_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_STORE",
            format,
            "missing required store directory path (pass `<store_dir>` or `--store <store_dir>`)",
        )
    })?;
    let (_, rendered) =
        inspect_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStoreInspectOptions {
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
    let mut format = ModDependencyLockPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(mod_dependency_lock_patch_store_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--store`",
                    )
                })?;
                store_dir = Some(PathBuf::from(value));
            }
            "--strict" => strict = true,
            "--seq" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--seq`",
                    )
                })?;
                let parsed = value.parse::<u64>().map_err(|_| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_INVALID_SEQUENCE",
                        format,
                        &format!("invalid `--seq` value `{value}` (expected integer >= 1)"),
                    )
                })?;
                if parsed == 0 {
                    return Err(store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_INVALID_SEQUENCE",
                        format,
                        "`--seq` must be >= 1",
                    ));
                }
                target_seq = Some(parsed);
            }
            "--format" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--format`",
                    )
                })?;
                format = ModDependencyLockPatchStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_INVALID_FORMAT",
                        format,
                        &msg,
                    )
                })?;
            }
            "--json" => format = ModDependencyLockPatchStoreOutputFormat::Json,
            "--ron" => format = ModDependencyLockPatchStoreOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(store_failed_error(
                    "MOD_DEPENDENCY_LOCK_PATCH_STORE_UNKNOWN_FLAG",
                    format,
                    &format!("unknown flag `{other}` for `mod-dependency-lock-patch-store verify`"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_UNEXPECTED_ARG",
                        format,
                        &format!("unexpected positional argument `{positional}`"),
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    let store_dir = store_dir.ok_or_else(|| {
        store_failed_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_STORE",
            format,
            "missing required store directory path (pass `<store_dir>` or `--store <store_dir>`)",
        )
    })?;
    let (_, rendered) =
        verify_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStoreVerifyOptions {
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
    let mut format = ModDependencyLockPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(mod_dependency_lock_patch_store_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--store`",
                    )
                })?;
                store_dir = Some(PathBuf::from(value));
            }
            "--from" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--from`",
                    )
                })?;
                let parsed = value.parse::<u64>().map_err(|_| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_INVALID_SEQUENCE",
                        format,
                        &format!("invalid `--from` value `{value}` (expected integer >= 1)"),
                    )
                })?;
                from_seq = Some(parsed);
            }
            "--to" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--to`",
                    )
                })?;
                let parsed = value.parse::<u64>().map_err(|_| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_INVALID_SEQUENCE",
                        format,
                        &format!("invalid `--to` value `{value}` (expected integer >= 1)"),
                    )
                })?;
                to_seq = Some(parsed);
            }
            "--fail-on-change" => fail_on_change = true,
            "--fail-on-risk-escalation" => fail_on_risk_escalation = true,
            "--format" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--format`",
                    )
                })?;
                format = ModDependencyLockPatchStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_INVALID_FORMAT",
                        format,
                        &msg,
                    )
                })?;
            }
            "--json" => format = ModDependencyLockPatchStoreOutputFormat::Json,
            "--ron" => format = ModDependencyLockPatchStoreOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(store_failed_error(
                    "MOD_DEPENDENCY_LOCK_PATCH_STORE_UNKNOWN_FLAG",
                    format,
                    &format!("unknown flag `{other}` for `mod-dependency-lock-patch-store diff`"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_UNEXPECTED_ARG",
                        format,
                        &format!("unexpected positional argument `{positional}`"),
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    let store_dir = store_dir.ok_or_else(|| {
        store_failed_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_STORE",
            format,
            "missing required store directory path (pass `<store_dir>` or `--store <store_dir>`)",
        )
    })?;
    let from_seq = from_seq.ok_or_else(|| {
        store_failed_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
            format,
            "missing required `--from <seq>` argument",
        )
    })?;
    let to_seq = to_seq.ok_or_else(|| {
        store_failed_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
            format,
            "missing required `--to <seq>` argument",
        )
    })?;
    let (_, rendered) =
        diff_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStoreDiffOptions {
            store_dir,
            from_seq,
            to_seq,
            fail_on_change,
            fail_on_risk_escalation,
            format,
            out_path,
        })?;
    Ok(rendered)
}

fn run_audit_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut max_risk: Option<ModDependencyRiskLevel> = None;
    let mut require_auto_applicable = false;
    let mut fail_on_blocked = false;
    let mut format = ModDependencyLockPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(mod_dependency_lock_patch_store_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--store`",
                    )
                })?;
                store_dir = Some(PathBuf::from(value));
            }
            "--max-risk" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--max-risk`",
                    )
                })?;
                let parsed = ModDependencyRiskLevel::parse_cli(value).map_err(|msg| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_INVALID_CONFIG",
                        format,
                        &msg,
                    )
                })?;
                max_risk = Some(parsed);
            }
            "--require-auto-applicable" => require_auto_applicable = true,
            "--fail-on-blocked" => fail_on_blocked = true,
            "--format" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--format`",
                    )
                })?;
                format = ModDependencyLockPatchStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_INVALID_FORMAT",
                        format,
                        &msg,
                    )
                })?;
            }
            "--json" => format = ModDependencyLockPatchStoreOutputFormat::Json,
            "--ron" => format = ModDependencyLockPatchStoreOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(store_failed_error(
                    "MOD_DEPENDENCY_LOCK_PATCH_STORE_UNKNOWN_FLAG",
                    format,
                    &format!("unknown flag `{other}` for `mod-dependency-lock-patch-store audit`"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_UNEXPECTED_ARG",
                        format,
                        &format!("unexpected positional argument `{positional}`"),
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    let store_dir = store_dir.ok_or_else(|| {
        store_failed_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_STORE",
            format,
            "missing required store directory path (pass `<store_dir>` or `--store <store_dir>`)",
        )
    })?;
    let (_, rendered) =
        audit_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStoreAuditOptions {
            store_dir,
            max_risk,
            require_auto_applicable,
            fail_on_blocked,
            format,
            out_path,
        })?;
    Ok(rendered)
}

fn run_prune_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut max_history = MOD_DEPENDENCY_LOCK_PATCH_DEFAULT_MAX_HISTORY;
    let mut max_quarantine = MOD_DEPENDENCY_LOCK_PATCH_DEFAULT_MAX_QUARANTINE;
    let mut clean_tmp = false;
    let mut dry_run = false;
    let mut format = ModDependencyLockPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(mod_dependency_lock_patch_store_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--store`",
                    )
                })?;
                store_dir = Some(PathBuf::from(value));
            }
            "--max-history" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--max-history`",
                    )
                })?;
                max_history = value.parse::<usize>().map_err(|_| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_INVALID_CONFIG",
                        format,
                        &format!("invalid `--max-history` value `{value}`"),
                    )
                })?;
            }
            "--max-quarantine" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--max-quarantine`",
                    )
                })?;
                max_quarantine = value.parse::<usize>().map_err(|_| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_INVALID_CONFIG",
                        format,
                        &format!("invalid `--max-quarantine` value `{value}`"),
                    )
                })?;
            }
            "--clean-tmp" => clean_tmp = true,
            "--dry-run" => dry_run = true,
            "--format" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--format`",
                    )
                })?;
                format = ModDependencyLockPatchStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_INVALID_FORMAT",
                        format,
                        &msg,
                    )
                })?;
            }
            "--json" => format = ModDependencyLockPatchStoreOutputFormat::Json,
            "--ron" => format = ModDependencyLockPatchStoreOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_ARG",
                        format,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(store_failed_error(
                    "MOD_DEPENDENCY_LOCK_PATCH_STORE_UNKNOWN_FLAG",
                    format,
                    &format!("unknown flag `{other}` for `mod-dependency-lock-patch-store prune`"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(store_failed_error(
                        "MOD_DEPENDENCY_LOCK_PATCH_STORE_UNEXPECTED_ARG",
                        format,
                        &format!("unexpected positional argument `{positional}`"),
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    let store_dir = store_dir.ok_or_else(|| {
        store_failed_error(
            "MOD_DEPENDENCY_LOCK_PATCH_STORE_MISSING_STORE",
            format,
            "missing required store directory path (pass `<store_dir>` or `--store <store_dir>`)",
        )
    })?;
    let (_, rendered) =
        prune_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStorePruneOptions {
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

fn build_inspect_report(
    store_dir: &Path,
) -> Result<ModDependencyLockPatchStoreInspectReport, String> {
    let active_path = store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_ACTIVE_FILE_NAME);
    let backup_path = store_dir.join(format!(
        "{MOD_DEPENDENCY_LOCK_PATCH_ACTIVE_FILE_NAME}{MOD_DEPENDENCY_LOCK_PATCH_BACKUP_SUFFIX}"
    ));
    let history_dir = store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_QUARANTINE_DIR_NAME);

    let mut issues = Vec::new();
    let active_present = active_path.exists();
    let mut active_valid = false;
    let mut active_summary = None;
    let mut active_error = None;
    if active_present {
        match load_and_validate_snapshot_file(&active_path) {
            Ok(snap) => {
                active_valid = true;
                active_summary = Some(snap.summary());
            }
            Err(err) => {
                issues.push(format!("active snapshot invalid: {err}"));
                active_error = Some(err);
            }
        }
    }

    let backup_present = backup_path.exists();
    let mut backup_valid = false;
    let mut backup_error = None;
    if backup_present {
        match load_and_validate_snapshot_file(&backup_path) {
            Ok(_) => backup_valid = true,
            Err(err) => {
                issues.push(format!("backup snapshot invalid: {err}"));
                backup_error = Some(err);
            }
        }
    }

    let mut history_items = Vec::new();
    let mut valid_history_count = 0usize;
    let mut corrupted_history_count = 0usize;
    if history_dir.exists() {
        for (file_seq, path) in list_history_entries(&history_dir)? {
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_owned();
            match load_and_validate_snapshot_file(&path) {
                Ok(snap) if snap.snapshot_seq == file_seq => {
                    valid_history_count += 1;
                    history_items.push(ModDependencyLockPatchStoreHistoryItem {
                        file_name,
                        file_seq,
                        valid: true,
                        summary: Some(snap.summary()),
                        error: None,
                    });
                }
                Ok(snap) => {
                    corrupted_history_count += 1;
                    let msg = format!(
                        "history file `{file_name}` sequence mismatch: filename seq={file_seq}, payload seq={}",
                        snap.snapshot_seq
                    );
                    issues.push(msg.clone());
                    history_items.push(ModDependencyLockPatchStoreHistoryItem {
                        file_name,
                        file_seq,
                        valid: false,
                        summary: None,
                        error: Some(msg),
                    });
                }
                Err(err) => {
                    corrupted_history_count += 1;
                    issues.push(format!("history file `{file_name}` invalid: {err}"));
                    history_items.push(ModDependencyLockPatchStoreHistoryItem {
                        file_name,
                        file_seq,
                        valid: false,
                        summary: None,
                        error: Some(err),
                    });
                }
            }
        }
    }

    let quarantine_files = list_quarantine_file_names(&quarantine_dir)?;
    let residual_tmp_files = list_residual_tmp_files(store_dir)?;

    let integrity_status = if !active_present
        && !backup_present
        && history_items.is_empty()
        && quarantine_files.is_empty()
    {
        ModDependencyLockPatchStoreIntegrityStatus::Empty
    } else if !issues.is_empty() || (history_items.is_empty() && !active_present) {
        ModDependencyLockPatchStoreIntegrityStatus::Corrupted
    } else if !active_present && !history_items.is_empty() {
        issues.push("active snapshot missing while history files exist".to_owned());
        ModDependencyLockPatchStoreIntegrityStatus::Corrupted
    } else {
        ModDependencyLockPatchStoreIntegrityStatus::Healthy
    };

    let mut report = ModDependencyLockPatchStoreInspectReport {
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
) -> Result<(ModDependencyLockPatchStoreVerifyReport, bool), String> {
    let active_path = store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_ACTIVE_FILE_NAME);
    let backup_path = store_dir.join(format!(
        "{MOD_DEPENDENCY_LOCK_PATCH_ACTIVE_FILE_NAME}{MOD_DEPENDENCY_LOCK_PATCH_BACKUP_SUFFIX}"
    ));
    let history_dir = store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_QUARANTINE_DIR_NAME);

    let quarantine_files = list_quarantine_file_names(&quarantine_dir)?;
    let residual_tmp_files = list_residual_tmp_files(store_dir)?;

    let mut checked_file_count = 0usize;
    let mut valid_file_count = 0usize;
    let mut failed_file_count = 0usize;
    let mut issues = Vec::new();
    let mut missing_target = false;

    if let Some(seq) = target_seq {
        let hist_path = history_dir.join(mod_dependency_lock_patch_history_file_name(seq));
        if hist_path.exists() {
            checked_file_count += 1;
            match load_and_validate_snapshot_file(&hist_path) {
                Ok(snap) if snap.snapshot_seq == seq => valid_file_count += 1,
                Ok(snap) => {
                    failed_file_count += 1;
                    issues.push(format!(
                        "history seq {seq} payload snapshot_seq mismatch: got {}",
                        snap.snapshot_seq
                    ));
                }
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("history seq {seq} invalid: {err}"));
                }
            }
        } else if active_path.exists() {
            checked_file_count += 1;
            match load_and_validate_snapshot_file(&active_path) {
                Ok(snap) if snap.snapshot_seq == seq => valid_file_count += 1,
                Ok(_) => {
                    missing_target = true;
                    issues.push(format!("snapshot sequence {seq} not found in store"));
                }
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!(
                        "active snapshot invalid while searching seq {seq}: {err}"
                    ));
                }
            }
        } else {
            missing_target = true;
            issues.push(format!("snapshot sequence {seq} not found in store"));
        }
    } else {
        let mut active_seq: Option<u64> = None;
        if active_path.exists() {
            checked_file_count += 1;
            match load_and_validate_snapshot_file(&active_path) {
                Ok(snap) => {
                    valid_file_count += 1;
                    active_seq = Some(snap.snapshot_seq);
                }
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("active snapshot invalid: {err}"));
                }
            }
        } else if strict {
            issues.push("strict mode: active snapshot file is missing".to_owned());
        }

        if backup_path.exists() {
            checked_file_count += 1;
            match load_and_validate_snapshot_file(&backup_path) {
                Ok(_) => valid_file_count += 1,
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("backup snapshot invalid: {err}"));
                }
            }
        }

        let mut max_history_seq: Option<u64> = None;
        if history_dir.exists() {
            for (file_seq, path) in list_history_entries(&history_dir)? {
                checked_file_count += 1;
                let file_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default();
                match load_and_validate_snapshot_file(&path) {
                    Ok(snap) if snap.snapshot_seq == file_seq => {
                        valid_file_count += 1;
                        max_history_seq =
                            Some(max_history_seq.map_or(file_seq, |m| m.max(file_seq)));
                    }
                    Ok(snap) => {
                        failed_file_count += 1;
                        issues.push(format!(
                            "history file `{file_name}` sequence mismatch: filename={file_seq}, payload={}",
                            snap.snapshot_seq
                        ));
                    }
                    Err(err) => {
                        failed_file_count += 1;
                        issues.push(format!("history file `{file_name}` invalid: {err}"));
                    }
                }
            }
        }

        if strict {
            if let (Some(a_seq), Some(h_seq)) = (active_seq, max_history_seq)
                && a_seq != h_seq
            {
                issues.push(format!(
                    "strict mode: active snapshot seq {a_seq} does not match latest history seq {h_seq}"
                ));
            }
            if !quarantine_files.is_empty() {
                issues.push(format!(
                    "strict mode: found {} quarantine file(s)",
                    quarantine_files.len()
                ));
            }
            if !residual_tmp_files.is_empty() {
                issues.push(format!(
                    "strict mode: found {} residual temporary file(s)",
                    residual_tmp_files.len()
                ));
            }
        }
    }

    let verified = !missing_target && failed_file_count == 0 && issues.is_empty();
    let mut report = ModDependencyLockPatchStoreVerifyReport {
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
    max_risk: Option<ModDependencyRiskLevel>,
    require_auto_applicable: bool,
    fail_on_blocked: bool,
) -> Result<ModDependencyLockPatchStoreAuditReport, String> {
    let active_path = store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_ACTIVE_FILE_NAME);
    let history_dir = store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_QUARANTINE_DIR_NAME);

    let mut issues = Vec::new();
    let mut gate_violations = Vec::new();

    let mut active_summary = None;
    let mut active_snap_opt = None;
    if active_path.exists() {
        match load_and_validate_snapshot_file(&active_path) {
            Ok(snap) => {
                active_summary = Some(snap.summary());
                active_snap_opt = Some(snap);
            }
            Err(err) => issues.push(format!("active snapshot invalid: {err}")),
        }
    }

    let mut valid_snapshots = Vec::new();
    let mut total_history_count = 0usize;
    let mut corrupted_history_count = 0usize;
    if history_dir.exists() {
        for (file_seq, path) in list_history_entries(&history_dir)? {
            total_history_count += 1;
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            match load_and_validate_snapshot_file(&path) {
                Ok(snap) if snap.snapshot_seq == file_seq => valid_snapshots.push(snap),
                Ok(snap) => {
                    corrupted_history_count += 1;
                    issues.push(format!(
                        "history file `{file_name}` sequence mismatch: filename={file_seq}, payload={}",
                        snap.snapshot_seq
                    ));
                }
                Err(err) => {
                    corrupted_history_count += 1;
                    issues.push(format!("history file `{file_name}` invalid: {err}"));
                }
            }
        }
    }
    valid_snapshots.sort_by_key(|s| s.snapshot_seq);

    let mut transitions = Vec::new();
    for pair in valid_snapshots.windows(2) {
        let diff = compute_mod_dependency_lock_patch_diff(&pair[0], &pair[1])?;
        transitions.push(ModDependencyLockPatchStoreAuditTransition {
            from_seq: diff.from_seq,
            to_seq: diff.to_seq,
            from_patch_id: diff.from_patch_id.clone(),
            to_patch_id: diff.to_patch_id.clone(),
            from_overall_risk: diff.from_overall_risk,
            to_overall_risk: diff.to_overall_risk,
            from_verdict: diff.from_verdict,
            to_verdict: diff.to_verdict,
            added_operation_count: diff.added_operation_count,
            removed_operation_count: diff.removed_operation_count,
            modified_operation_count: diff.modified_operation_count,
            risk_escalated: diff.has_risk_escalation(),
            diff_blake3_hex: diff.diff_blake3_hex,
        });
    }

    // Evaluate upgrade policy gate against the active snapshot (or latest valid history snapshot).
    let gate_target = active_snap_opt.as_ref().or_else(|| valid_snapshots.last());
    if let Some(snap) = gate_target {
        if let Some(limit) = max_risk
            && snap.upgrade_audit.overall_risk > limit
        {
            gate_violations.push(format!(
                "seq {} (`{}`) overall_risk `{}` exceeds --max-risk `{}`",
                snap.snapshot_seq,
                snap.patch_id,
                snap.upgrade_audit.overall_risk.as_str(),
                limit.as_str()
            ));
        }
        if require_auto_applicable && !snap.upgrade_audit.verdict.is_auto_applicable() {
            gate_violations.push(format!(
                "seq {} (`{}`) verdict `{}` is not auto-applicable",
                snap.snapshot_seq,
                snap.patch_id,
                snap.upgrade_audit.verdict.as_str()
            ));
        }
        if fail_on_blocked
            && (snap.upgrade_audit.overall_risk == ModDependencyRiskLevel::Blocked
                || snap.upgrade_audit.blocked_count > 0
                || snap.upgrade_audit.verdict == ModDependencyUpgradeVerdict::Reject)
        {
            gate_violations.push(format!(
                "seq {} (`{}`) is blocked/rejected (overall_risk=`{}`, blocked_count={}, verdict=`{}`)",
                snap.snapshot_seq,
                snap.patch_id,
                snap.upgrade_audit.overall_risk.as_str(),
                snap.upgrade_audit.blocked_count,
                snap.upgrade_audit.verdict.as_str()
            ));
        }
    }

    let quarantine_files = list_quarantine_file_names(&quarantine_dir)?;
    let integrity_status = if active_summary.is_none()
        && total_history_count == 0
        && quarantine_files.is_empty()
        && issues.is_empty()
    {
        ModDependencyLockPatchStoreIntegrityStatus::Empty
    } else if !issues.is_empty() {
        ModDependencyLockPatchStoreIntegrityStatus::Corrupted
    } else {
        ModDependencyLockPatchStoreIntegrityStatus::Healthy
    };
    let policy_gate_passed = gate_violations.is_empty();

    let mut report = ModDependencyLockPatchStoreAuditReport {
        store_dir: normalize_display_path(store_dir),
        integrity_status,
        max_risk,
        require_auto_applicable,
        fail_on_blocked,
        policy_gate_passed,
        active_summary,
        total_history_count,
        valid_history_count: valid_snapshots.len(),
        corrupted_history_count,
        quarantine_file_count: quarantine_files.len(),
        transitions,
        gate_violations,
        issues,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_audit_report_digest(&report);
    Ok(report)
}

fn execute_prune(
    store_dir: &Path,
    options: &ModDependencyLockPatchStorePruneOptions,
) -> Result<ModDependencyLockPatchStorePruneReport, String> {
    let active_path = store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_ACTIVE_FILE_NAME);
    let history_dir = store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_QUARANTINE_DIR_NAME);

    let protected_active_seq = if active_path.exists() {
        load_and_validate_snapshot_file(&active_path)
            .ok()
            .map(|s| s.snapshot_seq)
    } else {
        None
    };

    let mut pruned_history_files = Vec::new();
    let mut retained_history_count = 0usize;
    if history_dir.exists() {
        let mut entries = list_history_entries(&history_dir)?;
        entries.sort_by_key(|(seq, _)| std::cmp::Reverse(*seq));
        let mut kept_seqs = BTreeSet::new();
        if let Some(active_seq) = protected_active_seq
            && entries.iter().any(|(seq, _)| *seq == active_seq)
        {
            kept_seqs.insert(active_seq);
        }
        for (seq, _) in &entries {
            if kept_seqs.len() >= options.max_history {
                break;
            }
            kept_seqs.insert(*seq);
        }
        entries.sort_by_key(|(seq, _)| *seq);
        for (seq, path) in entries {
            if kept_seqs.contains(&seq) {
                retained_history_count += 1;
            } else {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_owned();
                if !options.dry_run {
                    fs::remove_file(&path).map_err(|e| {
                        format!(
                            "failed to remove history file `{}`: {e}",
                            normalize_display_path(&path)
                        )
                    })?;
                }
                pruned_history_files.push(name);
            }
        }
    }

    let mut pruned_quarantine_files = Vec::new();
    let mut retained_quarantine_count = 0usize;
    if quarantine_dir.exists() {
        let mut q_names = list_quarantine_file_names(&quarantine_dir)?;
        q_names.sort();
        if q_names.len() > options.max_quarantine {
            let drop_count = q_names.len() - options.max_quarantine;
            for name in q_names.iter().take(drop_count) {
                let target = quarantine_dir.join(name);
                if !options.dry_run {
                    fs::remove_file(&target).map_err(|e| {
                        format!(
                            "failed to remove quarantine file `{}`: {e}",
                            normalize_display_path(&target)
                        )
                    })?;
                }
                pruned_quarantine_files.push(name.clone());
            }
            retained_quarantine_count = options.max_quarantine;
        } else {
            retained_quarantine_count = q_names.len();
        }
    }

    let mut cleaned_tmp_files = Vec::new();
    if options.clean_tmp {
        for rel_path in list_residual_tmp_files(store_dir)? {
            let full = store_dir.join(&rel_path);
            if !options.dry_run {
                fs::remove_file(&full).map_err(|e| {
                    format!(
                        "failed to remove temp file `{}`: {e}",
                        normalize_display_path(&full)
                    )
                })?;
            }
            cleaned_tmp_files.push(rel_path);
        }
    }

    let mut report = ModDependencyLockPatchStorePruneReport {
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

fn load_snapshot_for_seq(
    store_dir: &Path,
    seq: u64,
    format: ModDependencyLockPatchStoreOutputFormat,
) -> Result<ModDependencyLockPatchSnapshot, HubError> {
    let history_path = store_dir
        .join(MOD_DEPENDENCY_LOCK_PATCH_HISTORY_DIR_NAME)
        .join(mod_dependency_lock_patch_history_file_name(seq));
    if history_path.exists() {
        let snap = load_and_validate_snapshot_file(&history_path).map_err(|msg| {
            store_corrupted_error(
                "MOD_DEPENDENCY_LOCK_PATCH_STORE_SNAPSHOT_CORRUPTED",
                format,
                &format!("history seq {seq} corrupted: {msg}"),
            )
        })?;
        if snap.snapshot_seq != seq {
            return Err(store_corrupted_error(
                "MOD_DEPENDENCY_LOCK_PATCH_STORE_SEQ_MISMATCH",
                format,
                &format!(
                    "history seq {seq} file contains mismatched snapshot_seq {}",
                    snap.snapshot_seq
                ),
            ));
        }
        return Ok(snap);
    }

    let active_path = store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_ACTIVE_FILE_NAME);
    if active_path.exists() {
        let snap = load_and_validate_snapshot_file(&active_path).map_err(|msg| {
            store_corrupted_error(
                "MOD_DEPENDENCY_LOCK_PATCH_STORE_SNAPSHOT_CORRUPTED",
                format,
                &format!("active snapshot corrupted: {msg}"),
            )
        })?;
        if snap.snapshot_seq == seq {
            return Ok(snap);
        }
    }

    Err(store_not_found_error(
        "MOD_DEPENDENCY_LOCK_PATCH_STORE_SEQ_NOT_FOUND",
        format,
        &format!("snapshot sequence {seq} not found in store"),
    ))
}

fn load_and_validate_snapshot_file(path: &Path) -> Result<ModDependencyLockPatchSnapshot, String> {
    let bytes = fs::read(path)
        .map_err(|e| format!("failed to read `{}`: {e}", normalize_display_path(path)))?;
    if bytes.len() > MOD_DEPENDENCY_LOCK_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "file `{}` size {} exceeds limit {MOD_DEPENDENCY_LOCK_PATCH_MAX_PAYLOAD_BYTES}",
            normalize_display_path(path),
            bytes.len()
        ));
    }
    let text = String::from_utf8(bytes).map_err(|e| {
        format!(
            "file `{}` is not valid UTF-8: {e}",
            normalize_display_path(path)
        )
    })?;
    parse_mod_dependency_lock_patch_snapshot_str(&text)
}

fn resolve_store_dir(path: &Path) -> PathBuf {
    let nested = path.join(MOD_DEPENDENCY_LOCK_PATCH_STORE_DIR_NAME);
    if nested.exists() {
        return nested;
    }
    if path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == MOD_DEPENDENCY_LOCK_PATCH_STORE_DIR_NAME)
    {
        return path.to_path_buf();
    }
    if path
        .join(MOD_DEPENDENCY_LOCK_PATCH_ACTIVE_FILE_NAME)
        .exists()
        || path
            .join(MOD_DEPENDENCY_LOCK_PATCH_HISTORY_DIR_NAME)
            .exists()
    {
        return path.to_path_buf();
    }
    nested
}

fn list_history_entries(history_dir: &Path) -> Result<Vec<(u64, PathBuf)>, String> {
    if !history_dir.exists() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(history_dir).map_err(|e| {
        format!(
            "failed to read history dir `{}`: {e}",
            normalize_display_path(history_dir)
        )
    })? {
        let entry = entry.map_err(|e| format!("failed to read history entry: {e}"))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(seq) = parse_mod_dependency_lock_patch_history_sequence(name) {
            entries.push((seq, path));
        }
    }
    entries.sort_by_key(|(seq, _)| *seq);
    Ok(entries)
}

fn list_quarantine_file_names(quarantine_dir: &Path) -> Result<Vec<String>, String> {
    if !quarantine_dir.exists() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(quarantine_dir).map_err(|e| {
        format!(
            "failed to read quarantine dir `{}`: {e}",
            normalize_display_path(quarantine_dir)
        )
    })? {
        let entry = entry.map_err(|e| format!("failed to read quarantine entry: {e}"))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && !name.ends_with(MOD_DEPENDENCY_LOCK_PATCH_TEMP_SUFFIX)
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

fn list_residual_tmp_files(store_dir: &Path) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let dirs = [
        (String::new(), store_dir.to_path_buf()),
        (
            format!("{MOD_DEPENDENCY_LOCK_PATCH_HISTORY_DIR_NAME}/"),
            store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_HISTORY_DIR_NAME),
        ),
        (
            format!("{MOD_DEPENDENCY_LOCK_PATCH_QUARANTINE_DIR_NAME}/"),
            store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_QUARANTINE_DIR_NAME),
        ),
    ];
    for (prefix, dir) in dirs {
        if !dir.exists() {
            continue;
        }
        for entry in fs::read_dir(&dir).map_err(|e| {
            format!(
                "failed to read directory `{}`: {e}",
                normalize_display_path(&dir)
            )
        })? {
            let entry = entry.map_err(|e| format!("failed to read directory entry: {e}"))?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && name.ends_with(MOD_DEPENDENCY_LOCK_PATCH_TEMP_SUFFIX)
            {
                out.push(format!("{prefix}{name}"));
            }
        }
    }
    out.sort();
    Ok(out)
}

fn write_report_file_atomic(out_path: &Path, rendered: &str) -> Result<(), String> {
    let mut normalized = rendered.replace("\r\n", "\n");
    if !normalized.ends_with('\n') {
        normalized.push('\n');
    }
    write_file_atomic(out_path, normalized.as_bytes())
}

fn write_file_atomic(target_path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = target_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create parent directory `{}`: {e}",
                normalize_display_path(parent)
            )
        })?;
    }
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            format!(
                "invalid output file path `{}`",
                normalize_display_path(target_path)
            )
        })?;
    let counter = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let temp_name = format!(".{file_name}.{pid}.{counter}{MOD_DEPENDENCY_LOCK_PATCH_TEMP_SUFFIX}");
    let temp_path = target_path.with_file_name(temp_name);

    let write_res = (|| -> Result<(), String> {
        let mut file = fs::File::create(&temp_path).map_err(|e| {
            format!(
                "failed to create temp file `{}`: {e}",
                normalize_display_path(&temp_path)
            )
        })?;
        file.write_all(bytes).map_err(|e| {
            format!(
                "failed to write temp file `{}`: {e}",
                normalize_display_path(&temp_path)
            )
        })?;
        file.sync_all().map_err(|e| {
            format!(
                "failed to sync temp file `{}`: {e}",
                normalize_display_path(&temp_path)
            )
        })?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&temp_path, target_path) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "failed to rename `{}` to `{}`: {err}",
            normalize_display_path(&temp_path),
            normalize_display_path(target_path)
        ));
    }
    Ok(())
}

fn detect_requested_format(args: &[String]) -> ModDependencyLockPatchStoreOutputFormat {
    let mut format = ModDependencyLockPatchStoreOutputFormat::Text;
    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--json" => format = ModDependencyLockPatchStoreOutputFormat::Json,
            "--ron" => format = ModDependencyLockPatchStoreOutputFormat::Ron,
            "--format" => {
                if let Some(val) = args.get(idx + 1)
                    && let Ok(parsed) = ModDependencyLockPatchStoreOutputFormat::parse(val)
                {
                    format = parsed;
                }
                idx += 1;
            }
            _ => {}
        }
        idx += 1;
    }
    format
}

fn store_corrupted_error(
    code: &'static str,
    format: ModDependencyLockPatchStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::ModDependencyLockPatchStoreCorrupted {
        code,
        report: render_error_report(
            code,
            EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_CORRUPTED,
            message,
            format,
        ),
    }
}

fn store_not_found_error(
    code: &'static str,
    format: ModDependencyLockPatchStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::ModDependencyLockPatchStoreNotFound {
        code,
        report: render_error_report(
            code,
            EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_NOT_FOUND,
            message,
            format,
        ),
    }
}

fn store_failed_error(
    code: &'static str,
    format: ModDependencyLockPatchStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::ModDependencyLockPatchStoreFailed {
        code,
        report: render_error_report(
            code,
            EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_FAILED,
            message,
            format,
        ),
    }
}

fn render_error_report(
    code: &str,
    exit_code: u8,
    message: &str,
    format: ModDependencyLockPatchStoreOutputFormat,
) -> String {
    match format {
        ModDependencyLockPatchStoreOutputFormat::Text => {
            format!("mod-dependency-lock-patch-store error [{code}] (exit {exit_code}): {message}")
        }
        ModDependencyLockPatchStoreOutputFormat::Json => {
            let mut root = BTreeMap::new();
            root.insert(
                "command".to_owned(),
                JsonValue::String("mod-dependency-lock-patch-store".to_owned()),
            );
            root.insert("error_code".to_owned(), JsonValue::String(code.to_owned()));
            root.insert("exit_code".to_owned(), JsonValue::U64(u64::from(exit_code)));
            root.insert("message".to_owned(), JsonValue::String(message.to_owned()));
            root.insert(
                "schema_version".to_owned(),
                JsonValue::U64(MOD_DEPENDENCY_LOCK_PATCH_CLI_JSON_SCHEMA_VERSION),
            );
            root.insert("status".to_owned(), JsonValue::String("failed".to_owned()));
            JsonValue::Object(root).to_pretty_string()
        }
        ModDependencyLockPatchStoreOutputFormat::Ron => {
            format!(
                "(\n    command: \"mod-dependency-lock-patch-store\",\n    status: \"failed\",\n    exit_code: {exit_code},\n    error_code: {},\n    message: {},\n)",
                ron_string(code),
                ron_string(message)
            )
        }
    }
}

// ============================================================================
// Validation & Digest Helpers
// ============================================================================

fn validate_patch_id(patch_id: &str) -> Result<(), String> {
    let bytes = patch_id.as_bytes();
    if bytes.len() < PATCH_ID_MIN_LEN || bytes.len() > PATCH_ID_MAX_LEN {
        return Err(format!(
            "patch_id `{patch_id}` length must be in {PATCH_ID_MIN_LEN}..={PATCH_ID_MAX_LEN}"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "patch_id `{patch_id}` must start with lowercase ASCII alphanumeric"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "patch_id `{patch_id}` contains invalid character (allowed: [a-z0-9._-])"
        ));
    }
    Ok(())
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
        .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "mod id `{id}` contains unsupported character (allowed: [a-z0-9._-])"
        ));
    }
    Ok(())
}

pub fn validate_mod_version(version: &str) -> Result<(), String> {
    if version.is_empty() || version.len() > 64 {
        return Err(format!("mod version `{version}` must be 1..=64 bytes"));
    }
    let (without_build, build_meta) = match version.split_once('+') {
        Some((head, build)) => (head, Some(build)),
        None => (version, None),
    };
    let (core, pre_release) = match without_build.split_once('-') {
        Some((head, pre)) => (head, Some(pre)),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major = parts
        .next()
        .ok_or_else(|| format!("mod version `{version}` is missing major segment"))?;
    let minor = parts
        .next()
        .ok_or_else(|| format!("mod version `{version}` is missing minor segment"))?;
    let patch = parts
        .next()
        .ok_or_else(|| format!("mod version `{version}` is missing patch segment"))?;
    if parts.next().is_some() {
        return Err(format!(
            "mod version `{version}` has more than 3 core SemVer segments"
        ));
    }
    for segment in [major, minor, patch] {
        if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "mod version `{version}` has non-numeric core segment `{segment}`"
            ));
        }
        if segment.len() > 1 && segment.starts_with('0') {
            return Err(format!(
                "mod version `{version}` has leading zero in core segment `{segment}`"
            ));
        }
        segment.parse::<u64>().map_err(|_| {
            format!("mod version `{version}` core segment `{segment}` overflows u64")
        })?;
    }
    if let Some(pre) = pre_release {
        validate_semver_suffix(version, pre, "pre-release")?;
    }
    if let Some(build) = build_meta {
        validate_semver_suffix(version, build, "build metadata")?;
    }
    Ok(())
}

fn validate_semver_suffix(version: &str, suffix: &str, label: &str) -> Result<(), String> {
    if suffix.is_empty() {
        return Err(format!("mod version `{version}` has empty {label} suffix"));
    }
    for ident in suffix.split('.') {
        if ident.is_empty()
            || !ident
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!(
                "mod version `{version}` has invalid {label} identifier `{ident}`"
            ));
        }
    }
    Ok(())
}

fn validate_digest_hex(value: &str, label: &str) -> Result<(), String> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "{label} must be a {DIGEST_HEX_LEN}-char lowercase hex digest"
        ));
    }
    Ok(())
}

fn validate_non_empty_text(value: &str, max_len: usize, label: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if value.len() > max_len {
        return Err(format!(
            "{label} length {} exceeds limit {max_len}",
            value.len()
        ));
    }
    Ok(())
}

fn hash_len(hasher: &mut Blake3Hasher, len: usize) {
    hasher.write_bytes(&(len as u64).to_le_bytes());
}

fn hash_str(hasher: &mut Blake3Hasher, value: &str) {
    hash_len(hasher, value.len());
    hasher.write_bytes(value.as_bytes());
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        None => hasher.write_bytes(&[0]),
        Some(s) => {
            hasher.write_bytes(&[1]);
            hash_str(hasher, s);
        }
    }
}

fn hash_operation(hasher: &mut Blake3Hasher, op: &ModDependencyPatchOperation) {
    hash_str(hasher, &op.mod_id);
    hasher.write_bytes(&[op.op_kind.digest_tag()]);
    hash_opt_str(hasher, op.from_version.as_deref());
    hash_opt_str(hasher, op.to_version.as_deref());
    hash_opt_str(hasher, op.from_artifact_blake3_hex.as_deref());
    hash_opt_str(hasher, op.to_artifact_blake3_hex.as_deref());
    hasher.write_bytes(&[op.risk_level.digest_tag()]);
    hash_str(hasher, &op.rationale);
}

fn hash_opt_operation(hasher: &mut Blake3Hasher, op: Option<&ModDependencyPatchOperation>) {
    match op {
        None => hasher.write_bytes(&[0]),
        Some(inner) => {
            hasher.write_bytes(&[1]);
            hash_operation(hasher, inner);
        }
    }
}

fn compute_inspect_report_digest(report: &ModDependencyLockPatchStoreInspectReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_DEPENDENCY_LOCK_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "inspect");
    hash_str(&mut h, &report.store_dir);
    hash_str(&mut h, report.integrity_status.as_str());
    h.write_bytes(&[
        u8::from(report.active_present),
        u8::from(report.active_valid),
    ]);
    if let Some(ref s) = report.active_summary {
        hash_str(&mut h, &s.content_blake3_hex);
    }
    h.write_bytes(&[
        u8::from(report.backup_present),
        u8::from(report.backup_valid),
    ]);
    hash_len(&mut h, report.history_items.len());
    for item in &report.history_items {
        hash_str(&mut h, &item.file_name);
        h.write_bytes(&item.file_seq.to_le_bytes());
        h.write_bytes(&[u8::from(item.valid)]);
        if let Some(ref s) = item.summary {
            hash_str(&mut h, &s.content_blake3_hex);
        }
    }
    hash_len(&mut h, report.quarantine_files.len());
    for q in &report.quarantine_files {
        hash_str(&mut h, q);
    }
    hash_len(&mut h, report.residual_tmp_files.len());
    for t in &report.residual_tmp_files {
        hash_str(&mut h, t);
    }
    hash_len(&mut h, report.issues.len());
    for issue in &report.issues {
        hash_str(&mut h, issue);
    }
    hash_to_hex(&h.finalize())
}

fn compute_verify_report_digest(report: &ModDependencyLockPatchStoreVerifyReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_DEPENDENCY_LOCK_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "verify");
    hash_str(&mut h, &report.store_dir);
    h.write_bytes(&[u8::from(report.strict), u8::from(report.verified)]);
    if let Some(seq) = report.target_seq {
        h.write_bytes(&[1]);
        h.write_bytes(&seq.to_le_bytes());
    } else {
        h.write_bytes(&[0]);
    }
    hash_len(&mut h, report.checked_file_count);
    hash_len(&mut h, report.valid_file_count);
    hash_len(&mut h, report.failed_file_count);
    hash_len(&mut h, report.quarantine_file_count);
    hash_len(&mut h, report.residual_tmp_count);
    hash_len(&mut h, report.issues.len());
    for issue in &report.issues {
        hash_str(&mut h, issue);
    }
    hash_to_hex(&h.finalize())
}

fn compute_diff_report_digest(report: &ModDependencyLockPatchStoreDiffReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_DEPENDENCY_LOCK_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "diff");
    hash_str(&mut h, &report.store_dir);
    h.write_bytes(&[
        u8::from(report.fail_on_change),
        u8::from(report.fail_on_risk_escalation),
        u8::from(report.changed),
        u8::from(report.risk_escalated),
    ]);
    hash_str(&mut h, &report.diff.diff_blake3_hex);
    hash_to_hex(&h.finalize())
}

fn compute_audit_report_digest(report: &ModDependencyLockPatchStoreAuditReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_DEPENDENCY_LOCK_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "audit");
    hash_str(&mut h, &report.store_dir);
    hash_str(&mut h, report.integrity_status.as_str());
    h.write_bytes(&[
        report
            .max_risk
            .map_or(0, ModDependencyRiskLevel::digest_tag),
        u8::from(report.require_auto_applicable),
        u8::from(report.fail_on_blocked),
        u8::from(report.policy_gate_passed),
    ]);
    hash_len(&mut h, report.total_history_count);
    hash_len(&mut h, report.valid_history_count);
    hash_len(&mut h, report.corrupted_history_count);
    hash_len(&mut h, report.quarantine_file_count);
    hash_len(&mut h, report.transitions.len());
    for tr in &report.transitions {
        hash_str(&mut h, &tr.diff_blake3_hex);
    }
    hash_len(&mut h, report.gate_violations.len());
    for v in &report.gate_violations {
        hash_str(&mut h, v);
    }
    hash_len(&mut h, report.issues.len());
    for issue in &report.issues {
        hash_str(&mut h, issue);
    }
    hash_to_hex(&h.finalize())
}

fn compute_prune_report_digest(report: &ModDependencyLockPatchStorePruneReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_DEPENDENCY_LOCK_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "prune");
    hash_str(&mut h, &report.store_dir);
    h.write_bytes(&[u8::from(report.dry_run), u8::from(report.clean_tmp)]);
    hash_len(&mut h, report.max_history);
    hash_len(&mut h, report.max_quarantine);
    if let Some(seq) = report.protected_active_seq {
        h.write_bytes(&[1]);
        h.write_bytes(&seq.to_le_bytes());
    } else {
        h.write_bytes(&[0]);
    }
    hash_len(&mut h, report.pruned_history_files.len());
    for f in &report.pruned_history_files {
        hash_str(&mut h, f);
    }
    hash_len(&mut h, report.retained_history_count);
    hash_len(&mut h, report.pruned_quarantine_files.len());
    for f in &report.pruned_quarantine_files {
        hash_str(&mut h, f);
    }
    hash_len(&mut h, report.retained_quarantine_count);
    hash_len(&mut h, report.cleaned_tmp_files.len());
    for f in &report.cleaned_tmp_files {
        hash_str(&mut h, f);
    }
    hash_to_hex(&h.finalize())
}

// ============================================================================
// Rendering (Text / JSON / RON, Pure LF)
// ============================================================================

fn summary_to_json_value(s: &ModDependencyLockPatchSummary) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert(
        "auto_applicable".to_owned(),
        JsonValue::Bool(s.auto_applicable),
    );
    obj.insert(
        "baseline_entry_count".to_owned(),
        JsonValue::U64(s.baseline_entry_count as u64),
    );
    obj.insert(
        "baseline_lock_blake3_hex".to_owned(),
        JsonValue::String(s.baseline_lock_blake3_hex.clone()),
    );
    obj.insert(
        "baseline_lock_version".to_owned(),
        JsonValue::String(s.baseline_lock_version.clone()),
    );
    obj.insert(
        "blocked_count".to_owned(),
        JsonValue::U64(u64::from(s.blocked_count)),
    );
    obj.insert(
        "breaking_risk_count".to_owned(),
        JsonValue::U64(u64::from(s.breaking_risk_count)),
    );
    obj.insert(
        "compatible_count".to_owned(),
        JsonValue::U64(u64::from(s.compatible_count)),
    );
    obj.insert(
        "content_blake3_hex".to_owned(),
        JsonValue::String(s.content_blake3_hex.clone()),
    );
    obj.insert(
        "finding_count".to_owned(),
        JsonValue::U64(s.finding_count as u64),
    );
    obj.insert(
        "minor_upgrade_count".to_owned(),
        JsonValue::U64(u64::from(s.minor_upgrade_count)),
    );
    obj.insert(
        "operation_count".to_owned(),
        JsonValue::U64(s.operation_count as u64),
    );
    obj.insert(
        "overall_risk".to_owned(),
        JsonValue::String(s.overall_risk.as_str().to_owned()),
    );
    obj.insert("patch_id".to_owned(), JsonValue::String(s.patch_id.clone()));
    obj.insert(
        "payload_blake3_hex".to_owned(),
        JsonValue::String(s.payload_blake3_hex.clone()),
    );
    obj.insert("snapshot_seq".to_owned(), JsonValue::U64(s.snapshot_seq));
    obj.insert(
        "verdict".to_owned(),
        JsonValue::String(s.verdict.as_str().to_owned()),
    );
    JsonValue::Object(obj)
}

fn operation_to_json_value(op: &ModDependencyPatchOperation) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert(
        "from_artifact_blake3_hex".to_owned(),
        op.from_artifact_blake3_hex
            .as_ref()
            .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
    );
    obj.insert(
        "from_version".to_owned(),
        op.from_version
            .as_ref()
            .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
    );
    obj.insert("mod_id".to_owned(), JsonValue::String(op.mod_id.clone()));
    obj.insert(
        "op_kind".to_owned(),
        JsonValue::String(op.op_kind.as_str().to_owned()),
    );
    obj.insert(
        "rationale".to_owned(),
        JsonValue::String(op.rationale.clone()),
    );
    obj.insert(
        "risk_level".to_owned(),
        JsonValue::String(op.risk_level.as_str().to_owned()),
    );
    obj.insert(
        "to_artifact_blake3_hex".to_owned(),
        op.to_artifact_blake3_hex
            .as_ref()
            .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
    );
    obj.insert(
        "to_version".to_owned(),
        op.to_version
            .as_ref()
            .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
    );
    JsonValue::Object(obj)
}

fn render_inspect_report(
    report: &ModDependencyLockPatchStoreInspectReport,
    format: ModDependencyLockPatchStoreOutputFormat,
) -> String {
    let exit_code =
        if report.integrity_status == ModDependencyLockPatchStoreIntegrityStatus::Corrupted {
            EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_CORRUPTED
        } else {
            EXIT_OK
        };
    let status_str = if exit_code == EXIT_OK { "ok" } else { "failed" };

    match format {
        ModDependencyLockPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "mod-dependency-lock-patch-store inspect");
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
            if let Some(ref s) = report.active_summary {
                let _ = writeln!(
                    out,
                    "active_snapshot: seq={} patch_id={} risk={} verdict={} ops={}",
                    s.snapshot_seq,
                    s.patch_id,
                    s.overall_risk.as_str(),
                    s.verdict.as_str(),
                    s.operation_count
                );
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
            let _ = writeln!(
                out,
                "quarantine_files: {} residual_tmp_files: {}",
                report.quarantine_files.len(),
                report.residual_tmp_files.len()
            );
            for issue in &report.issues {
                let _ = writeln!(out, "issue: {issue}");
            }
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        ModDependencyLockPatchStoreOutputFormat::Json => {
            let mut root = BTreeMap::new();
            root.insert(
                "active_error".to_owned(),
                report
                    .active_error
                    .as_ref()
                    .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
            );
            root.insert(
                "active_present".to_owned(),
                JsonValue::Bool(report.active_present),
            );
            root.insert(
                "active_summary".to_owned(),
                report
                    .active_summary
                    .as_ref()
                    .map_or(JsonValue::Null, summary_to_json_value),
            );
            root.insert(
                "active_valid".to_owned(),
                JsonValue::Bool(report.active_valid),
            );
            root.insert(
                "backup_error".to_owned(),
                report
                    .backup_error
                    .as_ref()
                    .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
            );
            root.insert(
                "backup_present".to_owned(),
                JsonValue::Bool(report.backup_present),
            );
            root.insert(
                "backup_valid".to_owned(),
                JsonValue::Bool(report.backup_valid),
            );
            root.insert(
                "command".to_owned(),
                JsonValue::String("mod-dependency-lock-patch-store inspect".to_owned()),
            );
            root.insert(
                "corrupted_history_count".to_owned(),
                JsonValue::U64(report.corrupted_history_count as u64),
            );
            root.insert("exit_code".to_owned(), JsonValue::U64(u64::from(exit_code)));
            root.insert(
                "history_items".to_owned(),
                JsonValue::Array(
                    report
                        .history_items
                        .iter()
                        .map(|item| {
                            let mut obj = BTreeMap::new();
                            obj.insert(
                                "error".to_owned(),
                                item.error
                                    .as_ref()
                                    .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
                            );
                            obj.insert(
                                "file_name".to_owned(),
                                JsonValue::String(item.file_name.clone()),
                            );
                            obj.insert("file_seq".to_owned(), JsonValue::U64(item.file_seq));
                            obj.insert(
                                "summary".to_owned(),
                                item.summary
                                    .as_ref()
                                    .map_or(JsonValue::Null, summary_to_json_value),
                            );
                            obj.insert("valid".to_owned(), JsonValue::Bool(item.valid));
                            JsonValue::Object(obj)
                        })
                        .collect(),
                ),
            );
            root.insert(
                "integrity_status".to_owned(),
                JsonValue::String(report.integrity_status.as_str().to_owned()),
            );
            root.insert(
                "issues".to_owned(),
                JsonValue::Array(
                    report
                        .issues
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
            root.insert(
                "quarantine_files".to_owned(),
                JsonValue::Array(
                    report
                        .quarantine_files
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
            root.insert(
                "report_blake3_hex".to_owned(),
                JsonValue::String(report.report_blake3_hex.clone()),
            );
            root.insert(
                "residual_tmp_files".to_owned(),
                JsonValue::Array(
                    report
                        .residual_tmp_files
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
            root.insert(
                "schema_version".to_owned(),
                JsonValue::U64(MOD_DEPENDENCY_LOCK_PATCH_CLI_JSON_SCHEMA_VERSION),
            );
            root.insert(
                "status".to_owned(),
                JsonValue::String(status_str.to_owned()),
            );
            root.insert(
                "store_dir".to_owned(),
                JsonValue::String(report.store_dir.clone()),
            );
            root.insert(
                "valid_history_count".to_owned(),
                JsonValue::U64(report.valid_history_count as u64),
            );
            JsonValue::Object(root).to_pretty_string()
        }
        ModDependencyLockPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(
                out,
                "    command: \"mod-dependency-lock-patch-store inspect\","
            );
            let _ = writeln!(out, "    status: {},", ron_string(status_str));
            let _ = writeln!(out, "    exit_code: {exit_code},");
            let _ = writeln!(out, "    store_dir: {},", ron_string(&report.store_dir));
            let _ = writeln!(
                out,
                "    integrity_status: {},",
                ron_string(report.integrity_status.as_str())
            );
            let _ = writeln!(out, "    active_present: {},", report.active_present);
            let _ = writeln!(out, "    active_valid: {},", report.active_valid);
            let _ = writeln!(out, "    backup_present: {},", report.backup_present);
            let _ = writeln!(out, "    backup_valid: {},", report.backup_valid);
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
            let _ = writeln!(
                out,
                "    report_blake3_hex: {},",
                ron_string(&report.report_blake3_hex)
            );
            out.push(')');
            out
        }
    }
}

fn render_verify_report(
    report: &ModDependencyLockPatchStoreVerifyReport,
    format: ModDependencyLockPatchStoreOutputFormat,
) -> String {
    let exit_code = if report.verified {
        EXIT_OK
    } else {
        EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_CORRUPTED
    };
    let status_str = if report.verified { "ok" } else { "failed" };

    match format {
        ModDependencyLockPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "mod-dependency-lock-patch-store verify");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "verified: {} (strict={}, checked={}, valid={}, failed={})",
                report.verified,
                report.strict,
                report.checked_file_count,
                report.valid_file_count,
                report.failed_file_count
            );
            for issue in &report.issues {
                let _ = writeln!(out, "issue: {issue}");
            }
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        ModDependencyLockPatchStoreOutputFormat::Json => {
            let mut root = BTreeMap::new();
            root.insert(
                "checked_file_count".to_owned(),
                JsonValue::U64(report.checked_file_count as u64),
            );
            root.insert(
                "command".to_owned(),
                JsonValue::String("mod-dependency-lock-patch-store verify".to_owned()),
            );
            root.insert("exit_code".to_owned(), JsonValue::U64(u64::from(exit_code)));
            root.insert(
                "failed_file_count".to_owned(),
                JsonValue::U64(report.failed_file_count as u64),
            );
            root.insert(
                "issues".to_owned(),
                JsonValue::Array(
                    report
                        .issues
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
            root.insert(
                "quarantine_file_count".to_owned(),
                JsonValue::U64(report.quarantine_file_count as u64),
            );
            root.insert(
                "report_blake3_hex".to_owned(),
                JsonValue::String(report.report_blake3_hex.clone()),
            );
            root.insert(
                "residual_tmp_count".to_owned(),
                JsonValue::U64(report.residual_tmp_count as u64),
            );
            root.insert(
                "schema_version".to_owned(),
                JsonValue::U64(MOD_DEPENDENCY_LOCK_PATCH_CLI_JSON_SCHEMA_VERSION),
            );
            root.insert(
                "status".to_owned(),
                JsonValue::String(status_str.to_owned()),
            );
            root.insert(
                "store_dir".to_owned(),
                JsonValue::String(report.store_dir.clone()),
            );
            root.insert("strict".to_owned(), JsonValue::Bool(report.strict));
            root.insert(
                "target_seq".to_owned(),
                report.target_seq.map_or(JsonValue::Null, JsonValue::U64),
            );
            root.insert(
                "valid_file_count".to_owned(),
                JsonValue::U64(report.valid_file_count as u64),
            );
            root.insert("verified".to_owned(), JsonValue::Bool(report.verified));
            JsonValue::Object(root).to_pretty_string()
        }
        ModDependencyLockPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(
                out,
                "    command: \"mod-dependency-lock-patch-store verify\","
            );
            let _ = writeln!(out, "    status: {},", ron_string(status_str));
            let _ = writeln!(out, "    exit_code: {exit_code},");
            let _ = writeln!(out, "    store_dir: {},", ron_string(&report.store_dir));
            let _ = writeln!(out, "    strict: {},", report.strict);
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
                "    report_blake3_hex: {},",
                ron_string(&report.report_blake3_hex)
            );
            out.push(')');
            out
        }
    }
}

fn render_diff_report(
    report: &ModDependencyLockPatchStoreDiffReport,
    format: ModDependencyLockPatchStoreOutputFormat,
) -> String {
    let blocked = (report.fail_on_change && report.changed)
        || (report.fail_on_risk_escalation && report.risk_escalated);
    let exit_code = if blocked {
        EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_CORRUPTED
    } else {
        EXIT_OK
    };
    let status_str = if blocked { "failed" } else { "ok" };

    match format {
        ModDependencyLockPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "mod-dependency-lock-patch-store diff");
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
                "changed: {} risk_escalated: {} risk: {} -> {} verdict: {} -> {}",
                report.changed,
                report.risk_escalated,
                report.diff.from_overall_risk.as_str(),
                report.diff.to_overall_risk.as_str(),
                report.diff.from_verdict.as_str(),
                report.diff.to_verdict.as_str()
            );
            let _ = writeln!(
                out,
                "operations: added={} removed={} modified={} unchanged={}",
                report.diff.added_operation_count,
                report.diff.removed_operation_count,
                report.diff.modified_operation_count,
                report.diff.unchanged_operation_count
            );
            let _ = writeln!(out, "diff_blake3_hex: {}", report.diff.diff_blake3_hex);
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        ModDependencyLockPatchStoreOutputFormat::Json => {
            let mut diff_obj = BTreeMap::new();
            diff_obj.insert(
                "added_operation_count".to_owned(),
                JsonValue::U64(report.diff.added_operation_count as u64),
            );
            diff_obj.insert(
                "diff_blake3_hex".to_owned(),
                JsonValue::String(report.diff.diff_blake3_hex.clone()),
            );
            diff_obj.insert(
                "from_overall_risk".to_owned(),
                JsonValue::String(report.diff.from_overall_risk.as_str().to_owned()),
            );
            diff_obj.insert(
                "from_patch_id".to_owned(),
                JsonValue::String(report.diff.from_patch_id.clone()),
            );
            diff_obj.insert(
                "from_payload_blake3_hex".to_owned(),
                JsonValue::String(report.diff.from_payload_blake3_hex.clone()),
            );
            diff_obj.insert("from_seq".to_owned(), JsonValue::U64(report.diff.from_seq));
            diff_obj.insert(
                "from_verdict".to_owned(),
                JsonValue::String(report.diff.from_verdict.as_str().to_owned()),
            );
            diff_obj.insert(
                "modified_operation_count".to_owned(),
                JsonValue::U64(report.diff.modified_operation_count as u64),
            );
            diff_obj.insert(
                "operation_diffs".to_owned(),
                JsonValue::Array(
                    report
                        .diff
                        .operation_diffs
                        .iter()
                        .map(|d| {
                            let mut obj = BTreeMap::new();
                            obj.insert(
                                "after".to_owned(),
                                d.after
                                    .as_ref()
                                    .map_or(JsonValue::Null, operation_to_json_value),
                            );
                            obj.insert(
                                "before".to_owned(),
                                d.before
                                    .as_ref()
                                    .map_or(JsonValue::Null, operation_to_json_value),
                            );
                            obj.insert(
                                "kind".to_owned(),
                                JsonValue::String(d.kind.as_str().to_owned()),
                            );
                            obj.insert("mod_id".to_owned(), JsonValue::String(d.mod_id.clone()));
                            JsonValue::Object(obj)
                        })
                        .collect(),
                ),
            );
            diff_obj.insert(
                "removed_operation_count".to_owned(),
                JsonValue::U64(report.diff.removed_operation_count as u64),
            );
            diff_obj.insert(
                "to_overall_risk".to_owned(),
                JsonValue::String(report.diff.to_overall_risk.as_str().to_owned()),
            );
            diff_obj.insert(
                "to_patch_id".to_owned(),
                JsonValue::String(report.diff.to_patch_id.clone()),
            );
            diff_obj.insert(
                "to_payload_blake3_hex".to_owned(),
                JsonValue::String(report.diff.to_payload_blake3_hex.clone()),
            );
            diff_obj.insert("to_seq".to_owned(), JsonValue::U64(report.diff.to_seq));
            diff_obj.insert(
                "to_verdict".to_owned(),
                JsonValue::String(report.diff.to_verdict.as_str().to_owned()),
            );
            diff_obj.insert(
                "unchanged_operation_count".to_owned(),
                JsonValue::U64(report.diff.unchanged_operation_count as u64),
            );

            let mut root = BTreeMap::new();
            root.insert("changed".to_owned(), JsonValue::Bool(report.changed));
            root.insert(
                "command".to_owned(),
                JsonValue::String("mod-dependency-lock-patch-store diff".to_owned()),
            );
            root.insert("diff".to_owned(), JsonValue::Object(diff_obj));
            root.insert("exit_code".to_owned(), JsonValue::U64(u64::from(exit_code)));
            root.insert(
                "fail_on_change".to_owned(),
                JsonValue::Bool(report.fail_on_change),
            );
            root.insert(
                "fail_on_risk_escalation".to_owned(),
                JsonValue::Bool(report.fail_on_risk_escalation),
            );
            root.insert(
                "report_blake3_hex".to_owned(),
                JsonValue::String(report.report_blake3_hex.clone()),
            );
            root.insert(
                "risk_escalated".to_owned(),
                JsonValue::Bool(report.risk_escalated),
            );
            root.insert(
                "schema_version".to_owned(),
                JsonValue::U64(MOD_DEPENDENCY_LOCK_PATCH_CLI_JSON_SCHEMA_VERSION),
            );
            root.insert(
                "status".to_owned(),
                JsonValue::String(status_str.to_owned()),
            );
            root.insert(
                "store_dir".to_owned(),
                JsonValue::String(report.store_dir.clone()),
            );
            JsonValue::Object(root).to_pretty_string()
        }
        ModDependencyLockPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(
                out,
                "    command: \"mod-dependency-lock-patch-store diff\","
            );
            let _ = writeln!(out, "    status: {},", ron_string(status_str));
            let _ = writeln!(out, "    exit_code: {exit_code},");
            let _ = writeln!(out, "    store_dir: {},", ron_string(&report.store_dir));
            let _ = writeln!(out, "    changed: {},", report.changed);
            let _ = writeln!(out, "    risk_escalated: {},", report.risk_escalated);
            let _ = writeln!(
                out,
                "    diff_blake3_hex: {},",
                ron_string(&report.diff.diff_blake3_hex)
            );
            let _ = writeln!(
                out,
                "    report_blake3_hex: {},",
                ron_string(&report.report_blake3_hex)
            );
            out.push(')');
            out
        }
    }
}

fn render_audit_report(
    report: &ModDependencyLockPatchStoreAuditReport,
    format: ModDependencyLockPatchStoreOutputFormat,
) -> String {
    let blocked = report.integrity_status == ModDependencyLockPatchStoreIntegrityStatus::Corrupted
        || !report.policy_gate_passed;
    let exit_code = if blocked {
        EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_CORRUPTED
    } else {
        EXIT_OK
    };
    let status_str = if blocked { "failed" } else { "ok" };

    match format {
        ModDependencyLockPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "mod-dependency-lock-patch-store audit");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "integrity_status: {} policy_gate_passed: {}",
                report.integrity_status.as_str(),
                report.policy_gate_passed
            );
            let _ = writeln!(
                out,
                "history: total={} valid={} corrupted={} transitions={}",
                report.total_history_count,
                report.valid_history_count,
                report.corrupted_history_count,
                report.transitions.len()
            );
            for v in &report.gate_violations {
                let _ = writeln!(out, "gate_violation: {v}");
            }
            for issue in &report.issues {
                let _ = writeln!(out, "issue: {issue}");
            }
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        ModDependencyLockPatchStoreOutputFormat::Json => {
            let mut root = BTreeMap::new();
            root.insert(
                "active_summary".to_owned(),
                report
                    .active_summary
                    .as_ref()
                    .map_or(JsonValue::Null, summary_to_json_value),
            );
            root.insert(
                "command".to_owned(),
                JsonValue::String("mod-dependency-lock-patch-store audit".to_owned()),
            );
            root.insert(
                "corrupted_history_count".to_owned(),
                JsonValue::U64(report.corrupted_history_count as u64),
            );
            root.insert("exit_code".to_owned(), JsonValue::U64(u64::from(exit_code)));
            root.insert(
                "fail_on_blocked".to_owned(),
                JsonValue::Bool(report.fail_on_blocked),
            );
            root.insert(
                "gate_violations".to_owned(),
                JsonValue::Array(
                    report
                        .gate_violations
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
            root.insert(
                "integrity_status".to_owned(),
                JsonValue::String(report.integrity_status.as_str().to_owned()),
            );
            root.insert(
                "issues".to_owned(),
                JsonValue::Array(
                    report
                        .issues
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
            root.insert(
                "max_risk".to_owned(),
                report.max_risk.map_or(JsonValue::Null, |r| {
                    JsonValue::String(r.as_str().to_owned())
                }),
            );
            root.insert(
                "policy_gate_passed".to_owned(),
                JsonValue::Bool(report.policy_gate_passed),
            );
            root.insert(
                "quarantine_file_count".to_owned(),
                JsonValue::U64(report.quarantine_file_count as u64),
            );
            root.insert(
                "report_blake3_hex".to_owned(),
                JsonValue::String(report.report_blake3_hex.clone()),
            );
            root.insert(
                "require_auto_applicable".to_owned(),
                JsonValue::Bool(report.require_auto_applicable),
            );
            root.insert(
                "schema_version".to_owned(),
                JsonValue::U64(MOD_DEPENDENCY_LOCK_PATCH_CLI_JSON_SCHEMA_VERSION),
            );
            root.insert(
                "status".to_owned(),
                JsonValue::String(status_str.to_owned()),
            );
            root.insert(
                "store_dir".to_owned(),
                JsonValue::String(report.store_dir.clone()),
            );
            root.insert(
                "total_history_count".to_owned(),
                JsonValue::U64(report.total_history_count as u64),
            );
            root.insert(
                "transitions".to_owned(),
                JsonValue::Array(
                    report
                        .transitions
                        .iter()
                        .map(|tr| {
                            let mut obj = BTreeMap::new();
                            obj.insert(
                                "added_operation_count".to_owned(),
                                JsonValue::U64(tr.added_operation_count as u64),
                            );
                            obj.insert(
                                "diff_blake3_hex".to_owned(),
                                JsonValue::String(tr.diff_blake3_hex.clone()),
                            );
                            obj.insert(
                                "from_overall_risk".to_owned(),
                                JsonValue::String(tr.from_overall_risk.as_str().to_owned()),
                            );
                            obj.insert(
                                "from_patch_id".to_owned(),
                                JsonValue::String(tr.from_patch_id.clone()),
                            );
                            obj.insert("from_seq".to_owned(), JsonValue::U64(tr.from_seq));
                            obj.insert(
                                "from_verdict".to_owned(),
                                JsonValue::String(tr.from_verdict.as_str().to_owned()),
                            );
                            obj.insert(
                                "modified_operation_count".to_owned(),
                                JsonValue::U64(tr.modified_operation_count as u64),
                            );
                            obj.insert(
                                "removed_operation_count".to_owned(),
                                JsonValue::U64(tr.removed_operation_count as u64),
                            );
                            obj.insert(
                                "risk_escalated".to_owned(),
                                JsonValue::Bool(tr.risk_escalated),
                            );
                            obj.insert(
                                "to_overall_risk".to_owned(),
                                JsonValue::String(tr.to_overall_risk.as_str().to_owned()),
                            );
                            obj.insert(
                                "to_patch_id".to_owned(),
                                JsonValue::String(tr.to_patch_id.clone()),
                            );
                            obj.insert("to_seq".to_owned(), JsonValue::U64(tr.to_seq));
                            obj.insert(
                                "to_verdict".to_owned(),
                                JsonValue::String(tr.to_verdict.as_str().to_owned()),
                            );
                            JsonValue::Object(obj)
                        })
                        .collect(),
                ),
            );
            root.insert(
                "valid_history_count".to_owned(),
                JsonValue::U64(report.valid_history_count as u64),
            );
            JsonValue::Object(root).to_pretty_string()
        }
        ModDependencyLockPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(
                out,
                "    command: \"mod-dependency-lock-patch-store audit\","
            );
            let _ = writeln!(out, "    status: {},", ron_string(status_str));
            let _ = writeln!(out, "    exit_code: {exit_code},");
            let _ = writeln!(out, "    store_dir: {},", ron_string(&report.store_dir));
            let _ = writeln!(
                out,
                "    integrity_status: {},",
                ron_string(report.integrity_status.as_str())
            );
            let _ = writeln!(
                out,
                "    policy_gate_passed: {},",
                report.policy_gate_passed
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
            let _ = writeln!(
                out,
                "    report_blake3_hex: {},",
                ron_string(&report.report_blake3_hex)
            );
            out.push(')');
            out
        }
    }
}

fn render_prune_report(
    report: &ModDependencyLockPatchStorePruneReport,
    format: ModDependencyLockPatchStoreOutputFormat,
) -> String {
    match format {
        ModDependencyLockPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "mod-dependency-lock-patch-store prune");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "dry_run: {} protected_active_seq: {:?}",
                report.dry_run, report.protected_active_seq
            );
            let _ = writeln!(
                out,
                "history: pruned={} retained={}",
                report.pruned_history_files.len(),
                report.retained_history_count
            );
            let _ = writeln!(
                out,
                "quarantine: pruned={} retained={}",
                report.pruned_quarantine_files.len(),
                report.retained_quarantine_count
            );
            let _ = writeln!(out, "cleaned_tmp_files: {}", report.cleaned_tmp_files.len());
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        ModDependencyLockPatchStoreOutputFormat::Json => {
            let mut root = BTreeMap::new();
            root.insert("clean_tmp".to_owned(), JsonValue::Bool(report.clean_tmp));
            root.insert(
                "cleaned_tmp_files".to_owned(),
                JsonValue::Array(
                    report
                        .cleaned_tmp_files
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
            root.insert(
                "command".to_owned(),
                JsonValue::String("mod-dependency-lock-patch-store prune".to_owned()),
            );
            root.insert("dry_run".to_owned(), JsonValue::Bool(report.dry_run));
            root.insert("exit_code".to_owned(), JsonValue::U64(u64::from(EXIT_OK)));
            root.insert(
                "max_history".to_owned(),
                JsonValue::U64(report.max_history as u64),
            );
            root.insert(
                "max_quarantine".to_owned(),
                JsonValue::U64(report.max_quarantine as u64),
            );
            root.insert(
                "protected_active_seq".to_owned(),
                report
                    .protected_active_seq
                    .map_or(JsonValue::Null, JsonValue::U64),
            );
            root.insert(
                "pruned_history_files".to_owned(),
                JsonValue::Array(
                    report
                        .pruned_history_files
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
            root.insert(
                "pruned_quarantine_files".to_owned(),
                JsonValue::Array(
                    report
                        .pruned_quarantine_files
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
            root.insert(
                "report_blake3_hex".to_owned(),
                JsonValue::String(report.report_blake3_hex.clone()),
            );
            root.insert(
                "retained_history_count".to_owned(),
                JsonValue::U64(report.retained_history_count as u64),
            );
            root.insert(
                "retained_quarantine_count".to_owned(),
                JsonValue::U64(report.retained_quarantine_count as u64),
            );
            root.insert(
                "schema_version".to_owned(),
                JsonValue::U64(MOD_DEPENDENCY_LOCK_PATCH_CLI_JSON_SCHEMA_VERSION),
            );
            root.insert("status".to_owned(), JsonValue::String("ok".to_owned()));
            root.insert(
                "store_dir".to_owned(),
                JsonValue::String(report.store_dir.clone()),
            );
            JsonValue::Object(root).to_pretty_string()
        }
        ModDependencyLockPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(
                out,
                "    command: \"mod-dependency-lock-patch-store prune\","
            );
            let _ = writeln!(out, "    status: \"ok\",");
            let _ = writeln!(out, "    exit_code: {EXIT_OK},");
            let _ = writeln!(out, "    store_dir: {},", ron_string(&report.store_dir));
            let _ = writeln!(out, "    dry_run: {},", report.dry_run);
            let _ = writeln!(
                out,
                "    retained_history_count: {},",
                report.retained_history_count
            );
            let _ = writeln!(
                out,
                "    retained_quarantine_count: {},",
                report.retained_quarantine_count
            );
            let _ = writeln!(
                out,
                "    report_blake3_hex: {},",
                ron_string(&report.report_blake3_hex)
            );
            out.push(')');
            out
        }
    }
}

fn ron_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn ron_opt_string(input: Option<&str>) -> String {
    match input {
        None => "None".to_owned(),
        Some(val) => format!("Some({})", ron_string(val)),
    }
}

// ============================================================================
// JSON Snapshot Parser
// ============================================================================

fn parse_snapshot_json_str(input: &str) -> Result<ModDependencyLockPatchSnapshot, String> {
    let parsed = ParsedJson::parse(input)?;
    let obj = parsed.as_object()?;

    let schema_version = json_req_u32(obj, "schema_version")?;
    let snapshot_seq = json_req_u64(obj, "snapshot_seq")?;
    let patch_id = json_req_str(obj, "patch_id")?.to_owned();
    let baseline_lock_version = json_req_str(obj, "baseline_lock_version")?.to_owned();
    let baseline_lock_blake3_hex = json_req_str(obj, "baseline_lock_blake3_hex")?.to_owned();
    let payload_blake3_hex = json_req_str(obj, "payload_blake3_hex")?.to_owned();
    let content_blake3_hex = json_req_str(obj, "content_blake3_hex")?.to_owned();

    let baseline_obj = obj
        .get("baseline_entries")
        .ok_or_else(|| "missing `baseline_entries` object".to_owned())?
        .as_object()?;
    let mut baseline_entries = BTreeMap::new();
    for (key, val) in baseline_obj {
        let eobj = val.as_object()?;
        let mut required_by = BTreeSet::new();
        let req_arr = eobj
            .get("required_by")
            .ok_or_else(|| format!("baseline entry `{key}` missing `required_by` array"))?
            .as_array()?;
        for r in req_arr {
            required_by.insert(r.as_str()?.to_owned());
        }
        baseline_entries.insert(
            key.clone(),
            ModDependencyLockEntry {
                mod_id: json_req_str(eobj, "mod_id")?.to_owned(),
                version: json_req_str(eobj, "version")?.to_owned(),
                artifact_blake3_hex: json_req_str(eobj, "artifact_blake3_hex")?.to_owned(),
                pinned: json_req_bool(eobj, "pinned")?,
                required_by,
            },
        );
    }

    let ops_arr = obj
        .get("operations")
        .ok_or_else(|| "missing `operations` array".to_owned())?
        .as_array()?;
    let mut operations = Vec::with_capacity(ops_arr.len());
    for item in ops_arr {
        let oobj = item.as_object()?;
        operations.push(ModDependencyPatchOperation {
            mod_id: json_req_str(oobj, "mod_id")?.to_owned(),
            op_kind: ModDependencyPatchOpKind::parse(json_req_str(oobj, "op_kind")?)?,
            from_version: json_opt_str(oobj, "from_version")?,
            to_version: json_opt_str(oobj, "to_version")?,
            from_artifact_blake3_hex: json_opt_str(oobj, "from_artifact_blake3_hex")?,
            to_artifact_blake3_hex: json_opt_str(oobj, "to_artifact_blake3_hex")?,
            risk_level: ModDependencyRiskLevel::parse(json_req_str(oobj, "risk_level")?)?,
            rationale: json_req_str(oobj, "rationale")?.to_owned(),
        });
    }

    let aobj = obj
        .get("upgrade_audit")
        .ok_or_else(|| "missing `upgrade_audit` object".to_owned())?
        .as_object()?;
    let findings_arr = aobj
        .get("findings")
        .ok_or_else(|| "missing `upgrade_audit.findings` array".to_owned())?
        .as_array()?;
    let mut findings = Vec::with_capacity(findings_arr.len());
    for f in findings_arr {
        findings.push(f.as_str()?.to_owned());
    }
    let upgrade_audit = ModDependencyUpgradeAudit {
        auditor_id: json_req_str(aobj, "auditor_id")?.to_owned(),
        audit_epoch: json_req_u64(aobj, "audit_epoch")?,
        overall_risk: ModDependencyRiskLevel::parse(json_req_str(aobj, "overall_risk")?)?,
        verdict: ModDependencyUpgradeVerdict::parse(json_req_str(aobj, "verdict")?)?,
        compatible_count: json_req_u32(aobj, "compatible_count")?,
        minor_upgrade_count: json_req_u32(aobj, "minor_upgrade_count")?,
        breaking_risk_count: json_req_u32(aobj, "breaking_risk_count")?,
        blocked_count: json_req_u32(aobj, "blocked_count")?,
        findings,
    };

    let tags_arr = obj
        .get("tags")
        .ok_or_else(|| "missing `tags` array".to_owned())?
        .as_array()?;
    let mut tags = BTreeSet::new();
    for t in tags_arr {
        tags.insert(t.as_str()?.to_owned());
    }

    let meta_obj = obj
        .get("metadata")
        .ok_or_else(|| "missing `metadata` object".to_owned())?
        .as_object()?;
    let mut metadata = BTreeMap::new();
    for (k, v) in meta_obj {
        metadata.insert(k.clone(), v.as_str()?.to_owned());
    }

    Ok(ModDependencyLockPatchSnapshot {
        schema_version,
        snapshot_seq,
        patch_id,
        baseline_lock_version,
        baseline_lock_blake3_hex,
        baseline_entries,
        operations,
        upgrade_audit,
        tags,
        metadata,
        payload_blake3_hex,
        content_blake3_hex,
    })
}

fn json_req_str<'a>(obj: &'a BTreeMap<String, ParsedJson>, key: &str) -> Result<&'a str, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing JSON field `{key}`"))?
        .as_str()
}

fn json_opt_str(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(ParsedJson::Null) => Ok(None),
        Some(ParsedJson::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("JSON field `{key}` must be string or null")),
    }
}

fn json_req_u64(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u64, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing JSON field `{key}`"))?
        .as_u64()
}

fn json_req_u32(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u32, String> {
    let val = json_req_u64(obj, key)?;
    u32::try_from(val).map_err(|_| format!("JSON field `{key}` value {val} overflows u32"))
}

fn json_req_bool(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<bool, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing JSON field `{key}`"))?
        .as_bool()
}

// ============================================================================
// RON Snapshot Parser (supports Some(...), None, structs, maps, lists)
// ============================================================================

#[derive(Debug, Clone)]
enum RonVal {
    Bool(bool),
    Uint(u64),
    Str(String),
    Ident(String),
    Option(Option<Box<RonVal>>),
    List(Vec<RonVal>),
    Map(Vec<(RonVal, RonVal)>),
    Struct(BTreeMap<String, RonVal>),
}

struct RonParser<'a> {
    src: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos + 1 < self.src.len()
                && self.src[self.pos] == b'/'
                && self.src[self.pos + 1] == b'/'
            {
                self.pos += 2;
                while self.pos < self.src.len() && self.src[self.pos] != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            if self.pos + 1 < self.src.len()
                && self.src[self.pos] == b'/'
                && self.src[self.pos + 1] == b'*'
            {
                self.pos += 2;
                let mut closed = false;
                while self.pos + 1 < self.src.len() {
                    if self.src[self.pos] == b'*' && self.src[self.pos + 1] == b'/' {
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

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<RonVal, String> {
        self.skip_ws_and_comments()?;
        if self.depth >= MAX_MOD_DEPENDENCY_LOCK_PATCH_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds limit {MAX_MOD_DEPENDENCY_LOCK_PATCH_RON_DEPTH}"
            ));
        }
        let byte = self
            .peek()
            .ok_or_else(|| "unexpected end of RON input".to_owned())?;
        match byte {
            b'"' => self.parse_string().map(RonVal::Str),
            b'(' => self.parse_struct(),
            b'[' => self.parse_list(),
            b'{' => self.parse_map(),
            b'0'..=b'9' => self.parse_uint().map(RonVal::Uint),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let ident = self.parse_ident()?;
                self.skip_ws_and_comments()?;
                match ident.as_str() {
                    "true" => Ok(RonVal::Bool(true)),
                    "false" => Ok(RonVal::Bool(false)),
                    "None" => Ok(RonVal::Option(None)),
                    "Some" => {
                        if self.peek() != Some(b'(') {
                            return Err("expected `(` after `Some` in RON".to_owned());
                        }
                        self.pos += 1;
                        self.depth += 1;
                        let inner = self.parse_value()?;
                        self.skip_ws_and_comments()?;
                        if self.peek() == Some(b',') {
                            self.pos += 1;
                            self.skip_ws_and_comments()?;
                        }
                        if self.peek() != Some(b')') {
                            return Err("expected `)` after `Some(...)` in RON".to_owned());
                        }
                        self.pos += 1;
                        self.depth -= 1;
                        Ok(RonVal::Option(Some(Box::new(inner))))
                    }
                    _ => {
                        if self.peek() == Some(b'(') {
                            self.parse_struct()
                        } else {
                            Ok(RonVal::Ident(ident))
                        }
                    }
                }
            }
            other => Err(format!(
                "unexpected byte 0x{other:02x} at RON offset {}",
                self.pos
            )),
        }
    }

    fn parse_struct(&mut self) -> Result<RonVal, String> {
        if self.peek() != Some(b'(') {
            return Err("expected `(` for RON struct".to_owned());
        }
        self.pos += 1;
        self.depth += 1;
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(RonVal::Struct(fields));
            }
            let key = self.parse_ident()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` after RON field `{key}`"));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if fields.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON struct field `{key}`"));
            }
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() != Some(b')') {
                return Err(format!("expected `,` or `)` after RON field `{key}`"));
            }
        }
    }

    fn parse_list(&mut self) -> Result<RonVal, String> {
        if self.peek() != Some(b'[') {
            return Err("expected `[` for RON list".to_owned());
        }
        self.pos += 1;
        self.depth += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(RonVal::List(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() != Some(b']') {
                return Err("expected `,` or `]` in RON list".to_owned());
            }
        }
    }

    fn parse_map(&mut self) -> Result<RonVal, String> {
        if self.peek() != Some(b'{') {
            return Err("expected `{` for RON map".to_owned());
        }
        self.pos += 1;
        self.depth += 1;
        let mut entries = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(RonVal::Map(entries));
            }
            let k = self.parse_value()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err("expected `:` after RON map key".to_owned());
            }
            self.pos += 1;
            let v = self.parse_value()?;
            entries.push((k, v));
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() != Some(b'}') {
                return Err("expected `,` or `}` in RON map".to_owned());
            }
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        self.skip_ws_and_comments()?;
        let start = self.pos;
        while self.pos < self.src.len()
            && (self.src[self.pos].is_ascii_alphanumeric() || self.src[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected identifier at RON offset {}", self.pos));
        }
        std::str::from_utf8(&self.src[start..self.pos])
            .map(str::to_owned)
            .map_err(|e| format!("invalid UTF-8 identifier: {e}"))
    }

    fn parse_uint(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while self.pos < self.src.len()
            && (self.src[self.pos].is_ascii_digit() || self.src[self.pos] == b'_')
        {
            self.pos += 1;
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|e| format!("invalid UTF-8 integer: {e}"))?
            .replace('_', "");
        raw.parse::<u64>()
            .map_err(|e| format!("invalid u64 `{raw}` in RON: {e}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected `\"` for RON string".to_owned());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                if self.pos >= self.src.len() {
                    return Err("unterminated escape sequence in RON string".to_owned());
                }
                let esc = self.src[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'0' => out.push('\0'),
                    b'u' => {
                        if self.peek() != Some(b'{') {
                            return Err("expected `{` in RON unicode escape".to_owned());
                        }
                        self.pos += 1;
                        let hex_start = self.pos;
                        while self.pos < self.src.len() && self.src[self.pos] != b'}' {
                            self.pos += 1;
                        }
                        if self.peek() != Some(b'}') {
                            return Err("unterminated unicode escape in RON string".to_owned());
                        }
                        let hex = std::str::from_utf8(&self.src[hex_start..self.pos])
                            .map_err(|_| "invalid unicode escape hex".to_owned())?;
                        self.pos += 1;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| format!("invalid unicode escape `\\u{{{hex}}}`"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| format!("invalid unicode scalar U+{code:04X}"))?;
                        out.push(ch);
                    }
                    other => {
                        return Err(format!(
                            "unsupported escape `\\{}` in RON string",
                            other as char
                        ));
                    }
                }
            } else {
                let start = self.pos - 1;
                while self.pos < self.src.len()
                    && self.src[self.pos] != b'"'
                    && self.src[self.pos] != b'\\'
                {
                    self.pos += 1;
                }
                let chunk = std::str::from_utf8(&self.src[start..self.pos])
                    .map_err(|e| format!("invalid UTF-8 in RON string: {e}"))?;
                out.push_str(chunk);
            }
        }
        Err("unterminated RON string".to_owned())
    }
}

fn parse_snapshot_ron_str(input: &str) -> Result<ModDependencyLockPatchSnapshot, String> {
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
    let patch_id = ron_take_str(&mut fields, "patch_id")?;
    let baseline_lock_version = ron_take_str(&mut fields, "baseline_lock_version")?;
    let baseline_lock_blake3_hex = ron_take_str(&mut fields, "baseline_lock_blake3_hex")?;
    let payload_blake3_hex = ron_take_str(&mut fields, "payload_blake3_hex")?;
    let content_blake3_hex = ron_take_str(&mut fields, "content_blake3_hex")?;

    let baseline_entries = match fields.remove("baseline_entries") {
        Some(RonVal::Map(entries)) => {
            let mut map = BTreeMap::new();
            for (k_val, v_val) in entries {
                let RonVal::Str(key) = k_val else {
                    return Err("baseline_entries key must be a string".to_owned());
                };
                let RonVal::Struct(mut efields) = v_val else {
                    return Err(format!("baseline_entries[`{key}`] must be a struct"));
                };
                let entry = ModDependencyLockEntry {
                    mod_id: ron_take_str(&mut efields, "mod_id")?,
                    version: ron_take_str(&mut efields, "version")?,
                    artifact_blake3_hex: ron_take_str(&mut efields, "artifact_blake3_hex")?,
                    pinned: ron_take_bool(&mut efields, "pinned")?,
                    required_by: ron_take_str_set(&mut efields, "required_by")?,
                };
                if !efields.is_empty() {
                    return Err(format!(
                        "unknown field(s) in baseline_entries[`{key}`]: {:?}",
                        efields.keys().collect::<Vec<_>>()
                    ));
                }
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
                let RonVal::Struct(mut ofields) = item else {
                    return Err("operation entry must be a RON struct".to_owned());
                };
                let op = ModDependencyPatchOperation {
                    mod_id: ron_take_str(&mut ofields, "mod_id")?,
                    op_kind: ModDependencyPatchOpKind::parse(&ron_take_enum(
                        &mut ofields,
                        "op_kind",
                    )?)?,
                    from_version: ron_take_opt_str(&mut ofields, "from_version")?,
                    to_version: ron_take_opt_str(&mut ofields, "to_version")?,
                    from_artifact_blake3_hex: ron_take_opt_str(
                        &mut ofields,
                        "from_artifact_blake3_hex",
                    )?,
                    to_artifact_blake3_hex: ron_take_opt_str(
                        &mut ofields,
                        "to_artifact_blake3_hex",
                    )?,
                    risk_level: ModDependencyRiskLevel::parse(&ron_take_enum(
                        &mut ofields,
                        "risk_level",
                    )?)?,
                    rationale: ron_take_str(&mut ofields, "rationale")?,
                };
                if !ofields.is_empty() {
                    return Err(format!(
                        "unknown field(s) in operation: {:?}",
                        ofields.keys().collect::<Vec<_>>()
                    ));
                }
                ops.push(op);
            }
            ops
        }
        _ => return Err("missing or invalid `operations` list in RON".to_owned()),
    };

    let upgrade_audit = match fields.remove("upgrade_audit") {
        Some(RonVal::Struct(mut afields)) => {
            let audit = ModDependencyUpgradeAudit {
                auditor_id: ron_take_str(&mut afields, "auditor_id")?,
                audit_epoch: ron_take_u64(&mut afields, "audit_epoch")?,
                overall_risk: ModDependencyRiskLevel::parse(&ron_take_enum(
                    &mut afields,
                    "overall_risk",
                )?)?,
                verdict: ModDependencyUpgradeVerdict::parse(&ron_take_enum(
                    &mut afields,
                    "verdict",
                )?)?,
                compatible_count: ron_take_u32(&mut afields, "compatible_count")?,
                minor_upgrade_count: ron_take_u32(&mut afields, "minor_upgrade_count")?,
                breaking_risk_count: ron_take_u32(&mut afields, "breaking_risk_count")?,
                blocked_count: ron_take_u32(&mut afields, "blocked_count")?,
                findings: ron_take_str_vec(&mut afields, "findings")?,
            };
            if !afields.is_empty() {
                return Err(format!(
                    "unknown field(s) in upgrade_audit: {:?}",
                    afields.keys().collect::<Vec<_>>()
                ));
            }
            audit
        }
        _ => return Err("missing or invalid `upgrade_audit` struct in RON".to_owned()),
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
            "unknown field(s) in snapshot: {:?}",
            fields.keys().collect::<Vec<_>>()
        ));
    }

    Ok(ModDependencyLockPatchSnapshot {
        schema_version,
        snapshot_seq,
        patch_id,
        baseline_lock_version,
        baseline_lock_blake3_hex,
        baseline_entries,
        operations,
        upgrade_audit,
        tags,
        metadata,
        payload_blake3_hex,
        content_blake3_hex,
    })
}

fn ron_take_str(fields: &mut BTreeMap<String, RonVal>, key: &str) -> Result<String, String> {
    match fields.remove(key) {
        Some(RonVal::Str(s)) => Ok(s),
        _ => Err(format!("missing or non-string RON field `{key}`")),
    }
}

fn ron_take_opt_str(
    fields: &mut BTreeMap<String, RonVal>,
    key: &str,
) -> Result<Option<String>, String> {
    match fields.remove(key) {
        Some(RonVal::Option(None)) => Ok(None),
        Some(RonVal::Option(Some(inner))) => match *inner {
            RonVal::Str(s) => Ok(Some(s)),
            _ => Err(format!("RON field `{key}` Some(...) must wrap a string")),
        },
        Some(RonVal::Str(s)) => Ok(Some(s)),
        _ => Err(format!(
            "missing or invalid Option<String> RON field `{key}`"
        )),
    }
}

fn ron_take_enum(fields: &mut BTreeMap<String, RonVal>, key: &str) -> Result<String, String> {
    match fields.remove(key) {
        Some(RonVal::Ident(s)) | Some(RonVal::Str(s)) => Ok(s),
        _ => Err(format!("missing or non-enum RON field `{key}`")),
    }
}

fn ron_take_u64(fields: &mut BTreeMap<String, RonVal>, key: &str) -> Result<u64, String> {
    match fields.remove(key) {
        Some(RonVal::Uint(n)) => Ok(n),
        _ => Err(format!("missing or non-u64 RON field `{key}`")),
    }
}

fn ron_take_u32(fields: &mut BTreeMap<String, RonVal>, key: &str) -> Result<u32, String> {
    let val = ron_take_u64(fields, key)?;
    u32::try_from(val).map_err(|_| format!("RON field `{key}` value {val} overflows u32"))
}

fn ron_take_bool(fields: &mut BTreeMap<String, RonVal>, key: &str) -> Result<bool, String> {
    match fields.remove(key) {
        Some(RonVal::Bool(b)) => Ok(b),
        _ => Err(format!("missing or non-bool RON field `{key}`")),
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
                    return Err(format!("RON list `{key}` must contain strings"));
                };
                out.push(s);
            }
            Ok(out)
        }
        _ => Err(format!("missing or non-list RON field `{key}`")),
    }
}

fn ron_take_str_set(
    fields: &mut BTreeMap<String, RonVal>,
    key: &str,
) -> Result<BTreeSet<String>, String> {
    Ok(ron_take_str_vec(fields, key)?.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn sample_snapshot(
        seq: u64,
        patch_id: &str,
        risk: ModDependencyRiskLevel,
        verdict: ModDependencyUpgradeVerdict,
    ) -> ModDependencyLockPatchSnapshot {
        let mut baseline = BTreeMap::new();
        let entry = ModDependencyLockEntry::new(
            "core.weapons",
            "1.0.0",
            sample_digest(0x11),
            false,
            BTreeSet::from(["pack.dlc".to_owned()]),
        )
        .expect("baseline entry");
        baseline.insert(entry.mod_id.clone(), entry);

        let op = ModDependencyPatchOperation::new(
            "core.weapons",
            ModDependencyPatchOpKind::Upgrade,
            Some("1.0.0".to_owned()),
            Some("1.1.0".to_owned()),
            Some(sample_digest(0x11)),
            Some(sample_digest(0x22)),
            risk,
            "routine balance update",
        )
        .expect("operation");
        let ops = vec![op];
        let audit = ModDependencyUpgradeAudit::from_operations(
            "ci-auditor",
            1_700_000_000 + seq,
            &ops,
            verdict,
            vec!["checked lock graph".to_owned()],
        )
        .expect("audit");

        ModDependencyLockPatchSnapshot::new(
            seq,
            patch_id,
            "1.0.0",
            sample_digest(0xaa),
            baseline,
            ops,
            audit,
            BTreeSet::from(["mod-lock".to_owned()]),
            BTreeMap::from([("env".to_owned(), "test".to_owned())]),
        )
        .expect("snapshot")
    }

    #[test]
    fn canonical_ron_and_json_roundtrip_preserve_dual_digests() {
        let snap = sample_snapshot(
            1,
            "patch-v1",
            ModDependencyRiskLevel::MinorUpgrade,
            ModDependencyUpgradeVerdict::Approve,
        );
        let ron = snap.to_canonical_ron();
        assert!(!ron.contains('\r'));
        let from_ron = parse_mod_dependency_lock_patch_snapshot_str(&ron).expect("parse ron");
        assert_eq!(from_ron, snap);

        let json = snap.to_canonical_json();
        assert!(!json.contains('\r'));
        let from_json = parse_mod_dependency_lock_patch_snapshot_str(&json).expect("parse json");
        assert_eq!(from_json, snap);
    }

    #[test]
    fn tampered_payload_or_envelope_digest_is_rejected() {
        let snap = sample_snapshot(
            1,
            "patch-v1",
            ModDependencyRiskLevel::Compatible,
            ModDependencyUpgradeVerdict::Approve,
        );
        let ron = snap.to_canonical_ron();
        let tampered_rationale = ron.replace("routine balance update", "tampered rationale");
        let err = parse_mod_dependency_lock_patch_snapshot_str(&tampered_rationale)
            .expect_err("tampered payload must fail");
        assert!(err.contains("payload_blake3_hex mismatch"));

        let tampered_tag = ron.replace("\"mod-lock\"", "\"mod-lock-evil\"");
        let err_env = parse_mod_dependency_lock_patch_snapshot_str(&tampered_tag)
            .expect_err("tampered envelope must fail");
        assert!(err_env.contains("content_blake3_hex mismatch"));
    }

    #[test]
    fn history_file_name_roundtrip_and_invalid_names() {
        let name = mod_dependency_lock_patch_history_file_name(42);
        assert_eq!(name, "seq_00000000000000000042.dep_lock_patch.ron");
        assert_eq!(
            parse_mod_dependency_lock_patch_history_sequence(&name),
            Some(42)
        );
        assert_eq!(
            parse_mod_dependency_lock_patch_history_sequence(
                "seq_00000000000000000000.dep_lock_patch.ron"
            ),
            None
        );
        assert_eq!(
            parse_mod_dependency_lock_patch_history_sequence("seq_42.dep_lock_patch.ron"),
            None
        );
    }

    #[test]
    fn diff_detects_risk_escalation_deterministically() {
        let s1 = sample_snapshot(
            1,
            "patch-v1",
            ModDependencyRiskLevel::Compatible,
            ModDependencyUpgradeVerdict::Approve,
        );
        let s2 = sample_snapshot(
            2,
            "patch-v2",
            ModDependencyRiskLevel::BreakingRisk,
            ModDependencyUpgradeVerdict::RequireManualReview,
        );
        let d1 = compute_mod_dependency_lock_patch_diff(&s1, &s2).expect("diff 1");
        let d2 = compute_mod_dependency_lock_patch_diff(&s1, &s2).expect("diff 2");
        assert_eq!(d1, d2);
        assert!(!d1.is_empty());
        assert!(d1.has_risk_escalation());
        assert_eq!(d1.modified_operation_count, 1);
    }
}
