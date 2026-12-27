use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::canonical_ron::{
    CanonicalRonDocument, parse_ron_strict_with_depth, to_canonical_ron, to_canonical_ron_string,
};
use crate::diagnostics::{RonDiagnostic, RonDiagnosticReport};
use crate::envelope::{DEFAULT_MAX_NESTING_DEPTH, encode_hex};
use crate::error::{PersistError, PersistResult};
use crate::mod_fingerprint::{
    ModCompatibilityReport, ModMismatchKind, ModMismatchPolicy, ModStackFingerprint,
    compare_mod_fingerprints, validate_mod_id, validate_mod_version,
};
use crate::mod_migration_audit::{
    BatchModMigrationAuditReport, ModStackEvolutionDiff, SlotModAuditEntry,
    audit_envelopes_mod_compatibility, audit_slot_directory_mod_compatibility, diff_mod_stacks,
};
use crate::storage::validate_slot_name;

pub const MOD_SAVE_POLICY_SCHEMA_VERSION: u32 = 1;

pub const POLICY_DIAG_STRICT_BLOCKED: &str = "MOD_POLICY_STRICT_BLOCKED";
pub const POLICY_DIAG_SOFT_DEGRADE_MISSING: &str = "MOD_POLICY_SOFT_DEGRADE_MISSING";
pub const POLICY_DIAG_PROTECTED_MOD_MISSING: &str = "MOD_POLICY_PROTECTED_MOD_MISSING";
pub const POLICY_DIAG_SOFT_DEGRADE_LIMIT_EXCEEDED: &str = "MOD_POLICY_SOFT_DEGRADE_LIMIT_EXCEEDED";
pub const POLICY_DIAG_VERSION_DOWNGRADE: &str = "MOD_POLICY_VERSION_DOWNGRADE";
pub const POLICY_DIAG_VERSION_UPGRADE: &str = "MOD_POLICY_VERSION_UPGRADE";
pub const POLICY_DIAG_MANIFEST_HASH_DRIFT: &str = "MOD_POLICY_MANIFEST_HASH_DRIFT";
pub const POLICY_DIAG_VFS_HASH_DRIFT: &str = "MOD_POLICY_VFS_HASH_DRIFT";
pub const POLICY_DIAG_EXTRA_MOD: &str = "MOD_POLICY_EXTRA_MOD";
pub const POLICY_DIAG_QUARANTINE_READ_ONLY: &str = "MOD_POLICY_QUARANTINE_READ_ONLY";
pub const POLICY_DIAG_CORRUPTED_SLOT: &str = "MOD_POLICY_CORRUPTED_SLOT";

const POLICY_REPORT_DIGEST_DOMAIN: &[u8] = b"unbound-engine-persist:mod-save-policy-report:v1\0";
const QUARANTINE_MANIFEST_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-quarantine-manifest:v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub enum ModSavePolicyMode {
    #[default]
    StrictBlock,
    SoftDegradeMissing,
    QuarantineReadOnly,
}

impl ModSavePolicyMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictBlock => "strict_block",
            Self::SoftDegradeMissing => "soft_degrade_missing",
            Self::QuarantineReadOnly => "quarantine_read_only",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSavePolicyConfig {
    pub mode: ModSavePolicyMode,
    pub allow_extra_mods_in_soft_degrade: bool,
    pub allow_version_upgrade_in_soft_degrade: bool,
    pub strict_vfs_hash_on_soft_degrade: bool,
    pub max_soft_degrade_missing_mods: Option<usize>,
    pub protected_mod_ids: BTreeSet<String>,
}

impl Default for ModSavePolicyConfig {
    fn default() -> Self {
        Self::strict()
    }
}

impl ModSavePolicyConfig {
    #[must_use]
    pub fn strict() -> Self {
        Self {
            mode: ModSavePolicyMode::StrictBlock,
            allow_extra_mods_in_soft_degrade: false,
            allow_version_upgrade_in_soft_degrade: false,
            strict_vfs_hash_on_soft_degrade: true,
            max_soft_degrade_missing_mods: None,
            protected_mod_ids: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn soft_degrade_missing() -> Self {
        Self {
            mode: ModSavePolicyMode::SoftDegradeMissing,
            allow_extra_mods_in_soft_degrade: false,
            allow_version_upgrade_in_soft_degrade: false,
            strict_vfs_hash_on_soft_degrade: false,
            max_soft_degrade_missing_mods: None,
            protected_mod_ids: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn quarantine_read_only() -> Self {
        Self {
            mode: ModSavePolicyMode::QuarantineReadOnly,
            allow_extra_mods_in_soft_degrade: false,
            allow_version_upgrade_in_soft_degrade: false,
            strict_vfs_hash_on_soft_degrade: true,
            max_soft_degrade_missing_mods: None,
            protected_mod_ids: BTreeSet::new(),
        }
    }

    pub fn validate(&self) -> PersistResult<()> {
        for mod_id in &self.protected_mod_ids {
            validate_mod_id(mod_id)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModVersionRelation {
    Equal,
    Upgraded,
    Downgraded,
    BuildMetadataOnly,
}

impl ModVersionRelation {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Equal => "equal",
            Self::Upgraded => "upgraded",
            Self::Downgraded => "downgraded",
            Self::BuildMetadataOnly => "build_metadata_only",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModHazardKind {
    MissingMod,
    ProtectedModMissing,
    ExtraMod,
    VersionDowngrade,
    VersionUpgrade,
    ManifestHashDrift,
    VfsHashDrift,
    CorruptedEnvelope,
    CorruptedMetadata,
}

impl ModHazardKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingMod => "missing_mod",
            Self::ProtectedModMissing => "protected_mod_missing",
            Self::ExtraMod => "extra_mod",
            Self::VersionDowngrade => "version_downgrade",
            Self::VersionUpgrade => "version_upgrade",
            Self::ManifestHashDrift => "manifest_hash_drift",
            Self::VfsHashDrift => "vfs_hash_drift",
            Self::CorruptedEnvelope => "corrupted_envelope",
            Self::CorruptedMetadata => "corrupted_metadata",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSlotHazard {
    pub kind: ModHazardKind,
    pub mod_id: Option<String>,
    pub diagnostic_code: String,
    pub blocking: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModSaveOpenDecision {
    AllowReadWrite,
    AllowSoftDegraded,
    OpenQuarantineReadOnly,
    BlockAndQuarantine,
}

impl ModSaveOpenDecision {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowReadWrite => "allow_read_write",
            Self::AllowSoftDegraded => "allow_soft_degraded",
            Self::OpenQuarantineReadOnly => "open_quarantine_read_only",
            Self::BlockAndQuarantine => "block_and_quarantine",
        }
    }

    #[must_use]
    pub const fn is_openable(self) -> bool {
        !matches!(self, Self::BlockAndQuarantine)
    }

    #[must_use]
    pub const fn is_writable(self) -> bool {
        matches!(self, Self::AllowReadWrite | Self::AllowSoftDegraded)
    }

    #[must_use]
    pub const fn requires_quarantine_entry(self) -> bool {
        matches!(
            self,
            Self::OpenQuarantineReadOnly | Self::BlockAndQuarantine
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotModPolicyEvaluation {
    pub slot_name: String,
    pub decision: ModSaveOpenDecision,
    pub writable: bool,
    pub quarantined: bool,
    pub legacy_baseline: bool,
    pub saved_stack_digest_hex: Option<String>,
    pub compatibility: Option<ModCompatibilityReport>,
    pub evolution_diff: Option<ModStackEvolutionDiff>,
    pub hazards: Vec<ModSlotHazard>,
    pub degraded_missing_mods: Vec<String>,
    pub downgraded_mods: Vec<String>,
    pub hash_drifted_mods: Vec<String>,
    pub vfs_hash_drifted: bool,
    pub diagnostic_codes: Vec<String>,
    pub summary: String,
}

impl SlotModPolicyEvaluation {
    #[must_use]
    pub const fn is_openable(&self) -> bool {
        self.decision.is_openable()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineManifestEntry {
    pub slot_name: String,
    pub decision: ModSaveOpenDecision,
    pub read_only_allowed: bool,
    pub saved_stack_digest_hex: Option<String>,
    pub reason_codes: Vec<String>,
    pub missing_mods: Vec<String>,
    pub downgraded_mods: Vec<String>,
    pub hash_drifted_mods: Vec<String>,
    pub vfs_hash_drifted: bool,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineManifest {
    pub schema_version: u32,
    pub policy_mode: ModSavePolicyMode,
    pub target_stack_digest_hex: Option<String>,
    pub entries: BTreeMap<String, QuarantineManifestEntry>,
    pub total_quarantined: usize,
    pub read_only_openable_count: usize,
    pub hard_blocked_count: usize,
    pub manifest_digest: [u8; 32],
    pub manifest_digest_hex: String,
}

#[derive(Serialize)]
struct QuarantineManifestDigestPayload<'a> {
    schema_version: u32,
    policy_mode: ModSavePolicyMode,
    target_stack_digest_hex: Option<&'a str>,
    entries: &'a BTreeMap<String, QuarantineManifestEntry>,
    total_quarantined: usize,
    read_only_openable_count: usize,
    hard_blocked_count: usize,
}

impl ModQuarantineManifest {
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.total_quarantined == 0
    }

    pub fn to_canonical_ron(&self) -> PersistResult<CanonicalRonDocument> {
        to_canonical_ron(self)
    }

    pub fn to_canonical_ron_string(&self) -> PersistResult<String> {
        to_canonical_ron_string(self)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> PersistResult<()> {
        let encoded = to_canonical_ron_string(self)?;
        out.clear();
        out.push_str(&encoded);
        Ok(())
    }

    pub fn from_ron_str(input: &str, context: &str) -> PersistResult<Self> {
        let manifest: Self =
            parse_ron_strict_with_depth(input, context, DEFAULT_MAX_NESTING_DEPTH)?;
        if manifest.schema_version != MOD_SAVE_POLICY_SCHEMA_VERSION {
            return Err(PersistError::MalformedPayload(format!(
                "unsupported ModQuarantineManifest schema_version {} (expected {MOD_SAVE_POLICY_SCHEMA_VERSION})",
                manifest.schema_version
            )));
        }
        Ok(manifest)
    }

    #[must_use]
    pub fn to_canonical_json_string(&self) -> String {
        let mut out = String::new();
        self.to_canonical_json_into(&mut out);
        out
    }

    pub fn to_canonical_json_into(&self, out: &mut String) {
        out.clear();
        write_quarantine_manifest_json(self, out);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchModSavePolicyReport {
    pub schema_version: u32,
    pub policy: ModSavePolicyConfig,
    pub target_mods: Option<ModStackFingerprint>,
    pub target_stack_digest_hex: Option<String>,
    pub entries: BTreeMap<String, SlotModPolicyEvaluation>,
    pub quarantine_manifest: ModQuarantineManifest,
    pub total_slots: usize,
    pub allow_read_write_count: usize,
    pub allow_soft_degraded_count: usize,
    pub quarantine_read_only_count: usize,
    pub blocked_count: usize,
    pub report_digest: [u8; 32],
    pub report_digest_hex: String,
}

#[derive(Serialize)]
struct BatchModSavePolicyDigestPayload<'a> {
    schema_version: u32,
    policy: &'a ModSavePolicyConfig,
    target_mods: Option<&'a ModStackFingerprint>,
    target_stack_digest_hex: Option<&'a str>,
    entries: &'a BTreeMap<String, SlotModPolicyEvaluation>,
    quarantine_manifest: &'a ModQuarantineManifest,
    total_slots: usize,
    allow_read_write_count: usize,
    allow_soft_degraded_count: usize,
    quarantine_read_only_count: usize,
    blocked_count: usize,
}

impl BatchModSavePolicyReport {
    #[must_use]
    pub const fn has_blocked_slots(&self) -> bool {
        self.blocked_count > 0
    }

    #[must_use]
    pub const fn has_quarantined_slots(&self) -> bool {
        self.quarantine_manifest.total_quarantined > 0
    }

    #[must_use]
    pub const fn is_all_read_write(&self) -> bool {
        self.allow_soft_degraded_count == 0
            && self.quarantine_read_only_count == 0
            && self.blocked_count == 0
    }

    pub fn to_canonical_ron(&self) -> PersistResult<CanonicalRonDocument> {
        to_canonical_ron(self)
    }

    pub fn to_canonical_ron_string(&self) -> PersistResult<String> {
        to_canonical_ron_string(self)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> PersistResult<()> {
        let encoded = to_canonical_ron_string(self)?;
        out.clear();
        out.push_str(&encoded);
        Ok(())
    }

    pub fn from_ron_str(input: &str, context: &str) -> PersistResult<Self> {
        let report: Self = parse_ron_strict_with_depth(input, context, DEFAULT_MAX_NESTING_DEPTH)?;
        if report.schema_version != MOD_SAVE_POLICY_SCHEMA_VERSION {
            return Err(PersistError::MalformedPayload(format!(
                "unsupported BatchModSavePolicyReport schema_version {} (expected {MOD_SAVE_POLICY_SCHEMA_VERSION})",
                report.schema_version
            )));
        }
        Ok(report)
    }

    #[must_use]
    pub fn to_canonical_json_string(&self) -> String {
        let mut out = String::new();
        self.to_canonical_json_into(&mut out);
        out
    }

    pub fn to_canonical_json_into(&self, out: &mut String) {
        out.clear();
        write_batch_policy_report_json(self, out);
    }

    #[must_use]
    pub fn to_diagnostic_report(&self) -> RonDiagnosticReport {
        let mut report = RonDiagnosticReport::new();
        for entry in self.entries.values() {
            match entry.decision {
                ModSaveOpenDecision::AllowReadWrite => {}
                ModSaveOpenDecision::AllowSoftDegraded => {
                    let code = entry
                        .diagnostic_codes
                        .first()
                        .map_or(POLICY_DIAG_SOFT_DEGRADE_MISSING, String::as_str);
                    report.push(RonDiagnostic::warning(
                        code,
                        &entry.slot_name,
                        &entry.summary,
                        "Review missing mods before overwriting this save slot.",
                    ));
                }
                ModSaveOpenDecision::OpenQuarantineReadOnly => {
                    let code = entry
                        .diagnostic_codes
                        .first()
                        .map_or(POLICY_DIAG_QUARANTINE_READ_ONLY, String::as_str);
                    report.push(RonDiagnostic::warning(
                        code,
                        &entry.slot_name,
                        &entry.summary,
                        "Slot is quarantined read-only; restore the matching mod stack before saving.",
                    ));
                }
                ModSaveOpenDecision::BlockAndQuarantine => {
                    let code = entry
                        .diagnostic_codes
                        .first()
                        .map_or(POLICY_DIAG_STRICT_BLOCKED, String::as_str);
                    report.push(RonDiagnostic::error(
                        code,
                        &entry.slot_name,
                        &entry.summary,
                        "Resolve mod downgrade, hash drift, or missing required mods before loading.",
                    ));
                }
            }
        }
        report
    }
}

pub fn compare_mod_versions(
    saved_version: &str,
    current_version: &str,
) -> PersistResult<ModVersionRelation> {
    validate_mod_version(saved_version)?;
    validate_mod_version(current_version)?;

    if saved_version == current_version {
        return Ok(ModVersionRelation::Equal);
    }

    let saved_parsed = parse_validated_semver(saved_version)?;
    let current_parsed = parse_validated_semver(current_version)?;

    match compare_semver_precedence(&saved_parsed, &current_parsed) {
        Ordering::Less => Ok(ModVersionRelation::Upgraded),
        Ordering::Greater => Ok(ModVersionRelation::Downgraded),
        Ordering::Equal => Ok(ModVersionRelation::BuildMetadataOnly),
    }
}

struct ParsedSemVer<'a> {
    major: u64,
    minor: u64,
    patch: u64,
    pre_release: Option<&'a str>,
}

fn parse_validated_semver(version: &str) -> PersistResult<ParsedSemVer<'_>> {
    let without_build = match version.split_once('+') {
        Some((head, _)) => head,
        None => version,
    };
    let (core, pre_release) = match without_build.split_once('-') {
        Some((head, pre)) => (head, Some(pre)),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major = parse_core_u64(version, parts.next())?;
    let minor = parse_core_u64(version, parts.next())?;
    let patch = parse_core_u64(version, parts.next())?;
    Ok(ParsedSemVer {
        major,
        minor,
        patch,
        pre_release,
    })
}

fn parse_core_u64(version: &str, segment: Option<&str>) -> PersistResult<u64> {
    let raw = segment.ok_or_else(|| {
        PersistError::MalformedPayload(format!("invalid semver core in {version:?}"))
    })?;
    raw.parse::<u64>().map_err(|_| {
        PersistError::MalformedPayload(format!(
            "invalid semver numeric segment {raw:?} in {version:?}"
        ))
    })
}

fn compare_semver_precedence(lhs: &ParsedSemVer<'_>, rhs: &ParsedSemVer<'_>) -> Ordering {
    lhs.major
        .cmp(&rhs.major)
        .then_with(|| lhs.minor.cmp(&rhs.minor))
        .then_with(|| lhs.patch.cmp(&rhs.patch))
        .then_with(|| match (lhs.pre_release, rhs.pre_release) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(l_pre), Some(r_pre)) => compare_prerelease(l_pre, r_pre),
        })
}

fn compare_prerelease(lhs: &str, rhs: &str) -> Ordering {
    let mut l_iter = lhs.split('.');
    let mut r_iter = rhs.split('.');
    loop {
        match (l_iter.next(), r_iter.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(l_id), Some(r_id)) => {
                let ord = compare_prerelease_ident(l_id, r_id);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

fn compare_prerelease_ident(lhs: &str, rhs: &str) -> Ordering {
    let l_num = lhs.bytes().all(|b| b.is_ascii_digit());
    let r_num = rhs.bytes().all(|b| b.is_ascii_digit());
    match (l_num, r_num) {
        (true, true) => {
            let l_trimmed = lhs.trim_start_matches('0');
            let r_trimmed = rhs.trim_start_matches('0');
            l_trimmed
                .len()
                .cmp(&r_trimmed.len())
                .then_with(|| l_trimmed.cmp(r_trimmed))
        }
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => lhs.cmp(rhs),
    }
}

pub fn evaluate_slot_mod_policy(
    slot_name: &str,
    saved: Option<&ModStackFingerprint>,
    current: Option<&ModStackFingerprint>,
    config: &ModSavePolicyConfig,
) -> PersistResult<SlotModPolicyEvaluation> {
    validate_slot_name(slot_name)?;
    config.validate()?;
    if let Some(fp) = saved {
        fp.validate()?;
    }
    if let Some(fp) = current {
        fp.validate()?;
    }

    let saved_stack_digest_hex = match saved {
        Some(fp) => Some(fp.compute_stack_digest_hex()?),
        None => None,
    };
    let compatibility = compare_mod_fingerprints(saved, current)?;
    let evolution_diff = diff_mod_stacks(saved, current)?;

    evaluate_from_compatibility(
        slot_name,
        saved_stack_digest_hex,
        compatibility,
        evolution_diff,
        config,
    )
}

pub fn evaluate_slots_mod_policy<'a, I>(
    slots: I,
    current: Option<&ModStackFingerprint>,
    config: &ModSavePolicyConfig,
) -> PersistResult<BatchModSavePolicyReport>
where
    I: IntoIterator<Item = (&'a str, Option<&'a ModStackFingerprint>)>,
{
    config.validate()?;
    if let Some(fp) = current {
        fp.validate()?;
    }

    let mut ordered_inputs: BTreeMap<String, Option<&'a ModStackFingerprint>> = BTreeMap::new();
    for (slot_name, saved_fp) in slots {
        validate_slot_name(slot_name)?;
        if let Some(fp) = saved_fp {
            fp.validate()?;
        }
        if ordered_inputs
            .insert(slot_name.to_owned(), saved_fp)
            .is_some()
        {
            return Err(PersistError::MalformedPayload(format!(
                "duplicate slot name {slot_name:?} in mod save policy batch"
            )));
        }
    }

    let mut entries = BTreeMap::new();
    for (slot_name, saved_fp) in ordered_inputs {
        let eval = evaluate_slot_mod_policy(&slot_name, saved_fp, current, config)?;
        entries.insert(slot_name, eval);
    }

    finalize_batch_policy_report(current, config, entries)
}

pub fn evaluate_envelopes_mod_policy(
    envelopes: &BTreeMap<String, Vec<u8>>,
    current: Option<&ModStackFingerprint>,
    config: &ModSavePolicyConfig,
) -> PersistResult<BatchModSavePolicyReport> {
    config.validate()?;
    let audit_report =
        audit_envelopes_mod_compatibility(envelopes, current, ModMismatchPolicy::Strict)?;
    evaluate_audit_report_mod_policy(&audit_report, config)
}

pub fn evaluate_slot_directory_mod_policy(
    root: &Path,
    current: Option<&ModStackFingerprint>,
    config: &ModSavePolicyConfig,
) -> PersistResult<BatchModSavePolicyReport> {
    config.validate()?;
    let audit_report =
        audit_slot_directory_mod_compatibility(root, current, ModMismatchPolicy::Strict)?;
    evaluate_audit_report_mod_policy(&audit_report, config)
}

pub fn evaluate_audit_report_mod_policy(
    audit_report: &BatchModMigrationAuditReport,
    config: &ModSavePolicyConfig,
) -> PersistResult<BatchModSavePolicyReport> {
    config.validate()?;
    let mut entries = BTreeMap::new();
    for (slot_name, audit_entry) in &audit_report.entries {
        let eval = evaluate_single_audit_entry(audit_entry, config)?;
        entries.insert(slot_name.clone(), eval);
    }
    finalize_batch_policy_report(audit_report.target_mods.as_ref(), config, entries)
}

fn evaluate_single_audit_entry(
    audit_entry: &SlotModAuditEntry,
    config: &ModSavePolicyConfig,
) -> PersistResult<SlotModPolicyEvaluation> {
    if let Some(reason) = &audit_entry.corruption_reason {
        let is_metadata = audit_entry
            .diagnostic_codes
            .iter()
            .any(|code| code == "MOD_AUDIT_CORRUPTED_METADATA");
        let hazard_kind = if is_metadata {
            ModHazardKind::CorruptedMetadata
        } else {
            ModHazardKind::CorruptedEnvelope
        };
        let hazards = vec![ModSlotHazard {
            kind: hazard_kind,
            mod_id: None,
            diagnostic_code: String::from(POLICY_DIAG_CORRUPTED_SLOT),
            blocking: true,
            detail: reason.clone(),
        }];
        return Ok(SlotModPolicyEvaluation {
            slot_name: audit_entry.slot_name.clone(),
            decision: ModSaveOpenDecision::BlockAndQuarantine,
            writable: false,
            quarantined: true,
            legacy_baseline: audit_entry.legacy_baseline,
            saved_stack_digest_hex: audit_entry.saved_stack_digest_hex.clone(),
            compatibility: audit_entry.compatibility.clone(),
            evolution_diff: audit_entry.evolution_diff.clone(),
            hazards,
            degraded_missing_mods: Vec::new(),
            downgraded_mods: Vec::new(),
            hash_drifted_mods: Vec::new(),
            vfs_hash_drifted: false,
            diagnostic_codes: vec![String::from(POLICY_DIAG_CORRUPTED_SLOT)],
            summary: format!("blocked and quarantined due to corrupted save slot: {reason}"),
        });
    }

    let Some(compatibility) = audit_entry.compatibility.clone() else {
        return Ok(SlotModPolicyEvaluation {
            slot_name: audit_entry.slot_name.clone(),
            decision: ModSaveOpenDecision::BlockAndQuarantine,
            writable: false,
            quarantined: true,
            legacy_baseline: audit_entry.legacy_baseline,
            saved_stack_digest_hex: audit_entry.saved_stack_digest_hex.clone(),
            compatibility: None,
            evolution_diff: audit_entry.evolution_diff.clone(),
            hazards: vec![ModSlotHazard {
                kind: ModHazardKind::CorruptedMetadata,
                mod_id: None,
                diagnostic_code: String::from(POLICY_DIAG_CORRUPTED_SLOT),
                blocking: true,
                detail: String::from("missing compatibility report for slot"),
            }],
            degraded_missing_mods: Vec::new(),
            downgraded_mods: Vec::new(),
            hash_drifted_mods: Vec::new(),
            vfs_hash_drifted: false,
            diagnostic_codes: vec![String::from(POLICY_DIAG_CORRUPTED_SLOT)],
            summary: String::from(
                "blocked and quarantined due to missing mod compatibility metadata",
            ),
        });
    };

    let evolution_diff = match audit_entry.evolution_diff.clone() {
        Some(diff) => diff,
        None => diff_mod_stacks(compatibility.saved.as_ref(), compatibility.current.as_ref())?,
    };

    evaluate_from_compatibility(
        &audit_entry.slot_name,
        audit_entry.saved_stack_digest_hex.clone(),
        compatibility,
        evolution_diff,
        config,
    )
}

fn evaluate_from_compatibility(
    slot_name: &str,
    saved_stack_digest_hex: Option<String>,
    compatibility: ModCompatibilityReport,
    evolution_diff: ModStackEvolutionDiff,
    config: &ModSavePolicyConfig,
) -> PersistResult<SlotModPolicyEvaluation> {
    let legacy_baseline = compatibility.legacy_baseline;

    if compatibility.is_compatible() {
        let summary = if legacy_baseline {
            String::from("compatible legacy baseline save; read-write open allowed")
        } else {
            String::from("exact mod stack match; read-write open allowed")
        };
        return Ok(SlotModPolicyEvaluation {
            slot_name: slot_name.to_owned(),
            decision: ModSaveOpenDecision::AllowReadWrite,
            writable: true,
            quarantined: false,
            legacy_baseline,
            saved_stack_digest_hex,
            compatibility: Some(compatibility),
            evolution_diff: Some(evolution_diff),
            hazards: Vec::new(),
            degraded_missing_mods: Vec::new(),
            downgraded_mods: Vec::new(),
            hash_drifted_mods: Vec::new(),
            vfs_hash_drifted: false,
            diagnostic_codes: Vec::new(),
            summary,
        });
    }

    let mut missing_mods: BTreeSet<String> = BTreeSet::new();
    let mut protected_missing_mods: BTreeSet<String> = BTreeSet::new();
    let mut extra_mods: BTreeSet<String> = BTreeSet::new();
    let mut downgraded_mods: BTreeSet<String> = BTreeSet::new();
    let mut upgraded_mods: BTreeSet<String> = BTreeSet::new();
    let mut hash_drifted_mods: BTreeSet<String> = BTreeSet::new();
    let mut has_vfs_mismatch = false;
    let mut hazards: Vec<ModSlotHazard> = Vec::new();
    let mut diagnostic_codes: BTreeSet<String> = BTreeSet::new();

    for mismatch in &compatibility.mismatches {
        match mismatch {
            ModMismatchKind::MissingMod { mod_id, .. } => {
                missing_mods.insert(mod_id.clone());
                let is_protected = config.protected_mod_ids.contains(mod_id);
                if is_protected {
                    protected_missing_mods.insert(mod_id.clone());
                    diagnostic_codes.insert(String::from(POLICY_DIAG_PROTECTED_MOD_MISSING));
                    hazards.push(ModSlotHazard {
                        kind: ModHazardKind::ProtectedModMissing,
                        mod_id: Some(mod_id.clone()),
                        diagnostic_code: String::from(POLICY_DIAG_PROTECTED_MOD_MISSING),
                        blocking: true,
                        detail: mismatch.to_string(),
                    });
                } else {
                    let blocking = config.mode != ModSavePolicyMode::SoftDegradeMissing;
                    let code = if config.mode == ModSavePolicyMode::SoftDegradeMissing {
                        POLICY_DIAG_SOFT_DEGRADE_MISSING
                    } else {
                        POLICY_DIAG_STRICT_BLOCKED
                    };
                    diagnostic_codes.insert(String::from(code));
                    hazards.push(ModSlotHazard {
                        kind: ModHazardKind::MissingMod,
                        mod_id: Some(mod_id.clone()),
                        diagnostic_code: String::from(code),
                        blocking,
                        detail: mismatch.to_string(),
                    });
                }
            }
            ModMismatchKind::ExtraMod { mod_id, .. } => {
                extra_mods.insert(mod_id.clone());
                let blocking = !(config.mode == ModSavePolicyMode::SoftDegradeMissing
                    && config.allow_extra_mods_in_soft_degrade);
                diagnostic_codes.insert(String::from(POLICY_DIAG_EXTRA_MOD));
                hazards.push(ModSlotHazard {
                    kind: ModHazardKind::ExtraMod,
                    mod_id: Some(mod_id.clone()),
                    diagnostic_code: String::from(POLICY_DIAG_EXTRA_MOD),
                    blocking,
                    detail: mismatch.to_string(),
                });
            }
            ModMismatchKind::VersionMismatch {
                mod_id,
                expected_version,
                actual_version,
            } => {
                let relation = compare_mod_versions(expected_version, actual_version)?;
                match relation {
                    ModVersionRelation::Downgraded => {
                        downgraded_mods.insert(mod_id.clone());
                        diagnostic_codes.insert(String::from(POLICY_DIAG_VERSION_DOWNGRADE));
                        hazards.push(ModSlotHazard {
                            kind: ModHazardKind::VersionDowngrade,
                            mod_id: Some(mod_id.clone()),
                            diagnostic_code: String::from(POLICY_DIAG_VERSION_DOWNGRADE),
                            blocking: true,
                            detail: format!(
                                "mod '{mod_id}' version downgraded from {expected_version} to {actual_version}"
                            ),
                        });
                    }
                    ModVersionRelation::Upgraded | ModVersionRelation::BuildMetadataOnly => {
                        upgraded_mods.insert(mod_id.clone());
                        let blocking = !(config.mode == ModSavePolicyMode::SoftDegradeMissing
                            && config.allow_version_upgrade_in_soft_degrade);
                        diagnostic_codes.insert(String::from(POLICY_DIAG_VERSION_UPGRADE));
                        hazards.push(ModSlotHazard {
                            kind: ModHazardKind::VersionUpgrade,
                            mod_id: Some(mod_id.clone()),
                            diagnostic_code: String::from(POLICY_DIAG_VERSION_UPGRADE),
                            blocking,
                            detail: format!(
                                "mod '{mod_id}' version changed from {expected_version} to {actual_version} ({})",
                                relation.as_str()
                            ),
                        });
                    }
                    ModVersionRelation::Equal => {}
                }
            }
            ModMismatchKind::ManifestDigestMismatch { mod_id, .. } => {
                hash_drifted_mods.insert(mod_id.clone());
                diagnostic_codes.insert(String::from(POLICY_DIAG_MANIFEST_HASH_DRIFT));
                hazards.push(ModSlotHazard {
                    kind: ModHazardKind::ManifestHashDrift,
                    mod_id: Some(mod_id.clone()),
                    diagnostic_code: String::from(POLICY_DIAG_MANIFEST_HASH_DRIFT),
                    blocking: true,
                    detail: mismatch.to_string(),
                });
            }
            ModMismatchKind::VfsSnapshotHashMismatch { .. } => {
                has_vfs_mismatch = true;
            }
        }
    }

    let mod_set_explained_vfs = !missing_mods.is_empty()
        || (!extra_mods.is_empty() && config.allow_extra_mods_in_soft_degrade)
        || (!upgraded_mods.is_empty() && config.allow_version_upgrade_in_soft_degrade);

    let vfs_hash_drifted = if has_vfs_mismatch {
        match config.mode {
            ModSavePolicyMode::SoftDegradeMissing => {
                config.strict_vfs_hash_on_soft_degrade || !mod_set_explained_vfs
            }
            ModSavePolicyMode::StrictBlock | ModSavePolicyMode::QuarantineReadOnly => true,
        }
    } else {
        false
    };

    if has_vfs_mismatch {
        if let Some(vfs_mismatch) = compatibility
            .mismatches
            .iter()
            .find(|m| matches!(m, ModMismatchKind::VfsSnapshotHashMismatch { .. }))
        {
            if vfs_hash_drifted {
                diagnostic_codes.insert(String::from(POLICY_DIAG_VFS_HASH_DRIFT));
            }
            hazards.push(ModSlotHazard {
                kind: ModHazardKind::VfsHashDrift,
                mod_id: None,
                diagnostic_code: String::from(POLICY_DIAG_VFS_HASH_DRIFT),
                blocking: vfs_hash_drifted,
                detail: vfs_mismatch.to_string(),
            });
        }
    }

    let missing_limit_exceeded = config
        .max_soft_degrade_missing_mods
        .is_some_and(|limit| missing_mods.len() > limit);
    if config.mode == ModSavePolicyMode::SoftDegradeMissing && missing_limit_exceeded {
        diagnostic_codes.insert(String::from(POLICY_DIAG_SOFT_DEGRADE_LIMIT_EXCEEDED));
    }

    let has_blocking_hazard = hazards.iter().any(|h| h.blocking) || missing_limit_exceeded;

    let decision = match config.mode {
        ModSavePolicyMode::StrictBlock => {
            diagnostic_codes.insert(String::from(POLICY_DIAG_STRICT_BLOCKED));
            ModSaveOpenDecision::BlockAndQuarantine
        }
        ModSavePolicyMode::SoftDegradeMissing => {
            if has_blocking_hazard {
                ModSaveOpenDecision::BlockAndQuarantine
            } else {
                ModSaveOpenDecision::AllowSoftDegraded
            }
        }
        ModSavePolicyMode::QuarantineReadOnly => {
            diagnostic_codes.insert(String::from(POLICY_DIAG_QUARANTINE_READ_ONLY));
            ModSaveOpenDecision::OpenQuarantineReadOnly
        }
    };

    let degraded_missing_mods: Vec<String> = if decision == ModSaveOpenDecision::AllowSoftDegraded {
        missing_mods.iter().cloned().collect()
    } else {
        Vec::new()
    };
    let downgraded_vec: Vec<String> = downgraded_mods.into_iter().collect();
    let hash_drifted_vec: Vec<String> = hash_drifted_mods.into_iter().collect();
    let diagnostic_vec: Vec<String> = diagnostic_codes.into_iter().collect();

    let summary = build_evaluation_summary(
        decision,
        missing_mods.len(),
        protected_missing_mods.len(),
        downgraded_vec.len(),
        hash_drifted_vec.len(),
        vfs_hash_drifted,
        compatibility.mismatch_count(),
    );

    Ok(SlotModPolicyEvaluation {
        slot_name: slot_name.to_owned(),
        decision,
        writable: decision.is_writable(),
        quarantined: decision.requires_quarantine_entry(),
        legacy_baseline,
        saved_stack_digest_hex,
        compatibility: Some(compatibility),
        evolution_diff: Some(evolution_diff),
        hazards,
        degraded_missing_mods,
        downgraded_mods: downgraded_vec,
        hash_drifted_mods: hash_drifted_vec,
        vfs_hash_drifted,
        diagnostic_codes: diagnostic_vec,
        summary,
    })
}

fn build_evaluation_summary(
    decision: ModSaveOpenDecision,
    missing_count: usize,
    protected_missing_count: usize,
    downgraded_count: usize,
    hash_drifted_count: usize,
    vfs_hash_drifted: bool,
    total_mismatches: usize,
) -> String {
    match decision {
        ModSaveOpenDecision::AllowReadWrite => {
            String::from("compatible mod stack; read-write open allowed")
        }
        ModSaveOpenDecision::AllowSoftDegraded => {
            format!("soft-degraded open allowed with {missing_count} missing mod(s) stripped")
        }
        ModSaveOpenDecision::OpenQuarantineReadOnly => format!(
            "opened in quarantine read-only mode ({total_mismatches} mismatch(es): missing={missing_count}, downgraded={downgraded_count}, hash_drift={hash_drifted_count}, vfs_drift={vfs_hash_drifted})"
        ),
        ModSaveOpenDecision::BlockAndQuarantine => format!(
            "blocked and quarantined ({total_mismatches} mismatch(es): missing={missing_count}, protected_missing={protected_missing_count}, downgraded={downgraded_count}, hash_drift={hash_drifted_count}, vfs_drift={vfs_hash_drifted})"
        ),
    }
}

fn finalize_batch_policy_report(
    current: Option<&ModStackFingerprint>,
    config: &ModSavePolicyConfig,
    entries: BTreeMap<String, SlotModPolicyEvaluation>,
) -> PersistResult<BatchModSavePolicyReport> {
    let target_stack_digest_hex = match current {
        Some(fp) => Some(fp.compute_stack_digest_hex()?),
        None => None,
    };

    let mut allow_read_write_count = 0_usize;
    let mut allow_soft_degraded_count = 0_usize;
    let mut quarantine_read_only_count = 0_usize;
    let mut blocked_count = 0_usize;
    let mut quarantine_entries: BTreeMap<String, QuarantineManifestEntry> = BTreeMap::new();

    for (slot_name, eval) in &entries {
        match eval.decision {
            ModSaveOpenDecision::AllowReadWrite => allow_read_write_count += 1,
            ModSaveOpenDecision::AllowSoftDegraded => allow_soft_degraded_count += 1,
            ModSaveOpenDecision::OpenQuarantineReadOnly => quarantine_read_only_count += 1,
            ModSaveOpenDecision::BlockAndQuarantine => blocked_count += 1,
        }

        if eval.decision.requires_quarantine_entry() {
            let missing_mods: Vec<String> = eval
                .hazards
                .iter()
                .filter(|h| {
                    matches!(
                        h.kind,
                        ModHazardKind::MissingMod | ModHazardKind::ProtectedModMissing
                    )
                })
                .filter_map(|h| h.mod_id.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();

            quarantine_entries.insert(
                slot_name.clone(),
                QuarantineManifestEntry {
                    slot_name: slot_name.clone(),
                    decision: eval.decision,
                    read_only_allowed: eval.decision == ModSaveOpenDecision::OpenQuarantineReadOnly,
                    saved_stack_digest_hex: eval.saved_stack_digest_hex.clone(),
                    reason_codes: eval.diagnostic_codes.clone(),
                    missing_mods,
                    downgraded_mods: eval.downgraded_mods.clone(),
                    hash_drifted_mods: eval.hash_drifted_mods.clone(),
                    vfs_hash_drifted: eval.vfs_hash_drifted,
                    summary: eval.summary.clone(),
                },
            );
        }
    }

    let total_quarantined = quarantine_entries.len();
    let manifest_payload = QuarantineManifestDigestPayload {
        schema_version: MOD_SAVE_POLICY_SCHEMA_VERSION,
        policy_mode: config.mode,
        target_stack_digest_hex: target_stack_digest_hex.as_deref(),
        entries: &quarantine_entries,
        total_quarantined,
        read_only_openable_count: quarantine_read_only_count,
        hard_blocked_count: blocked_count,
    };
    let manifest_digest =
        compute_domain_ron_digest(QUARANTINE_MANIFEST_DIGEST_DOMAIN, &manifest_payload)?;
    let manifest_digest_hex = encode_hex(&manifest_digest);

    let quarantine_manifest = ModQuarantineManifest {
        schema_version: MOD_SAVE_POLICY_SCHEMA_VERSION,
        policy_mode: config.mode,
        target_stack_digest_hex: target_stack_digest_hex.clone(),
        entries: quarantine_entries,
        total_quarantined,
        read_only_openable_count: quarantine_read_only_count,
        hard_blocked_count: blocked_count,
        manifest_digest,
        manifest_digest_hex,
    };

    let total_slots = entries.len();
    let report_payload = BatchModSavePolicyDigestPayload {
        schema_version: MOD_SAVE_POLICY_SCHEMA_VERSION,
        policy: config,
        target_mods: current,
        target_stack_digest_hex: target_stack_digest_hex.as_deref(),
        entries: &entries,
        quarantine_manifest: &quarantine_manifest,
        total_slots,
        allow_read_write_count,
        allow_soft_degraded_count,
        quarantine_read_only_count,
        blocked_count,
    };
    let report_digest = compute_domain_ron_digest(POLICY_REPORT_DIGEST_DOMAIN, &report_payload)?;
    let report_digest_hex = encode_hex(&report_digest);

    Ok(BatchModSavePolicyReport {
        schema_version: MOD_SAVE_POLICY_SCHEMA_VERSION,
        policy: config.clone(),
        target_mods: current.cloned(),
        target_stack_digest_hex,
        entries,
        quarantine_manifest,
        total_slots,
        allow_read_write_count,
        allow_soft_degraded_count,
        quarantine_read_only_count,
        blocked_count,
        report_digest,
        report_digest_hex,
    })
}

fn compute_domain_ron_digest<T: Serialize>(domain: &[u8], payload: &T) -> PersistResult<[u8; 32]> {
    let canonical = to_canonical_ron_string(payload)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(canonical.as_bytes());
    Ok(*hasher.finalize().as_bytes())
}

// ============================================================================
// Deterministic, zero-dependency RFC 8259 canonical JSON exporter (LF-only)
// ============================================================================

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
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

fn write_json_bool(out: &mut String, value: bool) {
    out.push_str(if value { "true" } else { "false" });
}

fn write_json_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(s) => write_json_str(out, s),
        None => out.push_str("null"),
    }
}

fn write_json_opt_usize(out: &mut String, value: Option<usize>) {
    match value {
        Some(n) => {
            let _ = write!(out, "{n}");
        }
        None => out.push_str("null"),
    }
}

fn write_json_str_slice(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, item);
    }
    out.push(']');
}

fn write_json_str_set(out: &mut String, items: &BTreeSet<String>) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, item);
    }
    out.push(']');
}

fn write_policy_config_json(config: &ModSavePolicyConfig, out: &mut String) {
    out.push_str("{\"allow_extra_mods_in_soft_degrade\":");
    write_json_bool(out, config.allow_extra_mods_in_soft_degrade);
    out.push_str(",\"allow_version_upgrade_in_soft_degrade\":");
    write_json_bool(out, config.allow_version_upgrade_in_soft_degrade);
    out.push_str(",\"max_soft_degrade_missing_mods\":");
    write_json_opt_usize(out, config.max_soft_degrade_missing_mods);
    out.push_str(",\"mode\":");
    write_json_str(out, config.mode.as_str());
    out.push_str(",\"protected_mod_ids\":");
    write_json_str_set(out, &config.protected_mod_ids);
    out.push_str(",\"strict_vfs_hash_on_soft_degrade\":");
    write_json_bool(out, config.strict_vfs_hash_on_soft_degrade);
    out.push('}');
}

fn write_quarantine_manifest_json(manifest: &ModQuarantineManifest, out: &mut String) {
    out.push_str("{\"entries\":{");
    for (idx, (slot_name, entry)) in manifest.entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, slot_name);
        out.push(':');
        out.push_str("{\"decision\":");
        write_json_str(out, entry.decision.as_str());
        out.push_str(",\"downgraded_mods\":");
        write_json_str_slice(out, &entry.downgraded_mods);
        out.push_str(",\"hash_drifted_mods\":");
        write_json_str_slice(out, &entry.hash_drifted_mods);
        out.push_str(",\"missing_mods\":");
        write_json_str_slice(out, &entry.missing_mods);
        out.push_str(",\"read_only_allowed\":");
        write_json_bool(out, entry.read_only_allowed);
        out.push_str(",\"reason_codes\":");
        write_json_str_slice(out, &entry.reason_codes);
        out.push_str(",\"saved_stack_digest_hex\":");
        write_json_opt_str(out, entry.saved_stack_digest_hex.as_deref());
        out.push_str(",\"slot_name\":");
        write_json_str(out, &entry.slot_name);
        out.push_str(",\"summary\":");
        write_json_str(out, &entry.summary);
        out.push_str(",\"vfs_hash_drifted\":");
        write_json_bool(out, entry.vfs_hash_drifted);
        out.push('}');
    }
    out.push_str("},\"hard_blocked_count\":");
    let _ = write!(out, "{}", manifest.hard_blocked_count);
    out.push_str(",\"manifest_digest_hex\":");
    write_json_str(out, &manifest.manifest_digest_hex);
    out.push_str(",\"policy_mode\":");
    write_json_str(out, manifest.policy_mode.as_str());
    out.push_str(",\"read_only_openable_count\":");
    let _ = write!(out, "{}", manifest.read_only_openable_count);
    out.push_str(",\"schema_version\":");
    let _ = write!(out, "{}", manifest.schema_version);
    out.push_str(",\"target_stack_digest_hex\":");
    write_json_opt_str(out, manifest.target_stack_digest_hex.as_deref());
    out.push_str(",\"total_quarantined\":");
    let _ = write!(out, "{}", manifest.total_quarantined);
    out.push('}');
}

fn write_batch_policy_report_json(report: &BatchModSavePolicyReport, out: &mut String) {
    out.push_str("{\"allow_read_write_count\":");
    let _ = write!(out, "{}", report.allow_read_write_count);
    out.push_str(",\"allow_soft_degraded_count\":");
    let _ = write!(out, "{}", report.allow_soft_degraded_count);
    out.push_str(",\"blocked_count\":");
    let _ = write!(out, "{}", report.blocked_count);
    out.push_str(",\"entries\":{");
    for (idx, (slot_name, entry)) in report.entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, slot_name);
        out.push(':');
        out.push_str("{\"decision\":");
        write_json_str(out, entry.decision.as_str());
        out.push_str(",\"degraded_missing_mods\":");
        write_json_str_slice(out, &entry.degraded_missing_mods);
        out.push_str(",\"diagnostic_codes\":");
        write_json_str_slice(out, &entry.diagnostic_codes);
        out.push_str(",\"downgraded_mods\":");
        write_json_str_slice(out, &entry.downgraded_mods);
        out.push_str(",\"hash_drifted_mods\":");
        write_json_str_slice(out, &entry.hash_drifted_mods);
        out.push_str(",\"hazards\":[");
        for (h_idx, hazard) in entry.hazards.iter().enumerate() {
            if h_idx > 0 {
                out.push(',');
            }
            out.push_str("{\"blocking\":");
            write_json_bool(out, hazard.blocking);
            out.push_str(",\"detail\":");
            write_json_str(out, &hazard.detail);
            out.push_str(",\"diagnostic_code\":");
            write_json_str(out, &hazard.diagnostic_code);
            out.push_str(",\"kind\":");
            write_json_str(out, hazard.kind.as_str());
            out.push_str(",\"mod_id\":");
            write_json_opt_str(out, hazard.mod_id.as_deref());
            out.push('}');
        }
        out.push_str("],\"legacy_baseline\":");
        write_json_bool(out, entry.legacy_baseline);
        out.push_str(",\"quarantined\":");
        write_json_bool(out, entry.quarantined);
        out.push_str(",\"saved_stack_digest_hex\":");
        write_json_opt_str(out, entry.saved_stack_digest_hex.as_deref());
        out.push_str(",\"slot_name\":");
        write_json_str(out, &entry.slot_name);
        out.push_str(",\"summary\":");
        write_json_str(out, &entry.summary);
        out.push_str(",\"vfs_hash_drifted\":");
        write_json_bool(out, entry.vfs_hash_drifted);
        out.push_str(",\"writable\":");
        write_json_bool(out, entry.writable);
        out.push('}');
    }
    out.push_str("},\"policy\":");
    write_policy_config_json(&report.policy, out);
    out.push_str(",\"quarantine_manifest\":");
    write_quarantine_manifest_json(&report.quarantine_manifest, out);
    out.push_str(",\"quarantine_read_only_count\":");
    let _ = write!(out, "{}", report.quarantine_read_only_count);
    out.push_str(",\"report_digest_hex\":");
    write_json_str(out, &report.report_digest_hex);
    out.push_str(",\"schema_version\":");
    let _ = write!(out, "{}", report.schema_version);
    out.push_str(",\"target_stack_digest_hex\":");
    write_json_opt_str(out, report.target_stack_digest_hex.as_deref());
    out.push_str(",\"total_slots\":");
    let _ = write!(out, "{}", report.total_slots);
    out.push('}');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mod_fingerprint::ModFingerprintEntry;

    fn sample_hash(seed: u8) -> [u8; 32] {
        *blake3::hash(&[seed, seed.wrapping_mul(17), 0x5A]).as_bytes()
    }

    fn entry(id: &str, version: &str, seed: u8) -> ModFingerprintEntry {
        ModFingerprintEntry::new(id, version, sample_hash(seed)).expect("valid mod entry")
    }

    #[test]
    fn compare_mod_versions_handles_semver_precedence_and_downgrade() {
        assert_eq!(
            compare_mod_versions("1.2.3", "1.2.3").unwrap(),
            ModVersionRelation::Equal
        );
        assert_eq!(
            compare_mod_versions("1.2.3", "1.2.4").unwrap(),
            ModVersionRelation::Upgraded
        );
        assert_eq!(
            compare_mod_versions("2.0.0", "1.9.9").unwrap(),
            ModVersionRelation::Downgraded
        );
        assert_eq!(
            compare_mod_versions("1.0.0", "1.0.0-rc.1").unwrap(),
            ModVersionRelation::Downgraded
        );
        assert_eq!(
            compare_mod_versions("1.0.0-alpha.2", "1.0.0-alpha.10").unwrap(),
            ModVersionRelation::Upgraded
        );
        assert_eq!(
            compare_mod_versions("1.0.0-beta.1", "1.0.0-alpha.9").unwrap(),
            ModVersionRelation::Downgraded
        );
        assert_eq!(
            compare_mod_versions("1.0.0+build.1", "1.0.0+build.2").unwrap(),
            ModVersionRelation::BuildMetadataOnly
        );
    }

    #[test]
    fn policy_modes_handle_exact_missing_downgrade_and_hash_drift() {
        let runtime = ModStackFingerprint::new(
            vec![
                entry("alpha.core", "1.0.0", 1),
                entry("beta.world", "1.5.0", 2),
            ],
            sample_hash(100),
        )
        .unwrap();

        // Exact match -> AllowReadWrite across all modes
        for cfg in [
            ModSavePolicyConfig::strict(),
            ModSavePolicyConfig::soft_degrade_missing(),
            ModSavePolicyConfig::quarantine_read_only(),
        ] {
            let eval =
                evaluate_slot_mod_policy("slot_ok", Some(&runtime), Some(&runtime), &cfg).unwrap();
            assert_eq!(eval.decision, ModSaveOpenDecision::AllowReadWrite);
            assert!(eval.writable);
            assert!(!eval.quarantined);
        }

        // Missing mod with cascading VFS hash change
        let saved_missing = ModStackFingerprint::new(
            vec![
                entry("alpha.core", "1.0.0", 1),
                entry("beta.world", "1.5.0", 2),
                entry("gamma.cosmetic", "1.0.0", 3),
            ],
            sample_hash(101),
        )
        .unwrap();

        let strict_eval = evaluate_slot_mod_policy(
            "slot_missing",
            Some(&saved_missing),
            Some(&runtime),
            &ModSavePolicyConfig::strict(),
        )
        .unwrap();
        assert_eq!(
            strict_eval.decision,
            ModSaveOpenDecision::BlockAndQuarantine
        );
        assert!(!strict_eval.is_openable());

        let soft_eval = evaluate_slot_mod_policy(
            "slot_missing",
            Some(&saved_missing),
            Some(&runtime),
            &ModSavePolicyConfig::soft_degrade_missing(),
        )
        .unwrap();
        assert_eq!(soft_eval.decision, ModSaveOpenDecision::AllowSoftDegraded);
        assert!(soft_eval.writable);
        assert!(!soft_eval.quarantined);
        assert_eq!(
            soft_eval.degraded_missing_mods,
            vec![String::from("gamma.cosmetic")]
        );

        let ro_eval = evaluate_slot_mod_policy(
            "slot_missing",
            Some(&saved_missing),
            Some(&runtime),
            &ModSavePolicyConfig::quarantine_read_only(),
        )
        .unwrap();
        assert_eq!(
            ro_eval.decision,
            ModSaveOpenDecision::OpenQuarantineReadOnly
        );
        assert!(ro_eval.is_openable());
        assert!(!ro_eval.writable);
        assert!(ro_eval.quarantined);

        // Version downgrade must be blocked even in SoftDegradeMissing
        let saved_newer = ModStackFingerprint::new(
            vec![
                entry("alpha.core", "1.0.0", 1),
                entry("beta.world", "2.0.0", 2),
            ],
            sample_hash(100),
        )
        .unwrap();
        let downgrade_eval = evaluate_slot_mod_policy(
            "slot_downgrade",
            Some(&saved_newer),
            Some(&runtime),
            &ModSavePolicyConfig::soft_degrade_missing(),
        )
        .unwrap();
        assert_eq!(
            downgrade_eval.decision,
            ModSaveOpenDecision::BlockAndQuarantine
        );
        assert_eq!(
            downgrade_eval.downgraded_mods,
            vec![String::from("beta.world")]
        );

        // Manifest hash drift must be blocked even in SoftDegradeMissing
        let saved_drift = ModStackFingerprint::new(
            vec![
                entry("alpha.core", "1.0.0", 99),
                entry("beta.world", "1.5.0", 2),
            ],
            sample_hash(100),
        )
        .unwrap();
        let drift_eval = evaluate_slot_mod_policy(
            "slot_drift",
            Some(&saved_drift),
            Some(&runtime),
            &ModSavePolicyConfig::soft_degrade_missing(),
        )
        .unwrap();
        assert_eq!(drift_eval.decision, ModSaveOpenDecision::BlockAndQuarantine);
        assert_eq!(
            drift_eval.hash_drifted_mods,
            vec![String::from("alpha.core")]
        );
    }

    #[test]
    fn quarantine_manifest_and_reusable_buffer_export_are_byte_identical() {
        let runtime =
            ModStackFingerprint::new(vec![entry("alpha.core", "1.0.0", 1)], sample_hash(10))
                .unwrap();
        let saved_downgrade =
            ModStackFingerprint::new(vec![entry("alpha.core", "2.0.0", 1)], sample_hash(10))
                .unwrap();
        let saved_vfs_drift =
            ModStackFingerprint::new(vec![entry("alpha.core", "1.0.0", 1)], sample_hash(99))
                .unwrap();

        let cfg = ModSavePolicyConfig::soft_degrade_missing();
        let report_a = evaluate_slots_mod_policy(
            [
                ("slot_z", Some(&saved_vfs_drift)),
                ("slot_a", Some(&runtime)),
                ("slot_m", Some(&saved_downgrade)),
            ],
            Some(&runtime),
            &cfg,
        )
        .unwrap();
        let report_b = evaluate_slots_mod_policy(
            [
                ("slot_m", Some(&saved_downgrade)),
                ("slot_z", Some(&saved_vfs_drift)),
                ("slot_a", Some(&runtime)),
            ],
            Some(&runtime),
            &cfg,
        )
        .unwrap();

        assert_eq!(report_a.report_digest, report_b.report_digest);
        assert_eq!(
            report_a.quarantine_manifest.manifest_digest,
            report_b.quarantine_manifest.manifest_digest
        );
        assert_eq!(report_a.quarantine_manifest.total_quarantined, 2);

        let mut json_buf = String::from("stale_payload_should_be_cleared");
        report_a.to_canonical_json_into(&mut json_buf);
        assert_eq!(json_buf, report_b.to_canonical_json_string());

        let mut manifest_json_buf = String::from("stale_manifest");
        report_a
            .quarantine_manifest
            .to_canonical_json_into(&mut manifest_json_buf);
        assert_eq!(
            manifest_json_buf,
            report_b.quarantine_manifest.to_canonical_json_string()
        );

        let mut ron_buf = String::from("stale_ron");
        report_a.to_canonical_ron_into(&mut ron_buf).unwrap();
        assert_eq!(ron_buf, report_b.to_canonical_ron_string().unwrap());
        let decoded = BatchModSavePolicyReport::from_ron_str(&ron_buf, "test").unwrap();
        assert_eq!(decoded, report_a);

        let mut manifest_ron_buf = String::from("stale_manifest_ron");
        report_a
            .quarantine_manifest
            .to_canonical_ron_into(&mut manifest_ron_buf)
            .unwrap();
        assert_eq!(
            manifest_ron_buf,
            report_b
                .quarantine_manifest
                .to_canonical_ron_string()
                .unwrap()
        );
        let decoded_manifest =
            ModQuarantineManifest::from_ron_str(&manifest_ron_buf, "test_manifest").unwrap();
        assert_eq!(decoded_manifest, report_a.quarantine_manifest);
    }
}
