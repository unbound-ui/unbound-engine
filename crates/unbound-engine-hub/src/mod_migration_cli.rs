use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_core::{Blake3Hasher, hash_to_hex, hex_to_hash};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_IO, EXIT_MOD_MIGRATION_BREAKING, EXIT_MOD_MIGRATION_FAILED, EXIT_MOD_MIGRATION_MISSING,
    EXIT_OK, HubError,
};

pub const MOD_MIGRATION_AUDIT_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const MOD_MIGRATION_FINGERPRINT_SCHEMA_VERSION: u32 = 1;
pub const MAX_MOD_MIGRATION_SNAPSHOT_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_MOD_MIGRATION_ACTIVE_MODS: usize = 99;
pub const MAX_MOD_MIGRATION_RON_DEPTH: usize = 32;

const STACK_DIGEST_DOMAIN: &[u8] = b"unbound-engine-persist:mod-stack-fingerprint:v1\0";
const REPORT_DIGEST_DOMAIN: &[u8] = b"unbound-engine-hub:mod-migration-audit:v1\0";

pub const DIAG_MOD_MIGRATION_MISSING: &str = "MOD_AUDIT_MISSING_MOD";
pub const DIAG_MOD_MIGRATION_EXTRA: &str = "MOD_AUDIT_EXTRA_MOD";
pub const DIAG_MOD_MIGRATION_VERSION_MISMATCH: &str = "MOD_AUDIT_VERSION_MISMATCH";
pub const DIAG_MOD_MIGRATION_MANIFEST_DIGEST_MISMATCH: &str = "MOD_AUDIT_MANIFEST_DIGEST_MISMATCH";
pub const DIAG_MOD_MIGRATION_VFS_SNAPSHOT_MISMATCH: &str = "MOD_AUDIT_VFS_SNAPSHOT_MISMATCH";
pub const DIAG_MOD_MIGRATION_LOAD_ORDER_CHANGED: &str = "MOD_AUDIT_LOAD_ORDER_CHANGED";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModMigrationOutputFormat {
    #[default]
    Text,
    Json,
}

impl ModMigrationOutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "invalid output format `{other}` (expected `json` or `text`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum ModMigrationRiskLevel {
    #[default]
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl ModMigrationRiskLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn parse_threshold(raw: &str) -> Result<Self, String> {
        match raw {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            other => Err(format!(
                "invalid risk threshold `{other}` (expected `low`, `medium`, `high`, or `critical`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModMigrationClassification {
    Compatible,
    Warning,
    Blocked,
}

impl ModMigrationClassification {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compatible => "compatible",
            Self::Warning => "warning",
            Self::Blocked => "blocked",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModMigrationChangeKind {
    Added,
    Removed,
    VersionChanged,
    ManifestDigestChanged,
    VersionAndDigestChanged,
    OrderChanged,
    Unchanged,
}

impl ModMigrationChangeKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::VersionChanged => "version_changed",
            Self::ManifestDigestChanged => "manifest_digest_changed",
            Self::VersionAndDigestChanged => "version_and_digest_changed",
            Self::OrderChanged => "order_changed",
            Self::Unchanged => "unchanged",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModVersionDriftKind {
    None,
    PatchUpgrade,
    MinorUpgrade,
    MajorUpgrade,
    ZeroMajorMinorChange,
    Downgrade,
    PreReleaseOrBuildChange,
}

impl ModVersionDriftKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::PatchUpgrade => "patch_upgrade",
            Self::MinorUpgrade => "minor_upgrade",
            Self::MajorUpgrade => "major_upgrade",
            Self::ZeroMajorMinorChange => "zero_major_minor_change",
            Self::Downgrade => "downgrade",
            Self::PreReleaseOrBuildChange => "prerelease_or_build_change",
        }
    }

    #[must_use]
    pub const fn is_breaking(self) -> bool {
        matches!(
            self,
            Self::MajorUpgrade | Self::ZeroMajorMinorChange | Self::Downgrade
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre_release: Option<String>,
    build_meta: Option<String>,
}

impl ParsedSemVer {
    fn parse(version: &str) -> Result<Self, String> {
        if version.is_empty() || version.len() > 64 {
            return Err(format!("mod version {version:?} must be 1..=64 bytes"));
        }
        let (without_build, build_meta) = match version.split_once('+') {
            Some((head, build)) => (head, Some(build.to_owned())),
            None => (version, None),
        };
        let (core, pre_release) = match without_build.split_once('-') {
            Some((head, pre)) => (head, Some(pre.to_owned())),
            None => (without_build, None),
        };
        let mut parts = core.split('.');
        let major_raw = parts
            .next()
            .ok_or_else(|| format!("mod version {version:?} is missing major segment"))?;
        let minor_raw = parts
            .next()
            .ok_or_else(|| format!("mod version {version:?} is missing minor segment"))?;
        let patch_raw = parts
            .next()
            .ok_or_else(|| format!("mod version {version:?} is missing patch segment"))?;
        if parts.next().is_some() {
            return Err(format!(
                "mod version {version:?} has more than 3 core SemVer segments"
            ));
        }

        let major = parse_semver_core_segment(version, major_raw)?;
        let minor = parse_semver_core_segment(version, minor_raw)?;
        let patch = parse_semver_core_segment(version, patch_raw)?;

        if let Some(pre) = &pre_release {
            validate_semver_suffix(version, pre, "pre-release")?;
        }
        if let Some(build) = &build_meta {
            validate_semver_suffix(version, build, "build metadata")?;
        }

        Ok(Self {
            major,
            minor,
            patch,
            pre_release,
            build_meta,
        })
    }

    fn cmp_precedence(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| {
                compare_pre_release(self.pre_release.as_deref(), other.pre_release.as_deref())
            })
    }
}

fn parse_semver_core_segment(version: &str, segment: &str) -> Result<u64, String> {
    if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "mod version {version:?} has non-numeric core segment {segment:?}"
        ));
    }
    if segment.len() > 1 && segment.starts_with('0') {
        return Err(format!(
            "mod version {version:?} has leading zero in core segment {segment:?}"
        ));
    }
    segment
        .parse::<u64>()
        .map_err(|_| format!("mod version {version:?} core segment {segment:?} overflows u64"))
}

fn validate_semver_suffix(version: &str, suffix: &str, label: &str) -> Result<(), String> {
    if suffix.is_empty() {
        return Err(format!("mod version {version:?} has empty {label} suffix"));
    }
    for ident in suffix.split('.') {
        if ident.is_empty()
            || !ident
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!(
                "mod version {version:?} has invalid {label} identifier {ident:?}"
            ));
        }
    }
    Ok(())
}

fn compare_pre_release(lhs: Option<&str>, rhs: Option<&str>) -> Ordering {
    match (lhs, rhs) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(a), Some(b)) => {
            let mut a_parts = a.split('.');
            let mut b_parts = b.split('.');
            loop {
                match (a_parts.next(), b_parts.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(pa), Some(pb)) => {
                        let cmp = match (pa.parse::<u64>(), pb.parse::<u64>()) {
                            (Ok(na), Ok(nb)) => na.cmp(&nb),
                            (Ok(_), Err(_)) => Ordering::Less,
                            (Err(_), Ok(_)) => Ordering::Greater,
                            (Err(_), Err(_)) => pa.cmp(pb),
                        };
                        if cmp != Ordering::Equal {
                            return cmp;
                        }
                    }
                }
            }
        }
    }
}

fn validate_mod_id(id: &str) -> Result<(), String> {
    let bytes = id.as_bytes();
    if bytes.len() < 2 || bytes.len() > 64 {
        return Err(format!("mod id {id:?} length must be within 2..=64"));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "mod id {id:?} must start with lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "mod id {id:?} contains unsupported character (allowed: [a-z0-9._-])"
        ));
    }
    Ok(())
}

fn parse_hex32(input: &str, field: &str) -> Result<[u8; 32], String> {
    if input.len() != 64
        || !input
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "field `{field}` must be a 64-character lowercase hexadecimal digest"
        ));
    }
    hex_to_hash(input).ok_or_else(|| format!("field `{field}` contains invalid hexadecimal digest"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModMigrationFingerprintEntry {
    pub mod_id: String,
    pub version: String,
    pub manifest_sha256: [u8; 32],
    pub load_order_index: usize,
    pub explicit_rank: Option<usize>,
}

impl ModMigrationFingerprintEntry {
    #[must_use]
    pub fn manifest_sha256_hex(&self) -> String {
        hash_to_hex(&self.manifest_sha256)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModMigrationStackSnapshot {
    pub schema_version: u32,
    pub active_mods: Vec<ModMigrationFingerprintEntry>,
    pub vfs_snapshot_blake3: Option<[u8; 32]>,
}

impl ModMigrationStackSnapshot {
    #[must_use]
    pub fn vfs_snapshot_blake3_hex(&self) -> Option<String> {
        self.vfs_snapshot_blake3.as_ref().map(hash_to_hex)
    }

    #[must_use]
    pub fn compute_canonical_stack_digest_hex(&self) -> String {
        let mut sorted: Vec<&ModMigrationFingerprintEntry> = self.active_mods.iter().collect();
        sorted.sort_by(|lhs, rhs| lhs.mod_id.cmp(&rhs.mod_id));

        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(STACK_DIGEST_DOMAIN);
        hasher.write_bytes(&self.schema_version.to_le_bytes());
        let vfs_bytes = self.vfs_snapshot_blake3.unwrap_or([0u8; 32]);
        hasher.write_bytes(&vfs_bytes);
        hasher.write_bytes(&(sorted.len() as u64).to_le_bytes());
        for entry in sorted {
            hasher.write_bytes(&(entry.mod_id.len() as u64).to_le_bytes());
            hasher.write_bytes(entry.mod_id.as_bytes());
            hasher.write_bytes(&(entry.version.len() as u64).to_le_bytes());
            hasher.write_bytes(entry.version.as_bytes());
            hasher.write_bytes(&entry.manifest_sha256);
        }
        hasher.finalize_hex()
    }

    fn normalize_load_order(&mut self) {
        let all_have_explicit_rank = !self.active_mods.is_empty()
            && self.active_mods.iter().all(|e| e.explicit_rank.is_some());
        if all_have_explicit_rank {
            self.active_mods.sort_by(|lhs, rhs| {
                lhs.explicit_rank
                    .cmp(&rhs.explicit_rank)
                    .then_with(|| lhs.mod_id.cmp(&rhs.mod_id))
            });
            for (idx, entry) in self.active_mods.iter_mut().enumerate() {
                entry.load_order_index = idx;
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModMigrationEntryAudit {
    pub mod_id: String,
    pub change_kind: ModMigrationChangeKind,
    pub version_drift: ModVersionDriftKind,
    pub risk_level: ModMigrationRiskLevel,
    pub breaking: bool,
    pub baseline_version: Option<String>,
    pub target_version: Option<String>,
    pub baseline_manifest_sha256: Option<String>,
    pub target_manifest_sha256: Option<String>,
    pub baseline_order_index: Option<usize>,
    pub target_order_index: Option<usize>,
    pub order_changed: bool,
    pub diagnostic_code: Option<String>,
    pub summary: String,
}

impl ModMigrationEntryAudit {
    #[must_use]
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            (
                "baseline_manifest_sha256",
                opt_string_json(self.baseline_manifest_sha256.as_deref()),
            ),
            (
                "baseline_order_index",
                opt_usize_json(self.baseline_order_index),
            ),
            (
                "baseline_version",
                opt_string_json(self.baseline_version.as_deref()),
            ),
            ("breaking", JsonValue::Bool(self.breaking)),
            ("change_kind", JsonValue::string(self.change_kind.as_str())),
            (
                "diagnostic_code",
                opt_string_json(self.diagnostic_code.as_deref()),
            ),
            ("mod_id", JsonValue::string(&self.mod_id)),
            ("order_changed", JsonValue::Bool(self.order_changed)),
            ("risk_level", JsonValue::string(self.risk_level.as_str())),
            ("summary", JsonValue::string(&self.summary)),
            (
                "target_manifest_sha256",
                opt_string_json(self.target_manifest_sha256.as_deref()),
            ),
            (
                "target_order_index",
                opt_usize_json(self.target_order_index),
            ),
            (
                "target_version",
                opt_string_json(self.target_version.as_deref()),
            ),
            (
                "version_drift",
                JsonValue::string(self.version_drift.as_str()),
            ),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModMigrationAuditOptions {
    pub baseline_path: PathBuf,
    pub target_path: PathBuf,
    pub format: ModMigrationOutputFormat,
    pub out_path: Option<PathBuf>,
    pub fail_on_breaking: bool,
    pub fail_on_missing: bool,
    pub fail_on_risk: Option<ModMigrationRiskLevel>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModMigrationAuditCliReport {
    pub schema_version: u64,
    pub classification: ModMigrationClassification,
    pub risk_level: ModMigrationRiskLevel,
    pub baseline_stack_digest: String,
    pub target_stack_digest: String,
    pub baseline_vfs_snapshot_blake3: Option<String>,
    pub target_vfs_snapshot_blake3: Option<String>,
    pub vfs_snapshot_changed: bool,
    pub load_order_changed: bool,
    pub baseline_mod_count: usize,
    pub target_mod_count: usize,
    pub total_mods: usize,
    pub missing_count: usize,
    pub added_count: usize,
    pub version_drift_count: usize,
    pub breaking_count: usize,
    pub manifest_digest_changed_count: usize,
    pub order_changed_count: usize,
    pub unchanged_count: usize,
    pub diagnostic_codes: Vec<String>,
    pub entries: Vec<ModMigrationEntryAudit>,
    pub report_digest_blake3: String,
    pub fail_on_breaking: bool,
    pub fail_on_missing: bool,
    pub fail_on_risk: Option<ModMigrationRiskLevel>,
}

impl ModMigrationAuditCliReport {
    #[must_use]
    pub fn gate_failure(&self) -> Option<(u8, &'static str)> {
        if self.fail_on_missing && self.missing_count > 0 {
            return Some((EXIT_MOD_MIGRATION_MISSING, "MOD_MIGRATION_MISSING_MODS"));
        }
        if self.fail_on_breaking && self.breaking_count > 0 {
            return Some((
                EXIT_MOD_MIGRATION_BREAKING,
                "MOD_MIGRATION_BREAKING_CHANGES",
            ));
        }
        if let Some(threshold) = self.fail_on_risk
            && self.risk_level >= threshold
        {
            return Some((
                EXIT_MOD_MIGRATION_BREAKING,
                "MOD_MIGRATION_RISK_THRESHOLD_EXCEEDED",
            ));
        }
        None
    }

    #[must_use]
    pub fn gate_passed(&self) -> bool {
        self.gate_failure().is_none()
    }

    #[must_use]
    pub fn exit_code(&self) -> u8 {
        self.gate_failure().map_or(EXIT_OK, |(code, _)| code)
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.gate_passed() { "ok" } else { "failed" };
        let mut out = String::with_capacity(512 + self.entries.len() * 120);
        let _ = write!(
            out,
            "mod-migration-audit: status={status} classification={} risk={} exit_code={} baseline_mods={} target_mods={} missing={} added={} version_drift={} breaking={} digest_changed={} order_changed={} unchanged={} vfs_changed={} report_digest_blake3={}",
            self.classification.as_str(),
            self.risk_level.as_str(),
            self.exit_code(),
            self.baseline_mod_count,
            self.target_mod_count,
            self.missing_count,
            self.added_count,
            self.version_drift_count,
            self.breaking_count,
            self.manifest_digest_changed_count,
            self.order_changed_count,
            self.unchanged_count,
            self.vfs_snapshot_changed,
            self.report_digest_blake3,
        );
        let _ = write!(
            out,
            "\nbaseline_stack_digest: {}\ntarget_stack_digest: {}",
            self.baseline_stack_digest, self.target_stack_digest
        );
        if !self.diagnostic_codes.is_empty() {
            let _ = write!(
                out,
                "\ndiagnostic_codes: {}",
                self.diagnostic_codes.join(",")
            );
        }
        for entry in &self.entries {
            let _ = write!(
                out,
                "\n  - mod[{}]: change={} drift={} risk={} breaking={} order_changed={} {}",
                entry.mod_id,
                entry.change_kind.as_str(),
                entry.version_drift.as_str(),
                entry.risk_level.as_str(),
                entry.breaking,
                entry.order_changed,
                entry.summary,
            );
        }
        out
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let status = if self.gate_passed() { "ok" } else { "failed" };
        let entries_json: Vec<JsonValue> = self
            .entries
            .iter()
            .map(ModMigrationEntryAudit::to_json_value)
            .collect();
        let diagnostics_json: Vec<JsonValue> = self
            .diagnostic_codes
            .iter()
            .map(JsonValue::string)
            .collect();
        JsonValue::object([
            ("added_count", JsonValue::usize(self.added_count)),
            (
                "baseline_mod_count",
                JsonValue::usize(self.baseline_mod_count),
            ),
            (
                "baseline_stack_digest",
                JsonValue::string(&self.baseline_stack_digest),
            ),
            (
                "baseline_vfs_snapshot_blake3",
                opt_string_json(self.baseline_vfs_snapshot_blake3.as_deref()),
            ),
            ("breaking_count", JsonValue::usize(self.breaking_count)),
            (
                "classification",
                JsonValue::string(self.classification.as_str()),
            ),
            ("command", JsonValue::string("mod-migration-audit")),
            ("diagnostic_codes", JsonValue::Array(diagnostics_json)),
            ("entries", JsonValue::Array(entries_json)),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            ("fail_on_breaking", JsonValue::Bool(self.fail_on_breaking)),
            ("fail_on_missing", JsonValue::Bool(self.fail_on_missing)),
            (
                "fail_on_risk",
                opt_string_json(self.fail_on_risk.map(ModMigrationRiskLevel::as_str)),
            ),
            (
                "load_order_changed",
                JsonValue::Bool(self.load_order_changed),
            ),
            (
                "manifest_digest_changed_count",
                JsonValue::usize(self.manifest_digest_changed_count),
            ),
            ("missing_count", JsonValue::usize(self.missing_count)),
            (
                "order_changed_count",
                JsonValue::usize(self.order_changed_count),
            ),
            (
                "report_digest_blake3",
                JsonValue::string(&self.report_digest_blake3),
            ),
            ("risk_level", JsonValue::string(self.risk_level.as_str())),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string(status)),
            ("target_mod_count", JsonValue::usize(self.target_mod_count)),
            (
                "target_stack_digest",
                JsonValue::string(&self.target_stack_digest),
            ),
            (
                "target_vfs_snapshot_blake3",
                opt_string_json(self.target_vfs_snapshot_blake3.as_deref()),
            ),
            ("total_mods", JsonValue::usize(self.total_mods)),
            ("unchanged_count", JsonValue::usize(self.unchanged_count)),
            (
                "version_drift_count",
                JsonValue::usize(self.version_drift_count),
            ),
            (
                "vfs_snapshot_changed",
                JsonValue::Bool(self.vfs_snapshot_changed),
            ),
        ])
        .to_pretty_string()
    }

    #[must_use]
    pub fn render(&self, format: ModMigrationOutputFormat) -> String {
        match format {
            ModMigrationOutputFormat::Text => self.to_plain_text(),
            ModMigrationOutputFormat::Json => self.to_json_string(),
        }
    }
}

#[must_use]
pub fn mod_migration_audit_usage_text() -> String {
    [
        "usage: unbound-engine-hub mod-migration-audit (<baseline_file> <target_file> | --baseline <file> --target <file>) [--format json|text] [--json] [--out <path>] [--fail-on-breaking] [--fail-on-missing] [--fail-on-risk <low|medium|high|critical>]",
        "",
        "Compares baseline and target save/mod stack fingerprints (JSON or RON) and emits a deterministic migration compatibility audit report.",
    ]
    .join("\n")
}

pub(crate) fn run_mod_migration_audit(args: &[String]) -> Result<String, HubError> {
    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "-h" | "--help"))
    {
        return Ok(mod_migration_audit_usage_text());
    }

    let mut baseline_path: Option<PathBuf> = None;
    let mut target_path: Option<PathBuf> = None;
    let mut positional: Vec<&str> = Vec::new();
    let mut format: Option<ModMigrationOutputFormat> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut fail_on_breaking = false;
    let mut fail_on_missing = false;
    let mut fail_on_risk: Option<ModMigrationRiskLevel> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--baseline" {
            let value = require_flag_value(args, idx, "--baseline")?;
            if baseline_path.is_some() {
                return Err(HubError::InvalidArguments(String::from(
                    "duplicate `--baseline` argument",
                )));
            }
            baseline_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--baseline=") {
            if baseline_path.is_some() {
                return Err(HubError::InvalidArguments(String::from(
                    "duplicate `--baseline` argument",
                )));
            }
            baseline_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--target" {
            let value = require_flag_value(args, idx, "--target")?;
            if target_path.is_some() {
                return Err(HubError::InvalidArguments(String::from(
                    "duplicate `--target` argument",
                )));
            }
            target_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--target=") {
            if target_path.is_some() {
                return Err(HubError::InvalidArguments(String::from(
                    "duplicate `--target` argument",
                )));
            }
            target_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--format" {
            let value = require_flag_value(args, idx, "--format")?;
            let parsed =
                ModMigrationOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            set_output_format(&mut format, parsed)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            let parsed =
                ModMigrationOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            set_output_format(&mut format, parsed)?;
            idx += 1;
        } else if arg == "--json" {
            set_output_format(&mut format, ModMigrationOutputFormat::Json)?;
            idx += 1;
        } else if arg == "--out" {
            let value = require_flag_value(args, idx, "--out")?;
            out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--fail-on-breaking" {
            fail_on_breaking = true;
            idx += 1;
        } else if arg == "--fail-on-missing" {
            fail_on_missing = true;
            idx += 1;
        } else if arg == "--fail-on-risk" {
            let value = require_flag_value(args, idx, "--fail-on-risk")?;
            fail_on_risk = Some(
                ModMigrationRiskLevel::parse_threshold(value)
                    .map_err(HubError::InvalidArguments)?,
            );
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--fail-on-risk=") {
            fail_on_risk = Some(
                ModMigrationRiskLevel::parse_threshold(value)
                    .map_err(HubError::InvalidArguments)?,
            );
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `mod-migration-audit`"
            )));
        } else {
            positional.push(arg);
            idx += 1;
        }
    }

    if !positional.is_empty() {
        if baseline_path.is_some() || target_path.is_some() {
            return Err(HubError::InvalidArguments(String::from(
                "cannot mix positional `<baseline_file> <target_file>` with `--baseline`/`--target`",
            )));
        }
        if positional.len() != 2 {
            return Err(HubError::InvalidArguments(mod_migration_audit_usage_text()));
        }
        baseline_path = Some(PathBuf::from(positional[0]));
        target_path = Some(PathBuf::from(positional[1]));
    }

    let (Some(baseline_path), Some(target_path)) = (baseline_path, target_path) else {
        return Err(HubError::InvalidArguments(mod_migration_audit_usage_text()));
    };

    validate_path_arg(&baseline_path, "baseline")?;
    validate_path_arg(&target_path, "target")?;
    if let Some(out) = &out_path {
        validate_path_arg(out, "out")?;
    }

    let output_format = format.unwrap_or(ModMigrationOutputFormat::Text);
    let options = ModMigrationAuditOptions {
        baseline_path,
        target_path,
        format: output_format,
        out_path,
        fail_on_breaking,
        fail_on_missing,
        fail_on_risk,
    };

    let report = audit_mod_migration_files(&options)?;
    let rendered = report.render(output_format);

    if let Some(out_file) = &options.out_path {
        write_deterministic_lf_file(out_file, &rendered, output_format)?;
    }

    if let Some((exit_code, code)) = report.gate_failure() {
        return if exit_code == EXIT_MOD_MIGRATION_MISSING {
            Err(HubError::ModMigrationMissing {
                code,
                report: rendered,
            })
        } else {
            Err(HubError::ModMigrationBreaking {
                code,
                report: rendered,
            })
        };
    }

    Ok(rendered)
}

pub fn audit_mod_migration_files(
    options: &ModMigrationAuditOptions,
) -> Result<ModMigrationAuditCliReport, HubError> {
    let baseline = load_mod_stack_snapshot(&options.baseline_path, options.format)?;
    let target = load_mod_stack_snapshot(&options.target_path, options.format)?;
    Ok(compare_mod_migration_snapshots(
        &baseline,
        &target,
        options.fail_on_breaking,
        options.fail_on_missing,
        options.fail_on_risk,
    ))
}

#[must_use]
pub fn compare_mod_migration_snapshots(
    baseline: &ModMigrationStackSnapshot,
    target: &ModMigrationStackSnapshot,
    fail_on_breaking: bool,
    fail_on_missing: bool,
    fail_on_risk: Option<ModMigrationRiskLevel>,
) -> ModMigrationAuditCliReport {
    let mut baseline_map: BTreeMap<&str, &ModMigrationFingerprintEntry> = BTreeMap::new();
    for entry in &baseline.active_mods {
        baseline_map.insert(entry.mod_id.as_str(), entry);
    }

    let mut target_map: BTreeMap<&str, &ModMigrationFingerprintEntry> = BTreeMap::new();
    for entry in &target.active_mods {
        target_map.insert(entry.mod_id.as_str(), entry);
    }

    let mut all_ids: BTreeSet<&str> = BTreeSet::new();
    all_ids.extend(baseline_map.keys().copied());
    all_ids.extend(target_map.keys().copied());

    let mut entries = Vec::with_capacity(all_ids.len());
    let mut diagnostic_set: BTreeSet<String> = BTreeSet::new();
    let mut missing_count = 0usize;
    let mut added_count = 0usize;
    let mut version_drift_count = 0usize;
    let mut breaking_count = 0usize;
    let mut manifest_digest_changed_count = 0usize;
    let mut order_changed_count = 0usize;
    let mut unchanged_count = 0usize;
    let mut load_order_changed = false;
    let mut overall_risk = ModMigrationRiskLevel::None;

    for mod_id in all_ids {
        let audit_entry = match (baseline_map.get(mod_id), target_map.get(mod_id)) {
            (Some(base), None) => {
                missing_count += 1;
                breaking_count += 1;
                diagnostic_set.insert(String::from(DIAG_MOD_MIGRATION_MISSING));
                ModMigrationEntryAudit {
                    mod_id: mod_id.to_owned(),
                    change_kind: ModMigrationChangeKind::Removed,
                    version_drift: ModVersionDriftKind::None,
                    risk_level: ModMigrationRiskLevel::Critical,
                    breaking: true,
                    baseline_version: Some(base.version.clone()),
                    target_version: None,
                    baseline_manifest_sha256: Some(base.manifest_sha256_hex()),
                    target_manifest_sha256: None,
                    baseline_order_index: Some(base.load_order_index),
                    target_order_index: None,
                    order_changed: false,
                    diagnostic_code: Some(String::from(DIAG_MOD_MIGRATION_MISSING)),
                    summary: format!(
                        "missing mod `{mod_id}` (baseline v{}, order {})",
                        base.version, base.load_order_index
                    ),
                }
            }
            (None, Some(tgt)) => {
                added_count += 1;
                diagnostic_set.insert(String::from(DIAG_MOD_MIGRATION_EXTRA));
                ModMigrationEntryAudit {
                    mod_id: mod_id.to_owned(),
                    change_kind: ModMigrationChangeKind::Added,
                    version_drift: ModVersionDriftKind::None,
                    risk_level: ModMigrationRiskLevel::Low,
                    breaking: false,
                    baseline_version: None,
                    target_version: Some(tgt.version.clone()),
                    baseline_manifest_sha256: None,
                    target_manifest_sha256: Some(tgt.manifest_sha256_hex()),
                    baseline_order_index: None,
                    target_order_index: Some(tgt.load_order_index),
                    order_changed: false,
                    diagnostic_code: Some(String::from(DIAG_MOD_MIGRATION_EXTRA)),
                    summary: format!(
                        "added mod `{mod_id}` (target v{}, order {})",
                        tgt.version, tgt.load_order_index
                    ),
                }
            }
            (Some(base), Some(tgt)) => {
                let version_drift = classify_version_drift(&base.version, &tgt.version);
                let version_diff = base.version != tgt.version;
                let digest_diff = base.manifest_sha256 != tgt.manifest_sha256;
                let order_changed = base.load_order_index != tgt.load_order_index;

                if version_diff {
                    version_drift_count += 1;
                }
                if digest_diff {
                    manifest_digest_changed_count += 1;
                }
                if order_changed {
                    load_order_changed = true;
                    order_changed_count += 1;
                }

                let (change_kind, diagnostic_code) =
                    match (version_diff, digest_diff, order_changed) {
                        (true, true, _) => (
                            ModMigrationChangeKind::VersionAndDigestChanged,
                            Some(String::from(DIAG_MOD_MIGRATION_VERSION_MISMATCH)),
                        ),
                        (true, false, _) => (
                            ModMigrationChangeKind::VersionChanged,
                            Some(String::from(DIAG_MOD_MIGRATION_VERSION_MISMATCH)),
                        ),
                        (false, true, _) => (
                            ModMigrationChangeKind::ManifestDigestChanged,
                            Some(String::from(DIAG_MOD_MIGRATION_MANIFEST_DIGEST_MISMATCH)),
                        ),
                        (false, false, true) => (
                            ModMigrationChangeKind::OrderChanged,
                            Some(String::from(DIAG_MOD_MIGRATION_LOAD_ORDER_CHANGED)),
                        ),
                        (false, false, false) => {
                            unchanged_count += 1;
                            (ModMigrationChangeKind::Unchanged, None)
                        }
                    };

                if version_diff {
                    diagnostic_set.insert(String::from(DIAG_MOD_MIGRATION_VERSION_MISMATCH));
                }
                if digest_diff {
                    diagnostic_set
                        .insert(String::from(DIAG_MOD_MIGRATION_MANIFEST_DIGEST_MISMATCH));
                }
                if order_changed {
                    diagnostic_set.insert(String::from(DIAG_MOD_MIGRATION_LOAD_ORDER_CHANGED));
                }

                let silent_tamper_breaking = !version_diff && digest_diff;
                let breaking = version_drift.is_breaking() || silent_tamper_breaking;
                if breaking {
                    breaking_count += 1;
                }

                let mut risk = match version_drift {
                    ModVersionDriftKind::None => ModMigrationRiskLevel::None,
                    ModVersionDriftKind::PatchUpgrade => ModMigrationRiskLevel::Low,
                    ModVersionDriftKind::MinorUpgrade
                    | ModVersionDriftKind::PreReleaseOrBuildChange => ModMigrationRiskLevel::Medium,
                    ModVersionDriftKind::ZeroMajorMinorChange => ModMigrationRiskLevel::High,
                    ModVersionDriftKind::MajorUpgrade | ModVersionDriftKind::Downgrade => {
                        ModMigrationRiskLevel::Critical
                    }
                };
                if silent_tamper_breaking {
                    risk = risk.max(ModMigrationRiskLevel::High);
                } else if digest_diff {
                    risk = risk.max(ModMigrationRiskLevel::Low);
                }
                if order_changed {
                    risk = risk.max(ModMigrationRiskLevel::Medium);
                }

                let summary = format_entry_summary(
                    mod_id,
                    change_kind,
                    version_drift,
                    &base.version,
                    &tgt.version,
                    base.load_order_index,
                    tgt.load_order_index,
                    order_changed,
                );

                ModMigrationEntryAudit {
                    mod_id: mod_id.to_owned(),
                    change_kind,
                    version_drift,
                    risk_level: risk,
                    breaking,
                    baseline_version: Some(base.version.clone()),
                    target_version: Some(tgt.version.clone()),
                    baseline_manifest_sha256: Some(base.manifest_sha256_hex()),
                    target_manifest_sha256: Some(tgt.manifest_sha256_hex()),
                    baseline_order_index: Some(base.load_order_index),
                    target_order_index: Some(tgt.load_order_index),
                    order_changed,
                    diagnostic_code,
                    summary,
                }
            }
            (None, None) => continue,
        };

        overall_risk = overall_risk.max(audit_entry.risk_level);
        entries.push(audit_entry);
    }

    let vfs_snapshot_changed = match (baseline.vfs_snapshot_blake3, target.vfs_snapshot_blake3) {
        (Some(base_vfs), Some(tgt_vfs)) => base_vfs != tgt_vfs,
        _ => false,
    };
    if vfs_snapshot_changed {
        diagnostic_set.insert(String::from(DIAG_MOD_MIGRATION_VFS_SNAPSHOT_MISMATCH));
        let vfs_risk = if missing_count == 0
            && added_count == 0
            && version_drift_count == 0
            && manifest_digest_changed_count == 0
            && !load_order_changed
        {
            ModMigrationRiskLevel::Medium
        } else {
            ModMigrationRiskLevel::Low
        };
        overall_risk = overall_risk.max(vfs_risk);
    }

    let classification =
        if missing_count > 0 || breaking_count > 0 || overall_risk >= ModMigrationRiskLevel::High {
            ModMigrationClassification::Blocked
        } else if overall_risk > ModMigrationRiskLevel::None {
            ModMigrationClassification::Warning
        } else {
            ModMigrationClassification::Compatible
        };

    let baseline_stack_digest = baseline.compute_canonical_stack_digest_hex();
    let target_stack_digest = target.compute_canonical_stack_digest_hex();
    let baseline_vfs_snapshot_blake3 = baseline.vfs_snapshot_blake3_hex();
    let target_vfs_snapshot_blake3 = target.vfs_snapshot_blake3_hex();
    let diagnostic_codes: Vec<String> = diagnostic_set.into_iter().collect();

    let mut report = ModMigrationAuditCliReport {
        schema_version: MOD_MIGRATION_AUDIT_CLI_JSON_SCHEMA_VERSION,
        classification,
        risk_level: overall_risk,
        baseline_stack_digest,
        target_stack_digest,
        baseline_vfs_snapshot_blake3,
        target_vfs_snapshot_blake3,
        vfs_snapshot_changed,
        load_order_changed,
        baseline_mod_count: baseline.active_mods.len(),
        target_mod_count: target.active_mods.len(),
        total_mods: entries.len(),
        missing_count,
        added_count,
        version_drift_count,
        breaking_count,
        manifest_digest_changed_count,
        order_changed_count,
        unchanged_count,
        diagnostic_codes,
        entries,
        report_digest_blake3: String::new(),
        fail_on_breaking,
        fail_on_missing,
        fail_on_risk,
    };
    report.report_digest_blake3 = compute_report_digest_hex(&report);
    report
}

fn classify_version_drift(baseline_raw: &str, target_raw: &str) -> ModVersionDriftKind {
    if baseline_raw == target_raw {
        return ModVersionDriftKind::None;
    }
    let (Ok(base), Ok(tgt)) = (
        ParsedSemVer::parse(baseline_raw),
        ParsedSemVer::parse(target_raw),
    ) else {
        return ModVersionDriftKind::MajorUpgrade;
    };

    match tgt.cmp_precedence(&base) {
        Ordering::Less => ModVersionDriftKind::Downgrade,
        Ordering::Equal => ModVersionDriftKind::PreReleaseOrBuildChange,
        Ordering::Greater => {
            if tgt.major > base.major {
                ModVersionDriftKind::MajorUpgrade
            } else if base.major == 0 && tgt.minor != base.minor {
                ModVersionDriftKind::ZeroMajorMinorChange
            } else if tgt.minor > base.minor {
                ModVersionDriftKind::MinorUpgrade
            } else if tgt.patch > base.patch {
                ModVersionDriftKind::PatchUpgrade
            } else {
                ModVersionDriftKind::PreReleaseOrBuildChange
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn format_entry_summary(
    mod_id: &str,
    change_kind: ModMigrationChangeKind,
    version_drift: ModVersionDriftKind,
    base_ver: &str,
    tgt_ver: &str,
    base_order: usize,
    tgt_order: usize,
    order_changed: bool,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    match change_kind {
        ModMigrationChangeKind::Unchanged => {
            parts.push(format!("mod `{mod_id}` unchanged at v{base_ver}"));
        }
        ModMigrationChangeKind::OrderChanged => {
            parts.push(format!(
                "mod `{mod_id}` load order moved {base_order} -> {tgt_order} (v{base_ver})"
            ));
        }
        ModMigrationChangeKind::ManifestDigestChanged => {
            parts.push(format!(
                "mod `{mod_id}` manifest digest changed without version bump (v{base_ver})"
            ));
        }
        ModMigrationChangeKind::VersionChanged => {
            parts.push(format!(
                "mod `{mod_id}` version {base_ver} -> {tgt_ver} ({})",
                version_drift.as_str()
            ));
        }
        ModMigrationChangeKind::VersionAndDigestChanged => {
            parts.push(format!(
                "mod `{mod_id}` version {base_ver} -> {tgt_ver} ({}) and manifest digest changed",
                version_drift.as_str()
            ));
        }
        ModMigrationChangeKind::Added | ModMigrationChangeKind::Removed => {}
    }
    if order_changed && change_kind != ModMigrationChangeKind::OrderChanged {
        parts.push(format!("order {base_order} -> {tgt_order}"));
    }
    parts.join("; ")
}

fn compute_report_digest_hex(report: &ModMigrationAuditCliReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(REPORT_DIGEST_DOMAIN);
    hasher.write_u64(report.schema_version);
    hasher.write_str(report.classification.as_str());
    hasher.write_str(report.risk_level.as_str());
    hasher.write_str(&report.baseline_stack_digest);
    hasher.write_str(&report.target_stack_digest);
    hash_opt_str(&mut hasher, report.baseline_vfs_snapshot_blake3.as_deref());
    hash_opt_str(&mut hasher, report.target_vfs_snapshot_blake3.as_deref());
    hasher.write_bool(report.vfs_snapshot_changed);
    hasher.write_bool(report.load_order_changed);
    hasher.write_u64(report.baseline_mod_count as u64);
    hasher.write_u64(report.target_mod_count as u64);
    hasher.write_u64(report.missing_count as u64);
    hasher.write_u64(report.added_count as u64);
    hasher.write_u64(report.version_drift_count as u64);
    hasher.write_u64(report.breaking_count as u64);
    hasher.write_u64(report.manifest_digest_changed_count as u64);
    hasher.write_u64(report.order_changed_count as u64);
    hasher.write_u64(report.unchanged_count as u64);
    hasher.write_u64(report.diagnostic_codes.len() as u64);
    for code in &report.diagnostic_codes {
        hasher.write_str(code);
    }
    hasher.write_u64(report.entries.len() as u64);
    for entry in &report.entries {
        hasher.write_str(&entry.mod_id);
        hasher.write_str(entry.change_kind.as_str());
        hasher.write_str(entry.version_drift.as_str());
        hasher.write_str(entry.risk_level.as_str());
        hasher.write_bool(entry.breaking);
        hash_opt_str(&mut hasher, entry.baseline_version.as_deref());
        hash_opt_str(&mut hasher, entry.target_version.as_deref());
        hash_opt_str(&mut hasher, entry.baseline_manifest_sha256.as_deref());
        hash_opt_str(&mut hasher, entry.target_manifest_sha256.as_deref());
        hash_opt_usize(&mut hasher, entry.baseline_order_index);
        hash_opt_usize(&mut hasher, entry.target_order_index);
        hasher.write_bool(entry.order_changed);
        hash_opt_str(&mut hasher, entry.diagnostic_code.as_deref());
    }
    hasher.finalize_hex()
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(text) => {
            hasher.write_bool(true);
            hasher.write_str(text);
        }
        None => hasher.write_bool(false),
    }
}

fn hash_opt_usize(hasher: &mut Blake3Hasher, value: Option<usize>) {
    match value {
        Some(num) => {
            hasher.write_bool(true);
            hasher.write_u64(num as u64);
        }
        None => hasher.write_bool(false),
    }
}

fn load_mod_stack_snapshot(
    path: &Path,
    output_format: ModMigrationOutputFormat,
) -> Result<ModMigrationStackSnapshot, HubError> {
    let display = normalize_display_path(path);
    let meta = fs::metadata(path).map_err(|err| {
        make_failure_error(
            output_format,
            "IO_ERROR",
            true,
            &format!("failed to stat `{display}`: {err}"),
        )
    })?;
    if meta.is_dir() {
        return Err(make_failure_error(
            output_format,
            "TARGET_IS_DIRECTORY",
            true,
            &format!("path `{display}` is a directory, expected a JSON or RON mod stack snapshot"),
        ));
    }
    if meta.len() > MAX_MOD_MIGRATION_SNAPSHOT_BYTES {
        return Err(make_failure_error(
            output_format,
            "SNAPSHOT_TOO_LARGE",
            false,
            &format!(
                "snapshot `{display}` size {} exceeds maximum allowed size of {MAX_MOD_MIGRATION_SNAPSHOT_BYTES} bytes",
                meta.len()
            ),
        ));
    }
    let text = fs::read_to_string(path).map_err(|err| {
        make_failure_error(
            output_format,
            "IO_ERROR",
            true,
            &format!("failed to read `{display}`: {err}"),
        )
    })?;
    parse_mod_stack_snapshot_str(&text, Some(path)).map_err(|reason| {
        make_failure_error(
            output_format,
            "INVALID_SNAPSHOT",
            false,
            &format!("failed to parse mod stack snapshot `{display}`: {reason}"),
        )
    })
}

pub fn parse_mod_stack_snapshot_str(
    input: &str,
    path_hint: Option<&Path>,
) -> Result<ModMigrationStackSnapshot, String> {
    let trimmed = input.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(String::from("mod stack snapshot is empty"));
    }

    let ext = path_hint
        .and_then(|p| p.extension())
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);

    let parsed = match ext.as_deref() {
        Some("json") => {
            ParsedJson::parse(trimmed).map_err(|err| format!("invalid JSON snapshot: {err}"))?
        }
        Some("ron") => {
            parse_ron_to_json(trimmed).map_err(|err| format!("invalid RON snapshot: {err}"))?
        }
        _ => {
            if trimmed.starts_with('{') {
                ParsedJson::parse(trimmed).map_err(|err| format!("invalid JSON snapshot: {err}"))?
            } else {
                parse_ron_to_json(trimmed).map_err(|err| format!("invalid RON snapshot: {err}"))?
            }
        }
    };

    snapshot_from_parsed_json(&parsed)
}

fn snapshot_from_parsed_json(root_val: &ParsedJson) -> Result<ModMigrationStackSnapshot, String> {
    let root = root_val
        .as_object()
        .map_err(|_| String::from("mod stack snapshot root must be an object/struct"))?;

    let obj = if let Some(wrapped) = root.get("mod_fingerprint") {
        match wrapped {
            ParsedJson::Null => {
                return Ok(ModMigrationStackSnapshot {
                    schema_version: MOD_MIGRATION_FINGERPRINT_SCHEMA_VERSION,
                    active_mods: Vec::new(),
                    vfs_snapshot_blake3: None,
                });
            }
            ParsedJson::Object(inner) => inner,
            _ => {
                return Err(String::from(
                    "`mod_fingerprint` wrapper field must be an object or null",
                ));
            }
        }
    } else {
        root
    };

    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "schema_version"
                | "active_mods"
                | "mods"
                | "vfs_snapshot_blake3"
                | "is_vanilla"
                | "active_mod_count"
                | "stack_digest"
        ) {
            return Err(format!("unknown mod stack snapshot field `{key}`"));
        }
    }

    let schema_version = if let Some(val) = obj.get("schema_version") {
        let num = val
            .as_u64()
            .map_err(|_| String::from("`schema_version` must be an unsigned integer"))?;
        if num != u64::from(MOD_MIGRATION_FINGERPRINT_SCHEMA_VERSION) {
            return Err(format!(
                "unsupported `schema_version` {num} (expected {MOD_MIGRATION_FINGERPRINT_SCHEMA_VERSION})"
            ));
        }
        MOD_MIGRATION_FINGERPRINT_SCHEMA_VERSION
    } else {
        MOD_MIGRATION_FINGERPRINT_SCHEMA_VERSION
    };

    let vfs_snapshot_blake3 = match obj.get("vfs_snapshot_blake3") {
        None | Some(ParsedJson::Null) => None,
        Some(val) => {
            let hex = val
                .as_str()
                .map_err(|_| String::from("`vfs_snapshot_blake3` must be a hex string"))?;
            Some(parse_hex32(hex, "vfs_snapshot_blake3")?)
        }
    };

    let raw_mods = obj
        .get("active_mods")
        .or_else(|| obj.get("mods"))
        .ok_or_else(|| String::from("mod stack snapshot missing `active_mods` array"))?
        .as_array()
        .map_err(|_| String::from("`active_mods` must be an array/list"))?;

    if raw_mods.len() > MAX_MOD_MIGRATION_ACTIVE_MODS {
        return Err(format!(
            "`active_mods` length {} exceeds maximum allowed ({MAX_MOD_MIGRATION_ACTIVE_MODS})",
            raw_mods.len()
        ));
    }

    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut active_mods = Vec::with_capacity(raw_mods.len());

    for (idx, item) in raw_mods.iter().enumerate() {
        let entry_obj = item
            .as_object()
            .map_err(|_| format!("`active_mods[{idx}]` must be an object/struct"))?;
        for key in entry_obj.keys() {
            if !matches!(
                key.as_str(),
                "id" | "mod_id"
                    | "version"
                    | "manifest_sha256"
                    | "rank"
                    | "load_order"
                    | "priority"
            ) {
                return Err(format!("unknown field `{key}` in `active_mods[{idx}]`"));
            }
        }

        let mod_id = entry_obj
            .get("id")
            .or_else(|| entry_obj.get("mod_id"))
            .ok_or_else(|| format!("`active_mods[{idx}]` missing `id`/`mod_id`"))?
            .as_str()
            .map_err(|_| format!("`active_mods[{idx}]` mod id must be a string"))?;
        validate_mod_id(mod_id)?;
        if !seen_ids.insert(mod_id.to_owned()) {
            return Err(format!("duplicate mod id `{mod_id}` in `active_mods`"));
        }

        let version = entry_obj
            .get("version")
            .ok_or_else(|| format!("`active_mods[{idx}]` missing `version`"))?
            .as_str()
            .map_err(|_| format!("`active_mods[{idx}].version` must be a string"))?;
        let _ = ParsedSemVer::parse(version)?;

        let manifest_hex = entry_obj
            .get("manifest_sha256")
            .ok_or_else(|| format!("`active_mods[{idx}]` missing `manifest_sha256`"))?
            .as_str()
            .map_err(|_| format!("`active_mods[{idx}].manifest_sha256` must be a hex string"))?;
        let manifest_sha256 = parse_hex32(manifest_hex, "manifest_sha256")?;

        let explicit_rank = match entry_obj
            .get("rank")
            .or_else(|| entry_obj.get("load_order"))
        {
            None | Some(ParsedJson::Null) => None,
            Some(val) => {
                let rank_u64 = val.as_u64().map_err(|_| {
                    format!("`active_mods[{idx}].rank` must be an unsigned integer")
                })?;
                let rank_usize = usize::try_from(rank_u64)
                    .map_err(|_| format!("`active_mods[{idx}].rank` out of range"))?;
                Some(rank_usize)
            }
        };

        active_mods.push(ModMigrationFingerprintEntry {
            mod_id: mod_id.to_owned(),
            version: version.to_owned(),
            manifest_sha256,
            load_order_index: idx,
            explicit_rank,
        });
    }

    if let Some(count_val) = obj.get("active_mod_count") {
        let expected_count = count_val
            .as_u64()
            .map_err(|_| String::from("`active_mod_count` must be an unsigned integer"))?;
        if expected_count != active_mods.len() as u64 {
            return Err(format!(
                "`active_mod_count` ({expected_count}) does not match `active_mods` length ({})",
                active_mods.len()
            ));
        }
    }

    let mut snapshot = ModMigrationStackSnapshot {
        schema_version,
        active_mods,
        vfs_snapshot_blake3,
    };
    snapshot.normalize_load_order();
    Ok(snapshot)
}

fn write_deterministic_lf_file(
    out_path: &Path,
    content: &str,
    output_format: ModMigrationOutputFormat,
) -> Result<(), HubError> {
    let display = normalize_display_path(out_path);
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            make_failure_error(
                output_format,
                "IO_ERROR",
                true,
                &format!(
                    "failed to create parent directory `{}`: {err}",
                    normalize_display_path(parent)
                ),
            )
        })?;
    }
    let normalized = content.replace("\r\n", "\n");
    let mut bytes = normalized.into_bytes();
    if !bytes.ends_with(b"\n") {
        bytes.push(b'\n');
    }
    fs::write(out_path, bytes).map_err(|err| {
        make_failure_error(
            output_format,
            "IO_ERROR",
            true,
            &format!("failed to write output `{display}`: {err}"),
        )
    })
}

fn make_failure_error(
    output_format: ModMigrationOutputFormat,
    code: &'static str,
    is_io: bool,
    message: &str,
) -> HubError {
    let exit_code = if is_io {
        EXIT_IO
    } else {
        EXIT_MOD_MIGRATION_FAILED
    };
    let report = match output_format {
        ModMigrationOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string("mod-migration-audit")),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(MOD_MIGRATION_AUDIT_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        ModMigrationOutputFormat::Text => {
            format!("mod-migration-audit: status=failed error_code={code} message={message}")
        }
    };
    HubError::ModMigrationFailed {
        code,
        report,
        is_io,
    }
}

fn require_flag_value<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, HubError> {
    args.get(idx + 1)
        .map(String::as_str)
        .ok_or_else(|| HubError::InvalidArguments(format!("missing value for `{flag}`")))
}

fn set_output_format(
    slot: &mut Option<ModMigrationOutputFormat>,
    new_fmt: ModMigrationOutputFormat,
) -> Result<(), HubError> {
    if let Some(existing) = *slot
        && existing != new_fmt
    {
        return Err(HubError::InvalidArguments(format!(
            "conflicting output format flags (`{}` vs `{}`)",
            existing.as_str(),
            new_fmt.as_str()
        )));
    }
    *slot = Some(new_fmt);
    Ok(())
}

fn validate_path_arg(path: &Path, label: &str) -> Result<(), HubError> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(HubError::InvalidArguments(format!(
            "{label} path must not be empty or contain NUL bytes"
        )));
    }
    Ok(())
}

fn opt_string_json(value: Option<&str>) -> JsonValue {
    match value {
        Some(text) => JsonValue::string(text),
        None => JsonValue::Null,
    }
}

fn opt_usize_json(value: Option<usize>) -> JsonValue {
    match value {
        Some(num) => JsonValue::usize(num),
        None => JsonValue::Null,
    }
}

// ---------------------------------------------------------------------------
// Minimal deterministic RON subset parser -> ParsedJson
// Supports structs/maps `(k: v, ...)`, optional struct names `Ident(...)`,
// lists `[...]`, strings `"..."`, integers, bools, `None`/`Some(...)`, and
// `//` / `/* */` comments.
// ---------------------------------------------------------------------------

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

fn parse_ron_to_json(input: &str) -> Result<ParsedJson, String> {
    let mut parser = RonParser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let val = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing RON tokens at byte offset {}", parser.pos));
    }
    Ok(val)
}

impl<'a> RonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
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
            if self.bytes[self.pos..].starts_with(b"//") {
                self.pos += 2;
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
            } else if self.bytes[self.pos..].starts_with(b"/*") {
                self.pos += 2;
                let mut closed = false;
                while self.pos + 1 < self.bytes.len() {
                    if self.bytes[self.pos] == b'*' && self.bytes[self.pos + 1] == b'/' {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    return Err(String::from("unterminated RON block comment"));
                }
            } else {
                return Ok(());
            }
        }
    }

    fn parse_value(&mut self) -> Result<ParsedJson, String> {
        self.skip_ws_and_comments()?;
        self.depth += 1;
        if self.depth > MAX_MOD_MIGRATION_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds maximum of {MAX_MOD_MIGRATION_RON_DEPTH}"
            ));
        }
        let result = match self.peek() {
            Some(b'(') => self.parse_struct_body(),
            Some(b'[') => self.parse_list(),
            Some(b'"') => self.parse_string().map(ParsedJson::String),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b) if b.is_ascii_alphabetic() || b == b'_' => self.parse_ident_value(),
            Some(other) => Err(format!(
                "unexpected RON character `{}` at offset {}",
                other as char, self.pos
            )),
            None => Err(String::from("unexpected end of RON input")),
        };
        self.depth -= 1;
        result
    }

    fn parse_ident_value(&mut self) -> Result<ParsedJson, String> {
        let ident = self.parse_ident()?;
        self.skip_ws_and_comments()?;
        match ident.as_str() {
            "true" => Ok(ParsedJson::Bool(true)),
            "false" => Ok(ParsedJson::Bool(false)),
            "None" => Ok(ParsedJson::Null),
            "Some" => {
                if self.peek() != Some(b'(') {
                    return Err(format!("expected `(` after `Some` at offset {}", self.pos));
                }
                self.pos += 1;
                let inner = self.parse_value()?;
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b',') {
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                }
                if self.peek() != Some(b')') {
                    return Err(format!(
                        "expected `)` closing `Some(...)` at offset {}",
                        self.pos
                    ));
                }
                self.pos += 1;
                Ok(inner)
            }
            _ => {
                if self.peek() == Some(b'(') {
                    self.parse_struct_body()
                } else {
                    Err(format!(
                        "unexpected RON identifier `{ident}` at offset {}",
                        self.pos
                    ))
                }
            }
        }
    }

    fn parse_struct_body(&mut self) -> Result<ParsedJson, String> {
        if self.peek() != Some(b'(') {
            return Err(format!("expected `(` at offset {}", self.pos));
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            let key = if self.peek() == Some(b'"') {
                self.parse_string()?
            } else {
                self.parse_ident()?
            };
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected `:` after RON field `{key}` at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON field `{key}`"));
            }
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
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
        Ok(ParsedJson::Object(map))
    }

    fn parse_list(&mut self) -> Result<ParsedJson, String> {
        if self.peek() != Some(b'[') {
            return Err(format!("expected `[` at offset {}", self.pos));
        }
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            let item = self.parse_value()?;
            items.push(item);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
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
        Ok(ParsedJson::Array(items))
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        if self.bytes[self.pos..].starts_with(b"r#") {
            self.pos += 2;
        }
        let ident_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == ident_start {
            return Err(format!("expected RON identifier at offset {start}"));
        }
        let slice = std::str::from_utf8(&self.bytes[ident_start..self.pos])
            .map_err(|_| String::from("invalid UTF-8 in RON identifier"))?;
        Ok(slice.to_owned())
    }

    fn parse_number(&mut self) -> Result<ParsedJson, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digits_start {
            return Err(format!("invalid RON number at offset {start}"));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid UTF-8 in RON number"))?;
        Ok(ParsedJson::Number(raw.replace('_', "")))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected `\"` at offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| String::from("unterminated RON string escape"))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => {
                        return Err(format!("unsupported RON escape `\\{}`", other as char));
                    }
                }
            } else {
                let ch_start = self.pos - 1;
                let rest = std::str::from_utf8(&self.bytes[ch_start..])
                    .map_err(|_| String::from("invalid UTF-8 in RON string"))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| String::from("unexpected EOF in RON string"))?;
                out.push(ch);
                self.pos = ch_start + ch.len_utf8();
            }
        }
        Err(String::from("unterminated RON string literal"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_fill(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn sample_json_snapshot(mods_json: &str, vfs_char: char) -> String {
        format!(
            "{{\n  \"schema_version\": 1,\n  \"vfs_snapshot_blake3\": \"{}\",\n  \"active_mods\": [\n{}\n  ]\n}}",
            hex_fill(vfs_char),
            mods_json
        )
    }

    #[test]
    fn parses_json_and_ron_snapshots_identically() {
        let json_str = sample_json_snapshot(
            &format!(
                "    {{ \"id\": \"community.alpha\", \"version\": \"1.0.0\", \"manifest_sha256\": \"{}\" }},\n    {{ \"id\": \"community.beta\", \"version\": \"2.1.3\", \"manifest_sha256\": \"{}\" }}",
                hex_fill('1'),
                hex_fill('2'),
            ),
            'a',
        );
        let ron_str = format!(
            "ModStackFingerprint(\n    schema_version: 1,\n    active_mods: [\n        (\n            id: \"community.alpha\",\n            version: \"1.0.0\",\n            manifest_sha256: \"{}\",\n        ),\n        (\n            id: \"community.beta\",\n            version: \"2.1.3\",\n            manifest_sha256: \"{}\",\n        ),\n    ],\n    vfs_snapshot_blake3: \"{}\",\n)\n",
            hex_fill('1'),
            hex_fill('2'),
            hex_fill('a'),
        );

        let from_json = parse_mod_stack_snapshot_str(&json_str, None).expect("parse JSON");
        let from_ron = parse_mod_stack_snapshot_str(&ron_str, None).expect("parse RON");
        assert_eq!(from_json, from_ron);
        assert_eq!(
            from_json.compute_canonical_stack_digest_hex(),
            from_ron.compute_canonical_stack_digest_hex()
        );
    }

    #[test]
    fn zero_risk_compatible_passes_all_gates() {
        let json_str = sample_json_snapshot(
            &format!(
                "    {{ \"id\": \"community.alpha\", \"version\": \"1.2.0\", \"manifest_sha256\": \"{}\" }}",
                hex_fill('1'),
            ),
            'a',
        );
        let snap = parse_mod_stack_snapshot_str(&json_str, None).expect("parse snapshot");
        let report = compare_mod_migration_snapshots(
            &snap,
            &snap,
            true,
            true,
            Some(ModMigrationRiskLevel::Low),
        );
        assert_eq!(
            report.classification,
            ModMigrationClassification::Compatible
        );
        assert_eq!(report.risk_level, ModMigrationRiskLevel::None);
        assert_eq!(report.missing_count, 0);
        assert_eq!(report.breaking_count, 0);
        assert!(report.gate_passed());
        assert_eq!(report.exit_code(), EXIT_OK);
    }

    #[test]
    fn classifies_missing_breaking_drift_and_order_changes() {
        let base_str = sample_json_snapshot(
            &format!(
                "    {{ \"id\": \"mod.alpha\", \"version\": \"1.0.0\", \"manifest_sha256\": \"{}\" }},\n    {{ \"id\": \"mod.beta\", \"version\": \"1.2.0\", \"manifest_sha256\": \"{}\" }},\n    {{ \"id\": \"mod.gamma\", \"version\": \"1.0.0\", \"manifest_sha256\": \"{}\" }}",
                hex_fill('1'),
                hex_fill('2'),
                hex_fill('3'),
            ),
            'a',
        );
        let target_str = sample_json_snapshot(
            &format!(
                "    {{ \"id\": \"mod.beta\", \"version\": \"2.0.0\", \"manifest_sha256\": \"{}\" }},\n    {{ \"id\": \"mod.alpha\", \"version\": \"1.0.1\", \"manifest_sha256\": \"{}\" }}",
                hex_fill('4'),
                hex_fill('5'),
            ),
            'b',
        );
        let base = parse_mod_stack_snapshot_str(&base_str, None).expect("parse base");
        let target = parse_mod_stack_snapshot_str(&target_str, None).expect("parse target");

        let report = compare_mod_migration_snapshots(&base, &target, true, true, None);
        assert_eq!(report.classification, ModMigrationClassification::Blocked);
        assert_eq!(report.risk_level, ModMigrationRiskLevel::Critical);
        assert_eq!(report.missing_count, 1);
        assert_eq!(report.version_drift_count, 2);
        assert_eq!(report.breaking_count, 2);
        assert!(report.load_order_changed);
        assert!(report.vfs_snapshot_changed);
        assert_eq!(report.exit_code(), EXIT_MOD_MIGRATION_MISSING);
    }

    #[test]
    fn explicit_rank_normalizes_cross_input_order_byte_identically() {
        let ordered_ab = sample_json_snapshot(
            &format!(
                "    {{ \"id\": \"mod.alpha\", \"version\": \"1.0.0\", \"manifest_sha256\": \"{}\", \"rank\": 0 }},\n    {{ \"id\": \"mod.beta\", \"version\": \"1.0.0\", \"manifest_sha256\": \"{}\", \"rank\": 1 }}",
                hex_fill('1'),
                hex_fill('2'),
            ),
            'a',
        );
        let ordered_ba = sample_json_snapshot(
            &format!(
                "    {{ \"id\": \"mod.beta\", \"version\": \"1.0.0\", \"manifest_sha256\": \"{}\", \"rank\": 1 }},\n    {{ \"id\": \"mod.alpha\", \"version\": \"1.0.0\", \"manifest_sha256\": \"{}\", \"rank\": 0 }}",
                hex_fill('2'),
                hex_fill('1'),
            ),
            'a',
        );
        let snap_ab = parse_mod_stack_snapshot_str(&ordered_ab, None).expect("parse ab");
        let snap_ba = parse_mod_stack_snapshot_str(&ordered_ba, None).expect("parse ba");

        let rep_ab = compare_mod_migration_snapshots(&snap_ab, &snap_ab, true, true, None);
        let rep_ba = compare_mod_migration_snapshots(&snap_ba, &snap_ba, true, true, None);
        assert_eq!(rep_ab.to_json_string(), rep_ba.to_json_string());
        assert_eq!(rep_ab.to_plain_text(), rep_ba.to_plain_text());
        assert!(!rep_ab.to_json_string().contains('\r'));
        assert!(!rep_ab.to_plain_text().contains('\r'));
    }
}
