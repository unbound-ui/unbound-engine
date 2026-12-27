use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use unbound_engine_input::{
    InputError, REPLAY_MAGIC, REPLAY_MOD_FINGERPRINT_SCHEMA_VERSION, ReplayFile,
    ReplayModEntryFingerprint, ReplayModMismatchKind, ReplayModMismatchPolicy,
    ReplayModMismatchReport, ReplayModStackFingerprint, compare_replay_mod_fingerprints,
    format_digest_hex_32,
};

use crate::HubError;
use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::replay_diff::MAX_REPLAY_FILE_BYTES;

pub const MAX_MOD_BASELINE_BYTES: u64 = 1024 * 1024;
pub const REPLAY_MOD_AUDIT_JSON_SCHEMA_VERSION: u64 = 1;

#[must_use]
pub const fn mod_mismatch_policy_name(policy: ReplayModMismatchPolicy) -> &'static str {
    match policy {
        ReplayModMismatchPolicy::Strict => "strict",
        ReplayModMismatchPolicy::Warn => "warn",
    }
}

pub fn parse_mod_mismatch_policy(raw: &str) -> Result<ReplayModMismatchPolicy, String> {
    match raw {
        "strict" => Ok(ReplayModMismatchPolicy::Strict),
        "warn" => Ok(ReplayModMismatchPolicy::Warn),
        other => Err(format!(
            "invalid mod mismatch policy `{other}` (expected `strict` or `warn`)"
        )),
    }
}

#[must_use]
pub const fn mod_mismatch_kind_name(kind: &ReplayModMismatchKind) -> &'static str {
    match kind {
        ReplayModMismatchKind::MissingMod { .. } => "missing_mod",
        ReplayModMismatchKind::ExtraMod { .. } => "extra_mod",
        ReplayModMismatchKind::VersionMismatch { .. } => "version_mismatch",
        ReplayModMismatchKind::ManifestDigestMismatch { .. } => "manifest_digest_mismatch",
        ReplayModMismatchKind::LoadOrderMismatch { .. } => "load_order_mismatch",
        ReplayModMismatchKind::VfsSnapshotHashMismatch { .. } => "vfs_snapshot_hash_mismatch",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayModEntrySummary {
    pub rank: usize,
    pub mod_id: String,
    pub version: String,
    pub manifest_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayModFingerprintSummary {
    pub schema_version: u32,
    pub is_vanilla: bool,
    pub active_mod_count: usize,
    pub vfs_snapshot_blake3: String,
    pub stack_digest: String,
    pub active_mods: Vec<ReplayModEntrySummary>,
}

impl ReplayModFingerprintSummary {
    pub fn from_fingerprint(fp: &ReplayModStackFingerprint) -> Result<Self, InputError> {
        let stack_digest = fp.compute_stack_digest_hex()?;
        let active_mods = fp
            .active_mods
            .iter()
            .enumerate()
            .map(|(rank, entry)| ReplayModEntrySummary {
                rank,
                mod_id: entry.mod_id.clone(),
                version: entry.version.clone(),
                manifest_sha256: entry.manifest_sha256_hex(),
            })
            .collect();
        Ok(Self {
            schema_version: fp.schema_version,
            is_vanilla: fp.is_vanilla(),
            active_mod_count: fp.active_mod_count(),
            vfs_snapshot_blake3: fp.vfs_snapshot_blake3_hex(),
            stack_digest,
            active_mods,
        })
    }

    #[must_use]
    pub(crate) fn to_json_value(&self) -> JsonValue {
        let mods = self
            .active_mods
            .iter()
            .map(|entry| {
                JsonValue::object([
                    ("manifest_sha256", JsonValue::string(&entry.manifest_sha256)),
                    ("mod_id", JsonValue::string(&entry.mod_id)),
                    ("rank", JsonValue::usize(entry.rank)),
                    ("version", JsonValue::string(&entry.version)),
                ])
            })
            .collect();
        JsonValue::object([
            ("active_mod_count", JsonValue::usize(self.active_mod_count)),
            ("active_mods", JsonValue::Array(mods)),
            ("is_vanilla", JsonValue::Bool(self.is_vanilla)),
            (
                "schema_version",
                JsonValue::U64(u64::from(self.schema_version)),
            ),
            ("stack_digest", JsonValue::string(&self.stack_digest)),
            (
                "vfs_snapshot_blake3",
                JsonValue::string(&self.vfs_snapshot_blake3),
            ),
        ])
    }

    #[must_use]
    pub fn to_plain_lines(&self, prefix: &str) -> Vec<String> {
        let mut lines = Vec::with_capacity(self.active_mods.len() + 5);
        lines.push(format!("{prefix}schema_version: {}", self.schema_version));
        lines.push(format!("{prefix}vanilla: {}", self.is_vanilla));
        lines.push(format!(
            "{prefix}active_mod_count: {}",
            self.active_mod_count
        ));
        lines.push(format!(
            "{prefix}vfs_snapshot_blake3: {}",
            self.vfs_snapshot_blake3
        ));
        lines.push(format!("{prefix}stack_digest: {}", self.stack_digest));
        for entry in &self.active_mods {
            lines.push(format!(
                "  - {prefix}mod[{}]: {}@{} sha256={}",
                entry.rank, entry.mod_id, entry.version, entry.manifest_sha256
            ));
        }
        lines
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayModMismatchEntry {
    pub kind: &'static str,
    pub mod_id: Option<String>,
    pub expected_rank: Option<usize>,
    pub actual_rank: Option<usize>,
    pub expected_version: Option<String>,
    pub actual_version: Option<String>,
    pub expected_digest: Option<String>,
    pub actual_digest: Option<String>,
    pub message: String,
}

impl ReplayModMismatchEntry {
    #[must_use]
    pub fn from_kind(kind: &ReplayModMismatchKind) -> Self {
        let label = mod_mismatch_kind_name(kind);
        let message = kind.to_string();
        match kind {
            ReplayModMismatchKind::MissingMod {
                mod_id,
                expected_rank,
                expected_version,
                expected_manifest_sha256,
            } => Self {
                kind: label,
                mod_id: Some(mod_id.clone()),
                expected_rank: Some(*expected_rank),
                actual_rank: None,
                expected_version: Some(expected_version.clone()),
                actual_version: None,
                expected_digest: Some(format_digest_hex_32(expected_manifest_sha256)),
                actual_digest: None,
                message,
            },
            ReplayModMismatchKind::ExtraMod {
                mod_id,
                actual_rank,
                actual_version,
                actual_manifest_sha256,
            } => Self {
                kind: label,
                mod_id: Some(mod_id.clone()),
                expected_rank: None,
                actual_rank: Some(*actual_rank),
                expected_version: None,
                actual_version: Some(actual_version.clone()),
                expected_digest: None,
                actual_digest: Some(format_digest_hex_32(actual_manifest_sha256)),
                message,
            },
            ReplayModMismatchKind::VersionMismatch {
                mod_id,
                expected_version,
                actual_version,
            } => Self {
                kind: label,
                mod_id: Some(mod_id.clone()),
                expected_rank: None,
                actual_rank: None,
                expected_version: Some(expected_version.clone()),
                actual_version: Some(actual_version.clone()),
                expected_digest: None,
                actual_digest: None,
                message,
            },
            ReplayModMismatchKind::ManifestDigestMismatch {
                mod_id,
                expected_manifest_sha256,
                actual_manifest_sha256,
            } => Self {
                kind: label,
                mod_id: Some(mod_id.clone()),
                expected_rank: None,
                actual_rank: None,
                expected_version: None,
                actual_version: None,
                expected_digest: Some(format_digest_hex_32(expected_manifest_sha256)),
                actual_digest: Some(format_digest_hex_32(actual_manifest_sha256)),
                message,
            },
            ReplayModMismatchKind::LoadOrderMismatch {
                mod_id,
                expected_rank,
                actual_rank,
            } => Self {
                kind: label,
                mod_id: Some(mod_id.clone()),
                expected_rank: Some(*expected_rank),
                actual_rank: Some(*actual_rank),
                expected_version: None,
                actual_version: None,
                expected_digest: None,
                actual_digest: None,
                message,
            },
            ReplayModMismatchKind::VfsSnapshotHashMismatch {
                expected_vfs_snapshot_blake3,
                actual_vfs_snapshot_blake3,
            } => Self {
                kind: label,
                mod_id: None,
                expected_rank: None,
                actual_rank: None,
                expected_version: None,
                actual_version: None,
                expected_digest: Some(format_digest_hex_32(expected_vfs_snapshot_blake3)),
                actual_digest: Some(format_digest_hex_32(actual_vfs_snapshot_blake3)),
                message,
            },
        }
    }

    #[must_use]
    pub(crate) fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            (
                "actual_digest",
                match &self.actual_digest {
                    Some(v) => JsonValue::string(v),
                    None => JsonValue::Null,
                },
            ),
            (
                "actual_rank",
                match self.actual_rank {
                    Some(v) => JsonValue::usize(v),
                    None => JsonValue::Null,
                },
            ),
            (
                "actual_version",
                match &self.actual_version {
                    Some(v) => JsonValue::string(v),
                    None => JsonValue::Null,
                },
            ),
            (
                "expected_digest",
                match &self.expected_digest {
                    Some(v) => JsonValue::string(v),
                    None => JsonValue::Null,
                },
            ),
            (
                "expected_rank",
                match self.expected_rank {
                    Some(v) => JsonValue::usize(v),
                    None => JsonValue::Null,
                },
            ),
            (
                "expected_version",
                match &self.expected_version {
                    Some(v) => JsonValue::string(v),
                    None => JsonValue::Null,
                },
            ),
            ("kind", JsonValue::string(self.kind)),
            ("message", JsonValue::string(&self.message)),
            (
                "mod_id",
                match &self.mod_id {
                    Some(v) => JsonValue::string(v),
                    None => JsonValue::Null,
                },
            ),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayModAuditReport {
    pub compatible: bool,
    pub legacy_baseline: bool,
    pub actual_legacy: bool,
    pub mismatch_count: usize,
    pub expected: Option<ReplayModFingerprintSummary>,
    pub actual: Option<ReplayModFingerprintSummary>,
    pub mismatches: Vec<ReplayModMismatchEntry>,
}

impl ReplayModAuditReport {
    pub fn from_mismatch_report(report: &ReplayModMismatchReport) -> Result<Self, InputError> {
        let expected = match &report.recorded {
            Some(fp) => Some(ReplayModFingerprintSummary::from_fingerprint(fp)?),
            None => None,
        };
        let actual = match &report.current {
            Some(fp) => Some(ReplayModFingerprintSummary::from_fingerprint(fp)?),
            None => None,
        };
        let mismatches: Vec<ReplayModMismatchEntry> = report
            .mismatches
            .iter()
            .map(ReplayModMismatchEntry::from_kind)
            .collect();
        Ok(Self {
            compatible: report.is_compatible(),
            legacy_baseline: report.legacy_baseline,
            actual_legacy: actual.is_none(),
            mismatch_count: mismatches.len(),
            expected,
            actual,
            mismatches,
        })
    }

    pub fn compare(
        expected: Option<&ReplayModStackFingerprint>,
        actual: Option<&ReplayModStackFingerprint>,
    ) -> Result<Self, InputError> {
        let raw = compare_replay_mod_fingerprints(expected, actual)?;
        Self::from_mismatch_report(&raw)
    }

    #[must_use]
    pub(crate) fn to_json_value(&self) -> JsonValue {
        let mismatches = self
            .mismatches
            .iter()
            .map(ReplayModMismatchEntry::to_json_value)
            .collect();
        JsonValue::object([
            (
                "actual",
                match &self.actual {
                    Some(fp) => fp.to_json_value(),
                    None => JsonValue::Null,
                },
            ),
            ("actual_legacy", JsonValue::Bool(self.actual_legacy)),
            ("compatible", JsonValue::Bool(self.compatible)),
            (
                "expected",
                match &self.expected {
                    Some(fp) => fp.to_json_value(),
                    None => JsonValue::Null,
                },
            ),
            ("legacy_baseline", JsonValue::Bool(self.legacy_baseline)),
            ("mismatch_count", JsonValue::usize(self.mismatch_count)),
            ("mismatches", JsonValue::Array(mismatches)),
            (
                "schema_version",
                JsonValue::U64(REPLAY_MOD_AUDIT_JSON_SCHEMA_VERSION),
            ),
        ])
    }

    #[must_use]
    pub fn to_plain_lines(&self) -> Vec<String> {
        let status = if self.compatible {
            "compatible"
        } else {
            "mismatch"
        };
        let mut lines = vec![format!(
            "mod_stack_audit: status={status} mismatches={} legacy_baseline={} actual_legacy={}",
            self.mismatch_count, self.legacy_baseline, self.actual_legacy
        )];
        if let Some(exp) = &self.expected {
            lines.push(format!(
                "expected_mod_stack: mods={} vanilla={} stack_digest={} vfs_snapshot_blake3={}",
                exp.active_mod_count, exp.is_vanilla, exp.stack_digest, exp.vfs_snapshot_blake3
            ));
        } else {
            lines.push(String::from("expected_mod_stack: legacy(none)"));
        }
        if let Some(act) = &self.actual {
            lines.push(format!(
                "actual_mod_stack: mods={} vanilla={} stack_digest={} vfs_snapshot_blake3={}",
                act.active_mod_count, act.is_vanilla, act.stack_digest, act.vfs_snapshot_blake3
            ));
        } else {
            lines.push(String::from("actual_mod_stack: legacy(none)"));
        }
        for mismatch in &self.mismatches {
            lines.push(format!(
                "  - mod_mismatch[{}]: {}",
                mismatch.kind, mismatch.message
            ));
        }
        lines
    }
}

pub fn parse_mod_baseline_json(content: &str) -> Result<Option<ReplayModStackFingerprint>, String> {
    let parsed =
        ParsedJson::parse(content).map_err(|err| format!("invalid mod baseline JSON: {err}"))?;
    let root = parsed
        .as_object()
        .map_err(|_| String::from("mod baseline JSON root must be an object"))?;

    if let Some(wrapped) = root.get("mod_fingerprint") {
        return match wrapped {
            ParsedJson::Null => Ok(None),
            ParsedJson::Object(inner) => parse_fingerprint_object(inner).map(Some),
            _ => Err(String::from(
                "mod baseline `mod_fingerprint` must be a JSON object or null",
            )),
        };
    }

    parse_fingerprint_object(root).map(Some)
}

fn parse_fingerprint_object(
    obj: &BTreeMap<String, ParsedJson>,
) -> Result<ReplayModStackFingerprint, String> {
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "schema_version"
                | "vfs_snapshot_blake3"
                | "active_mods"
                | "is_vanilla"
                | "active_mod_count"
                | "stack_digest"
        ) {
            return Err(format!("unknown mod baseline field `{key}`"));
        }
    }

    if let Some(schema_val) = obj.get("schema_version") {
        let schema_u64 = schema_val
            .as_u64()
            .map_err(|_| String::from("mod baseline `schema_version` must be an integer"))?;
        if schema_u64 != u64::from(REPLAY_MOD_FINGERPRINT_SCHEMA_VERSION) {
            return Err(format!(
                "unsupported mod baseline schema_version {schema_u64} (expected {REPLAY_MOD_FINGERPRINT_SCHEMA_VERSION})"
            ));
        }
    }

    let vfs_hex = obj
        .get("vfs_snapshot_blake3")
        .ok_or_else(|| String::from("mod baseline missing required `vfs_snapshot_blake3` field"))?
        .as_str()
        .map_err(|_| String::from("mod baseline `vfs_snapshot_blake3` must be a hex string"))?;

    let raw_mods = obj
        .get("active_mods")
        .ok_or_else(|| String::from("mod baseline missing required `active_mods` array"))?
        .as_array()
        .map_err(|_| String::from("mod baseline `active_mods` must be a JSON array"))?;

    let mut active_mods = Vec::with_capacity(raw_mods.len());
    for (idx, item) in raw_mods.iter().enumerate() {
        let entry_obj = item
            .as_object()
            .map_err(|_| format!("mod baseline `active_mods[{idx}]` must be a JSON object"))?;
        for key in entry_obj.keys() {
            if !matches!(
                key.as_str(),
                "mod_id" | "version" | "manifest_sha256" | "rank"
            ) {
                return Err(format!(
                    "unknown field `{key}` in mod baseline `active_mods[{idx}]`"
                ));
            }
        }
        let mod_id = entry_obj
            .get("mod_id")
            .ok_or_else(|| format!("mod baseline `active_mods[{idx}]` missing `mod_id`"))?
            .as_str()
            .map_err(|_| format!("mod baseline `active_mods[{idx}].mod_id` must be a string"))?;
        let version = entry_obj
            .get("version")
            .ok_or_else(|| format!("mod baseline `active_mods[{idx}]` missing `version`"))?
            .as_str()
            .map_err(|_| format!("mod baseline `active_mods[{idx}].version` must be a string"))?;
        let manifest_sha256 = entry_obj
            .get("manifest_sha256")
            .ok_or_else(|| format!("mod baseline `active_mods[{idx}]` missing `manifest_sha256`"))?
            .as_str()
            .map_err(|_| {
                format!("mod baseline `active_mods[{idx}].manifest_sha256` must be a hex string")
            })?;

        let entry = ReplayModEntryFingerprint::from_hex(mod_id, version, manifest_sha256)
            .map_err(|err| format!("mod baseline `active_mods[{idx}]`: {err}"))?;
        active_mods.push(entry);
    }

    let fingerprint = ReplayModStackFingerprint::from_hex(active_mods, vfs_hex)
        .map_err(|err| format!("invalid mod baseline fingerprint: {err}"))?;

    if let Some(expected_count) = obj.get("active_mod_count") {
        let count_u64 = expected_count
            .as_u64()
            .map_err(|_| String::from("mod baseline `active_mod_count` must be an integer"))?;
        if count_u64 != fingerprint.active_mod_count() as u64 {
            return Err(format!(
                "mod baseline `active_mod_count` ({count_u64}) does not match `active_mods` length ({})",
                fingerprint.active_mod_count()
            ));
        }
    }

    if let Some(expected_digest) = obj.get("stack_digest") {
        let digest_hex = expected_digest
            .as_str()
            .map_err(|_| String::from("mod baseline `stack_digest` must be a hex string"))?;
        let matched = fingerprint
            .verify_stack_digest_hex(digest_hex)
            .map_err(|err| format!("invalid mod baseline `stack_digest`: {err}"))?;
        if !matched {
            return Err(String::from(
                "mod baseline `stack_digest` does not match computed stack digest",
            ));
        }
    }

    Ok(fingerprint)
}

pub fn load_mod_baseline_from_path(
    path: &Path,
) -> Result<Option<ReplayModStackFingerprint>, HubError> {
    let display = normalize_display_path(path);
    let meta = fs::metadata(path).map_err(|err| HubError::Io {
        path: display.clone(),
        message: err.to_string(),
    })?;
    if meta.is_dir() {
        return Err(HubError::Io {
            path: display,
            message: String::from(
                "path is a directory, expected a mod baseline JSON or `.replay` file",
            ),
        });
    }

    let is_replay_ext = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("replay"));
    let max_bytes = if is_replay_ext {
        MAX_REPLAY_FILE_BYTES
    } else {
        MAX_MOD_BASELINE_BYTES
    };
    if meta.len() > max_bytes {
        return Err(HubError::ReplayLogInvalid {
            path: display,
            message: format!(
                "mod baseline file size {} exceeds maximum allowed size of {max_bytes} bytes",
                meta.len()
            ),
        });
    }

    let bytes = fs::read(path).map_err(|err| HubError::Io {
        path: display.clone(),
        message: err.to_string(),
    })?;

    if is_replay_ext || bytes.starts_with(REPLAY_MAGIC) {
        let replay = ReplayFile::from_bytes(&bytes)?;
        return Ok(replay.header.mod_fingerprint);
    }

    let text = String::from_utf8(bytes).map_err(|err| HubError::ReplayLogInvalid {
        path: display.clone(),
        message: format!("invalid UTF-8 in mod baseline file: {err}"),
    })?;
    parse_mod_baseline_json(&text).map_err(|message| HubError::ReplayLogInvalid {
        path: display,
        message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_mod(id: &str, version: &str, fill: u8) -> ReplayModEntryFingerprint {
        ReplayModEntryFingerprint::new(id, version, [fill; 32]).expect("valid mod entry")
    }

    #[test]
    fn policy_parse_and_names_are_deterministic() {
        assert_eq!(
            parse_mod_mismatch_policy("strict"),
            Ok(ReplayModMismatchPolicy::Strict)
        );
        assert_eq!(
            parse_mod_mismatch_policy("warn"),
            Ok(ReplayModMismatchPolicy::Warn)
        );
        assert!(parse_mod_mismatch_policy("ignore").is_err());
        assert_eq!(
            mod_mismatch_policy_name(ReplayModMismatchPolicy::Strict),
            "strict"
        );
        assert_eq!(
            mod_mismatch_policy_name(ReplayModMismatchPolicy::Warn),
            "warn"
        );
    }

    #[test]
    fn audit_reports_all_six_mismatch_categories_deterministically() {
        let expected = ReplayModStackFingerprint::new(
            vec![
                sample_mod("alpha.core", "1.0.0", 0x11),
                sample_mod("beta.balance", "1.2.0", 0x22),
                sample_mod("gamma.ui", "2.0.0", 0x33),
            ],
            [0xaa; 32],
        )
        .expect("expected fingerprint");

        let actual = ReplayModStackFingerprint::new(
            vec![
                sample_mod("beta.balance", "1.3.0", 0x29),
                sample_mod("alpha.core", "1.0.0", 0x11),
                sample_mod("delta.extra", "0.5.0", 0x44),
            ],
            [0xbb; 32],
        )
        .expect("actual fingerprint");

        let report_a =
            ReplayModAuditReport::compare(Some(&expected), Some(&actual)).expect("compare a");
        let report_b =
            ReplayModAuditReport::compare(Some(&expected), Some(&actual)).expect("compare b");
        assert_eq!(report_a, report_b);
        assert!(!report_a.compatible);
        assert!(!report_a.legacy_baseline);
        assert!(!report_a.actual_legacy);

        let kinds: Vec<&str> = report_a.mismatches.iter().map(|m| m.kind).collect();
        assert!(kinds.contains(&"missing_mod"), "kinds: {kinds:?}");
        assert!(kinds.contains(&"extra_mod"), "kinds: {kinds:?}");
        assert!(kinds.contains(&"version_mismatch"), "kinds: {kinds:?}");
        assert!(
            kinds.contains(&"manifest_digest_mismatch"),
            "kinds: {kinds:?}"
        );
        assert!(kinds.contains(&"load_order_mismatch"), "kinds: {kinds:?}");
        assert!(
            kinds.contains(&"vfs_snapshot_hash_mismatch"),
            "kinds: {kinds:?}"
        );

        let json_a = report_a.to_json_value().to_pretty_string();
        let json_b = report_b.to_json_value().to_pretty_string();
        assert_eq!(json_a, json_b);
    }

    #[test]
    fn legacy_baseline_compatible_with_vanilla_and_rejects_active_mods() {
        let vanilla = ReplayModStackFingerprint::vanilla([0x10; 32]);
        let compat =
            ReplayModAuditReport::compare(None, Some(&vanilla)).expect("legacy vs vanilla");
        assert!(compat.compatible);
        assert!(compat.legacy_baseline);
        assert!(!compat.actual_legacy);
        assert_eq!(compat.mismatch_count, 0);

        let modded =
            ReplayModStackFingerprint::new(vec![sample_mod("mod.one", "1.0.0", 0x55)], [0x10; 32])
                .expect("modded");
        let incompat =
            ReplayModAuditReport::compare(None, Some(&modded)).expect("legacy vs modded");
        assert!(!incompat.compatible);
        assert!(incompat.legacy_baseline);
        assert_eq!(incompat.mismatch_count, 1);
        assert_eq!(incompat.mismatches[0].kind, "extra_mod");
    }

    #[test]
    fn parse_mod_baseline_json_roundtrips_summary_and_rejects_tampered_digest() {
        let fp = ReplayModStackFingerprint::new(
            vec![sample_mod("core.rules", "1.0.0", 0xab)],
            [0xcd; 32],
        )
        .expect("fp");
        let summary = ReplayModFingerprintSummary::from_fingerprint(&fp).expect("summary");
        let raw_json = summary.to_json_value().to_pretty_string();

        let parsed = parse_mod_baseline_json(&raw_json)
            .expect("parse direct summary")
            .expect("some fingerprint");
        assert_eq!(parsed, fp);

        let wrapped = JsonValue::object([
            ("command", JsonValue::string("replay-inspect")),
            ("mod_fingerprint", summary.to_json_value()),
        ])
        .to_pretty_string();
        let parsed_wrapped = parse_mod_baseline_json(&wrapped)
            .expect("parse wrapped summary")
            .expect("some wrapped fingerprint");
        assert_eq!(parsed_wrapped, fp);

        let null_wrapped = r#"{"command":"replay-inspect","mod_fingerprint":null}"#;
        assert_eq!(
            parse_mod_baseline_json(null_wrapped).expect("parse null baseline"),
            None
        );

        let tampered = raw_json.replace(&summary.stack_digest, &"0".repeat(64));
        let err = parse_mod_baseline_json(&tampered).expect_err("tampered stack_digest must fail");
        assert!(err.contains("stack_digest"), "err: {err}");
    }
}
