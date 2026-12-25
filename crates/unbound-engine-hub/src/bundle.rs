//! Deterministic `.ubpk` asset bundle integrity verification (`bundle-verify`)
//! and cross-revision manifest diffing (`bundle-diff`) for `unbound-engine-hub`.

use std::fs;
use std::path::Path;

use unbound_engine_assets::{
    AssetError, AssetKind, UbpkDiffEntry, UbpkEntryChangeKind, UbpkManifestDiff,
    UbpkModifiedEntry, UbpkVerificationReport, UbpkVerifiedEntry, diff_ubpk_manifests,
    verify_ubpk_bundle,
};

use crate::doctor::normalize_display_path;
use crate::json::JsonValue;
use crate::{EXIT_BUNDLE_CHANGED, EXIT_BUNDLE_FAILED, EXIT_IO, EXIT_OK, HubError, encode_hex};

/// Stable JSON schema version for machine-readable `bundle-verify` reports.
pub const BUNDLE_VERIFY_JSON_SCHEMA_VERSION: u64 = 1;

/// Stable JSON schema version for machine-readable `bundle-diff` reports.
pub const BUNDLE_DIFF_JSON_SCHEMA_VERSION: u64 = 1;

/// Structured outcome of `bundle-verify` for a single `.ubpk` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleVerifyReport {
    /// Normalized display path of the verified `.ubpk` bundle.
    pub file: String,
    /// Underlying offline verification report from `unbound-engine-assets`.
    pub report: UbpkVerificationReport,
}

impl BundleVerifyReport {
    /// Renders this report as deterministic human-readable plain text.
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let archive_hex = encode_hex(&self.report.archive_blake3);
        let mut lines = Vec::with_capacity(self.report.entries.len() + 8);
        lines.push(format!("bundle-verify: status=ok file={}", self.file));
        lines.push(format!("version: {}", self.report.version));
        lines.push(format!("assets: {}", self.report.asset_count));
        lines.push(format!("total_bytes: {}", self.report.total_bytes));
        lines.push(format!("manifest_bytes: {}", self.report.manifest_bytes));
        lines.push(format!("payload_bytes: {}", self.report.payload_bytes));
        lines.push(format!("archive_blake3: {archive_hex}"));
        lines.push(String::from("entries:"));
        for entry in &self.report.entries {
            lines.push(format_verified_entry_line(entry));
        }
        lines.join("\n")
    }

    /// Renders this report as byte-deterministic RFC 8259 JSON.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let entries_json = self
            .report
            .entries
            .iter()
            .map(verified_entry_to_json)
            .collect();

        JsonValue::object([
            (
                "archive_blake3",
                JsonValue::string(encode_hex(&self.report.archive_blake3)),
            ),
            ("asset_count", JsonValue::usize(self.report.asset_count)),
            ("command", JsonValue::string("bundle-verify")),
            ("entries", JsonValue::Array(entries_json)),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("file", JsonValue::string(&self.file)),
            ("manifest_bytes", JsonValue::U64(self.report.manifest_bytes)),
            ("payload_bytes", JsonValue::U64(self.report.payload_bytes)),
            (
                "schema_version",
                JsonValue::U64(BUNDLE_VERIFY_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("ok")),
            ("total_bytes", JsonValue::U64(self.report.total_bytes)),
            ("version", JsonValue::U64(u64::from(self.report.version))),
        ])
        .to_pretty_string()
    }
}

/// Structured outcome of `bundle-diff` comparing two `.ubpk` archives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleDiffReport {
    /// Normalized display path of the baseline (older) `.ubpk` bundle.
    pub old_file: String,
    /// Normalized display path of the target (newer) `.ubpk` bundle.
    pub new_file: String,
    /// Whether `--fail-on-changes` was requested by the caller.
    pub fail_on_changes: bool,
    /// Underlying deterministic manifest diff from `unbound-engine-assets`.
    pub diff: UbpkManifestDiff,
}

impl BundleDiffReport {
    /// Returns `true` when at least one asset was added, removed, or modified.
    #[must_use]
    pub fn has_changes(&self) -> bool {
        !self.diff.is_empty()
    }

    /// Returns the process exit code implied by this diff report and `fail_on_changes`.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self.fail_on_changes && self.has_changes() {
            EXIT_BUNDLE_CHANGED
        } else {
            EXIT_OK
        }
    }

    /// Renders this report as deterministic human-readable plain text.
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.fail_on_changes && self.has_changes() {
            "changed"
        } else {
            "ok"
        };
        let old_hex = encode_hex(&self.diff.old_archive_blake3);
        let new_hex = encode_hex(&self.diff.new_archive_blake3);
        let payload_delta = self.diff.payload_byte_delta();

        let mut lines = Vec::new();
        lines.push(format!(
            "bundle-diff: status={status} old={} new={}",
            self.old_file, self.new_file
        ));
        lines.push(format!("old_archive_blake3: {old_hex}"));
        lines.push(format!("new_archive_blake3: {new_hex}"));
        lines.push(format!("old_total_bytes: {}", self.diff.old_total_bytes));
        lines.push(format!("new_total_bytes: {}", self.diff.new_total_bytes));
        lines.push(format!("net_byte_delta: {}", self.diff.net_byte_delta));
        lines.push(format!("payload_byte_delta: {payload_delta}"));
        lines.push(format!(
            "patch_payload_bytes: {}",
            self.diff.patch_payload_bytes
        ));
        lines.push(format!(
            "summary: added={} removed={} modified={} unchanged={} changed={}",
            self.diff.added.len(),
            self.diff.removed.len(),
            self.diff.modified.len(),
            self.diff.unchanged.len(),
            self.diff.changed_count()
        ));

        lines.push(String::from("added:"));
        for entry in &self.diff.added {
            lines.push(format_diff_entry_line(entry));
        }

        lines.push(String::from("removed:"));
        for entry in &self.diff.removed {
            lines.push(format_diff_entry_line(entry));
        }

        lines.push(String::from("modified:"));
        for entry in &self.diff.modified {
            lines.push(format_modified_entry_line(entry));
        }

        lines.push(String::from("unchanged:"));
        for entry in &self.diff.unchanged {
            lines.push(format_diff_entry_line(entry));
        }

        lines.join("\n")
    }

    /// Renders this report as byte-deterministic RFC 8259 JSON.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let exit_code = self.exit_code();
        let status = if exit_code == EXIT_BUNDLE_CHANGED {
            "changed"
        } else {
            "ok"
        };

        let added_json = self
            .diff
            .added
            .iter()
            .map(|entry| diff_entry_to_json(entry, UbpkEntryChangeKind::Added))
            .collect();
        let removed_json = self
            .diff
            .removed
            .iter()
            .map(|entry| diff_entry_to_json(entry, UbpkEntryChangeKind::Removed))
            .collect();
        let modified_json = self
            .diff
            .modified
            .iter()
            .map(modified_entry_to_json)
            .collect();
        let unchanged_json = self
            .diff
            .unchanged
            .iter()
            .map(|entry| diff_entry_to_json(entry, UbpkEntryChangeKind::Unchanged))
            .collect();

        JsonValue::object([
            ("added", JsonValue::Array(added_json)),
            ("added_count", JsonValue::usize(self.diff.added.len())),
            ("changed", JsonValue::Bool(self.has_changes())),
            (
                "changed_count",
                JsonValue::usize(self.diff.changed_count()),
            ),
            ("command", JsonValue::string("bundle-diff")),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("fail_on_changes", JsonValue::Bool(self.fail_on_changes)),
            ("modified", JsonValue::Array(modified_json)),
            ("modified_count", JsonValue::usize(self.diff.modified.len())),
            ("net_byte_delta", JsonValue::I64(self.diff.net_byte_delta)),
            (
                "new_archive_blake3",
                JsonValue::string(encode_hex(&self.diff.new_archive_blake3)),
            ),
            ("new_file", JsonValue::string(&self.new_file)),
            (
                "new_total_bytes",
                JsonValue::U64(self.diff.new_total_bytes),
            ),
            (
                "old_archive_blake3",
                JsonValue::string(encode_hex(&self.diff.old_archive_blake3)),
            ),
            ("old_file", JsonValue::string(&self.old_file)),
            (
                "old_total_bytes",
                JsonValue::U64(self.diff.old_total_bytes),
            ),
            (
                "patch_payload_bytes",
                JsonValue::U64(self.diff.patch_payload_bytes),
            ),
            (
                "payload_byte_delta",
                JsonValue::I64(self.diff.payload_byte_delta()),
            ),
            ("removed", JsonValue::Array(removed_json)),
            ("removed_count", JsonValue::usize(self.diff.removed.len())),
            (
                "schema_version",
                JsonValue::U64(BUNDLE_DIFF_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string(status)),
            ("unchanged", JsonValue::Array(unchanged_json)),
            (
                "unchanged_count",
                JsonValue::usize(self.diff.unchanged.len()),
            ),
        ])
        .to_pretty_string()
    }
}

/// Verifies a `.ubpk` bundle file on disk and returns a structured [`BundleVerifyReport`].
pub fn verify_bundle_path(path: &Path) -> Result<BundleVerifyReport, AssetError> {
    let display = normalize_display_path(path);
    let bytes = fs::read(path).map_err(|err| AssetError::io(&display, &err))?;
    let report = verify_ubpk_bundle(&bytes)?;
    Ok(BundleVerifyReport {
        file: display,
        report,
    })
}

/// Verifies and diffs two `.ubpk` bundle files on disk.
pub fn diff_bundle_paths(
    old_path: &Path,
    new_path: &Path,
    fail_on_changes: bool,
) -> Result<BundleDiffReport, (&'static str, AssetError)> {
    let old_display = normalize_display_path(old_path);
    let new_display = normalize_display_path(new_path);

    let old_bytes =
        fs::read(old_path).map_err(|err| ("old", AssetError::io(&old_display, &err)))?;
    let new_bytes =
        fs::read(new_path).map_err(|err| ("new", AssetError::io(&new_display, &err)))?;

    verify_ubpk_bundle(&old_bytes).map_err(|err| ("old", err))?;
    verify_ubpk_bundle(&new_bytes).map_err(|err| ("new", err))?;

    let diff = diff_ubpk_manifests(&old_bytes, &new_bytes).map_err(|err| ("diff", err))?;
    Ok(BundleDiffReport {
        old_file: old_display,
        new_file: new_display,
        fail_on_changes,
        diff,
    })
}

/// Executes the `bundle-verify` CLI subcommand.
pub(crate) fn run_bundle_verify(args: &[String]) -> Result<String, HubError> {
    let mut bundle_path: Option<&str> = None;
    let mut json_output = false;

    for arg in args {
        let arg = arg.as_str();
        if arg == "--json" {
            json_output = true;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `bundle-verify`"
            )));
        } else if bundle_path.is_none() {
            bundle_path = Some(arg);
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `bundle-verify`"
            )));
        }
    }

    let Some(bundle_path) = bundle_path else {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub bundle-verify <bundle.ubpk> [--json]",
        )));
    };

    let path = Path::new(bundle_path);
    match verify_bundle_path(path) {
        Ok(report) => Ok(if json_output {
            report.to_json_string()
        } else {
            report.to_plain_text()
        }),
        Err(err) => {
            let file_display = normalize_display_path(path);
            let (code, is_io) = classify_bundle_error(&err);
            let exit_code = if is_io { EXIT_IO } else { EXIT_BUNDLE_FAILED };
            let message = err.to_string();
            let report = if json_output {
                format_bundle_verify_failure_json(&file_display, code, exit_code, &message)
            } else {
                format!(
                    "bundle-verify: status=failed code={code} exit_code={exit_code} file={file_display} message={message}"
                )
            };
            Err(HubError::BundleFailed {
                code,
                report,
                is_io,
            })
        }
    }
}

/// Executes the `bundle-diff` CLI subcommand.
pub(crate) fn run_bundle_diff(args: &[String]) -> Result<String, HubError> {
    let mut positional: Vec<&str> = Vec::new();
    let mut json_output = false;
    let mut fail_on_changes = false;

    for arg in args {
        let arg = arg.as_str();
        if arg == "--json" {
            json_output = true;
        } else if arg == "--fail-on-changes" {
            fail_on_changes = true;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `bundle-diff`"
            )));
        } else {
            positional.push(arg);
        }
    }

    if positional.len() != 2 {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub bundle-diff <old.ubpk> <new.ubpk> [--json] [--fail-on-changes]",
        )));
    }

    let old_path = Path::new(positional[0]);
    let new_path = Path::new(positional[1]);
    let old_display = normalize_display_path(old_path);
    let new_display = normalize_display_path(new_path);

    match diff_bundle_paths(old_path, new_path, fail_on_changes) {
        Ok(report) => {
            let rendered = if json_output {
                report.to_json_string()
            } else {
                report.to_plain_text()
            };
            if report.exit_code() == EXIT_OK {
                Ok(rendered)
            } else {
                Err(HubError::BundleChanged {
                    report: rendered,
                    changed_count: report.diff.changed_count(),
                })
            }
        }
        Err((operand, err)) => {
            let (code, is_io) = classify_bundle_error(&err);
            let exit_code = if is_io { EXIT_IO } else { EXIT_BUNDLE_FAILED };
            let message = err.to_string();
            let report = if json_output {
                format_bundle_diff_failure_json(
                    &old_display,
                    &new_display,
                    operand,
                    code,
                    exit_code,
                    &message,
                )
            } else {
                format!(
                    "bundle-diff: status=failed code={code} exit_code={exit_code} operand={operand} old={old_display} new={new_display} message={message}"
                )
            };
            Err(HubError::BundleFailed {
                code,
                report,
                is_io,
            })
        }
    }
}

fn classify_bundle_error(err: &AssetError) -> (&'static str, bool) {
    match err {
        AssetError::Io { .. } => ("IO_ERROR", true),
        AssetError::UnsupportedSchemaVersion { .. } => ("UNSUPPORTED_VERSION", false),
        AssetError::ChecksumMismatch { .. } => ("CHECKSUM_MISMATCH", false),
        AssetError::DuplicateUid { .. } => ("DUPLICATE_UID", false),
        AssetError::InvalidPath { .. } => ("INVALID_PATH", false),
        AssetError::InvalidCookArchive { message } => {
            if message.contains("blake3 digest mismatch") {
                ("BLAKE3_MISMATCH", false)
            } else if message.contains("magic") {
                ("INVALID_MAGIC", false)
            } else if message.contains("payload blob length mismatch") {
                ("TRAILING_BYTES", false)
            } else if message.contains("shorter than")
                || message.contains("beyond archive bounds")
                || message.contains("exceeds archive blob length")
            {
                ("TRUNCATED_ARCHIVE", false)
            } else {
                ("INVALID_ARCHIVE", false)
            }
        }
        _ => ("BUNDLE_ERROR", false),
    }
}

fn format_bundle_verify_failure_json(
    file: &str,
    code: &'static str,
    exit_code: u8,
    message: &str,
) -> String {
    JsonValue::object([
        ("command", JsonValue::string("bundle-verify")),
        ("error_code", JsonValue::string(code)),
        ("exit_code", JsonValue::U64(u64::from(exit_code))),
        ("file", JsonValue::string(file)),
        ("message", JsonValue::string(message)),
        (
            "schema_version",
            JsonValue::U64(BUNDLE_VERIFY_JSON_SCHEMA_VERSION),
        ),
        ("status", JsonValue::string("failed")),
    ])
    .to_pretty_string()
}

fn format_bundle_diff_failure_json(
    old_file: &str,
    new_file: &str,
    operand: &'static str,
    code: &'static str,
    exit_code: u8,
    message: &str,
) -> String {
    JsonValue::object([
        ("command", JsonValue::string("bundle-diff")),
        ("error_code", JsonValue::string(code)),
        ("exit_code", JsonValue::U64(u64::from(exit_code))),
        ("message", JsonValue::string(message)),
        ("new_file", JsonValue::string(new_file)),
        ("old_file", JsonValue::string(old_file)),
        ("operand", JsonValue::string(operand)),
        (
            "schema_version",
            JsonValue::U64(BUNDLE_DIFF_JSON_SCHEMA_VERSION),
        ),
        ("status", JsonValue::string("failed")),
    ])
    .to_pretty_string()
}

const fn asset_kind_label(kind: AssetKind) -> &'static str {
    match kind {
        AssetKind::Gltf => "gltf",
        AssetKind::Texture => "texture",
        AssetKind::Audio => "audio",
        AssetKind::Scene => "scene",
        AssetKind::Prefab => "prefab",
        AssetKind::RonData => "ron_data",
        AssetKind::Binary => "binary",
    }
}

const fn change_kind_label(kind: UbpkEntryChangeKind) -> &'static str {
    match kind {
        UbpkEntryChangeKind::Added => "Added",
        UbpkEntryChangeKind::Removed => "Removed",
        UbpkEntryChangeKind::Modified => "Modified",
        UbpkEntryChangeKind::Unchanged => "Unchanged",
    }
}

fn format_verified_entry_line(entry: &UbpkVerifiedEntry) -> String {
    format!(
        "  - {} uid={} kind={} offset={} bytes={} crc32=0x{:08x} blake3={}",
        entry.path,
        entry.uid.to_hex(),
        asset_kind_label(entry.kind),
        entry.offset,
        entry.byte_len,
        entry.crc32,
        entry.blake3_hex
    )
}

fn verified_entry_to_json(entry: &UbpkVerifiedEntry) -> JsonValue {
    JsonValue::object([
        ("blake3", JsonValue::string(&entry.blake3_hex)),
        ("byte_len", JsonValue::U64(entry.byte_len)),
        ("crc32", JsonValue::string(format!("0x{:08x}", entry.crc32))),
        ("kind", JsonValue::string(asset_kind_label(entry.kind))),
        ("offset", JsonValue::U64(entry.offset)),
        ("path", JsonValue::string(&entry.path)),
        ("uid", JsonValue::string(entry.uid.to_hex())),
    ])
}

fn format_diff_entry_line(entry: &UbpkDiffEntry) -> String {
    format!(
        "  - {} uid={} kind={} bytes={} blake3={}",
        entry.path,
        entry.uid.to_hex(),
        asset_kind_label(entry.kind),
        entry.byte_len,
        encode_hex(&entry.blake3)
    )
}

fn diff_entry_to_json(entry: &UbpkDiffEntry, change: UbpkEntryChangeKind) -> JsonValue {
    JsonValue::object([
        ("blake3", JsonValue::string(encode_hex(&entry.blake3))),
        ("byte_len", JsonValue::U64(entry.byte_len)),
        ("change", JsonValue::string(change_kind_label(change))),
        ("kind", JsonValue::string(asset_kind_label(entry.kind))),
        ("path", JsonValue::string(&entry.path)),
        ("uid", JsonValue::string(entry.uid.to_hex())),
    ])
}

fn format_modified_entry_line(entry: &UbpkModifiedEntry) -> String {
    format!(
        "  - {} -> {} uid={} kind={} bytes={}->{} delta={} old_blake3={} new_blake3={}",
        entry.old_path,
        entry.new_path,
        entry.uid.to_hex(),
        asset_kind_label(entry.kind),
        entry.old_byte_len,
        entry.new_byte_len,
        entry.byte_delta,
        encode_hex(&entry.old_blake3),
        encode_hex(&entry.new_blake3)
    )
}

fn modified_entry_to_json(entry: &UbpkModifiedEntry) -> JsonValue {
    JsonValue::object([
        ("byte_delta", JsonValue::I64(entry.byte_delta)),
        (
            "change",
            JsonValue::string(change_kind_label(UbpkEntryChangeKind::Modified)),
        ),
        ("kind", JsonValue::string(asset_kind_label(entry.kind))),
        (
            "new_blake3",
            JsonValue::string(encode_hex(&entry.new_blake3)),
        ),
        ("new_byte_len", JsonValue::U64(entry.new_byte_len)),
        ("new_path", JsonValue::string(&entry.new_path)),
        (
            "old_blake3",
            JsonValue::string(encode_hex(&entry.old_blake3)),
        ),
        ("old_byte_len", JsonValue::U64(entry.old_byte_len)),
        ("old_path", JsonValue::string(&entry.old_path)),
        ("uid", JsonValue::string(entry.uid.to_hex())),
    ])
}
