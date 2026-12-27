use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_assets::{
    MOD_MANIFEST_FILE_NAME, ModDiagnostic, ModId, ModLockedAssetEntry, ModLockfileDiagnostic,
    ModLockfileError, ModLockfileObservedMod, ModLockfileVerificationReport,
    ModLockfileVerifyOptions, ModManifest, ModManifestLockfile, ModSemVer, is_valid_hex_digest,
    is_valid_mod_id, normalize_asset_path, verify_mod_directory, verify_mod_lockfile_with_options,
};
use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_IO, EXIT_MOD_LOCKFILE_FAILED, EXIT_MOD_LOCKFILE_PROFILE_DRIFT,
    EXIT_MOD_LOCKFILE_VIOLATION, EXIT_OK, HubError,
};

pub const MOD_LOCKFILE_VERIFY_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const MOD_LOCKFILE_DIFF_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const MOD_LOCKFILE_VERIFY_CLI_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:mod-lockfile-verify-cli:v1\0";
pub const MOD_LOCKFILE_DIFF_CLI_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:mod-lockfile-diff-cli:v1\0";
pub const MOD_PROFILE_STORE_SCHEMA_VERSION: u32 = 1;
pub const MOD_PROFILE_STORE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-profile-document:v1\0";
pub const MOD_PROFILE_ACTIVE_POINTER_SCHEMA_VERSION: u32 = 1;
pub const MOD_PROFILE_ACTIVE_POINTER_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-profile-active-pointer:v1\0";
pub const MAX_MOD_LOCKFILE_CLI_INPUT_MODS: usize = 256;
pub const MAX_MOD_LOCKFILE_CLI_FILE_BYTES: u64 = 64 * 1024 * 1024;

const MAX_PROFILE_ID_LEN: usize = 64;
const MAX_PROFILE_NAME_LEN: usize = 128;
const MAX_PROFILE_ENTRIES: usize = 256;
const MAX_PROFILE_RON_DEPTH: usize = 64;
const MOD_PROFILE_PROFILES_DIR_NAME: &str = "profiles";
const MOD_PROFILE_ACTIVE_FILE_NAME: &str = "active_profile.ron";
const MOD_PROFILE_FILE_EXTENSION: &str = ".profile.ron";

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModLockfileOutputFormat {
    #[default]
    Text,
    Json,
    Ron,
}

impl ModLockfileOutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "ron" => Ok(Self::Ron),
            other => Err(format!(
                "invalid output format `{other}` (expected `text`, `json`, or `ron`)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLockfileVerifyCliOptions {
    pub lockfile_path: PathBuf,
    pub mod_dirs: Vec<PathBuf>,
    pub mods_dirs: Vec<PathBuf>,
    pub profile_path: Option<PathBuf>,
    pub verify_options: ModLockfileVerifyOptions,
    pub verify_manifest_integrity: bool,
    pub format: ModLockfileOutputFormat,
    pub out_path: Option<PathBuf>,
}

impl Default for ModLockfileVerifyCliOptions {
    fn default() -> Self {
        Self {
            lockfile_path: PathBuf::new(),
            mod_dirs: Vec::new(),
            mods_dirs: Vec::new(),
            profile_path: None,
            verify_options: ModLockfileVerifyOptions::default(),
            verify_manifest_integrity: true,
            format: ModLockfileOutputFormat::Text,
            out_path: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLockfileVerifyCliReport {
    pub schema_version: u64,
    pub lockfile_digest_blake3: [u8; 32],
    pub verification: ModLockfileVerificationReport,
    pub manifest_integrity_diagnostics: Vec<ModDiagnostic>,
    pub verified_mod_manifest_files: usize,
    pub cli_report_digest_blake3: [u8; 32],
}

impl ModLockfileVerifyCliReport {
    #[must_use]
    pub fn is_passed(&self) -> bool {
        self.verification.is_passed() && self.manifest_integrity_diagnostics.is_empty()
    }

    #[must_use]
    pub fn total_violation_count(&self) -> usize {
        self.verification
            .violation_count()
            .saturating_add(self.manifest_integrity_diagnostics.len())
    }

    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self.is_passed() {
            EXIT_OK
        } else {
            EXIT_MOD_LOCKFILE_VIOLATION
        }
    }

    #[must_use]
    pub fn lockfile_digest_hex(&self) -> String {
        hash_to_hex(&self.lockfile_digest_blake3)
    }

    #[must_use]
    pub fn cli_report_digest_hex(&self) -> String {
        hash_to_hex(&self.cli_report_digest_blake3)
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.is_passed() { "ok" } else { "failed" };
        let mut out = String::with_capacity(
            256 + (self.verification.diagnostics.len() + self.manifest_integrity_diagnostics.len())
                * 128,
        );
        let _ = write!(
            out,
            "mod-lockfile verify: status={status} exit_code={} checked_mods={} checked_assets={} manifest_files_verified={} violations={} manifest_violations={} lockfile_digest_blake3={} verification_digest_blake3={} report_digest_blake3={}",
            self.exit_code(),
            self.verification.checked_mod_count,
            self.verification.checked_asset_count,
            self.verified_mod_manifest_files,
            self.verification.violation_count(),
            self.manifest_integrity_diagnostics.len(),
            self.lockfile_digest_hex(),
            self.verification.report_digest_hex(),
            self.cli_report_digest_hex(),
        );
        for diag in &self.verification.diagnostics {
            let mod_id = diag.mod_id.as_ref().map_or("-", ModId::as_str);
            let vpath = diag.virtual_path.as_deref().unwrap_or("-");
            let _ = write!(
                out,
                "\n  ! [{}] mod={mod_id} path={vpath}: {}",
                diag.kind.as_str(),
                diag.message,
            );
        }
        for diag in &self.manifest_integrity_diagnostics {
            let _ = write!(out, "\n  ! {diag}");
        }
        out
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let status = if self.is_passed() { "ok" } else { "failed" };
        let error_code = if self.is_passed() {
            JsonValue::Null
        } else {
            JsonValue::string("MOD_LOCKFILE_INTEGRITY_VIOLATION")
        };
        let lockfile_diags: Vec<JsonValue> = self
            .verification
            .diagnostics
            .iter()
            .map(lockfile_diag_to_json)
            .collect();
        let manifest_diags: Vec<JsonValue> = self
            .manifest_integrity_diagnostics
            .iter()
            .map(mod_diag_to_json)
            .collect();

        JsonValue::object([
            (
                "checked_asset_count",
                JsonValue::usize(self.verification.checked_asset_count),
            ),
            (
                "checked_mod_count",
                JsonValue::usize(self.verification.checked_mod_count),
            ),
            (
                "cli_report_digest_blake3",
                JsonValue::string(self.cli_report_digest_hex()),
            ),
            ("command", JsonValue::string("mod-lockfile verify")),
            ("diagnostics", JsonValue::Array(lockfile_diags)),
            ("error_code", error_code),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            (
                "lockfile_digest_blake3",
                JsonValue::string(self.lockfile_digest_hex()),
            ),
            (
                "manifest_integrity_diagnostics",
                JsonValue::Array(manifest_diags),
            ),
            (
                "manifest_integrity_violation_count",
                JsonValue::usize(self.manifest_integrity_diagnostics.len()),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string(status)),
            (
                "total_violation_count",
                JsonValue::usize(self.total_violation_count()),
            ),
            (
                "verification_report_digest_blake3",
                JsonValue::string(self.verification.report_digest_hex()),
            ),
            (
                "verification_status",
                JsonValue::string(self.verification.status.as_str()),
            ),
            (
                "verified_mod_manifest_files",
                JsonValue::usize(self.verified_mod_manifest_files),
            ),
            (
                "violation_count",
                JsonValue::usize(self.verification.violation_count()),
            ),
        ])
        .to_pretty_string()
    }

    pub fn to_canonical_ron(&self) -> Result<String, HubError> {
        let verification_ron = self.verification.to_canonical_ron().map_err(|err| {
            mod_lockfile_error(
                "mod-lockfile verify",
                ModLockfileOutputFormat::Ron,
                false,
                "MOD_LOCKFILE_RON_SERIALIZE_FAILED",
                format!("failed to serialize lockfile verification report to RON: {err}"),
            )
        })?;
        let mut out = String::with_capacity(verification_ron.len() + 512);
        let _ = writeln!(out, "ModLockfileVerifyCliReport(");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(
            out,
            "    status: \"{}\",",
            if self.is_passed() { "ok" } else { "failed" }
        );
        let _ = writeln!(out, "    exit_code: {},", self.exit_code());
        let _ = writeln!(
            out,
            "    lockfile_digest_blake3: \"{}\",",
            self.lockfile_digest_hex()
        );
        let _ = writeln!(
            out,
            "    cli_report_digest_blake3: \"{}\",",
            self.cli_report_digest_hex()
        );
        let _ = writeln!(
            out,
            "    verified_mod_manifest_files: {},",
            self.verified_mod_manifest_files
        );
        let _ = writeln!(out, "    verification:");
        for line in verification_ron.trim_end_matches('\n').lines() {
            let _ = writeln!(out, "        {line}");
        }
        if let Some(last) = out.pop()
            && last == '\n'
        {
            out.push_str(",\n");
        }
        if self.manifest_integrity_diagnostics.is_empty() {
            let _ = writeln!(out, "    manifest_integrity_diagnostics: [],");
        } else {
            let _ = writeln!(out, "    manifest_integrity_diagnostics: [");
            for diag in &self.manifest_integrity_diagnostics {
                let _ = writeln!(out, "        ModDiagnostic(");
                let _ = writeln!(out, "            code: \"{}\",", diag.code.as_str());
                let _ = writeln!(
                    out,
                    "            mod_id: {},",
                    format_opt_ron_str(diag.mod_id.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            path: {},",
                    format_opt_ron_str(diag.path.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            message: \"{}\",",
                    escape_ron_str(&diag.message)
                );
                let _ = writeln!(out, "        ),");
            }
            let _ = writeln!(out, "    ],");
        }
        let _ = writeln!(out, ")");
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModProfileEntrySnapshot {
    pub mod_id: String,
    pub enabled: bool,
    pub pinned: bool,
    pub declared_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDocumentSnapshot {
    pub schema_version: u32,
    pub profile_id: String,
    pub name: String,
    pub entries: Vec<ModProfileEntrySnapshot>,
    pub lockfile_blake3_hex: Option<String>,
    pub generation: u64,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
    pub content_blake3_hex: String,
}

impl ModProfileDocumentSnapshot {
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut payload = String::with_capacity(512);
        write_profile_payload_ron(self, &mut payload);
        let digest = compute_persist_domain_digest(MOD_PROFILE_STORE_DIGEST_DOMAIN, &payload);
        hash_to_hex(&digest)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != MOD_PROFILE_STORE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported mod_profile schema_version {} (expected {MOD_PROFILE_STORE_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        validate_profile_id(&self.profile_id)?;
        validate_profile_name(&self.name)?;
        if self.generation == 0 {
            return Err(String::from("invalid profile generation 0 (must be >= 1)"));
        }
        if self.entries.len() > MAX_PROFILE_ENTRIES {
            return Err(format!(
                "mod profile entry count {} exceeds maximum {MAX_PROFILE_ENTRIES}",
                self.entries.len()
            ));
        }
        let mut seen = BTreeSet::new();
        for entry in &self.entries {
            if !is_valid_mod_id(&entry.mod_id) {
                return Err(format!("invalid mod_id `{}` in mod profile", entry.mod_id));
            }
            ModSemVer::parse(&entry.declared_version).map_err(|err| {
                format!(
                    "invalid declared_version `{}` for mod `{}`: {err}",
                    entry.declared_version, entry.mod_id
                )
            })?;
            if !seen.insert(entry.mod_id.as_str()) {
                return Err(format!(
                    "duplicate mod_id `{}` in mod profile",
                    entry.mod_id
                ));
            }
        }
        if let Some(hex) = &self.lockfile_blake3_hex
            && !is_valid_hex_digest(hex)
        {
            return Err(format!(
                "invalid 64-char lowercase BLAKE3 hex in lockfile_blake3_hex: `{hex}`"
            ));
        }
        if !is_valid_hex_digest(&self.content_blake3_hex) {
            return Err(format!(
                "invalid 64-char lowercase BLAKE3 hex in content_blake3_hex: `{}`",
                self.content_blake3_hex
            ));
        }
        let computed = self.compute_content_blake3_hex();
        if computed != self.content_blake3_hex {
            return Err(format!(
                "profile content_blake3_hex mismatch for `{}` gen {}: expected {}, computed {computed}",
                self.profile_id, self.generation, self.content_blake3_hex
            ));
        }
        Ok(())
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(512);
        write_profile_document_ron(self, &mut out);
        out.push('\n');
        out
    }

    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        let entries_json: Vec<JsonValue> = self
            .entries
            .iter()
            .map(|entry| {
                JsonValue::object([
                    (
                        "declared_version",
                        JsonValue::string(&entry.declared_version),
                    ),
                    ("enabled", JsonValue::Bool(entry.enabled)),
                    ("mod_id", JsonValue::string(&entry.mod_id)),
                    ("pinned", JsonValue::Bool(entry.pinned)),
                ])
            })
            .collect();
        let tags_json: Vec<JsonValue> = self.tags.iter().map(JsonValue::string).collect();
        let meta_json = JsonValue::object(
            self.metadata
                .iter()
                .map(|(k, v)| (k.as_str(), JsonValue::string(v))),
        );
        let lockfile_hex = match &self.lockfile_blake3_hex {
            Some(hex) => JsonValue::string(hex),
            None => JsonValue::Null,
        };
        let mut rendered = JsonValue::object([
            (
                "content_blake3_hex",
                JsonValue::string(&self.content_blake3_hex),
            ),
            ("entries", JsonValue::Array(entries_json)),
            ("generation", JsonValue::U64(self.generation)),
            ("lockfile_blake3_hex", lockfile_hex),
            ("metadata", meta_json),
            ("name", JsonValue::string(&self.name)),
            ("profile_id", JsonValue::string(&self.profile_id)),
            (
                "schema_version",
                JsonValue::U64(u64::from(self.schema_version)),
            ),
            ("tags", JsonValue::Array(tags_json)),
        ])
        .to_pretty_string();
        rendered.push('\n');
        rendered
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModProfileDriftKind {
    AddedInProfile,
    RemovedFromProfile,
    DisabledInProfile,
    VersionChanged,
    LoadOrderChanged,
    VersionAndOrderChanged,
}

impl ModProfileDriftKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AddedInProfile => "added_in_profile",
            Self::RemovedFromProfile => "removed_from_profile",
            Self::DisabledInProfile => "disabled_in_profile",
            Self::VersionChanged => "version_changed",
            Self::LoadOrderChanged => "load_order_changed",
            Self::VersionAndOrderChanged => "version_and_order_changed",
        }
    }

    #[must_use]
    pub const fn ron_variant(self) -> &'static str {
        match self {
            Self::AddedInProfile => "AddedInProfile",
            Self::RemovedFromProfile => "RemovedFromProfile",
            Self::DisabledInProfile => "DisabledInProfile",
            Self::VersionChanged => "VersionChanged",
            Self::LoadOrderChanged => "LoadOrderChanged",
            Self::VersionAndOrderChanged => "VersionAndOrderChanged",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::AddedInProfile => 0,
            Self::RemovedFromProfile => 1,
            Self::DisabledInProfile => 2,
            Self::VersionChanged => 3,
            Self::LoadOrderChanged => 4,
            Self::VersionAndOrderChanged => 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLockfileProfileDriftEntry {
    pub mod_id: String,
    pub kind: ModProfileDriftKind,
    pub locked_version: Option<String>,
    pub profile_version: Option<String>,
    pub locked_load_order: Option<usize>,
    pub profile_load_order: Option<usize>,
    pub profile_enabled: Option<bool>,
    pub profile_pinned: Option<bool>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLockfileDiffCliOptions {
    pub lockfile_path: PathBuf,
    pub profile_path: Option<PathBuf>,
    pub profile_store_dir: Option<PathBuf>,
    pub profile_id: Option<String>,
    pub check_load_order: bool,
    pub format: ModLockfileOutputFormat,
    pub out_path: Option<PathBuf>,
}

impl Default for ModLockfileDiffCliOptions {
    fn default() -> Self {
        Self {
            lockfile_path: PathBuf::new(),
            profile_path: None,
            profile_store_dir: None,
            profile_id: None,
            check_load_order: true,
            format: ModLockfileOutputFormat::Text,
            out_path: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLockfileDiffCliReport {
    pub schema_version: u64,
    pub lockfile_digest_blake3: [u8; 32],
    pub profile_id: String,
    pub profile_name: String,
    pub profile_generation: u64,
    pub profile_content_blake3_hex: String,
    pub profile_bound_lockfile_blake3_hex: Option<String>,
    pub lockfile_digest_drifted: bool,
    pub locked_mod_count: usize,
    pub profile_enabled_mod_count: usize,
    pub added_mods: usize,
    pub removed_mods: usize,
    pub disabled_mods: usize,
    pub modified_mods: usize,
    pub reordered_mods: usize,
    pub entries: Vec<ModLockfileProfileDriftEntry>,
    pub report_digest_blake3: [u8; 32],
}

impl ModLockfileDiffCliReport {
    #[must_use]
    pub fn has_drift(&self) -> bool {
        self.lockfile_digest_drifted || !self.entries.is_empty()
    }

    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self.has_drift() {
            EXIT_MOD_LOCKFILE_PROFILE_DRIFT
        } else {
            EXIT_OK
        }
    }

    #[must_use]
    pub fn lockfile_digest_hex(&self) -> String {
        hash_to_hex(&self.lockfile_digest_blake3)
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        hash_to_hex(&self.report_digest_blake3)
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.has_drift() { "drifted" } else { "ok" };
        let mut out = String::with_capacity(256 + self.entries.len() * 128);
        let _ = write!(
            out,
            "mod-lockfile diff: status={status} exit_code={} profile_id={} generation={} locked_mods={} profile_enabled_mods={} added={} removed={} disabled={} modified={} reordered={} lockfile_digest_drifted={} lockfile_digest_blake3={} report_digest_blake3={}",
            self.exit_code(),
            self.profile_id,
            self.profile_generation,
            self.locked_mod_count,
            self.profile_enabled_mod_count,
            self.added_mods,
            self.removed_mods,
            self.disabled_mods,
            self.modified_mods,
            self.reordered_mods,
            self.lockfile_digest_drifted,
            self.lockfile_digest_hex(),
            self.report_digest_hex(),
        );
        if self.lockfile_digest_drifted {
            let bound = self
                .profile_bound_lockfile_blake3_hex
                .as_deref()
                .unwrap_or("-");
            let _ = write!(
                out,
                "\n  ! [lockfile_digest_drift] profile bound lockfile_blake3_hex={bound} differs from lockfile={}",
                self.lockfile_digest_hex(),
            );
        }
        for entry in &self.entries {
            let _ = write!(
                out,
                "\n  - [{}] mod={}: {}",
                entry.kind.as_str(),
                entry.mod_id,
                entry.message,
            );
        }
        out
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let status = if self.has_drift() { "drifted" } else { "ok" };
        let error_code = if self.has_drift() {
            JsonValue::string("MOD_LOCKFILE_PROFILE_DRIFT")
        } else {
            JsonValue::Null
        };
        let entries_json: Vec<JsonValue> = self
            .entries
            .iter()
            .map(|entry| {
                JsonValue::object([
                    ("kind", JsonValue::string(entry.kind.as_str())),
                    (
                        "locked_load_order",
                        entry
                            .locked_load_order
                            .map_or(JsonValue::Null, JsonValue::usize),
                    ),
                    (
                        "locked_version",
                        entry
                            .locked_version
                            .as_deref()
                            .map_or(JsonValue::Null, JsonValue::string),
                    ),
                    ("message", JsonValue::string(&entry.message)),
                    ("mod_id", JsonValue::string(&entry.mod_id)),
                    (
                        "profile_enabled",
                        entry
                            .profile_enabled
                            .map_or(JsonValue::Null, JsonValue::Bool),
                    ),
                    (
                        "profile_load_order",
                        entry
                            .profile_load_order
                            .map_or(JsonValue::Null, JsonValue::usize),
                    ),
                    (
                        "profile_pinned",
                        entry
                            .profile_pinned
                            .map_or(JsonValue::Null, JsonValue::Bool),
                    ),
                    (
                        "profile_version",
                        entry
                            .profile_version
                            .as_deref()
                            .map_or(JsonValue::Null, JsonValue::string),
                    ),
                ])
            })
            .collect();

        JsonValue::object([
            ("added_mods", JsonValue::usize(self.added_mods)),
            ("command", JsonValue::string("mod-lockfile diff")),
            ("disabled_mods", JsonValue::usize(self.disabled_mods)),
            ("drift_count", JsonValue::usize(self.entries.len())),
            ("entries", JsonValue::Array(entries_json)),
            ("error_code", error_code),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            ("has_drift", JsonValue::Bool(self.has_drift())),
            ("locked_mod_count", JsonValue::usize(self.locked_mod_count)),
            (
                "lockfile_digest_blake3",
                JsonValue::string(self.lockfile_digest_hex()),
            ),
            (
                "lockfile_digest_drifted",
                JsonValue::Bool(self.lockfile_digest_drifted),
            ),
            ("modified_mods", JsonValue::usize(self.modified_mods)),
            (
                "profile_bound_lockfile_blake3_hex",
                self.profile_bound_lockfile_blake3_hex
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "profile_content_blake3_hex",
                JsonValue::string(&self.profile_content_blake3_hex),
            ),
            (
                "profile_enabled_mod_count",
                JsonValue::usize(self.profile_enabled_mod_count),
            ),
            (
                "profile_generation",
                JsonValue::U64(self.profile_generation),
            ),
            ("profile_id", JsonValue::string(&self.profile_id)),
            ("profile_name", JsonValue::string(&self.profile_name)),
            ("removed_mods", JsonValue::usize(self.removed_mods)),
            ("reordered_mods", JsonValue::usize(self.reordered_mods)),
            (
                "report_digest_blake3",
                JsonValue::string(self.report_digest_hex()),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string(status)),
        ])
        .to_pretty_string()
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(512 + self.entries.len() * 192);
        let _ = writeln!(out, "ModLockfileDiffCliReport(");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(
            out,
            "    status: \"{}\",",
            if self.has_drift() { "drifted" } else { "ok" }
        );
        let _ = writeln!(out, "    exit_code: {},", self.exit_code());
        let _ = writeln!(
            out,
            "    lockfile_digest_blake3: \"{}\",",
            self.lockfile_digest_hex()
        );
        let _ = writeln!(
            out,
            "    profile_id: \"{}\",",
            escape_ron_str(&self.profile_id)
        );
        let _ = writeln!(
            out,
            "    profile_name: \"{}\",",
            escape_ron_str(&self.profile_name)
        );
        let _ = writeln!(out, "    profile_generation: {},", self.profile_generation);
        let _ = writeln!(
            out,
            "    profile_content_blake3_hex: \"{}\",",
            escape_ron_str(&self.profile_content_blake3_hex)
        );
        let _ = writeln!(
            out,
            "    profile_bound_lockfile_blake3_hex: {},",
            format_opt_ron_str(self.profile_bound_lockfile_blake3_hex.as_deref())
        );
        let _ = writeln!(
            out,
            "    lockfile_digest_drifted: {},",
            self.lockfile_digest_drifted
        );
        let _ = writeln!(out, "    locked_mod_count: {},", self.locked_mod_count);
        let _ = writeln!(
            out,
            "    profile_enabled_mod_count: {},",
            self.profile_enabled_mod_count
        );
        let _ = writeln!(out, "    added_mods: {},", self.added_mods);
        let _ = writeln!(out, "    removed_mods: {},", self.removed_mods);
        let _ = writeln!(out, "    disabled_mods: {},", self.disabled_mods);
        let _ = writeln!(out, "    modified_mods: {},", self.modified_mods);
        let _ = writeln!(out, "    reordered_mods: {},", self.reordered_mods);
        if self.entries.is_empty() {
            let _ = writeln!(out, "    entries: [],");
        } else {
            let _ = writeln!(out, "    entries: [");
            for entry in &self.entries {
                let _ = writeln!(out, "        ModLockfileProfileDriftEntry(");
                let _ = writeln!(
                    out,
                    "            mod_id: \"{}\",",
                    escape_ron_str(&entry.mod_id)
                );
                let _ = writeln!(out, "            kind: {},", entry.kind.ron_variant());
                let _ = writeln!(
                    out,
                    "            locked_version: {},",
                    format_opt_ron_str(entry.locked_version.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            profile_version: {},",
                    format_opt_ron_str(entry.profile_version.as_deref())
                );
                let _ = writeln!(
                    out,
                    "            locked_load_order: {},",
                    format_opt_ron_usize(entry.locked_load_order)
                );
                let _ = writeln!(
                    out,
                    "            profile_load_order: {},",
                    format_opt_ron_usize(entry.profile_load_order)
                );
                let _ = writeln!(
                    out,
                    "            profile_enabled: {},",
                    format_opt_ron_bool(entry.profile_enabled)
                );
                let _ = writeln!(
                    out,
                    "            profile_pinned: {},",
                    format_opt_ron_bool(entry.profile_pinned)
                );
                let _ = writeln!(
                    out,
                    "            message: \"{}\",",
                    escape_ron_str(&entry.message)
                );
                let _ = writeln!(out, "        ),");
            }
            let _ = writeln!(out, "    ],");
        }
        let _ = writeln!(
            out,
            "    report_digest_blake3: \"{}\",",
            self.report_digest_hex()
        );
        let _ = writeln!(out, ")");
        out
    }
}

#[must_use]
pub fn mod_lockfile_usage_text() -> String {
    [
        "USAGE:",
        "  unbound-engine-hub mod-lockfile verify --lockfile <lockfile.ron> [--mod <mod_dir>]... [--mods-dir <dir>]... [--profile <profile.ron|json>] [--allow-extra-mods] [--allow-extra-assets] [--ignore-load-order] [--skip-manifest-integrity] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-lockfile diff --lockfile <lockfile.ron> (--profile <profile.ron|json> | --profile-store <store_dir> [--profile-id <id>]) [--ignore-load-order] [--format text|json|ron] [--json] [--ron] [--out <path>]",
    ]
    .join("\n")
}

pub(crate) fn run_mod_lockfile_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(HubError::InvalidArguments(format!(
            "missing subcommand for `mod-lockfile`\n\n{}",
            mod_lockfile_usage_text()
        )));
    };
    match first {
        "verify" => run_verify_cmd(&args[1..]),
        "diff" => run_diff_cmd(&args[1..]),
        "help" | "--help" | "-h" => Ok(mod_lockfile_usage_text()),
        other => Err(HubError::InvalidArguments(format!(
            "unknown `mod-lockfile` subcommand `{other}`\n\n{}",
            mod_lockfile_usage_text()
        ))),
    }
}

fn run_verify_cmd(args: &[String]) -> Result<String, HubError> {
    let mut options = ModLockfileVerifyCliOptions::default();
    let mut lockfile_set = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_lockfile_usage_text());
        } else if arg == "--lockfile" {
            let value = next_flag_value(args, idx, arg)?;
            options.lockfile_path = PathBuf::from(value);
            lockfile_set = true;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--lockfile=") {
            options.lockfile_path = PathBuf::from(value);
            lockfile_set = true;
            idx += 1;
        } else if arg == "--mod" {
            let value = next_flag_value(args, idx, arg)?;
            options.mod_dirs.push(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--mod=") {
            options.mod_dirs.push(PathBuf::from(value));
            idx += 1;
        } else if arg == "--mods-dir" {
            let value = next_flag_value(args, idx, arg)?;
            options.mods_dirs.push(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--mods-dir=") {
            options.mods_dirs.push(PathBuf::from(value));
            idx += 1;
        } else if arg == "--profile" {
            let value = next_flag_value(args, idx, arg)?;
            options.profile_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--profile=") {
            options.profile_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--allow-extra-mods" {
            options.verify_options.allow_extra_mods = true;
            idx += 1;
        } else if arg == "--allow-extra-assets" {
            options.verify_options.allow_extra_assets = true;
            idx += 1;
        } else if arg == "--ignore-load-order" {
            options.verify_options.check_load_order = false;
            idx += 1;
        } else if arg == "--skip-manifest-integrity" {
            options.verify_manifest_integrity = false;
            idx += 1;
        } else if arg == "--format" {
            let value = next_flag_value(args, idx, arg)?;
            options.format =
                ModLockfileOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            options.format =
                ModLockfileOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--json" {
            options.format = ModLockfileOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            options.format = ModLockfileOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let value = next_flag_value(args, idx, arg)?;
            options.out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            options.out_path = Some(PathBuf::from(value));
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unknown argument `{arg}` for `mod-lockfile verify`\n\n{}",
                mod_lockfile_usage_text()
            )));
        }
    }

    if !lockfile_set || options.lockfile_path.as_os_str().is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--lockfile <lockfile.ron>`\n\n{}",
            mod_lockfile_usage_text()
        )));
    }

    let report = verify_mod_lockfile_cli(&options)?;
    let rendered = render_verify_report(&report, options.format)?;

    if let Some(out_path) = &options.out_path {
        atomic_write_normalized_lf(
            out_path,
            ".mod_lockfile_verify_",
            &rendered,
            "mod-lockfile verify",
            options.format,
        )?;
    }

    if !report.is_passed() {
        return Err(HubError::ModLockfileViolation {
            code: "MOD_LOCKFILE_INTEGRITY_VIOLATION",
            report: rendered,
        });
    }

    Ok(rendered)
}

fn run_diff_cmd(args: &[String]) -> Result<String, HubError> {
    let mut options = ModLockfileDiffCliOptions::default();
    let mut lockfile_set = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_lockfile_usage_text());
        } else if arg == "--lockfile" {
            let value = next_flag_value(args, idx, arg)?;
            options.lockfile_path = PathBuf::from(value);
            lockfile_set = true;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--lockfile=") {
            options.lockfile_path = PathBuf::from(value);
            lockfile_set = true;
            idx += 1;
        } else if arg == "--profile" {
            let value = next_flag_value(args, idx, arg)?;
            options.profile_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--profile=") {
            options.profile_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--profile-store" {
            let value = next_flag_value(args, idx, arg)?;
            options.profile_store_dir = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--profile-store=") {
            options.profile_store_dir = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--profile-id" {
            let value = next_flag_value(args, idx, arg)?;
            options.profile_id = Some(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--profile-id=") {
            options.profile_id = Some(value.to_owned());
            idx += 1;
        } else if arg == "--ignore-load-order" {
            options.check_load_order = false;
            idx += 1;
        } else if arg == "--format" {
            let value = next_flag_value(args, idx, arg)?;
            options.format =
                ModLockfileOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            options.format =
                ModLockfileOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--json" {
            options.format = ModLockfileOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            options.format = ModLockfileOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let value = next_flag_value(args, idx, arg)?;
            options.out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            options.out_path = Some(PathBuf::from(value));
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unknown argument `{arg}` for `mod-lockfile diff`\n\n{}",
                mod_lockfile_usage_text()
            )));
        }
    }

    if !lockfile_set || options.lockfile_path.as_os_str().is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--lockfile <lockfile.ron>`\n\n{}",
            mod_lockfile_usage_text()
        )));
    }
    if options.profile_path.is_none() && options.profile_store_dir.is_none() {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--profile <profile.ron|json>` or `--profile-store <store_dir>`\n\n{}",
            mod_lockfile_usage_text()
        )));
    }
    if options.profile_path.is_some() && options.profile_store_dir.is_some() {
        return Err(HubError::InvalidArguments(format!(
            "cannot specify both `--profile` and `--profile-store`\n\n{}",
            mod_lockfile_usage_text()
        )));
    }

    let report = diff_mod_lockfile_profile_cli(&options)?;
    let rendered = render_diff_report(&report, options.format);

    if let Some(out_path) = &options.out_path {
        atomic_write_normalized_lf(
            out_path,
            ".mod_lockfile_diff_",
            &rendered,
            "mod-lockfile diff",
            options.format,
        )?;
    }

    if report.has_drift() {
        return Err(HubError::ModLockfileProfileDrift {
            code: "MOD_LOCKFILE_PROFILE_DRIFT",
            report: rendered,
        });
    }

    Ok(rendered)
}

pub fn verify_mod_lockfile_cli(
    options: &ModLockfileVerifyCliOptions,
) -> Result<ModLockfileVerifyCliReport, HubError> {
    let command = "mod-lockfile verify";
    let lockfile = load_lockfile_from_path(&options.lockfile_path, command, options.format)?;

    let profile_order_map: BTreeMap<String, usize> =
        if let Some(profile_path) = &options.profile_path {
            let profile = load_profile_from_file(profile_path, command, options.format)?;
            profile
                .entries
                .iter()
                .filter(|entry| entry.enabled)
                .enumerate()
                .map(|(order, entry)| (entry.mod_id.clone(), order))
                .collect()
        } else {
            BTreeMap::new()
        };

    let mod_dirs = collect_mod_directories(
        &options.mod_dirs,
        &options.mods_dirs,
        command,
        options.format,
    )?;

    if mod_dirs.len() > MAX_MOD_LOCKFILE_CLI_INPUT_MODS {
        return Err(mod_lockfile_error(
            command,
            options.format,
            false,
            "MOD_LOCKFILE_TOO_MANY_MODS",
            format!(
                "discovered {} mod directories, exceeding maximum supported {MAX_MOD_LOCKFILE_CLI_INPUT_MODS}",
                mod_dirs.len()
            ),
        ));
    }

    let mut observed_by_id: BTreeMap<ModId, ModLockfileObservedMod> = BTreeMap::new();
    let mut manifest_integrity_diagnostics: Vec<ModDiagnostic> = Vec::new();
    let mut verified_mod_manifest_files: usize = 0;

    for mod_dir in &mod_dirs {
        let display_dir = normalize_display_path(mod_dir);
        let manifest_path = mod_dir.join(MOD_MANIFEST_FILE_NAME);
        let raw_manifest_bytes = read_file_bounded(&manifest_path, command, options.format)?;
        let (manifest, manifest_sha256) = ModManifest::load_from_dir(mod_dir).map_err(|err| {
            mod_lockfile_error(
                command,
                options.format,
                false,
                "MOD_MANIFEST_INVALID",
                format!("failed to parse mod manifest in `{display_dir}`: {err}"),
            )
        })?;

        if options.verify_manifest_integrity && !manifest.integrity.files.is_empty() {
            let integrity_report = verify_mod_directory(mod_dir, &manifest, manifest_sha256)
                .map_err(|err| {
                    mod_lockfile_error(
                        command,
                        options.format,
                        true,
                        "MOD_MANIFEST_INTEGRITY_IO_FAILED",
                        format!("failed verifying mod directory `{display_dir}`: {err}"),
                    )
                })?;
            verified_mod_manifest_files =
                verified_mod_manifest_files.saturating_add(integrity_report.verified_files);
            manifest_integrity_diagnostics.extend(integrity_report.diagnostics);
        }

        let assets = collect_mod_dir_assets(mod_dir, command, options.format)?;
        let mut observed = ModLockfileObservedMod::new(manifest.id.clone(), manifest.version)
            .with_manifest_bytes(&raw_manifest_bytes)
            .with_assets(assets);
        if let Some(&order) = profile_order_map.get(manifest.id.as_str()) {
            observed = observed.with_load_order(order);
        }

        if observed_by_id
            .insert(manifest.id.clone(), observed)
            .is_some()
        {
            return Err(mod_lockfile_error(
                command,
                options.format,
                false,
                "MOD_LOCKFILE_DUPLICATE_OBSERVED_MOD",
                format!(
                    "duplicate mod id `{}` encountered across input directories",
                    manifest.id
                ),
            ));
        }
    }

    manifest_integrity_diagnostics.sort();

    let verification = verify_mod_lockfile_with_options(
        &lockfile,
        observed_by_id.into_values(),
        &options.verify_options,
    );

    let cli_report_digest_blake3 = compute_verify_cli_report_digest(
        &lockfile.lockfile_digest_blake3,
        &verification,
        &manifest_integrity_diagnostics,
        verified_mod_manifest_files,
    );

    Ok(ModLockfileVerifyCliReport {
        schema_version: MOD_LOCKFILE_VERIFY_CLI_JSON_SCHEMA_VERSION,
        lockfile_digest_blake3: lockfile.lockfile_digest_blake3,
        verification,
        manifest_integrity_diagnostics,
        verified_mod_manifest_files,
        cli_report_digest_blake3,
    })
}

pub fn diff_mod_lockfile_profile_cli(
    options: &ModLockfileDiffCliOptions,
) -> Result<ModLockfileDiffCliReport, HubError> {
    let command = "mod-lockfile diff";
    let lockfile = load_lockfile_from_path(&options.lockfile_path, command, options.format)?;
    let profile = if let Some(profile_path) = &options.profile_path {
        load_profile_from_file(profile_path, command, options.format)?
    } else if let Some(store_dir) = &options.profile_store_dir {
        load_profile_from_store_dir(
            store_dir,
            options.profile_id.as_deref(),
            command,
            options.format,
        )?
    } else {
        return Err(HubError::InvalidArguments(String::from(
            "missing profile source (`--profile` or `--profile-store`)",
        )));
    };

    let lockfile_hex = lockfile.lockfile_digest_hex();
    let lockfile_digest_drifted = profile
        .lockfile_blake3_hex
        .as_deref()
        .is_some_and(|bound| bound != lockfile_hex);

    let locked_map: BTreeMap<&str, (&ModSemVer, usize)> = lockfile
        .mods
        .iter()
        .map(|entry| (entry.id.as_str(), (&entry.version, entry.load_order)))
        .collect();

    let mut profile_map: BTreeMap<&str, (&ModProfileEntrySnapshot, Option<usize>)> =
        BTreeMap::new();
    let mut enabled_order: usize = 0;
    for entry in &profile.entries {
        let order = if entry.enabled {
            let current = enabled_order;
            enabled_order = enabled_order.saturating_add(1);
            Some(current)
        } else {
            None
        };
        profile_map.insert(entry.mod_id.as_str(), (entry, order));
    }

    let mut all_ids: BTreeSet<&str> = BTreeSet::new();
    for id in locked_map.keys() {
        all_ids.insert(*id);
    }
    for id in profile_map.keys() {
        all_ids.insert(*id);
    }

    let mut entries = Vec::new();
    let mut added_mods = 0_usize;
    let mut removed_mods = 0_usize;
    let mut disabled_mods = 0_usize;
    let mut modified_mods = 0_usize;
    let mut reordered_mods = 0_usize;

    for mod_id in all_ids {
        match (
            locked_map.get(mod_id).copied(),
            profile_map.get(mod_id).copied(),
        ) {
            (None, Some((prof_entry, Some(prof_order)))) => {
                added_mods = added_mods.saturating_add(1);
                entries.push(ModLockfileProfileDriftEntry {
                    mod_id: mod_id.to_owned(),
                    kind: ModProfileDriftKind::AddedInProfile,
                    locked_version: None,
                    profile_version: Some(prof_entry.declared_version.clone()),
                    locked_load_order: None,
                    profile_load_order: Some(prof_order),
                    profile_enabled: Some(true),
                    profile_pinned: Some(prof_entry.pinned),
                    message: format!(
                        "enabled mod `{mod_id}` version {} (order {prof_order}) exists in profile `{}` but is absent from lockfile",
                        prof_entry.declared_version, profile.profile_id
                    ),
                });
            }
            (None, Some((_, None))) => {
                // Disabled in profile and absent from lockfile: no active drift.
            }
            (Some((locked_ver, locked_order)), None) => {
                removed_mods = removed_mods.saturating_add(1);
                entries.push(ModLockfileProfileDriftEntry {
                    mod_id: mod_id.to_owned(),
                    kind: ModProfileDriftKind::RemovedFromProfile,
                    locked_version: Some(locked_ver.to_string()),
                    profile_version: None,
                    locked_load_order: Some(locked_order),
                    profile_load_order: None,
                    profile_enabled: None,
                    profile_pinned: None,
                    message: format!(
                        "locked mod `{mod_id}` version {locked_ver} (order {locked_order}) was removed from profile `{}`",
                        profile.profile_id
                    ),
                });
            }
            (Some((locked_ver, locked_order)), Some((prof_entry, None))) => {
                disabled_mods = disabled_mods.saturating_add(1);
                entries.push(ModLockfileProfileDriftEntry {
                    mod_id: mod_id.to_owned(),
                    kind: ModProfileDriftKind::DisabledInProfile,
                    locked_version: Some(locked_ver.to_string()),
                    profile_version: Some(prof_entry.declared_version.clone()),
                    locked_load_order: Some(locked_order),
                    profile_load_order: None,
                    profile_enabled: Some(false),
                    profile_pinned: Some(prof_entry.pinned),
                    message: format!(
                        "locked mod `{mod_id}` version {locked_ver} (order {locked_order}) is disabled in profile `{}`",
                        profile.profile_id
                    ),
                });
            }
            (Some((locked_ver, locked_order)), Some((prof_entry, Some(prof_order)))) => {
                let parsed_profile_ver = ModSemVer::parse(&prof_entry.declared_version).ok();
                let version_changed = parsed_profile_ver
                    .as_ref()
                    .is_none_or(|ver| ver != locked_ver);
                let order_changed = options.check_load_order && locked_order != prof_order;

                match (version_changed, order_changed) {
                    (true, true) => {
                        modified_mods = modified_mods.saturating_add(1);
                        reordered_mods = reordered_mods.saturating_add(1);
                        entries.push(ModLockfileProfileDriftEntry {
                            mod_id: mod_id.to_owned(),
                            kind: ModProfileDriftKind::VersionAndOrderChanged,
                            locked_version: Some(locked_ver.to_string()),
                            profile_version: Some(prof_entry.declared_version.clone()),
                            locked_load_order: Some(locked_order),
                            profile_load_order: Some(prof_order),
                            profile_enabled: Some(true),
                            profile_pinned: Some(prof_entry.pinned),
                            message: format!(
                                "mod `{mod_id}` drifted in both version ({locked_ver} -> {}) and load order ({locked_order} -> {prof_order})",
                                prof_entry.declared_version
                            ),
                        });
                    }
                    (true, false) => {
                        modified_mods = modified_mods.saturating_add(1);
                        entries.push(ModLockfileProfileDriftEntry {
                            mod_id: mod_id.to_owned(),
                            kind: ModProfileDriftKind::VersionChanged,
                            locked_version: Some(locked_ver.to_string()),
                            profile_version: Some(prof_entry.declared_version.clone()),
                            locked_load_order: Some(locked_order),
                            profile_load_order: Some(prof_order),
                            profile_enabled: Some(true),
                            profile_pinned: Some(prof_entry.pinned),
                            message: format!(
                                "mod `{mod_id}` version drifted from {locked_ver} to {}",
                                prof_entry.declared_version
                            ),
                        });
                    }
                    (false, true) => {
                        reordered_mods = reordered_mods.saturating_add(1);
                        entries.push(ModLockfileProfileDriftEntry {
                            mod_id: mod_id.to_owned(),
                            kind: ModProfileDriftKind::LoadOrderChanged,
                            locked_version: Some(locked_ver.to_string()),
                            profile_version: Some(prof_entry.declared_version.clone()),
                            locked_load_order: Some(locked_order),
                            profile_load_order: Some(prof_order),
                            profile_enabled: Some(true),
                            profile_pinned: Some(prof_entry.pinned),
                            message: format!(
                                "mod `{mod_id}` load order drifted from {locked_order} to {prof_order}"
                            ),
                        });
                    }
                    (false, false) => {}
                }
            }
            (None, None) => {}
        }
    }

    let report_digest_blake3 = compute_diff_cli_report_digest(
        &lockfile.lockfile_digest_blake3,
        &profile,
        lockfile_digest_drifted,
        lockfile.mod_count(),
        enabled_order,
        &entries,
    );

    Ok(ModLockfileDiffCliReport {
        schema_version: MOD_LOCKFILE_DIFF_CLI_JSON_SCHEMA_VERSION,
        lockfile_digest_blake3: lockfile.lockfile_digest_blake3,
        profile_id: profile.profile_id,
        profile_name: profile.name,
        profile_generation: profile.generation,
        profile_content_blake3_hex: profile.content_blake3_hex,
        profile_bound_lockfile_blake3_hex: profile.lockfile_blake3_hex,
        lockfile_digest_drifted,
        locked_mod_count: lockfile.mod_count(),
        profile_enabled_mod_count: enabled_order,
        added_mods,
        removed_mods,
        disabled_mods,
        modified_mods,
        reordered_mods,
        entries,
        report_digest_blake3,
    })
}

pub fn parse_mod_profile_document_str(
    raw: &str,
    context: &str,
) -> Result<ModProfileDocumentSnapshot, String> {
    let normalized = normalize_lf(raw);
    let trimmed = normalized.trim_start();
    if trimmed.is_empty() {
        return Err(format!("mod profile `{context}` is empty"));
    }
    let doc = if trimmed.starts_with('{') {
        parse_profile_json_str(&normalized, context)?
    } else {
        parse_profile_ron_str(&normalized, context)?
    };
    doc.validate()?;
    Ok(doc)
}

fn load_lockfile_from_path(
    path: &Path,
    command: &str,
    format: ModLockfileOutputFormat,
) -> Result<ModManifestLockfile, HubError> {
    let display = normalize_display_path(path);
    let bytes = read_file_bounded(path, command, format)?;
    let text = String::from_utf8(bytes).map_err(|err| {
        mod_lockfile_error(
            command,
            format,
            false,
            "MOD_LOCKFILE_INVALID_UTF8",
            format!("lockfile `{display}` is not valid UTF-8: {err}"),
        )
    })?;
    let normalized = normalize_lf(&text);
    ModManifestLockfile::from_ron_str(&normalized).map_err(|err| match err {
        ModLockfileError::SelfDigestMismatch { .. }
        | ModLockfileError::ModDigestMismatch { .. } => mod_lockfile_violation_error(
            command,
            format,
            "MOD_LOCKFILE_DIGEST_TAMPERED",
            format!("lockfile `{display}` failed integrity digest check: {err}"),
        ),
        other => mod_lockfile_error(
            command,
            format,
            false,
            "MOD_LOCKFILE_PARSE_FAILED",
            format!("failed to parse lockfile `{display}`: {other}"),
        ),
    })
}

fn load_profile_from_file(
    path: &Path,
    command: &str,
    format: ModLockfileOutputFormat,
) -> Result<ModProfileDocumentSnapshot, HubError> {
    let display = normalize_display_path(path);
    let bytes = read_file_bounded(path, command, format)?;
    let text = String::from_utf8(bytes).map_err(|err| {
        mod_lockfile_error(
            command,
            format,
            false,
            "MOD_PROFILE_INVALID_UTF8",
            format!("mod profile `{display}` is not valid UTF-8: {err}"),
        )
    })?;
    parse_mod_profile_document_str(&text, &display).map_err(|err| {
        if err.contains("content_blake3_hex mismatch") {
            mod_lockfile_violation_error(
                command,
                format,
                "MOD_PROFILE_DIGEST_TAMPERED",
                format!("mod profile `{display}` failed integrity check: {err}"),
            )
        } else {
            mod_lockfile_error(
                command,
                format,
                false,
                "MOD_PROFILE_PARSE_FAILED",
                format!("failed to parse mod profile `{display}`: {err}"),
            )
        }
    })
}

fn load_profile_from_store_dir(
    store_dir: &Path,
    explicit_profile_id: Option<&str>,
    command: &str,
    format: ModLockfileOutputFormat,
) -> Result<ModProfileDocumentSnapshot, HubError> {
    let (target_profile_id, expected_binding): (String, Option<(u64, String)>) =
        if let Some(profile_id) = explicit_profile_id {
            validate_profile_id(profile_id).map_err(|err| {
                mod_lockfile_error(command, format, false, "MOD_PROFILE_INVALID_ID", err)
            })?;
            (profile_id.to_owned(), None)
        } else {
            let active_path = store_dir.join(MOD_PROFILE_ACTIVE_FILE_NAME);
            let display = normalize_display_path(&active_path);
            let bytes = read_file_bounded(&active_path, command, format)?;
            let text = String::from_utf8(bytes).map_err(|err| {
                mod_lockfile_error(
                    command,
                    format,
                    false,
                    "MOD_PROFILE_ACTIVE_POINTER_INVALID_UTF8",
                    format!("active profile pointer `{display}` is not valid UTF-8: {err}"),
                )
            })?;
            let pointer =
                parse_active_pointer_ron_str(&normalize_lf(&text), &display).map_err(|err| {
                    if err.contains("pointer_blake3_hex mismatch") {
                        mod_lockfile_violation_error(
                            command,
                            format,
                            "MOD_PROFILE_ACTIVE_POINTER_TAMPERED",
                            format!("active profile pointer `{display}` tampered: {err}"),
                        )
                    } else {
                        mod_lockfile_error(
                            command,
                            format,
                            false,
                            "MOD_PROFILE_ACTIVE_POINTER_INVALID",
                            format!("invalid active profile pointer `{display}`: {err}"),
                        )
                    }
                })?;
            (
                pointer.active_profile_id,
                Some((
                    pointer.active_generation,
                    pointer.profile_content_blake3_hex,
                )),
            )
        };

    let profile_path = store_dir
        .join(MOD_PROFILE_PROFILES_DIR_NAME)
        .join(format!("{target_profile_id}{MOD_PROFILE_FILE_EXTENSION}"));
    let doc = load_profile_from_file(&profile_path, command, format)?;
    if doc.profile_id != target_profile_id {
        return Err(mod_lockfile_violation_error(
            command,
            format,
            "MOD_PROFILE_ID_MISMATCH",
            format!(
                "profile file `{}` declares profile_id `{}` instead of expected `{target_profile_id}`",
                normalize_display_path(&profile_path),
                doc.profile_id
            ),
        ));
    }
    if let Some((expected_gen, expected_digest)) = expected_binding
        && (doc.generation != expected_gen || doc.content_blake3_hex != expected_digest)
    {
        return Err(mod_lockfile_violation_error(
            command,
            format,
            "MOD_PROFILE_ACTIVE_BINDING_MISMATCH",
            format!(
                "active profile `{}` gen={} digest={} does not match active_profile.ron binding gen={expected_gen} digest={expected_digest}",
                doc.profile_id, doc.generation, doc.content_blake3_hex
            ),
        ));
    }
    Ok(doc)
}

fn collect_mod_directories(
    explicit_mod_dirs: &[PathBuf],
    mods_dirs: &[PathBuf],
    command: &str,
    format: ModLockfileOutputFormat,
) -> Result<Vec<PathBuf>, HubError> {
    let mut dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for dir in explicit_mod_dirs {
        if !dir.is_dir() {
            return Err(mod_lockfile_error(
                command,
                format,
                true,
                "MOD_DIR_NOT_FOUND",
                format!(
                    "mod directory `{}` does not exist or is not a directory",
                    normalize_display_path(dir)
                ),
            ));
        }
        dirs.insert(dir.clone());
    }

    for parent in mods_dirs {
        let display = normalize_display_path(parent);
        let read_dir = fs::read_dir(parent).map_err(|err| {
            mod_lockfile_error(
                command,
                format,
                true,
                "MODS_DIR_IO_ERROR",
                format!("failed to read mods directory `{display}`: {err}"),
            )
        })?;
        let mut children = Vec::new();
        for entry in read_dir {
            let entry = entry.map_err(|err| {
                mod_lockfile_error(
                    command,
                    format,
                    true,
                    "MODS_DIR_IO_ERROR",
                    format!("failed reading entry in `{display}`: {err}"),
                )
            })?;
            let path = entry.path();
            if path.is_dir() && path.join(MOD_MANIFEST_FILE_NAME).is_file() {
                children.push(path);
            }
        }
        children.sort();
        for child in children {
            dirs.insert(child);
        }
    }

    Ok(dirs.into_iter().collect())
}

fn collect_mod_dir_assets(
    mod_dir: &Path,
    command: &str,
    format: ModLockfileOutputFormat,
) -> Result<Vec<ModLockedAssetEntry>, HubError> {
    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();
    collect_mod_files_recursive(mod_dir, mod_dir, &mut files, command, format)?;
    let mut assets = Vec::with_capacity(files.len());
    for (vpath, full_path) in files {
        let bytes = read_file_bounded(&full_path, command, format)?;
        assets.push(ModLockedAssetEntry::from_bytes(vpath, &bytes));
    }
    Ok(assets)
}

fn collect_mod_files_recursive(
    root: &Path,
    current: &Path,
    out: &mut BTreeMap<String, PathBuf>,
    command: &str,
    format: ModLockfileOutputFormat,
) -> Result<(), HubError> {
    let display = normalize_display_path(current);
    let read_dir = fs::read_dir(current).map_err(|err| {
        mod_lockfile_error(
            command,
            format,
            true,
            "MOD_DIR_SCAN_IO_ERROR",
            format!("failed reading directory `{display}`: {err}"),
        )
    })?;
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|err| {
            mod_lockfile_error(
                command,
                format,
                true,
                "MOD_DIR_SCAN_IO_ERROR",
                format!("failed reading entry in `{display}`: {err}"),
            )
        })?;
        entries.push(entry.path());
    }
    entries.sort();

    for path in entries {
        if path.is_dir() {
            collect_mod_files_recursive(root, &path, out, command, format)?;
        } else if path.is_file() {
            let rel = path.strip_prefix(root).map_err(|err| {
                mod_lockfile_error(
                    command,
                    format,
                    false,
                    "MOD_ASSET_PATH_ERROR",
                    format!(
                        "failed computing relative path for `{}`: {err}",
                        normalize_display_path(&path)
                    ),
                )
            })?;
            let raw_rel = rel.to_string_lossy().replace('\\', "/");
            if raw_rel == MOD_MANIFEST_FILE_NAME {
                continue;
            }
            let normalized = normalize_asset_path(&raw_rel).map_err(|err| {
                mod_lockfile_error(
                    command,
                    format,
                    false,
                    "MOD_ASSET_PATH_INVALID",
                    format!("invalid mod asset virtual path `{raw_rel}`: {err}"),
                )
            })?;
            out.insert(normalized, path);
        }
    }
    Ok(())
}

fn render_verify_report(
    report: &ModLockfileVerifyCliReport,
    format: ModLockfileOutputFormat,
) -> Result<String, HubError> {
    match format {
        ModLockfileOutputFormat::Text => Ok(report.to_plain_text()),
        ModLockfileOutputFormat::Json => Ok(report.to_deterministic_json()),
        ModLockfileOutputFormat::Ron => report.to_canonical_ron(),
    }
}

fn render_diff_report(
    report: &ModLockfileDiffCliReport,
    format: ModLockfileOutputFormat,
) -> String {
    match format {
        ModLockfileOutputFormat::Text => report.to_plain_text(),
        ModLockfileOutputFormat::Json => report.to_deterministic_json(),
        ModLockfileOutputFormat::Ron => report.to_canonical_ron(),
    }
}

fn compute_verify_cli_report_digest(
    lockfile_digest: &[u8; 32],
    verification: &ModLockfileVerificationReport,
    manifest_diags: &[ModDiagnostic],
    verified_mod_manifest_files: usize,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_LOCKFILE_VERIFY_CLI_DIGEST_DOMAIN);
    hasher.write_bytes(&MOD_LOCKFILE_VERIFY_CLI_JSON_SCHEMA_VERSION.to_le_bytes());
    hasher.write_bytes(lockfile_digest);
    hasher.write_bytes(&verification.report_digest_blake3);
    hasher.write_bytes(&(verified_mod_manifest_files as u64).to_le_bytes());
    hasher.write_bytes(&(manifest_diags.len() as u64).to_le_bytes());
    for diag in manifest_diags {
        write_len_prefixed_str(&mut hasher, diag.code.as_str());
        write_opt_len_prefixed_str(&mut hasher, diag.mod_id.as_deref());
        write_opt_len_prefixed_str(&mut hasher, diag.path.as_deref());
        write_len_prefixed_str(&mut hasher, &diag.message);
    }
    hasher.finalize()
}

fn compute_diff_cli_report_digest(
    lockfile_digest: &[u8; 32],
    profile: &ModProfileDocumentSnapshot,
    lockfile_digest_drifted: bool,
    locked_mod_count: usize,
    profile_enabled_mod_count: usize,
    entries: &[ModLockfileProfileDriftEntry],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_LOCKFILE_DIFF_CLI_DIGEST_DOMAIN);
    hasher.write_bytes(&MOD_LOCKFILE_DIFF_CLI_JSON_SCHEMA_VERSION.to_le_bytes());
    hasher.write_bytes(lockfile_digest);
    write_len_prefixed_str(&mut hasher, &profile.profile_id);
    hasher.write_bytes(&profile.generation.to_le_bytes());
    write_len_prefixed_str(&mut hasher, &profile.content_blake3_hex);
    write_opt_len_prefixed_str(&mut hasher, profile.lockfile_blake3_hex.as_deref());
    hasher.write_bytes(&[u8::from(lockfile_digest_drifted)]);
    hasher.write_bytes(&(locked_mod_count as u64).to_le_bytes());
    hasher.write_bytes(&(profile_enabled_mod_count as u64).to_le_bytes());
    hasher.write_bytes(&(entries.len() as u64).to_le_bytes());
    for entry in entries {
        write_len_prefixed_str(&mut hasher, &entry.mod_id);
        hasher.write_bytes(&[entry.kind.tag()]);
        write_opt_len_prefixed_str(&mut hasher, entry.locked_version.as_deref());
        write_opt_len_prefixed_str(&mut hasher, entry.profile_version.as_deref());
        write_opt_usize(&mut hasher, entry.locked_load_order);
        write_opt_usize(&mut hasher, entry.profile_load_order);
        write_opt_bool(&mut hasher, entry.profile_enabled);
        write_opt_bool(&mut hasher, entry.profile_pinned);
        write_len_prefixed_str(&mut hasher, &entry.message);
    }
    hasher.finalize()
}

fn write_len_prefixed_str(hasher: &mut Blake3Hasher, value: &str) {
    hasher.write_bytes(&(value.len() as u64).to_le_bytes());
    hasher.write_bytes(value.as_bytes());
}

fn write_opt_len_prefixed_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(text) => {
            hasher.write_bytes(&[1]);
            write_len_prefixed_str(hasher, text);
        }
        None => hasher.write_bytes(&[0]),
    }
}

fn write_opt_usize(hasher: &mut Blake3Hasher, value: Option<usize>) {
    match value {
        Some(num) => {
            hasher.write_bytes(&[1]);
            hasher.write_bytes(&(num as u64).to_le_bytes());
        }
        None => hasher.write_bytes(&[0]),
    }
}

fn write_opt_bool(hasher: &mut Blake3Hasher, value: Option<bool>) {
    match value {
        Some(flag) => {
            hasher.write_bytes(&[1, u8::from(flag)]);
        }
        None => hasher.write_bytes(&[0]),
    }
}

fn compute_persist_domain_digest(domain: &[u8], canonical_ron: &str) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(domain);
    let len_u64 = u64::try_from(canonical_ron.len()).unwrap_or(u64::MAX);
    hasher.write_bytes(&len_u64.to_le_bytes());
    hasher.write_bytes(canonical_ron.as_bytes());
    hasher.finalize()
}

fn write_profile_payload_ron(doc: &ModProfileDocumentSnapshot, out: &mut String) {
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", doc.schema_version);
    let _ = writeln!(
        out,
        "    profile_id: \"{}\",",
        escape_ron_str(&doc.profile_id)
    );
    let _ = writeln!(out, "    name: \"{}\",", escape_ron_str(&doc.name));
    if doc.entries.is_empty() {
        out.push_str("    entries: [],\n");
    } else {
        out.push_str("    entries: [\n");
        for entry in &doc.entries {
            out.push_str("        (\n");
            let _ = writeln!(
                out,
                "            mod_id: \"{}\",",
                escape_ron_str(&entry.mod_id)
            );
            let _ = writeln!(out, "            enabled: {},", entry.enabled);
            let _ = writeln!(out, "            pinned: {},", entry.pinned);
            let _ = writeln!(
                out,
                "            declared_version: \"{}\",",
                escape_ron_str(&entry.declared_version)
            );
            out.push_str("        ),\n");
        }
        out.push_str("    ],\n");
    }
    let _ = writeln!(
        out,
        "    lockfile_blake3_hex: {},",
        format_opt_ron_str(doc.lockfile_blake3_hex.as_deref())
    );
    let _ = writeln!(out, "    generation: {},", doc.generation);
    if doc.tags.is_empty() {
        out.push_str("    tags: [],\n");
    } else {
        out.push_str("    tags: [\n");
        for tag in &doc.tags {
            let _ = writeln!(out, "        \"{}\",", escape_ron_str(tag));
        }
        out.push_str("    ],\n");
    }
    if doc.metadata.is_empty() {
        out.push_str("    metadata: {},\n");
    } else {
        out.push_str("    metadata: {\n");
        for (k, v) in &doc.metadata {
            let _ = writeln!(
                out,
                "        \"{}\": \"{}\",",
                escape_ron_str(k),
                escape_ron_str(v)
            );
        }
        out.push_str("    },\n");
    }
    out.push(')');
}

fn write_profile_document_ron(doc: &ModProfileDocumentSnapshot, out: &mut String) {
    write_profile_payload_ron(doc, out);
    // Replace closing `)` with `content_blake3_hex` field + `)`.
    let _ = out.pop();
    let _ = writeln!(
        out,
        "    content_blake3_hex: \"{}\",",
        escape_ron_str(&doc.content_blake3_hex)
    );
    out.push(')');
}

struct ActivePointerSnapshot {
    schema_version: u32,
    active_profile_id: String,
    active_generation: u64,
    profile_content_blake3_hex: String,
    pointer_blake3_hex: String,
}

impl ActivePointerSnapshot {
    fn compute_pointer_blake3_hex(&self) -> String {
        let mut payload = String::with_capacity(256);
        payload.push_str("(\n");
        let _ = writeln!(payload, "    schema_version: {},", self.schema_version);
        let _ = writeln!(
            payload,
            "    active_profile_id: \"{}\",",
            escape_ron_str(&self.active_profile_id)
        );
        let _ = writeln!(
            payload,
            "    active_generation: {},",
            self.active_generation
        );
        let _ = writeln!(
            payload,
            "    profile_content_blake3_hex: \"{}\",",
            escape_ron_str(&self.profile_content_blake3_hex)
        );
        payload.push(')');
        let digest =
            compute_persist_domain_digest(MOD_PROFILE_ACTIVE_POINTER_DIGEST_DOMAIN, &payload);
        hash_to_hex(&digest)
    }

    fn validate(&self) -> Result<(), String> {
        if self.schema_version != MOD_PROFILE_ACTIVE_POINTER_SCHEMA_VERSION {
            return Err(format!(
                "unsupported active_profile schema_version {} (expected {MOD_PROFILE_ACTIVE_POINTER_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        validate_profile_id(&self.active_profile_id)?;
        if self.active_generation == 0 {
            return Err(String::from("invalid active_generation 0 (must be >= 1)"));
        }
        if !is_valid_hex_digest(&self.profile_content_blake3_hex) {
            return Err(format!(
                "invalid profile_content_blake3_hex `{}`",
                self.profile_content_blake3_hex
            ));
        }
        if !is_valid_hex_digest(&self.pointer_blake3_hex) {
            return Err(format!(
                "invalid pointer_blake3_hex `{}`",
                self.pointer_blake3_hex
            ));
        }
        let computed = self.compute_pointer_blake3_hex();
        if computed != self.pointer_blake3_hex {
            return Err(format!(
                "pointer_blake3_hex mismatch: expected {}, computed {computed}",
                self.pointer_blake3_hex
            ));
        }
        Ok(())
    }
}

fn validate_profile_id(profile_id: &str) -> Result<(), String> {
    let bytes = profile_id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PROFILE_ID_LEN {
        return Err(format!(
            "invalid profile_id `{profile_id}`: length must be 1..={MAX_PROFILE_ID_LEN}"
        ));
    }
    if profile_id.contains("..")
        || profile_id.contains('/')
        || profile_id.contains('\\')
        || profile_id.contains('\0')
    {
        return Err(format!(
            "invalid profile_id `{profile_id}`: must not contain path separators"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
        || !bytes[1..]
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid profile_id `{profile_id}`: expected [a-z0-9][a-z0-9_-]*"
        ));
    }
    Ok(())
}

fn validate_profile_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_PROFILE_NAME_LEN || name.trim() != name {
        return Err(format!("invalid profile name `{name}`"));
    }
    if name.chars().any(char::is_control) {
        return Err(format!(
            "invalid profile name `{name}`: contains control characters"
        ));
    }
    Ok(())
}

fn parse_profile_json_str(
    input: &str,
    context: &str,
) -> Result<ModProfileDocumentSnapshot, String> {
    let root = ParsedJson::parse(input)
        .map_err(|err| format!("JSON parse error in `{context}`: {err}"))?;
    let obj = root
        .as_object()
        .map_err(|err| format!("expected JSON object in `{context}`: {err}"))?;

    const ALLOWED_KEYS: &[&str] = &[
        "schema_version",
        "profile_id",
        "name",
        "entries",
        "lockfile_blake3_hex",
        "generation",
        "tags",
        "metadata",
        "content_blake3_hex",
    ];
    for key in obj.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in mod profile `{context}`"));
        }
    }

    let schema_version = u32::try_from(
        require_json_field(obj, "schema_version", context)?
            .as_u64()
            .map_err(|err| format!("invalid `schema_version` in `{context}`: {err}"))?,
    )
    .map_err(|_| format!("`schema_version` out of range in `{context}`"))?;
    let profile_id = require_json_field(obj, "profile_id", context)?
        .as_str()
        .map_err(|err| format!("invalid `profile_id` in `{context}`: {err}"))?
        .to_owned();
    let name = require_json_field(obj, "name", context)?
        .as_str()
        .map_err(|err| format!("invalid `name` in `{context}`: {err}"))?
        .to_owned();
    let generation = require_json_field(obj, "generation", context)?
        .as_u64()
        .map_err(|err| format!("invalid `generation` in `{context}`: {err}"))?;
    let content_blake3_hex = require_json_field(obj, "content_blake3_hex", context)?
        .as_str()
        .map_err(|err| format!("invalid `content_blake3_hex` in `{context}`: {err}"))?
        .to_owned();

    let lockfile_blake3_hex = match obj.get("lockfile_blake3_hex") {
        None | Some(ParsedJson::Null) => None,
        Some(val) => Some(
            val.as_str()
                .map_err(|err| format!("invalid `lockfile_blake3_hex` in `{context}`: {err}"))?
                .to_owned(),
        ),
    };

    let entries_arr = require_json_field(obj, "entries", context)?
        .as_array()
        .map_err(|err| format!("invalid `entries` in `{context}`: {err}"))?;
    let mut entries = Vec::with_capacity(entries_arr.len());
    for item in entries_arr {
        let entry_obj = item
            .as_object()
            .map_err(|err| format!("invalid entry object in `{context}`: {err}"))?;
        for key in entry_obj.keys() {
            if !matches!(
                key.as_str(),
                "mod_id" | "enabled" | "pinned" | "declared_version"
            ) {
                return Err(format!(
                    "unknown field `{key}` in profile entry in `{context}`"
                ));
            }
        }
        let mod_id = require_json_field(entry_obj, "mod_id", context)?
            .as_str()
            .map_err(|err| format!("invalid entry `mod_id` in `{context}`: {err}"))?
            .to_owned();
        let enabled = require_json_field(entry_obj, "enabled", context)?
            .as_bool()
            .map_err(|err| format!("invalid entry `enabled` in `{context}`: {err}"))?;
        let pinned = require_json_field(entry_obj, "pinned", context)?
            .as_bool()
            .map_err(|err| format!("invalid entry `pinned` in `{context}`: {err}"))?;
        let declared_version = require_json_field(entry_obj, "declared_version", context)?
            .as_str()
            .map_err(|err| format!("invalid entry `declared_version` in `{context}`: {err}"))?
            .to_owned();
        entries.push(ModProfileEntrySnapshot {
            mod_id,
            enabled,
            pinned,
            declared_version,
        });
    }

    let mut tags = BTreeSet::new();
    if let Some(tags_val) = obj.get("tags") {
        let arr = tags_val
            .as_array()
            .map_err(|err| format!("invalid `tags` in `{context}`: {err}"))?;
        for item in arr {
            let tag = item
                .as_str()
                .map_err(|err| format!("invalid tag string in `{context}`: {err}"))?;
            tags.insert(tag.to_owned());
        }
    }

    let mut metadata = BTreeMap::new();
    if let Some(meta_val) = obj.get("metadata") {
        let map = meta_val
            .as_object()
            .map_err(|err| format!("invalid `metadata` in `{context}`: {err}"))?;
        for (k, v) in map {
            let val_str = v
                .as_str()
                .map_err(|err| format!("invalid metadata value for `{k}` in `{context}`: {err}"))?;
            metadata.insert(k.clone(), val_str.to_owned());
        }
    }

    Ok(ModProfileDocumentSnapshot {
        schema_version,
        profile_id,
        name,
        entries,
        lockfile_blake3_hex,
        generation,
        tags,
        metadata,
        content_blake3_hex,
    })
}

fn require_json_field<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    field: &str,
    context: &str,
) -> Result<&'a ParsedJson, String> {
    obj.get(field)
        .ok_or_else(|| format!("missing required field `{field}` in `{context}`"))
}

// Lightweight deterministic RON parser for ModProfileDocument & ModProfileActivePointer.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RonValue {
    Bool(bool),
    U64(u64),
    String(String),
    None,
    Some(Box<RonValue>),
    List(Vec<RonValue>),
    Map(BTreeMap<String, RonValue>),
    Struct(BTreeMap<String, RonValue>),
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while let Some(&b) = self.bytes.get(self.pos) {
                if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.bytes.get(self.pos) == Some(&b'/')
                && self.bytes.get(self.pos + 1) == Some(&b'/')
            {
                self.pos += 2;
                while let Some(&b) = self.bytes.get(self.pos) {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            if self.bytes.get(self.pos) == Some(&b'/')
                && self.bytes.get(self.pos + 1) == Some(&b'*')
            {
                self.pos += 2;
                let mut nest = 1_usize;
                while nest > 0 {
                    if self.pos + 1 >= self.bytes.len() {
                        return Err(String::from("unterminated block comment in RON"));
                    }
                    if self.bytes[self.pos] == b'/' && self.bytes[self.pos + 1] == b'*' {
                        nest += 1;
                        self.pos += 2;
                    } else if self.bytes[self.pos] == b'*' && self.bytes[self.pos + 1] == b'/' {
                        nest -= 1;
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn parse_root(&mut self) -> Result<RonValue, String> {
        let val = self.parse_value()?;
        self.skip_ws_and_comments()?;
        if self.pos != self.bytes.len() {
            return Err(format!("trailing RON bytes at offset {}", self.pos));
        }
        Ok(val)
    }

    fn parse_value(&mut self) -> Result<RonValue, String> {
        self.skip_ws_and_comments()?;
        if self.depth >= MAX_PROFILE_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds safety limit {MAX_PROFILE_RON_DEPTH}"
            ));
        }
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(String::from("unexpected EOF in RON"));
        };
        match b {
            b'(' => self.parse_struct(),
            b'[' => self.parse_list(),
            b'{' => self.parse_map(),
            b'"' => self.parse_string().map(RonValue::String),
            b'0'..=b'9' => self.parse_u64().map(RonValue::U64),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let ident = self.parse_ident()?;
                self.skip_ws_and_comments()?;
                match ident.as_str() {
                    "true" => Ok(RonValue::Bool(true)),
                    "false" => Ok(RonValue::Bool(false)),
                    "None" => Ok(RonValue::None),
                    "Some" => {
                        self.expect_byte(b'(')?;
                        self.depth += 1;
                        let inner = self.parse_value()?;
                        self.depth -= 1;
                        self.skip_ws_and_comments()?;
                        if self.bytes.get(self.pos) == Some(&b',') {
                            self.pos += 1;
                        }
                        self.skip_ws_and_comments()?;
                        self.expect_byte(b')')?;
                        Ok(RonValue::Some(Box::new(inner)))
                    }
                    _ if self.bytes.get(self.pos) == Some(&b'(') => self.parse_struct(),
                    other => Err(format!("unexpected RON identifier `{other}`")),
                }
            }
            other => Err(format!(
                "unexpected RON byte `{}` at offset {}",
                other as char, self.pos
            )),
        }
    }

    fn parse_struct(&mut self) -> Result<RonValue, String> {
        self.expect_byte(b'(')?;
        self.depth += 1;
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.bytes.get(self.pos) == Some(&b')') {
                self.pos += 1;
                break;
            }
            let key = self.parse_ident()?;
            self.skip_ws_and_comments()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if fields.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON struct field `{key}`"));
            }
            self.skip_ws_and_comments()?;
            if self.bytes.get(self.pos) == Some(&b',') {
                self.pos += 1;
            } else if self.bytes.get(self.pos) != Some(&b')') {
                return Err(format!(
                    "expected `,` or `)` in RON struct at offset {}",
                    self.pos
                ));
            }
        }
        self.depth -= 1;
        Ok(RonValue::Struct(fields))
    }

    fn parse_list(&mut self) -> Result<RonValue, String> {
        self.expect_byte(b'[')?;
        self.depth += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.bytes.get(self.pos) == Some(&b']') {
                self.pos += 1;
                break;
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            if self.bytes.get(self.pos) == Some(&b',') {
                self.pos += 1;
            } else if self.bytes.get(self.pos) != Some(&b']') {
                return Err(format!(
                    "expected `,` or `]` in RON list at offset {}",
                    self.pos
                ));
            }
        }
        self.depth -= 1;
        Ok(RonValue::List(items))
    }

    fn parse_map(&mut self) -> Result<RonValue, String> {
        self.expect_byte(b'{')?;
        self.depth += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.bytes.get(self.pos) == Some(&b'}') {
                self.pos += 1;
                break;
            }
            let key = self.parse_string()?;
            self.skip_ws_and_comments()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON map key `{key}`"));
            }
            self.skip_ws_and_comments()?;
            if self.bytes.get(self.pos) == Some(&b',') {
                self.pos += 1;
            } else if self.bytes.get(self.pos) != Some(&b'}') {
                return Err(format!(
                    "expected `,` or `}}` in RON map at offset {}",
                    self.pos
                ));
            }
        }
        self.depth -= 1;
        Ok(RonValue::Map(map))
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        self.skip_ws_and_comments()?;
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected RON identifier at offset {}", self.pos));
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(ToOwned::to_owned)
            .map_err(|err| format!("invalid UTF-8 in RON identifier: {err}"))
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|err| format!("invalid UTF-8 in RON integer: {err}"))?;
        let cleaned = raw.replace('_', "");
        cleaned
            .parse::<u64>()
            .map_err(|_| format!("invalid unsigned integer `{raw}` in RON"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(String::from("unterminated escape sequence in RON string"));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'0' => out.push('\0'),
                        b'u' => {
                            self.expect_byte(b'{')?;
                            let hex_start = self.pos;
                            while let Some(&hb) = self.bytes.get(self.pos) {
                                if hb == b'}' {
                                    break;
                                }
                                self.pos += 1;
                            }
                            let hex_str = std::str::from_utf8(&self.bytes[hex_start..self.pos])
                                .map_err(|_| String::from("invalid UTF-8 in unicode escape"))?;
                            self.expect_byte(b'}')?;
                            let code = u32::from_str_radix(hex_str, 16).map_err(|_| {
                                format!("invalid unicode escape `\\u{{{hex_str}}}`")
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                format!("invalid unicode scalar `\\u{{{hex_str}}}`")
                            })?;
                            out.push(ch);
                        }
                        other => {
                            return Err(format!("unsupported RON escape `\\{}`", other as char));
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    let remaining = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|err| format!("invalid UTF-8 in RON string: {err}"))?;
                    let ch = remaining
                        .chars()
                        .next()
                        .ok_or_else(|| String::from("unexpected EOF in RON string"))?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(String::from("unterminated RON string literal"))
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        match self.bytes.get(self.pos) {
            Some(&b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(&other) => Err(format!(
                "expected `{}` but found `{}` at offset {}",
                expected as char, other as char, self.pos
            )),
            None => Err(format!(
                "expected `{}` but reached EOF in RON",
                expected as char
            )),
        }
    }
}

fn parse_profile_ron_str(input: &str, context: &str) -> Result<ModProfileDocumentSnapshot, String> {
    let mut parser = RonParser::new(input);
    let root = parser
        .parse_root()
        .map_err(|err| format!("RON parse error in `{context}`: {err}"))?;
    let RonValue::Struct(fields) = root else {
        return Err(format!("expected RON struct in `{context}`"));
    };

    const ALLOWED_KEYS: &[&str] = &[
        "schema_version",
        "profile_id",
        "name",
        "entries",
        "lockfile_blake3_hex",
        "generation",
        "tags",
        "metadata",
        "content_blake3_hex",
    ];
    for key in fields.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in mod profile `{context}`"));
        }
    }

    let schema_version = u32::try_from(ron_require_u64(&fields, "schema_version", context)?)
        .map_err(|_| format!("`schema_version` out of range in `{context}`"))?;
    let profile_id = ron_require_string(&fields, "profile_id", context)?;
    let name = ron_require_string(&fields, "name", context)?;
    let generation = ron_require_u64(&fields, "generation", context)?;
    let content_blake3_hex = ron_require_string(&fields, "content_blake3_hex", context)?;

    let lockfile_blake3_hex = match fields.get("lockfile_blake3_hex") {
        None | Some(RonValue::None) => None,
        Some(RonValue::Some(inner)) => match inner.as_ref() {
            RonValue::String(s) => Some(s.clone()),
            _ => {
                return Err(format!(
                    "expected Some(String) for `lockfile_blake3_hex` in `{context}`"
                ));
            }
        },
        Some(_) => {
            return Err(format!(
                "invalid `lockfile_blake3_hex` in `{context}` (expected None or Some(\"...\"))"
            ));
        }
    };

    let entries_val = fields
        .get("entries")
        .ok_or_else(|| format!("missing required field `entries` in `{context}`"))?;
    let RonValue::List(entries_list) = entries_val else {
        return Err(format!("expected list for `entries` in `{context}`"));
    };
    let mut entries = Vec::with_capacity(entries_list.len());
    for item in entries_list {
        let RonValue::Struct(entry_fields) = item else {
            return Err(format!("expected struct in `entries` list in `{context}`"));
        };
        for key in entry_fields.keys() {
            if !matches!(
                key.as_str(),
                "mod_id" | "enabled" | "pinned" | "declared_version"
            ) {
                return Err(format!(
                    "unknown field `{key}` in profile entry in `{context}`"
                ));
            }
        }
        entries.push(ModProfileEntrySnapshot {
            mod_id: ron_require_string(entry_fields, "mod_id", context)?,
            enabled: ron_require_bool(entry_fields, "enabled", context)?,
            pinned: ron_require_bool(entry_fields, "pinned", context)?,
            declared_version: ron_require_string(entry_fields, "declared_version", context)?,
        });
    }

    let mut tags = BTreeSet::new();
    if let Some(tags_val) = fields.get("tags") {
        let RonValue::List(tag_items) = tags_val else {
            return Err(format!("expected list for `tags` in `{context}`"));
        };
        for item in tag_items {
            let RonValue::String(tag) = item else {
                return Err(format!("expected string in `tags` in `{context}`"));
            };
            tags.insert(tag.clone());
        }
    }

    let mut metadata = BTreeMap::new();
    if let Some(meta_val) = fields.get("metadata") {
        let RonValue::Map(meta_map) = meta_val else {
            return Err(format!("expected map for `metadata` in `{context}`"));
        };
        for (k, v) in meta_map {
            let RonValue::String(val_str) = v else {
                return Err(format!(
                    "expected string value for metadata key `{k}` in `{context}`"
                ));
            };
            metadata.insert(k.clone(), val_str.clone());
        }
    }

    Ok(ModProfileDocumentSnapshot {
        schema_version,
        profile_id,
        name,
        entries,
        lockfile_blake3_hex,
        generation,
        tags,
        metadata,
        content_blake3_hex,
    })
}

fn parse_active_pointer_ron_str(
    input: &str,
    context: &str,
) -> Result<ActivePointerSnapshot, String> {
    let mut parser = RonParser::new(input);
    let root = parser
        .parse_root()
        .map_err(|err| format!("RON parse error in `{context}`: {err}"))?;
    let RonValue::Struct(fields) = root else {
        return Err(format!("expected RON struct in `{context}`"));
    };
    const ALLOWED_KEYS: &[&str] = &[
        "schema_version",
        "active_profile_id",
        "active_generation",
        "profile_content_blake3_hex",
        "pointer_blake3_hex",
    ];
    for key in fields.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            return Err(format!(
                "unknown field `{key}` in active pointer `{context}`"
            ));
        }
    }
    let pointer = ActivePointerSnapshot {
        schema_version: u32::try_from(ron_require_u64(&fields, "schema_version", context)?)
            .map_err(|_| format!("`schema_version` out of range in `{context}`"))?,
        active_profile_id: ron_require_string(&fields, "active_profile_id", context)?,
        active_generation: ron_require_u64(&fields, "active_generation", context)?,
        profile_content_blake3_hex: ron_require_string(
            &fields,
            "profile_content_blake3_hex",
            context,
        )?,
        pointer_blake3_hex: ron_require_string(&fields, "pointer_blake3_hex", context)?,
    };
    pointer.validate()?;
    Ok(pointer)
}

fn ron_require_string(
    fields: &BTreeMap<String, RonValue>,
    key: &str,
    context: &str,
) -> Result<String, String> {
    match fields.get(key) {
        Some(RonValue::String(s)) => Ok(s.clone()),
        Some(_) => Err(format!("expected string for `{key}` in `{context}`")),
        None => Err(format!("missing required field `{key}` in `{context}`")),
    }
}

fn ron_require_u64(
    fields: &BTreeMap<String, RonValue>,
    key: &str,
    context: &str,
) -> Result<u64, String> {
    match fields.get(key) {
        Some(RonValue::U64(n)) => Ok(*n),
        Some(_) => Err(format!("expected integer for `{key}` in `{context}`")),
        None => Err(format!("missing required field `{key}` in `{context}`")),
    }
}

fn ron_require_bool(
    fields: &BTreeMap<String, RonValue>,
    key: &str,
    context: &str,
) -> Result<bool, String> {
    match fields.get(key) {
        Some(RonValue::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("expected bool for `{key}` in `{context}`")),
        None => Err(format!("missing required field `{key}` in `{context}`")),
    }
}

fn lockfile_diag_to_json(diag: &ModLockfileDiagnostic) -> JsonValue {
    JsonValue::object([
        (
            "actual",
            diag.actual
                .as_deref()
                .map_or(JsonValue::Null, JsonValue::string),
        ),
        (
            "expected",
            diag.expected
                .as_deref()
                .map_or(JsonValue::Null, JsonValue::string),
        ),
        ("kind", JsonValue::string(diag.kind.as_str())),
        ("message", JsonValue::string(&diag.message)),
        (
            "mod_id",
            diag.mod_id
                .as_ref()
                .map_or(JsonValue::Null, |id| JsonValue::string(id.as_str())),
        ),
        (
            "virtual_path",
            diag.virtual_path
                .as_deref()
                .map_or(JsonValue::Null, JsonValue::string),
        ),
    ])
}

fn mod_diag_to_json(diag: &ModDiagnostic) -> JsonValue {
    JsonValue::object([
        ("code", JsonValue::string(diag.code.as_str())),
        ("message", JsonValue::string(&diag.message)),
        (
            "mod_id",
            diag.mod_id
                .as_deref()
                .map_or(JsonValue::Null, JsonValue::string),
        ),
        (
            "path",
            diag.path
                .as_deref()
                .map_or(JsonValue::Null, JsonValue::string),
        ),
    ])
}

fn read_file_bounded(
    path: &Path,
    command: &str,
    format: ModLockfileOutputFormat,
) -> Result<Vec<u8>, HubError> {
    let display = normalize_display_path(path);
    let metadata = fs::metadata(path).map_err(|err| {
        mod_lockfile_error(
            command,
            format,
            true,
            "MOD_LOCKFILE_IO_ERROR",
            format!("failed to read `{display}`: {err}"),
        )
    })?;
    if metadata.len() > MAX_MOD_LOCKFILE_CLI_FILE_BYTES {
        return Err(mod_lockfile_error(
            command,
            format,
            false,
            "MOD_LOCKFILE_FILE_TOO_LARGE",
            format!(
                "file `{display}` ({} bytes) exceeds maximum limit {MAX_MOD_LOCKFILE_CLI_FILE_BYTES} bytes",
                metadata.len()
            ),
        ));
    }
    fs::read(path).map_err(|err| {
        mod_lockfile_error(
            command,
            format,
            true,
            "MOD_LOCKFILE_IO_ERROR",
            format!("failed to read `{display}`: {err}"),
        )
    })
}

fn atomic_write_normalized_lf(
    path: &Path,
    prefix: &str,
    content: &str,
    command: &str,
    format: ModLockfileOutputFormat,
) -> Result<(), HubError> {
    let mut normalized = normalize_lf(content);
    if !normalized.ends_with('\n') {
        normalized.push('\n');
    }
    let bytes = normalized.as_bytes();
    let expected_digest = raw_blake3(bytes);

    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|err| {
        mod_lockfile_error(
            command,
            format,
            true,
            "MOD_LOCKFILE_IO_ERROR",
            format!(
                "failed creating parent directory `{}`: {err}",
                normalize_display_path(parent)
            ),
        )
    })?;

    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!("{prefix}{pid}-{seq}.tmp"));

    let write_res = (|| -> Result<(), HubError> {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|err| {
                mod_lockfile_error(
                    command,
                    format,
                    true,
                    "MOD_LOCKFILE_IO_ERROR",
                    format!(
                        "failed creating temp file `{}`: {err}",
                        normalize_display_path(&tmp_path)
                    ),
                )
            })?;
        file.write_all(bytes).map_err(|err| {
            mod_lockfile_error(
                command,
                format,
                true,
                "MOD_LOCKFILE_IO_ERROR",
                format!(
                    "failed writing temp file `{}`: {err}",
                    normalize_display_path(&tmp_path)
                ),
            )
        })?;
        file.sync_all().map_err(|err| {
            mod_lockfile_error(
                command,
                format,
                true,
                "MOD_LOCKFILE_IO_ERROR",
                format!(
                    "failed syncing temp file `{}`: {err}",
                    normalize_display_path(&tmp_path)
                ),
            )
        })?;
        file.seek(SeekFrom::Start(0)).map_err(|err| {
            mod_lockfile_error(
                command,
                format,
                true,
                "MOD_LOCKFILE_IO_ERROR",
                format!("failed seeking temp file for readback: {err}"),
            )
        })?;
        let mut readback = Vec::with_capacity(bytes.len());
        file.read_to_end(&mut readback).map_err(|err| {
            mod_lockfile_error(
                command,
                format,
                true,
                "MOD_LOCKFILE_IO_ERROR",
                format!("failed reading back temp file: {err}"),
            )
        })?;
        if raw_blake3(&readback) != expected_digest {
            return Err(mod_lockfile_error(
                command,
                format,
                true,
                "MOD_LOCKFILE_READBACK_MISMATCH",
                String::from("atomic write readback BLAKE3 mismatch"),
            ));
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    fs::rename(&tmp_path, path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        mod_lockfile_error(
            command,
            format,
            true,
            "MOD_LOCKFILE_IO_ERROR",
            format!(
                "failed atomically renaming `{}` to `{}`: {err}",
                normalize_display_path(&tmp_path),
                normalize_display_path(path)
            ),
        )
    })
}

fn raw_blake3(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(bytes);
    hasher.finalize()
}

fn normalize_lf(input: &str) -> String {
    if !input.contains('\r') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    out
}

fn escape_ron_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn format_opt_ron_str(value: Option<&str>) -> String {
    match value {
        Some(text) => format!("Some(\"{}\")", escape_ron_str(text)),
        None => String::from("None"),
    }
}

fn format_opt_ron_usize(value: Option<usize>) -> String {
    match value {
        Some(num) => format!("Some({num})"),
        None => String::from("None"),
    }
}

fn format_opt_ron_bool(value: Option<bool>) -> String {
    match value {
        Some(flag) => format!("Some({flag})"),
        None => String::from("None"),
    }
}

fn next_flag_value<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, HubError> {
    args.get(idx + 1).map(String::as_str).ok_or_else(|| {
        HubError::InvalidArguments(format!(
            "missing value for `{flag}`\n\n{}",
            mod_lockfile_usage_text()
        ))
    })
}

fn mod_lockfile_error(
    command: &str,
    format: ModLockfileOutputFormat,
    is_io: bool,
    code: &'static str,
    message: String,
) -> HubError {
    let exit_code = if is_io {
        EXIT_IO
    } else {
        EXIT_MOD_LOCKFILE_FAILED
    };
    let report = format_structured_error(command, format, exit_code, code, &message);
    HubError::ModLockfileFailed {
        code,
        report,
        is_io,
    }
}

fn mod_lockfile_violation_error(
    command: &str,
    format: ModLockfileOutputFormat,
    code: &'static str,
    message: String,
) -> HubError {
    let report =
        format_structured_error(command, format, EXIT_MOD_LOCKFILE_VIOLATION, code, &message);
    HubError::ModLockfileViolation { code, report }
}

fn format_structured_error(
    command: &str,
    format: ModLockfileOutputFormat,
    exit_code: u8,
    code: &'static str,
    message: &str,
) -> String {
    match format {
        ModLockfileOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string(command)),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        ModLockfileOutputFormat::Ron => format!(
            "ModLockfileCliError(\n    command: \"{}\",\n    status: \"failed\",\n    exit_code: {exit_code},\n    error_code: \"{code}\",\n    message: \"{}\",\n)\n",
            escape_ron_str(command),
            escape_ron_str(message),
        ),
        ModLockfileOutputFormat::Text => {
            format!(
                "{command}: status=failed exit_code={exit_code} error_code={code}\nerror: {message}"
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_assets::{
        ModLockfileModInput, ModLockfileViolationKind, build_mod_integrity_manifest,
        build_mod_lockfile,
    };

    fn make_temp_dir(label: &str) -> PathBuf {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path =
            std::env::temp_dir().join(format!("unbound_mod_lockfile_ut_{label}_{pid}_{seq}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        path
    }

    fn write_mod_fixture(dir: &Path, mod_id: &str, version: &str, asset_rel: &str, content: &[u8]) {
        fs::create_dir_all(dir).expect("mkdir mod");
        let asset_path = dir.join(asset_rel);
        if let Some(parent) = asset_path.parent() {
            fs::create_dir_all(parent).expect("mkdir asset parent");
        }
        fs::write(&asset_path, content).expect("write asset");
        let integrity = build_mod_integrity_manifest(dir).expect("build integrity");
        let manifest = ModManifest {
            schema_version: unbound_engine_assets::MOD_MANIFEST_SCHEMA_VERSION,
            id: ModId::parse(mod_id).expect("valid mod id"),
            name: format!("Mod {mod_id}"),
            version: ModSemVer::parse(version).expect("valid semver"),
            engine_compat: String::from(">=0.1.0"),
            game_compat: None,
            dependencies: BTreeMap::new(),
            conflicts: BTreeSet::new(),
            capabilities: BTreeSet::new(),
            entry_scripts: Vec::new(),
            integrity,
        };
        let ron = manifest.to_ron_pretty().expect("serialize mod.ron");
        fs::write(dir.join(MOD_MANIFEST_FILE_NAME), ron).expect("write mod.ron");
    }

    fn build_profile(
        profile_id: &str,
        entries: Vec<ModProfileEntrySnapshot>,
        lockfile_hex: Option<String>,
        generation: u64,
    ) -> ModProfileDocumentSnapshot {
        let mut doc = ModProfileDocumentSnapshot {
            schema_version: MOD_PROFILE_STORE_SCHEMA_VERSION,
            profile_id: profile_id.to_owned(),
            name: format!("Profile {profile_id}"),
            entries,
            lockfile_blake3_hex: lockfile_hex,
            generation,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
            content_blake3_hex: String::new(),
        };
        doc.content_blake3_hex = doc.compute_content_blake3_hex();
        doc.validate().expect("valid profile snapshot");
        doc
    }

    #[test]
    fn profile_ron_and_json_roundtrip_preserves_integrity_digest() {
        let profile = build_profile(
            "campaign-a",
            vec![
                ModProfileEntrySnapshot {
                    mod_id: String::from("alpha.core"),
                    enabled: true,
                    pinned: true,
                    declared_version: String::from("1.0.0"),
                },
                ModProfileEntrySnapshot {
                    mod_id: String::from("beta.pack"),
                    enabled: false,
                    pinned: false,
                    declared_version: String::from("2.1.0"),
                },
            ],
            None,
            3,
        );
        let ron_text = profile.to_canonical_ron();
        let json_text = profile.to_canonical_json();

        let parsed_ron = parse_mod_profile_document_str(&ron_text, "test.ron").expect("parse ron");
        let parsed_json =
            parse_mod_profile_document_str(&json_text, "test.json").expect("parse json");
        assert_eq!(parsed_ron, profile);
        assert_eq!(parsed_json, profile);

        // CRLF normalization yields identical parsed profile
        let crlf_ron = ron_text.replace('\n', "\r\n");
        let parsed_crlf =
            parse_mod_profile_document_str(&crlf_ron, "test-crlf.ron").expect("parse crlf ron");
        assert_eq!(parsed_crlf, profile);
    }

    #[test]
    fn verify_passes_and_detects_tampered_asset() {
        let root = make_temp_dir("verify_tamper");
        let mod_a = root.join("mods/alpha");
        write_mod_fixture(&mod_a, "alpha.mod", "1.0.0", "assets/data.txt", b"hello");

        let manifest_bytes = fs::read(mod_a.join(MOD_MANIFEST_FILE_NAME)).expect("read manifest");
        let lockfile = build_mod_lockfile([ModLockfileModInput::new(
            ModId::parse("alpha.mod").expect("id"),
            ModSemVer::new(1, 0, 0),
            0,
        )
        .with_manifest_bytes(&manifest_bytes)
        .with_asset_bytes("assets/data.txt", b"hello")])
        .expect("build lockfile");

        let lockfile_path = root.join("mods.lock.ron");
        fs::write(
            &lockfile_path,
            lockfile.to_canonical_ron().expect("lockfile ron"),
        )
        .expect("write lockfile");

        let opts = ModLockfileVerifyCliOptions {
            lockfile_path: lockfile_path.clone(),
            mod_dirs: vec![mod_a.clone()],
            format: ModLockfileOutputFormat::Json,
            ..ModLockfileVerifyCliOptions::default()
        };
        let ok_report = verify_mod_lockfile_cli(&opts).expect("verify ok");
        assert!(ok_report.is_passed());
        assert_eq!(ok_report.exit_code(), EXIT_OK);

        // Tamper asset on disk -> both lockfile BLAKE3 and manifest SHA-256/BLAKE3 catch it
        fs::write(mod_a.join("assets/data.txt"), b"tampered!").expect("tamper asset");
        let bad_report = verify_mod_lockfile_cli(&opts).expect("verify returns report");
        assert!(!bad_report.is_passed());
        assert_eq!(bad_report.exit_code(), EXIT_MOD_LOCKFILE_VIOLATION);
        assert!(
            bad_report
                .verification
                .count_by_kind(ModLockfileViolationKind::AssetHashTampered)
                >= 1
        );
        assert!(!bad_report.manifest_integrity_diagnostics.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn diff_detects_add_remove_disable_version_and_order_drift() {
        let root = make_temp_dir("diff_drift");
        let lockfile = build_mod_lockfile([
            ModLockfileModInput::new(
                ModId::parse("mod.alpha").expect("id"),
                ModSemVer::new(1, 0, 0),
                0,
            ),
            ModLockfileModInput::new(
                ModId::parse("mod.beta").expect("id"),
                ModSemVer::new(1, 2, 0),
                1,
            ),
            ModLockfileModInput::new(
                ModId::parse("mod.gamma").expect("id"),
                ModSemVer::new(0, 9, 0),
                2,
            ),
        ])
        .expect("build lockfile");

        let lockfile_path = root.join("mods.lock.ron");
        fs::write(
            &lockfile_path,
            lockfile.to_canonical_ron().expect("lockfile ron"),
        )
        .expect("write lockfile");

        // Matching profile -> zero drift
        let clean_profile = build_profile(
            "clean",
            vec![
                ModProfileEntrySnapshot {
                    mod_id: String::from("mod.alpha"),
                    enabled: true,
                    pinned: true,
                    declared_version: String::from("1.0.0"),
                },
                ModProfileEntrySnapshot {
                    mod_id: String::from("mod.beta"),
                    enabled: true,
                    pinned: false,
                    declared_version: String::from("1.2.0"),
                },
                ModProfileEntrySnapshot {
                    mod_id: String::from("mod.gamma"),
                    enabled: true,
                    pinned: false,
                    declared_version: String::from("0.9.0"),
                },
            ],
            Some(lockfile.lockfile_digest_hex()),
            1,
        );
        let clean_path = root.join("clean.profile.ron");
        fs::write(&clean_path, clean_profile.to_canonical_ron()).expect("write clean profile");

        let clean_report = diff_mod_lockfile_profile_cli(&ModLockfileDiffCliOptions {
            lockfile_path: lockfile_path.clone(),
            profile_path: Some(clean_path),
            ..ModLockfileDiffCliOptions::default()
        })
        .expect("diff clean");
        assert!(!clean_report.has_drift());
        assert_eq!(clean_report.exit_code(), EXIT_OK);

        // Drifted profile: swap alpha/beta order, bump beta version, disable gamma, add delta
        let drifted_profile = build_profile(
            "drifted",
            vec![
                ModProfileEntrySnapshot {
                    mod_id: String::from("mod.beta"),
                    enabled: true,
                    pinned: false,
                    declared_version: String::from("1.3.0"),
                },
                ModProfileEntrySnapshot {
                    mod_id: String::from("mod.alpha"),
                    enabled: true,
                    pinned: true,
                    declared_version: String::from("1.0.0"),
                },
                ModProfileEntrySnapshot {
                    mod_id: String::from("mod.gamma"),
                    enabled: false,
                    pinned: false,
                    declared_version: String::from("0.9.0"),
                },
                ModProfileEntrySnapshot {
                    mod_id: String::from("mod.delta"),
                    enabled: true,
                    pinned: false,
                    declared_version: String::from("0.1.0"),
                },
            ],
            Some(lockfile.lockfile_digest_hex()),
            2,
        );
        let drifted_path = root.join("drifted.profile.json");
        fs::write(&drifted_path, drifted_profile.to_canonical_json()).expect("write drifted");

        let drifted_report = diff_mod_lockfile_profile_cli(&ModLockfileDiffCliOptions {
            lockfile_path,
            profile_path: Some(drifted_path),
            ..ModLockfileDiffCliOptions::default()
        })
        .expect("diff drifted");
        assert!(drifted_report.has_drift());
        assert_eq!(drifted_report.exit_code(), EXIT_MOD_LOCKFILE_PROFILE_DRIFT);
        assert_eq!(drifted_report.added_mods, 1);
        assert_eq!(drifted_report.disabled_mods, 1);
        assert_eq!(drifted_report.modified_mods, 1);
        assert_eq!(drifted_report.reordered_mods, 2);

        let _ = fs::remove_dir_all(&root);
    }
}
