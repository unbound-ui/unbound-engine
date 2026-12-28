#![allow(clippy::result_large_err)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_I18N_DELTA_BASE_DRIFT, EXIT_I18N_DELTA_CONFLICT, EXIT_I18N_DELTA_FAILED,
    EXIT_I18N_DELTA_RECOVERY_FAILED, EXIT_I18N_DELTA_ROLLED_BACK, EXIT_IO, EXIT_OK, HubError,
};

pub const I18N_DELTA_DIFF_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const I18N_DELTA_APPLY_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const I18N_DELTA_RECOVER_CLI_JSON_SCHEMA_VERSION: u64 = 1;

pub const LOC_RON_SCHEMA_VERSION: u32 = 1;
pub const LOC_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;
pub const LOC_ROLLBACK_JOURNAL_SCHEMA_VERSION: u32 = 1;

pub const LOC_RON_DIGEST_DOMAIN: &[u8] = b"unbound-engine-persist:loc-ron-bundle:v1\0";
pub const LOC_DELTA_PATCH_DIGEST_DOMAIN: &[u8] = b"unbound-engine-persist:loc-delta-patch:v1\0";
pub const LOC_ROLLBACK_JOURNAL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:loc-rollback-journal:v1\0";
pub const LOC_ROLLBACK_JOURNAL_EXTENSION: &str = ".loc.rollback.ron";

pub const MAX_I18N_DELTA_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_I18N_DELTA_NESTING_DEPTH: usize = 64;

const MAX_LOCALE_TAG_LEN: usize = 64;
const MAX_KEY_LEN: usize = 256;
const DIGEST_HEX_LEN: usize = 64;
const VALID_CLDR_PLURAL_FORMS: [&str; 6] = ["zero", "one", "two", "few", "many", "other"];
const RON_INDENT: &str = "    ";

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum I18nDeltaOutputFormat {
    #[default]
    Text,
    Json,
}

impl I18nDeltaOutputFormat {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum I18nDeltaPatchEncoding {
    #[default]
    Ron,
    Json,
}

impl I18nDeltaPatchEncoding {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ron => "ron",
            Self::Json => "json",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "ron" => Ok(Self::Ron),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "invalid patch format `{other}` (expected `ron` or `json`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum I18nDeltaPatchInputFormat {
    #[default]
    Auto,
    Ron,
    Json,
}

impl I18nDeltaPatchInputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Ron => "ron",
            Self::Json => "json",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "auto" => Ok(Self::Auto),
            "ron" => Ok(Self::Ron),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "invalid patch input format `{other}` (expected `auto`, `ron`, or `json`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum I18nDeltaFaultMode {
    #[default]
    None,
    BeforeTargetWrite,
    AfterTargetWriteBeforeCommit,
    PostWriteVerificationFailure,
}

impl I18nDeltaFaultMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::BeforeTargetWrite => "before-write",
            Self::AfterTargetWriteBeforeCommit => "after-write",
            Self::PostWriteVerificationFailure => "post-verify",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "none" => Ok(Self::None),
            "before-write" | "before_target_write" => Ok(Self::BeforeTargetWrite),
            "after-write" | "after_target_write_before_commit" => {
                Ok(Self::AfterTargetWriteBeforeCommit)
            }
            "post-verify" | "post_write_verification_failure" => {
                Ok(Self::PostWriteVerificationFailure)
            }
            other => Err(format!(
                "invalid fault mode `{other}` (expected `none`, `before-write`, `after-write`, or `post-verify`)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocRonMetadata {
    pub domain: Option<String>,
    pub author: Option<String>,
    pub fallback_locale: Option<String>,
    pub revision: u64,
    pub tags: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocRonEntry {
    pub text: String,
    pub plurals: BTreeMap<String, String>,
    pub variants: BTreeMap<String, String>,
    pub context: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocRonBundle {
    pub schema_version: u32,
    pub locale: String,
    pub metadata: LocRonMetadata,
    pub entries: BTreeMap<String, LocRonEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocOptionalFieldDelta {
    Set(String),
    Clear,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocMetadataDelta {
    pub domain: Option<LocOptionalFieldDelta>,
    pub author: Option<LocOptionalFieldDelta>,
    pub fallback_locale: Option<LocOptionalFieldDelta>,
    pub revision: Option<u64>,
    pub added_tags: BTreeSet<String>,
    pub removed_tags: BTreeSet<String>,
}

impl LocMetadataDelta {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.domain.is_none()
            && self.author.is_none()
            && self.fallback_locale.is_none()
            && self.revision.is_none()
            && self.added_tags.is_empty()
            && self.removed_tags.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocEntryModification {
    pub text: Option<String>,
    pub context: Option<LocOptionalFieldDelta>,
    pub upsert_plurals: BTreeMap<String, String>,
    pub remove_plurals: BTreeSet<String>,
    pub upsert_variants: BTreeMap<String, String>,
    pub remove_variants: BTreeSet<String>,
}

impl LocEntryModification {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.text.is_none()
            && self.context.is_none()
            && self.upsert_plurals.is_empty()
            && self.remove_plurals.is_empty()
            && self.upsert_variants.is_empty()
            && self.remove_variants.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocDeltaOp {
    Add {
        key: String,
        entry: LocRonEntry,
    },
    Modify {
        key: String,
        changes: LocEntryModification,
    },
    Remove {
        key: String,
    },
}

impl LocDeltaOp {
    #[must_use]
    pub fn key(&self) -> &str {
        match self {
            Self::Add { key, .. } | Self::Modify { key, .. } | Self::Remove { key } => key,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocDeltaPatch {
    pub schema_version: u32,
    pub locale: String,
    pub base_digest_hex: String,
    pub target_digest_hex: String,
    pub metadata: LocMetadataDelta,
    pub operations: Vec<LocDeltaOp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LocRollbackJournalState {
    Prepared,
    Committed,
    RolledBack,
}

impl LocRollbackJournalState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Committed => "committed",
            Self::RolledBack => "rolled_back",
        }
    }

    const fn as_ron_variant(self) -> &'static str {
        match self {
            Self::Prepared => "Prepared",
            Self::Committed => "Committed",
            Self::RolledBack => "RolledBack",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocRollbackJournal {
    pub schema_version: u32,
    pub state: LocRollbackJournalState,
    pub locale: String,
    pub target_path: String,
    pub base_digest_hex: String,
    pub target_digest_hex: String,
    pub patch_digest_hex: String,
    pub backup_content: String,
    pub failure_reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nDeltaRecoveryOutcome {
    AlreadyCommitted,
    Restored,
}

impl I18nDeltaRecoveryOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AlreadyCommitted => "already_committed",
            Self::Restored => "restored",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nDeltaDiffCliOptions {
    pub base_path: PathBuf,
    pub target_path: PathBuf,
    pub patch_encoding: Option<I18nDeltaPatchEncoding>,
    pub out_path: Option<PathBuf>,
    pub format: I18nDeltaOutputFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nDeltaDiffCliReport {
    pub schema_version: u64,
    pub base_file: String,
    pub target_file: String,
    pub out_path: Option<String>,
    pub patch_encoding: I18nDeltaPatchEncoding,
    pub patch_digest_hex: String,
    pub patch: LocDeltaPatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nDeltaApplyCliOptions {
    pub target_path: PathBuf,
    pub patch_path: PathBuf,
    pub patch_input_format: I18nDeltaPatchInputFormat,
    pub journal_path: Option<PathBuf>,
    pub out_path: Option<PathBuf>,
    pub dry_run: bool,
    pub fault: I18nDeltaFaultMode,
    pub format: I18nDeltaOutputFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nDeltaApplyCliReport {
    pub schema_version: u64,
    pub locale: String,
    pub target_file: String,
    pub output_file: String,
    pub patch_file: String,
    pub journal_file: Option<String>,
    pub dry_run: bool,
    pub base_digest_hex: String,
    pub target_digest_hex: String,
    pub patch_digest_hex: String,
    pub applied_operations: usize,
    pub added_count: usize,
    pub modified_count: usize,
    pub removed_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nDeltaRecoverCliOptions {
    pub journal_path: PathBuf,
    pub target_override: Option<PathBuf>,
    pub format: I18nDeltaOutputFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nDeltaRecoverCliReport {
    pub schema_version: u64,
    pub outcome: I18nDeltaRecoveryOutcome,
    pub locale: String,
    pub target_file: String,
    pub journal_file: String,
    pub verified_digest_hex: String,
    pub journal_state: LocRollbackJournalState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeltaFailureKind {
    BaseDrift,
    Conflict,
    RolledBack,
    RecoveryFailed,
    Failed,
    Io,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DeltaError {
    kind: DeltaFailureKind,
    code: &'static str,
    message: String,
    expected_digest: Option<String>,
    actual_digest: Option<String>,
    restored_digest: Option<String>,
    conflict_key: Option<String>,
    journal_path: Option<String>,
}

impl DeltaError {
    fn new(kind: DeltaFailureKind, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            code,
            message: message.into(),
            expected_digest: None,
            actual_digest: None,
            restored_digest: None,
            conflict_key: None,
            journal_path: None,
        }
    }

    fn io(operation: &str, path: &Path, err: &std::io::Error) -> Self {
        Self::new(
            DeltaFailureKind::Io,
            "LOC_DELTA_IO_ERROR",
            format!(
                "io {operation} failed for `{}`: {err}",
                normalize_display_path(path)
            ),
        )
    }

    const fn exit_code(&self) -> u8 {
        match self.kind {
            DeltaFailureKind::BaseDrift => EXIT_I18N_DELTA_BASE_DRIFT,
            DeltaFailureKind::Conflict => EXIT_I18N_DELTA_CONFLICT,
            DeltaFailureKind::RolledBack => EXIT_I18N_DELTA_ROLLED_BACK,
            DeltaFailureKind::RecoveryFailed => EXIT_I18N_DELTA_RECOVERY_FAILED,
            DeltaFailureKind::Failed => EXIT_I18N_DELTA_FAILED,
            DeltaFailureKind::Io => EXIT_IO,
        }
    }

    const fn status_label(&self) -> &'static str {
        match self.kind {
            DeltaFailureKind::BaseDrift => "base_drift",
            DeltaFailureKind::Conflict => "conflict",
            DeltaFailureKind::RolledBack => "rolled_back",
            DeltaFailureKind::RecoveryFailed => "recovery_failed",
            DeltaFailureKind::Failed | DeltaFailureKind::Io => "failed",
        }
    }
}

impl fmt::Display for DeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

#[must_use]
pub fn i18n_delta_diff_usage_text() -> String {
    String::from(
        "usage: unbound-engine-hub i18n-delta-diff (<base.loc.ron> <target.loc.ron> | --base <base.loc.ron> --target <target.loc.ron>) [--patch-format ron|json] [--out <patch_file>] [--format json|text] [--json]",
    )
}

#[must_use]
pub fn i18n_delta_apply_usage_text() -> String {
    String::from(
        "usage: unbound-engine-hub i18n-delta-apply (<target.loc.ron> <patch_file> | --target <target.loc.ron> --patch <patch_file>) [--patch-format auto|ron|json] [--journal <path>] [--out <out.loc.ron>] [--dry-run] [--fault none|before-write|after-write|post-verify] [--format json|text] [--json]",
    )
}

#[must_use]
pub fn i18n_delta_recover_usage_text() -> String {
    String::from(
        "usage: unbound-engine-hub i18n-delta-recover (<journal.loc.rollback.ron> | --journal <journal.loc.rollback.ron>) [--target <override_target.loc.ron>] [--format json|text] [--json]",
    )
}

#[must_use]
pub fn rollback_journal_path_for(target_path: &Path) -> PathBuf {
    let mut os = target_path.as_os_str().to_os_string();
    os.push(LOC_ROLLBACK_JOURNAL_EXTENSION);
    PathBuf::from(os)
}

impl LocRonBundle {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != LOC_RON_SCHEMA_VERSION {
            return Err(format!(
                "unsupported .loc.ron schema_version {} (expected {LOC_RON_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        let normalized_locale = validate_bcp47_locale(&self.locale, "locale")?;
        if let Some(fallback) = &self.metadata.fallback_locale {
            let normalized_fallback = validate_bcp47_locale(fallback, "metadata.fallback_locale")?;
            if normalized_fallback == normalized_locale {
                return Err(format!(
                    "fallback_locale must not equal locale ({normalized_locale:?})"
                ));
            }
        }
        for (key, entry) in &self.entries {
            validate_entry_key(key)?;
            for form in entry.plurals.keys() {
                validate_plural_form(key, form)?;
            }
            for variant in entry.variants.keys() {
                validate_variant_key(key, variant)?;
            }
        }
        Ok(())
    }

    pub fn to_canonical_ron(&self) -> Result<String, String> {
        self.validate()?;
        let mut out = String::new();
        write_loc_ron_bundle(self, &mut out);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(out)
    }

    pub fn compute_digest_hex(&self) -> Result<String, String> {
        let canonical = self.to_canonical_ron()?;
        Ok(compute_domain_digest_hex(
            LOC_RON_DIGEST_DOMAIN,
            canonical.as_bytes(),
        ))
    }
}

impl LocDeltaPatch {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.metadata.is_empty() && self.operations.is_empty()
    }

    #[must_use]
    pub fn added_count(&self) -> usize {
        self.operations
            .iter()
            .filter(|op| matches!(op, LocDeltaOp::Add { .. }))
            .count()
    }

    #[must_use]
    pub fn modified_count(&self) -> usize {
        self.operations
            .iter()
            .filter(|op| matches!(op, LocDeltaOp::Modify { .. }))
            .count()
    }

    #[must_use]
    pub fn removed_count(&self) -> usize {
        self.operations
            .iter()
            .filter(|op| matches!(op, LocDeltaOp::Remove { .. }))
            .count()
    }

    fn canonical_clone(&self) -> Self {
        let mut cloned = self.clone();
        cloned
            .operations
            .sort_by(|left, right| left.key().cmp(right.key()));
        cloned
    }

    fn validate(&self) -> Result<(), DeltaError> {
        if self.schema_version != LOC_DELTA_PATCH_SCHEMA_VERSION {
            return Err(DeltaError::new(
                DeltaFailureKind::Failed,
                "LOC_DELTA_UNSUPPORTED_SCHEMA_VERSION",
                format!(
                    "unsupported delta_patch schema_version {} (expected {LOC_DELTA_PATCH_SCHEMA_VERSION})",
                    self.schema_version
                ),
            ));
        }
        let normalized_locale = validate_bcp47_locale(&self.locale, "locale").map_err(|msg| {
            DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_BUNDLE_ERROR", msg)
        })?;
        validate_digest_hex("base_digest_hex", &self.base_digest_hex)?;
        validate_digest_hex("target_digest_hex", &self.target_digest_hex)?;

        if let Some(LocOptionalFieldDelta::Set(fallback)) = &self.metadata.fallback_locale {
            let normalized_fallback = validate_bcp47_locale(fallback, "metadata.fallback_locale")
                .map_err(|msg| {
                DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_BUNDLE_ERROR", msg)
            })?;
            if normalized_fallback == normalized_locale {
                let mut err = DeltaError::new(
                    DeltaFailureKind::Conflict,
                    "LOC_DELTA_CONFLICTING_OPERATION",
                    format!("fallback_locale must not equal locale ({normalized_locale:?})"),
                );
                err.conflict_key = Some(String::from("metadata.fallback_locale"));
                return Err(err);
            }
        }

        for tag in &self.metadata.added_tags {
            if self.metadata.removed_tags.contains(tag) {
                let mut err = DeltaError::new(
                    DeltaFailureKind::Conflict,
                    "LOC_DELTA_CONFLICTING_OPERATION",
                    format!("metadata tag {tag:?} appears in both added_tags and removed_tags"),
                );
                err.conflict_key = Some(format!("metadata.tags:{tag}"));
                return Err(err);
            }
        }

        let mut seen_keys = BTreeSet::new();
        for op in &self.operations {
            let key = op.key();
            validate_entry_key(key).map_err(|msg| {
                DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_INVALID_ENTRY_KEY", msg)
            })?;
            if !seen_keys.insert(key) {
                let mut err = DeltaError::new(
                    DeltaFailureKind::Conflict,
                    "LOC_DELTA_CONFLICTING_OPERATION",
                    format!("duplicate delta operation for entry key {key:?}"),
                );
                err.conflict_key = Some(key.to_owned());
                return Err(err);
            }
            match op {
                LocDeltaOp::Add { key, entry } => {
                    for form in entry.plurals.keys() {
                        validate_plural_form(key, form).map_err(|msg| {
                            DeltaError::new(
                                DeltaFailureKind::Failed,
                                "LOC_DELTA_INVALID_PLURAL_FORM",
                                msg,
                            )
                        })?;
                    }
                    for variant in entry.variants.keys() {
                        validate_variant_key(key, variant).map_err(|msg| {
                            DeltaError::new(
                                DeltaFailureKind::Failed,
                                "LOC_DELTA_INVALID_VARIANT_KEY",
                                msg,
                            )
                        })?;
                    }
                }
                LocDeltaOp::Modify { key, changes } => {
                    if changes.is_empty() {
                        let mut err = DeltaError::new(
                            DeltaFailureKind::Conflict,
                            "LOC_DELTA_CONFLICTING_OPERATION",
                            format!(
                                "modify operation for {key:?} must contain at least one field change"
                            ),
                        );
                        err.conflict_key = Some(key.clone());
                        return Err(err);
                    }
                    for form in changes.upsert_plurals.keys() {
                        validate_plural_form(key, form).map_err(|msg| {
                            DeltaError::new(
                                DeltaFailureKind::Failed,
                                "LOC_DELTA_INVALID_PLURAL_FORM",
                                msg,
                            )
                        })?;
                        if changes.remove_plurals.contains(form) {
                            let mut err = DeltaError::new(
                                DeltaFailureKind::Conflict,
                                "LOC_DELTA_CONFLICTING_OPERATION",
                                format!(
                                    "plural form {form:?} for {key:?} appears in both upsert_plurals and remove_plurals"
                                ),
                            );
                            err.conflict_key = Some(key.clone());
                            return Err(err);
                        }
                    }
                    for form in &changes.remove_plurals {
                        validate_plural_form(key, form).map_err(|msg| {
                            DeltaError::new(
                                DeltaFailureKind::Failed,
                                "LOC_DELTA_INVALID_PLURAL_FORM",
                                msg,
                            )
                        })?;
                    }
                    for variant in changes.upsert_variants.keys() {
                        validate_variant_key(key, variant).map_err(|msg| {
                            DeltaError::new(
                                DeltaFailureKind::Failed,
                                "LOC_DELTA_INVALID_VARIANT_KEY",
                                msg,
                            )
                        })?;
                        if changes.remove_variants.contains(variant) {
                            let mut err = DeltaError::new(
                                DeltaFailureKind::Conflict,
                                "LOC_DELTA_CONFLICTING_OPERATION",
                                format!(
                                    "variant {variant:?} for {key:?} appears in both upsert_variants and remove_variants"
                                ),
                            );
                            err.conflict_key = Some(key.clone());
                            return Err(err);
                        }
                    }
                    for variant in &changes.remove_variants {
                        validate_variant_key(key, variant).map_err(|msg| {
                            DeltaError::new(
                                DeltaFailureKind::Failed,
                                "LOC_DELTA_INVALID_VARIANT_KEY",
                                msg,
                            )
                        })?;
                    }
                }
                LocDeltaOp::Remove { .. } => {}
            }
        }
        Ok(())
    }

    pub fn to_canonical_ron(&self) -> Result<String, String> {
        self.validate().map_err(|e| e.message)?;
        let canonical = self.canonical_clone();
        let mut out = String::new();
        write_loc_delta_patch_ron(&canonical, &mut out);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(out)
    }

    pub fn to_canonical_json(&self) -> Result<String, String> {
        self.validate().map_err(|e| e.message)?;
        let canonical = self.canonical_clone();
        let mut out = String::new();
        write_loc_delta_patch_json(&canonical, &mut out);
        Ok(out)
    }

    pub fn compute_digest_hex(&self) -> Result<String, String> {
        let canonical = self.to_canonical_ron()?;
        Ok(compute_domain_digest_hex(
            LOC_DELTA_PATCH_DIGEST_DOMAIN,
            canonical.as_bytes(),
        ))
    }

    fn to_json_value(&self) -> JsonValue {
        let canonical = self.canonical_clone();
        let ops = canonical
            .operations
            .iter()
            .map(delta_op_to_json_value)
            .collect();
        JsonValue::object([
            (
                "base_digest_hex",
                JsonValue::string(&canonical.base_digest_hex),
            ),
            ("locale", JsonValue::string(&canonical.locale)),
            (
                "metadata",
                metadata_delta_to_json_value(&canonical.metadata),
            ),
            ("operations", JsonValue::Array(ops)),
            (
                "schema_version",
                JsonValue::U64(u64::from(canonical.schema_version)),
            ),
            (
                "target_digest_hex",
                JsonValue::string(&canonical.target_digest_hex),
            ),
        ])
    }
}

impl LocRollbackJournal {
    fn validate(&self, journal_ctx: &str) -> Result<(), DeltaError> {
        if self.schema_version != LOC_ROLLBACK_JOURNAL_SCHEMA_VERSION {
            return Err(DeltaError::new(
                DeltaFailureKind::RecoveryFailed,
                "LOC_DELTA_UNSUPPORTED_SCHEMA_VERSION",
                format!(
                    "unsupported rollback_journal schema_version {} (expected {LOC_ROLLBACK_JOURNAL_SCHEMA_VERSION})",
                    self.schema_version
                ),
            ));
        }
        validate_bcp47_locale(&self.locale, "locale").map_err(|msg| {
            DeltaError::new(
                DeltaFailureKind::RecoveryFailed,
                "LOC_DELTA_ROLLBACK_FAILED",
                msg,
            )
        })?;
        validate_digest_hex("base_digest_hex", &self.base_digest_hex).map_err(|mut err| {
            err.kind = DeltaFailureKind::RecoveryFailed;
            err
        })?;
        validate_digest_hex("target_digest_hex", &self.target_digest_hex).map_err(|mut err| {
            err.kind = DeltaFailureKind::RecoveryFailed;
            err
        })?;
        validate_digest_hex("patch_digest_hex", &self.patch_digest_hex).map_err(|mut err| {
            err.kind = DeltaFailureKind::RecoveryFailed;
            err
        })?;
        if self.target_path.is_empty() {
            let mut err = DeltaError::new(
                DeltaFailureKind::RecoveryFailed,
                "LOC_DELTA_ROLLBACK_FAILED",
                "journal target_path must not be empty",
            );
            err.journal_path = Some(journal_ctx.to_owned());
            return Err(err);
        }
        let backup_bundle = parse_loc_ron_str(&self.backup_content, "rollback_journal.backup")
            .map_err(|msg| {
                let mut err = DeltaError::new(
                    DeltaFailureKind::RecoveryFailed,
                    "LOC_DELTA_ROLLBACK_FAILED",
                    format!("invalid backup_content in rollback journal: {msg}"),
                );
                err.journal_path = Some(journal_ctx.to_owned());
                err
            })?;
        let actual_backup_digest = backup_bundle.compute_digest_hex().map_err(|msg| {
            let mut err = DeltaError::new(
                DeltaFailureKind::RecoveryFailed,
                "LOC_DELTA_ROLLBACK_FAILED",
                msg,
            );
            err.journal_path = Some(journal_ctx.to_owned());
            err
        })?;
        if actual_backup_digest != self.base_digest_hex {
            let mut err = DeltaError::new(
                DeltaFailureKind::RecoveryFailed,
                "LOC_DELTA_ROLLBACK_FAILED",
                format!(
                    "rollback journal backup digest mismatch: expected {}, actual {}",
                    self.base_digest_hex, actual_backup_digest
                ),
            );
            err.expected_digest = Some(self.base_digest_hex.clone());
            err.actual_digest = Some(actual_backup_digest);
            err.journal_path = Some(journal_ctx.to_owned());
            return Err(err);
        }
        Ok(())
    }

    fn to_canonical_ron(&self, journal_ctx: &str) -> Result<String, DeltaError> {
        self.validate(journal_ctx)?;
        let mut out = String::new();
        write_loc_rollback_journal_ron(self, &mut out);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(out)
    }
}

impl I18nDeltaDiffCliReport {
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let payload = JsonValue::object([
            ("added_count", JsonValue::usize(self.patch.added_count())),
            (
                "base_digest_hex",
                JsonValue::string(&self.patch.base_digest_hex),
            ),
            ("base_file", JsonValue::string(&self.base_file)),
            ("command", JsonValue::string("i18n-delta-diff")),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("is_empty", JsonValue::Bool(self.patch.is_empty())),
            ("locale", JsonValue::string(&self.patch.locale)),
            (
                "metadata_changed",
                JsonValue::Bool(!self.patch.metadata.is_empty()),
            ),
            (
                "modified_count",
                JsonValue::usize(self.patch.modified_count()),
            ),
            (
                "operation_count",
                JsonValue::usize(self.patch.operations.len()),
            ),
            (
                "out_path",
                match &self.out_path {
                    Some(path) => JsonValue::string(path),
                    None => JsonValue::Null,
                },
            ),
            ("patch", self.patch.to_json_value()),
            (
                "patch_digest_hex",
                JsonValue::string(&self.patch_digest_hex),
            ),
            (
                "patch_format",
                JsonValue::string(self.patch_encoding.as_str()),
            ),
            (
                "removed_count",
                JsonValue::usize(self.patch.removed_count()),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string("ok")),
            (
                "target_digest_hex",
                JsonValue::string(&self.patch.target_digest_hex),
            ),
            ("target_file", JsonValue::string(&self.target_file)),
        ]);
        payload.to_pretty_string()
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut lines = vec![
            format!(
                "i18n-delta-diff: status=ok locale={} operations={} added={} modified={} removed={} metadata_changed={}",
                self.patch.locale,
                self.patch.operations.len(),
                self.patch.added_count(),
                self.patch.modified_count(),
                self.patch.removed_count(),
                !self.patch.metadata.is_empty(),
            ),
            format!("base_file: {}", self.base_file),
            format!("target_file: {}", self.target_file),
            format!("base_digest_hex: {}", self.patch.base_digest_hex),
            format!("target_digest_hex: {}", self.patch.target_digest_hex),
            format!("patch_digest_hex: {}", self.patch_digest_hex),
            format!("patch_format: {}", self.patch_encoding.as_str()),
        ];
        if let Some(out) = &self.out_path {
            lines.push(format!("out_path: {out}"));
        }
        lines.join("\n")
    }
}

impl I18nDeltaApplyCliReport {
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let payload = JsonValue::object([
            ("added_count", JsonValue::usize(self.added_count)),
            (
                "applied_operations",
                JsonValue::usize(self.applied_operations),
            ),
            ("base_digest_hex", JsonValue::string(&self.base_digest_hex)),
            ("command", JsonValue::string("i18n-delta-apply")),
            ("dry_run", JsonValue::Bool(self.dry_run)),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            (
                "journal_file",
                match &self.journal_file {
                    Some(path) => JsonValue::string(path),
                    None => JsonValue::Null,
                },
            ),
            ("locale", JsonValue::string(&self.locale)),
            ("modified_count", JsonValue::usize(self.modified_count)),
            ("output_file", JsonValue::string(&self.output_file)),
            (
                "patch_digest_hex",
                JsonValue::string(&self.patch_digest_hex),
            ),
            ("patch_file", JsonValue::string(&self.patch_file)),
            ("removed_count", JsonValue::usize(self.removed_count)),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string("ok")),
            (
                "target_digest_hex",
                JsonValue::string(&self.target_digest_hex),
            ),
            ("target_file", JsonValue::string(&self.target_file)),
        ]);
        payload.to_pretty_string()
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut lines = vec![
            format!(
                "i18n-delta-apply: status=ok locale={} dry_run={} applied_operations={} added={} modified={} removed={}",
                self.locale,
                self.dry_run,
                self.applied_operations,
                self.added_count,
                self.modified_count,
                self.removed_count,
            ),
            format!("target_file: {}", self.target_file),
            format!("output_file: {}", self.output_file),
            format!("patch_file: {}", self.patch_file),
            format!("base_digest_hex: {}", self.base_digest_hex),
            format!("target_digest_hex: {}", self.target_digest_hex),
            format!("patch_digest_hex: {}", self.patch_digest_hex),
        ];
        if let Some(journal) = &self.journal_file {
            lines.push(format!("journal_file: {journal}"));
        }
        lines.join("\n")
    }
}

impl I18nDeltaRecoverCliReport {
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let payload = JsonValue::object([
            ("command", JsonValue::string("i18n-delta-recover")),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("journal_file", JsonValue::string(&self.journal_file)),
            (
                "journal_state",
                JsonValue::string(self.journal_state.as_str()),
            ),
            ("locale", JsonValue::string(&self.locale)),
            ("outcome", JsonValue::string(self.outcome.as_str())),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string("ok")),
            ("target_file", JsonValue::string(&self.target_file)),
            (
                "verified_digest_hex",
                JsonValue::string(&self.verified_digest_hex),
            ),
        ]);
        payload.to_pretty_string()
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        [
            format!(
                "i18n-delta-recover: status=ok outcome={} locale={} journal_state={}",
                self.outcome.as_str(),
                self.locale,
                self.journal_state.as_str(),
            ),
            format!("target_file: {}", self.target_file),
            format!("journal_file: {}", self.journal_file),
            format!("verified_digest_hex: {}", self.verified_digest_hex),
        ]
        .join("\n")
    }
}

pub fn diff_i18n_delta_cli(
    options: &I18nDeltaDiffCliOptions,
) -> Result<I18nDeltaDiffCliReport, HubError> {
    let base_display = normalize_display_path(&options.base_path);
    let target_display = normalize_display_path(&options.target_path);

    let result = diff_i18n_delta_inner(options, &base_display, &target_display);
    match result {
        Ok(report) => Ok(report),
        Err(err) => Err(delta_error_to_hub_error(
            "i18n-delta-diff",
            I18N_DELTA_DIFF_CLI_JSON_SCHEMA_VERSION,
            options.format,
            &err,
            &[
                ("base_file", &base_display),
                ("target_file", &target_display),
            ],
        )),
    }
}

fn diff_i18n_delta_inner(
    options: &I18nDeltaDiffCliOptions,
    base_display: &str,
    target_display: &str,
) -> Result<I18nDeltaDiffCliReport, DeltaError> {
    let base_text = read_bounded_utf8_file(&options.base_path, "read_base_loc_ron")?;
    let target_text = read_bounded_utf8_file(&options.target_path, "read_target_loc_ron")?;

    let base_bundle = parse_loc_ron_str(&base_text, base_display)
        .map_err(|msg| DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_BUNDLE_ERROR", msg))?;
    let target_bundle = parse_loc_ron_str(&target_text, target_display)
        .map_err(|msg| DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_BUNDLE_ERROR", msg))?;

    let patch = compute_loc_delta_patch(&base_bundle, &target_bundle)?;
    let patch_digest_hex = patch.compute_digest_hex().map_err(|msg| {
        DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_RON_CODEC_ERROR", msg)
    })?;

    let patch_encoding = options.patch_encoding.unwrap_or_else(|| {
        if options
            .out_path
            .as_ref()
            .and_then(|p| p.extension())
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            I18nDeltaPatchEncoding::Json
        } else {
            I18nDeltaPatchEncoding::Ron
        }
    });

    let out_display = if let Some(out_path) = &options.out_path {
        let serialized = match patch_encoding {
            I18nDeltaPatchEncoding::Ron => patch.to_canonical_ron().map_err(|msg| {
                DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_RON_CODEC_ERROR", msg)
            })?,
            I18nDeltaPatchEncoding::Json => patch.to_canonical_json().map_err(|msg| {
                DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_JSON_CODEC_ERROR", msg)
            })?,
        };
        atomic_write_verified_bytes(out_path, ".loc-delta-patch-", serialized.as_bytes())?;
        Some(normalize_display_path(out_path))
    } else {
        None
    };

    Ok(I18nDeltaDiffCliReport {
        schema_version: I18N_DELTA_DIFF_CLI_JSON_SCHEMA_VERSION,
        base_file: base_display.to_owned(),
        target_file: target_display.to_owned(),
        out_path: out_display,
        patch_encoding,
        patch_digest_hex,
        patch,
    })
}

pub fn apply_i18n_delta_cli(
    options: &I18nDeltaApplyCliOptions,
) -> Result<I18nDeltaApplyCliReport, HubError> {
    let target_display = normalize_display_path(&options.target_path);
    let patch_display = normalize_display_path(&options.patch_path);

    let result = apply_i18n_delta_inner(options, &target_display, &patch_display);
    match result {
        Ok(report) => Ok(report),
        Err(err) => Err(delta_error_to_hub_error(
            "i18n-delta-apply",
            I18N_DELTA_APPLY_CLI_JSON_SCHEMA_VERSION,
            options.format,
            &err,
            &[
                ("target_file", &target_display),
                ("patch_file", &patch_display),
            ],
        )),
    }
}

fn apply_i18n_delta_inner(
    options: &I18nDeltaApplyCliOptions,
    target_display: &str,
    patch_display: &str,
) -> Result<I18nDeltaApplyCliReport, DeltaError> {
    let original_text = read_bounded_utf8_file(&options.target_path, "read_target_loc_ron")?;
    let patch_text = read_bounded_utf8_file(&options.patch_path, "read_delta_patch")?;

    let base_bundle = parse_loc_ron_str(&original_text, target_display)
        .map_err(|msg| DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_BUNDLE_ERROR", msg))?;
    let patch = parse_loc_delta_patch_str(&patch_text, patch_display, options.patch_input_format)?;
    let next_bundle = apply_loc_delta_patch_in_memory(&base_bundle, &patch)?;
    let patch_digest_hex = patch.compute_digest_hex().map_err(|msg| {
        DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_RON_CODEC_ERROR", msg)
    })?;

    let output_path = options
        .out_path
        .as_deref()
        .unwrap_or(options.target_path.as_path());
    let output_display = normalize_display_path(output_path);

    if options.dry_run {
        return Ok(I18nDeltaApplyCliReport {
            schema_version: I18N_DELTA_APPLY_CLI_JSON_SCHEMA_VERSION,
            locale: base_bundle.locale,
            target_file: target_display.to_owned(),
            output_file: output_display,
            patch_file: patch_display.to_owned(),
            journal_file: None,
            dry_run: true,
            base_digest_hex: patch.base_digest_hex.clone(),
            target_digest_hex: patch.target_digest_hex.clone(),
            patch_digest_hex,
            applied_operations: patch.operations.len(),
            added_count: patch.added_count(),
            modified_count: patch.modified_count(),
            removed_count: patch.removed_count(),
        });
    }

    let journal_path = options
        .journal_path
        .clone()
        .unwrap_or_else(|| rollback_journal_path_for(output_path));
    let journal_display = normalize_display_path(&journal_path);

    let mut journal = LocRollbackJournal {
        schema_version: LOC_ROLLBACK_JOURNAL_SCHEMA_VERSION,
        state: LocRollbackJournalState::Prepared,
        locale: base_bundle.locale.clone(),
        target_path: output_path.display().to_string(),
        base_digest_hex: patch.base_digest_hex.clone(),
        target_digest_hex: patch.target_digest_hex.clone(),
        patch_digest_hex: patch_digest_hex.clone(),
        backup_content: original_text,
        failure_reason: None,
    };
    write_rollback_journal_atomic(&journal_path, &journal, &journal_display)?;

    if options.fault == I18nDeltaFaultMode::BeforeTargetWrite {
        let reason = String::from("fault injected before target file write");
        return execute_automatic_rollback(
            output_path,
            &journal_path,
            &journal_display,
            &mut journal,
            reason,
        );
    }

    if options.fault == I18nDeltaFaultMode::AfterTargetWriteBeforeCommit {
        let partial_corrupt = b"(schema_version: 1, locale: \"corrupted\", entries: {";
        if let Err(err) = fs::write(output_path, partial_corrupt) {
            let reason = format!("fault injection write error: {err}");
            return execute_automatic_rollback(
                output_path,
                &journal_path,
                &journal_display,
                &mut journal,
                reason,
            );
        }
        let reason = String::from("fault injected after partial target write before commit");
        return execute_automatic_rollback(
            output_path,
            &journal_path,
            &journal_display,
            &mut journal,
            reason,
        );
    }

    let next_canonical = next_bundle.to_canonical_ron().map_err(|msg| {
        DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_RON_CODEC_ERROR", msg)
    })?;
    if let Err(err) =
        atomic_write_verified_bytes(output_path, ".loc-ron-apply-", next_canonical.as_bytes())
    {
        let reason = format!("atomic write failed: {err}");
        return execute_automatic_rollback(
            output_path,
            &journal_path,
            &journal_display,
            &mut journal,
            reason,
        );
    }

    if options.fault == I18nDeltaFaultMode::PostWriteVerificationFailure {
        let reason = String::from("fault injected during post-write target digest verification");
        return execute_automatic_rollback(
            output_path,
            &journal_path,
            &journal_display,
            &mut journal,
            reason,
        );
    }

    if let Err(reason) = verify_disk_bundle_digest(output_path, &patch.target_digest_hex) {
        return execute_automatic_rollback(
            output_path,
            &journal_path,
            &journal_display,
            &mut journal,
            reason,
        );
    }

    journal.state = LocRollbackJournalState::Committed;
    journal.failure_reason = None;
    write_rollback_journal_atomic(&journal_path, &journal, &journal_display)?;

    Ok(I18nDeltaApplyCliReport {
        schema_version: I18N_DELTA_APPLY_CLI_JSON_SCHEMA_VERSION,
        locale: base_bundle.locale,
        target_file: target_display.to_owned(),
        output_file: output_display,
        patch_file: patch_display.to_owned(),
        journal_file: Some(journal_display),
        dry_run: false,
        base_digest_hex: patch.base_digest_hex.clone(),
        target_digest_hex: patch.target_digest_hex.clone(),
        patch_digest_hex,
        applied_operations: patch.operations.len(),
        added_count: patch.added_count(),
        modified_count: patch.modified_count(),
        removed_count: patch.removed_count(),
    })
}

pub fn recover_i18n_delta_cli(
    options: &I18nDeltaRecoverCliOptions,
) -> Result<I18nDeltaRecoverCliReport, HubError> {
    let journal_display = normalize_display_path(&options.journal_path);

    let result = recover_i18n_delta_inner(options, &journal_display);
    match result {
        Ok(report) => Ok(report),
        Err(err) => Err(delta_error_to_hub_error(
            "i18n-delta-recover",
            I18N_DELTA_RECOVER_CLI_JSON_SCHEMA_VERSION,
            options.format,
            &err,
            &[("journal_file", &journal_display)],
        )),
    }
}

fn recover_i18n_delta_inner(
    options: &I18nDeltaRecoverCliOptions,
    journal_display: &str,
) -> Result<I18nDeltaRecoverCliReport, DeltaError> {
    let raw_text = read_bounded_utf8_file(&options.journal_path, "read_rollback_journal")?;
    let mut journal = parse_loc_rollback_journal_ron_str(&raw_text, journal_display)?;
    let target_path = options
        .target_override
        .clone()
        .unwrap_or_else(|| PathBuf::from(&journal.target_path));
    let target_display = normalize_display_path(&target_path);

    if journal.state == LocRollbackJournalState::Committed {
        verify_disk_bundle_digest(&target_path, &journal.target_digest_hex).map_err(|reason| {
            let mut err = DeltaError::new(
                DeltaFailureKind::RecoveryFailed,
                "LOC_DELTA_ROLLBACK_FAILED",
                reason,
            );
            err.expected_digest = Some(journal.target_digest_hex.clone());
            err.journal_path = Some(journal_display.to_owned());
            err
        })?;
        return Ok(I18nDeltaRecoverCliReport {
            schema_version: I18N_DELTA_RECOVER_CLI_JSON_SCHEMA_VERSION,
            outcome: I18nDeltaRecoveryOutcome::AlreadyCommitted,
            locale: journal.locale,
            target_file: target_display,
            journal_file: journal_display.to_owned(),
            verified_digest_hex: journal.target_digest_hex,
            journal_state: LocRollbackJournalState::Committed,
        });
    }

    restore_backup_bytes_atomic(&target_path, journal.backup_content.as_bytes()).map_err(
        |err| {
            let mut wrapped = DeltaError::new(
                DeltaFailureKind::RecoveryFailed,
                "LOC_DELTA_ROLLBACK_FAILED",
                format!("failed to restore backup to `{target_display}`: {err}"),
            );
            wrapped.journal_path = Some(journal_display.to_owned());
            wrapped
        },
    )?;
    verify_disk_bundle_digest(&target_path, &journal.base_digest_hex).map_err(|reason| {
        let mut err = DeltaError::new(
            DeltaFailureKind::RecoveryFailed,
            "LOC_DELTA_ROLLBACK_FAILED",
            reason,
        );
        err.expected_digest = Some(journal.base_digest_hex.clone());
        err.journal_path = Some(journal_display.to_owned());
        err
    })?;

    journal.state = LocRollbackJournalState::RolledBack;
    if journal.failure_reason.is_none() {
        journal.failure_reason = Some(String::from("recovered from prepared rollback journal"));
    }
    write_rollback_journal_atomic(&options.journal_path, &journal, journal_display)?;

    Ok(I18nDeltaRecoverCliReport {
        schema_version: I18N_DELTA_RECOVER_CLI_JSON_SCHEMA_VERSION,
        outcome: I18nDeltaRecoveryOutcome::Restored,
        locale: journal.locale,
        target_file: target_display,
        journal_file: journal_display.to_owned(),
        verified_digest_hex: journal.base_digest_hex,
        journal_state: LocRollbackJournalState::RolledBack,
    })
}

pub(crate) fn run_i18n_delta_diff(args: &[String]) -> Result<String, HubError> {
    let mut base_path: Option<PathBuf> = None;
    let mut target_path: Option<PathBuf> = None;
    let mut positional: Vec<&str> = Vec::new();
    let mut patch_encoding: Option<I18nDeltaPatchEncoding> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut format = I18nDeltaOutputFormat::Text;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(i18n_delta_diff_usage_text());
        } else if arg == "--json" {
            format = I18nDeltaOutputFormat::Json;
            idx += 1;
        } else if arg == "--format" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--format` (expected `json` or `text`)",
                )));
            };
            format = I18nDeltaOutputFormat::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = I18nDeltaOutputFormat::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--patch-format" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--patch-format` (expected `ron` or `json`)",
                )));
            };
            patch_encoding =
                Some(I18nDeltaPatchEncoding::parse(val).map_err(HubError::InvalidArguments)?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--patch-format=") {
            patch_encoding =
                Some(I18nDeltaPatchEncoding::parse(val).map_err(HubError::InvalidArguments)?);
            idx += 1;
        } else if arg == "--base" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--base`",
                )));
            };
            validate_cli_path_arg(val, "--base")?;
            base_path = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--base=") {
            validate_cli_path_arg(val, "--base")?;
            base_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--target" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--target`",
                )));
            };
            validate_cli_path_arg(val, "--target")?;
            target_path = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--target=") {
            validate_cli_path_arg(val, "--target")?;
            target_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--out" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--out`",
                )));
            };
            validate_cli_path_arg(val, "--out")?;
            out_path = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--out=") {
            validate_cli_path_arg(val, "--out")?;
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `i18n-delta-diff`"
            )));
        } else {
            validate_cli_path_arg(arg, "positional path")?;
            positional.push(arg);
            idx += 1;
        }
    }

    for pos in positional {
        if base_path.is_none() {
            base_path = Some(PathBuf::from(pos));
        } else if target_path.is_none() {
            target_path = Some(PathBuf::from(pos));
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{pos}` for `i18n-delta-diff`"
            )));
        }
    }

    let (Some(base_path), Some(target_path)) = (base_path, target_path) else {
        return Err(HubError::InvalidArguments(i18n_delta_diff_usage_text()));
    };

    let options = I18nDeltaDiffCliOptions {
        base_path,
        target_path,
        patch_encoding,
        out_path,
        format,
    };
    let report = diff_i18n_delta_cli(&options)?;
    Ok(match format {
        I18nDeltaOutputFormat::Json => report.to_json_string(),
        I18nDeltaOutputFormat::Text => report.to_plain_text(),
    })
}

pub(crate) fn run_i18n_delta_apply(args: &[String]) -> Result<String, HubError> {
    let mut target_path: Option<PathBuf> = None;
    let mut patch_path: Option<PathBuf> = None;
    let mut positional: Vec<&str> = Vec::new();
    let mut patch_input_format = I18nDeltaPatchInputFormat::Auto;
    let mut journal_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut fault = I18nDeltaFaultMode::None;
    let mut format = I18nDeltaOutputFormat::Text;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(i18n_delta_apply_usage_text());
        } else if arg == "--json" {
            format = I18nDeltaOutputFormat::Json;
            idx += 1;
        } else if arg == "--dry-run" {
            dry_run = true;
            idx += 1;
        } else if arg == "--format" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--format` (expected `json` or `text`)",
                )));
            };
            format = I18nDeltaOutputFormat::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = I18nDeltaOutputFormat::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--patch-format" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--patch-format` (expected `auto`, `ron`, or `json`)",
                )));
            };
            patch_input_format =
                I18nDeltaPatchInputFormat::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--patch-format=") {
            patch_input_format =
                I18nDeltaPatchInputFormat::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--target" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--target`",
                )));
            };
            validate_cli_path_arg(val, "--target")?;
            target_path = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--target=") {
            validate_cli_path_arg(val, "--target")?;
            target_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--patch" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--patch`",
                )));
            };
            validate_cli_path_arg(val, "--patch")?;
            patch_path = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--patch=") {
            validate_cli_path_arg(val, "--patch")?;
            patch_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--journal" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--journal`",
                )));
            };
            validate_cli_path_arg(val, "--journal")?;
            journal_path = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--journal=") {
            validate_cli_path_arg(val, "--journal")?;
            journal_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--out" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--out`",
                )));
            };
            validate_cli_path_arg(val, "--out")?;
            out_path = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--out=") {
            validate_cli_path_arg(val, "--out")?;
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--fault" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--fault`",
                )));
            };
            fault = I18nDeltaFaultMode::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--fault=") {
            fault = I18nDeltaFaultMode::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `i18n-delta-apply`"
            )));
        } else {
            validate_cli_path_arg(arg, "positional path")?;
            positional.push(arg);
            idx += 1;
        }
    }

    for pos in positional {
        if target_path.is_none() {
            target_path = Some(PathBuf::from(pos));
        } else if patch_path.is_none() {
            patch_path = Some(PathBuf::from(pos));
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{pos}` for `i18n-delta-apply`"
            )));
        }
    }

    let (Some(target_path), Some(patch_path)) = (target_path, patch_path) else {
        return Err(HubError::InvalidArguments(i18n_delta_apply_usage_text()));
    };

    let options = I18nDeltaApplyCliOptions {
        target_path,
        patch_path,
        patch_input_format,
        journal_path,
        out_path,
        dry_run,
        fault,
        format,
    };
    let report = apply_i18n_delta_cli(&options)?;
    Ok(match format {
        I18nDeltaOutputFormat::Json => report.to_json_string(),
        I18nDeltaOutputFormat::Text => report.to_plain_text(),
    })
}

pub(crate) fn run_i18n_delta_recover(args: &[String]) -> Result<String, HubError> {
    let mut journal_path: Option<PathBuf> = None;
    let mut target_override: Option<PathBuf> = None;
    let mut format = I18nDeltaOutputFormat::Text;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(i18n_delta_recover_usage_text());
        } else if arg == "--json" {
            format = I18nDeltaOutputFormat::Json;
            idx += 1;
        } else if arg == "--format" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--format` (expected `json` or `text`)",
                )));
            };
            format = I18nDeltaOutputFormat::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = I18nDeltaOutputFormat::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--journal" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--journal`",
                )));
            };
            validate_cli_path_arg(val, "--journal")?;
            journal_path = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--journal=") {
            validate_cli_path_arg(val, "--journal")?;
            journal_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--target" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--target`",
                )));
            };
            validate_cli_path_arg(val, "--target")?;
            target_override = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--target=") {
            validate_cli_path_arg(val, "--target")?;
            target_override = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `i18n-delta-recover`"
            )));
        } else if journal_path.is_none() {
            validate_cli_path_arg(arg, "journal path")?;
            journal_path = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `i18n-delta-recover`"
            )));
        }
    }

    let Some(journal_path) = journal_path else {
        return Err(HubError::InvalidArguments(i18n_delta_recover_usage_text()));
    };

    let options = I18nDeltaRecoverCliOptions {
        journal_path,
        target_override,
        format,
    };
    let report = recover_i18n_delta_cli(&options)?;
    Ok(match format {
        I18nDeltaOutputFormat::Json => report.to_json_string(),
        I18nDeltaOutputFormat::Text => report.to_plain_text(),
    })
}

fn validate_cli_path_arg(value: &str, flag: &str) -> Result<(), HubError> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(HubError::InvalidArguments(format!(
            "{flag} path must not be empty or contain NUL bytes"
        )));
    }
    Ok(())
}

fn delta_error_to_hub_error(
    command: &'static str,
    schema_version: u64,
    format: I18nDeltaOutputFormat,
    err: &DeltaError,
    context_fields: &[(&'static str, &str)],
) -> HubError {
    let exit_code = err.exit_code();
    let report = match format {
        I18nDeltaOutputFormat::Json => {
            let mut entries: Vec<(&str, JsonValue)> = vec![
                ("command", JsonValue::string(command)),
                ("error_code", JsonValue::string(err.code)),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                ("message", JsonValue::string(&err.message)),
                ("schema_version", JsonValue::U64(schema_version)),
                ("status", JsonValue::string(err.status_label())),
            ];
            for &(k, v) in context_fields {
                entries.push((k, JsonValue::string(v)));
            }
            if let Some(expected) = &err.expected_digest {
                entries.push(("expected_digest_hex", JsonValue::string(expected)));
            }
            if let Some(actual) = &err.actual_digest {
                entries.push(("actual_digest_hex", JsonValue::string(actual)));
            }
            if let Some(restored) = &err.restored_digest {
                entries.push(("restored_digest_hex", JsonValue::string(restored)));
            }
            if let Some(key) = &err.conflict_key {
                entries.push(("conflict_key", JsonValue::string(key)));
            }
            if let Some(journal) = &err.journal_path {
                entries.push(("journal_file", JsonValue::string(journal)));
            }
            JsonValue::object(entries).to_pretty_string()
        }
        I18nDeltaOutputFormat::Text => {
            let mut lines = vec![format!(
                "{command}: status={} code={} exit_code={exit_code}",
                err.status_label(),
                err.code
            )];
            for &(k, v) in context_fields {
                lines.push(format!("{k}: {v}"));
            }
            lines.push(format!("message: {}", err.message));
            if let Some(expected) = &err.expected_digest {
                lines.push(format!("expected_digest_hex: {expected}"));
            }
            if let Some(actual) = &err.actual_digest {
                lines.push(format!("actual_digest_hex: {actual}"));
            }
            if let Some(restored) = &err.restored_digest {
                lines.push(format!("restored_digest_hex: {restored}"));
            }
            if let Some(key) = &err.conflict_key {
                lines.push(format!("conflict_key: {key}"));
            }
            if let Some(journal) = &err.journal_path {
                lines.push(format!("journal_file: {journal}"));
            }
            lines.join("\n")
        }
    };

    match err.kind {
        DeltaFailureKind::BaseDrift => HubError::I18nDeltaBaseDrift {
            code: err.code,
            report,
        },
        DeltaFailureKind::Conflict => HubError::I18nDeltaConflict {
            code: err.code,
            report,
        },
        DeltaFailureKind::RolledBack => HubError::I18nDeltaRolledBack {
            code: err.code,
            report,
        },
        DeltaFailureKind::RecoveryFailed => HubError::I18nDeltaRecoveryFailed {
            code: err.code,
            report,
        },
        DeltaFailureKind::Failed => HubError::I18nDeltaFailed {
            code: err.code,
            report,
            is_io: false,
        },
        DeltaFailureKind::Io => HubError::I18nDeltaFailed {
            code: err.code,
            report,
            is_io: true,
        },
    }
}

fn compute_loc_delta_patch(
    base: &LocRonBundle,
    target: &LocRonBundle,
) -> Result<LocDeltaPatch, DeltaError> {
    base.validate()
        .map_err(|msg| DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_BUNDLE_ERROR", msg))?;
    target
        .validate()
        .map_err(|msg| DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_BUNDLE_ERROR", msg))?;

    if base.schema_version != target.schema_version {
        return Err(DeltaError::new(
            DeltaFailureKind::Failed,
            "LOC_DELTA_UNSUPPORTED_SCHEMA_VERSION",
            format!(
                "unsupported loc_ron_bundle schema_version {} (expected {})",
                target.schema_version, base.schema_version
            ),
        ));
    }
    if base.locale != target.locale {
        return Err(DeltaError::new(
            DeltaFailureKind::Conflict,
            "LOC_DELTA_LOCALE_MISMATCH",
            format!(
                "locale mismatch: expected {:?}, got {:?}",
                base.locale, target.locale
            ),
        ));
    }

    let base_digest_hex = base
        .compute_digest_hex()
        .map_err(|msg| DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_BUNDLE_ERROR", msg))?;
    let target_digest_hex = target
        .compute_digest_hex()
        .map_err(|msg| DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_BUNDLE_ERROR", msg))?;
    let metadata = diff_metadata(&base.metadata, &target.metadata);

    let mut all_keys = BTreeSet::new();
    for key in base.entries.keys() {
        all_keys.insert(key.as_str());
    }
    for key in target.entries.keys() {
        all_keys.insert(key.as_str());
    }

    let mut operations = Vec::new();
    for key in all_keys {
        match (base.entries.get(key), target.entries.get(key)) {
            (None, Some(after)) => {
                operations.push(LocDeltaOp::Add {
                    key: key.to_owned(),
                    entry: after.clone(),
                });
            }
            (Some(_), None) => {
                operations.push(LocDeltaOp::Remove {
                    key: key.to_owned(),
                });
            }
            (Some(before), Some(after)) => {
                if before == after {
                    continue;
                }
                operations.push(LocDeltaOp::Modify {
                    key: key.to_owned(),
                    changes: diff_entry(before, after),
                });
            }
            (None, None) => {}
        }
    }

    let patch = LocDeltaPatch {
        schema_version: LOC_DELTA_PATCH_SCHEMA_VERSION,
        locale: base.locale.clone(),
        base_digest_hex,
        target_digest_hex,
        metadata,
        operations,
    };
    patch.validate()?;
    Ok(patch)
}

fn validate_patch_against_base(
    base: &LocRonBundle,
    patch: &LocDeltaPatch,
) -> Result<(), DeltaError> {
    base.validate()
        .map_err(|msg| DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_BUNDLE_ERROR", msg))?;
    patch.validate()?;

    if base.locale != patch.locale {
        return Err(DeltaError::new(
            DeltaFailureKind::Conflict,
            "LOC_DELTA_LOCALE_MISMATCH",
            format!(
                "locale mismatch: base is {:?}, patch expects {:?}",
                base.locale, patch.locale
            ),
        ));
    }

    let actual_base_digest = base
        .compute_digest_hex()
        .map_err(|msg| DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_BUNDLE_ERROR", msg))?;
    if actual_base_digest != patch.base_digest_hex {
        let mut err = DeltaError::new(
            DeltaFailureKind::BaseDrift,
            "LOC_DELTA_BASE_DIGEST_MISMATCH",
            format!(
                "base bundle digest mismatch: patch expects {}, actual is {}",
                patch.base_digest_hex, actual_base_digest
            ),
        );
        err.expected_digest = Some(patch.base_digest_hex.clone());
        err.actual_digest = Some(actual_base_digest);
        return Err(err);
    }

    for tag in &patch.metadata.removed_tags {
        if !base.metadata.tags.contains(tag) {
            let mut err = DeltaError::new(
                DeltaFailureKind::Conflict,
                "LOC_DELTA_CONFLICTING_OPERATION",
                format!("cannot remove metadata tag {tag:?} that does not exist in base"),
            );
            err.conflict_key = Some(format!("metadata.tags:{tag}"));
            return Err(err);
        }
    }

    for op in &patch.operations {
        match op {
            LocDeltaOp::Add { key, .. } => {
                if base.entries.contains_key(key) {
                    let mut err = DeltaError::new(
                        DeltaFailureKind::Conflict,
                        "LOC_DELTA_CONFLICTING_OPERATION",
                        format!("cannot add entry key {key:?} that already exists in base"),
                    );
                    err.conflict_key = Some(key.clone());
                    return Err(err);
                }
            }
            LocDeltaOp::Modify { key, changes } => {
                let Some(existing) = base.entries.get(key) else {
                    let mut err = DeltaError::new(
                        DeltaFailureKind::Conflict,
                        "LOC_DELTA_CONFLICTING_OPERATION",
                        format!("cannot modify missing entry key {key:?} in base"),
                    );
                    err.conflict_key = Some(key.clone());
                    return Err(err);
                };
                for form in &changes.remove_plurals {
                    if !existing.plurals.contains_key(form) {
                        let mut err = DeltaError::new(
                            DeltaFailureKind::Conflict,
                            "LOC_DELTA_CONFLICTING_OPERATION",
                            format!(
                                "cannot remove missing plural form {form:?} from base entry {key:?}"
                            ),
                        );
                        err.conflict_key = Some(key.clone());
                        return Err(err);
                    }
                }
                for variant in &changes.remove_variants {
                    if !existing.variants.contains_key(variant) {
                        let mut err = DeltaError::new(
                            DeltaFailureKind::Conflict,
                            "LOC_DELTA_CONFLICTING_OPERATION",
                            format!(
                                "cannot remove missing variant {variant:?} from base entry {key:?}"
                            ),
                        );
                        err.conflict_key = Some(key.clone());
                        return Err(err);
                    }
                }
            }
            LocDeltaOp::Remove { key } => {
                if !base.entries.contains_key(key) {
                    let mut err = DeltaError::new(
                        DeltaFailureKind::Conflict,
                        "LOC_DELTA_CONFLICTING_OPERATION",
                        format!("cannot remove missing entry key {key:?} from base"),
                    );
                    err.conflict_key = Some(key.clone());
                    return Err(err);
                }
            }
        }
    }
    Ok(())
}

fn apply_loc_delta_patch_in_memory(
    base: &LocRonBundle,
    patch: &LocDeltaPatch,
) -> Result<LocRonBundle, DeltaError> {
    validate_patch_against_base(base, patch)?;
    let mut next = base.clone();
    apply_metadata_delta(&mut next.metadata, &patch.metadata);

    for op in &patch.operations {
        match op {
            LocDeltaOp::Add { key, entry } => {
                next.entries.insert(key.clone(), entry.clone());
            }
            LocDeltaOp::Modify { key, changes } => {
                let Some(entry) = next.entries.get_mut(key) else {
                    let mut err = DeltaError::new(
                        DeltaFailureKind::Conflict,
                        "LOC_DELTA_CONFLICTING_OPERATION",
                        format!("missing entry key {key:?} during patch apply"),
                    );
                    err.conflict_key = Some(key.clone());
                    return Err(err);
                };
                if let Some(new_text) = &changes.text {
                    entry.text.clone_from(new_text);
                }
                if let Some(ctx_delta) = &changes.context {
                    apply_optional_field_delta(&mut entry.context, ctx_delta);
                }
                for form in &changes.remove_plurals {
                    entry.plurals.remove(form);
                }
                for (form, val) in &changes.upsert_plurals {
                    entry.plurals.insert(form.clone(), val.clone());
                }
                for variant in &changes.remove_variants {
                    entry.variants.remove(variant);
                }
                for (variant, val) in &changes.upsert_variants {
                    entry.variants.insert(variant.clone(), val.clone());
                }
            }
            LocDeltaOp::Remove { key } => {
                next.entries.remove(key);
            }
        }
    }

    next.validate()
        .map_err(|msg| DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_BUNDLE_ERROR", msg))?;
    let actual_target_digest = next
        .compute_digest_hex()
        .map_err(|msg| DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_BUNDLE_ERROR", msg))?;
    if actual_target_digest != patch.target_digest_hex {
        let mut err = DeltaError::new(
            DeltaFailureKind::Failed,
            "LOC_DELTA_TARGET_DIGEST_MISMATCH",
            format!(
                "target bundle digest mismatch after apply: patch expects {}, actual is {}",
                patch.target_digest_hex, actual_target_digest
            ),
        );
        err.expected_digest = Some(patch.target_digest_hex.clone());
        err.actual_digest = Some(actual_target_digest);
        return Err(err);
    }
    Ok(next)
}

fn execute_automatic_rollback(
    target_path: &Path,
    journal_path: &Path,
    journal_display: &str,
    journal: &mut LocRollbackJournal,
    reason: String,
) -> Result<I18nDeltaApplyCliReport, DeltaError> {
    restore_backup_bytes_atomic(target_path, journal.backup_content.as_bytes()).map_err(|err| {
        let mut wrapped = DeltaError::new(
            DeltaFailureKind::RecoveryFailed,
            "LOC_DELTA_ROLLBACK_FAILED",
            format!("failed to restore backup after ({reason}): {err}"),
        );
        wrapped.journal_path = Some(journal_display.to_owned());
        wrapped
    })?;

    verify_disk_bundle_digest(target_path, &journal.base_digest_hex).map_err(|verify_err| {
        let mut wrapped = DeltaError::new(
            DeltaFailureKind::RecoveryFailed,
            "LOC_DELTA_ROLLBACK_FAILED",
            format!("restored file digest verification failed: {verify_err}"),
        );
        wrapped.journal_path = Some(journal_display.to_owned());
        wrapped
    })?;

    journal.state = LocRollbackJournalState::RolledBack;
    journal.failure_reason = Some(reason.clone());
    write_rollback_journal_atomic(journal_path, journal, journal_display)?;

    let mut err = DeltaError::new(
        DeltaFailureKind::RolledBack,
        "LOC_DELTA_ROLLED_BACK",
        format!(
            "atomic patch rolled back for `{}` (restored digest {}): {reason}",
            normalize_display_path(target_path),
            journal.base_digest_hex
        ),
    );
    err.restored_digest = Some(journal.base_digest_hex.clone());
    err.journal_path = Some(journal_display.to_owned());
    Err(err)
}

fn verify_disk_bundle_digest(path: &Path, expected_digest_hex: &str) -> Result<(), String> {
    let text = read_bounded_utf8_file(path, "verify_disk_bundle").map_err(|err| err.message)?;
    let ctx = normalize_display_path(path);
    let parsed = parse_loc_ron_str(&text, &ctx)?;
    let actual = parsed.compute_digest_hex()?;
    if actual != expected_digest_hex {
        return Err(format!(
            "disk digest mismatch for `{ctx}`: expected {expected_digest_hex}, got {actual}"
        ));
    }
    Ok(())
}

fn write_rollback_journal_atomic(
    journal_path: &Path,
    journal: &LocRollbackJournal,
    journal_display: &str,
) -> Result<(), DeltaError> {
    let canonical = journal.to_canonical_ron(journal_display)?;
    atomic_write_verified_bytes(journal_path, ".loc-rollback-", canonical.as_bytes())
}

fn restore_backup_bytes_atomic(target_path: &Path, backup_bytes: &[u8]) -> Result<(), DeltaError> {
    let text = std::str::from_utf8(backup_bytes).map_err(|err| {
        DeltaError::new(
            DeltaFailureKind::RecoveryFailed,
            "LOC_DELTA_INVALID_UTF8",
            format!("backup content is not valid UTF-8: {err}"),
        )
    })?;
    let parsed = parse_loc_ron_str(text, "rollback_backup_verify").map_err(|msg| {
        DeltaError::new(
            DeltaFailureKind::RecoveryFailed,
            "LOC_DELTA_ROLLBACK_FAILED",
            msg,
        )
    })?;
    let _ = parsed.to_canonical_ron().map_err(|msg| {
        DeltaError::new(
            DeltaFailureKind::RecoveryFailed,
            "LOC_DELTA_ROLLBACK_FAILED",
            msg,
        )
    })?;
    atomic_write_verified_bytes(target_path, ".loc-restore-", backup_bytes)
}

fn read_bounded_utf8_file(path: &Path, operation: &str) -> Result<String, DeltaError> {
    let meta = fs::metadata(path).map_err(|err| DeltaError::io(operation, path, &err))?;
    if meta.is_dir() {
        return Err(DeltaError::new(
            DeltaFailureKind::Io,
            "LOC_DELTA_IO_ERROR",
            format!(
                "path `{}` is a directory, expected a regular file",
                normalize_display_path(path)
            ),
        ));
    }
    if meta.len() > MAX_I18N_DELTA_FILE_BYTES {
        return Err(DeltaError::new(
            DeltaFailureKind::Failed,
            "LOC_DELTA_FILE_TOO_LARGE",
            format!(
                "file `{}` size {} exceeds maximum allowed size of {MAX_I18N_DELTA_FILE_BYTES} bytes",
                normalize_display_path(path),
                meta.len()
            ),
        ));
    }
    let bytes = fs::read(path).map_err(|err| DeltaError::io(operation, path, &err))?;
    String::from_utf8(bytes).map_err(|err| {
        DeltaError::new(
            DeltaFailureKind::Failed,
            "LOC_DELTA_INVALID_UTF8",
            format!(
                "invalid UTF-8 in `{}` at byte {}: {}",
                normalize_display_path(path),
                err.utf8_error().valid_up_to(),
                err.utf8_error()
            ),
        )
    })
}

fn atomic_write_verified_bytes(path: &Path, prefix: &str, bytes: &[u8]) -> Result<(), DeltaError> {
    let expected_raw_digest = raw_blake3(bytes);
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|err| DeltaError::io("create_dir_all", parent, &err))?;

    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_name = format!("{prefix}{pid}-{seq}.tmp");
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> Result<(), DeltaError> {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|err| DeltaError::io("create_temp_file", &tmp_path, &err))?;
        file.write_all(bytes)
            .map_err(|err| DeltaError::io("write_temp_file", &tmp_path, &err))?;
        file.flush()
            .map_err(|err| DeltaError::io("flush_temp_file", &tmp_path, &err))?;
        file.sync_all()
            .map_err(|err| DeltaError::io("fsync_temp_file", &tmp_path, &err))?;

        let mut verify_buf = Vec::with_capacity(bytes.len());
        file.seek(SeekFrom::Start(0))
            .map_err(|err| DeltaError::io("seek_temp_file", &tmp_path, &err))?;
        file.read_to_end(&mut verify_buf)
            .map_err(|err| DeltaError::io("verify_read_temp_file", &tmp_path, &err))?;
        drop(file);

        let actual_raw_digest = raw_blake3(&verify_buf);
        if actual_raw_digest != expected_raw_digest {
            let mut err = DeltaError::new(
                DeltaFailureKind::Failed,
                "LOC_DELTA_TARGET_DIGEST_MISMATCH",
                format!(
                    "temporary file verification digest mismatch for `{}`",
                    normalize_display_path(path)
                ),
            );
            err.expected_digest = Some(hash_to_hex(&expected_raw_digest));
            err.actual_digest = Some(hash_to_hex(&actual_raw_digest));
            return Err(err);
        }

        if let Err(rename_err) = fs::rename(&tmp_path, path) {
            if path.exists() {
                let _ = fs::remove_file(path);
                fs::rename(&tmp_path, path)
                    .map_err(|err| DeltaError::io("rename_temp_file", path, &err))?;
            } else {
                return Err(DeltaError::io("rename_temp_file", path, &rename_err));
            }
        }
        if let Ok(dir_handle) = fs::File::open(parent) {
            let _ = dir_handle.sync_all();
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn raw_blake3(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(bytes);
    hasher.finalize()
}

fn compute_domain_digest_hex(domain: &[u8], canonical_bytes: &[u8]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(domain);
    let len_u64 = u64::try_from(canonical_bytes.len()).unwrap_or(u64::MAX);
    hasher.write_u64(len_u64);
    hasher.write_bytes(canonical_bytes);
    hasher.finalize_hex()
}

fn diff_metadata(base: &LocRonMetadata, target: &LocRonMetadata) -> LocMetadataDelta {
    let mut added_tags = BTreeSet::new();
    for tag in &target.tags {
        if !base.tags.contains(tag) {
            added_tags.insert(tag.clone());
        }
    }
    let mut removed_tags = BTreeSet::new();
    for tag in &base.tags {
        if !target.tags.contains(tag) {
            removed_tags.insert(tag.clone());
        }
    }
    LocMetadataDelta {
        domain: diff_optional_string(&base.domain, &target.domain),
        author: diff_optional_string(&base.author, &target.author),
        fallback_locale: diff_optional_string(&base.fallback_locale, &target.fallback_locale),
        revision: (base.revision != target.revision).then_some(target.revision),
        added_tags,
        removed_tags,
    }
}

fn diff_optional_string(
    base: &Option<String>,
    target: &Option<String>,
) -> Option<LocOptionalFieldDelta> {
    if base == target {
        return None;
    }
    match target {
        Some(value) => Some(LocOptionalFieldDelta::Set(value.clone())),
        None => Some(LocOptionalFieldDelta::Clear),
    }
}

fn diff_entry(base: &LocRonEntry, target: &LocRonEntry) -> LocEntryModification {
    let mut upsert_plurals = BTreeMap::new();
    let mut remove_plurals = BTreeSet::new();
    for (form, val) in &target.plurals {
        if base.plurals.get(form) != Some(val) {
            upsert_plurals.insert(form.clone(), val.clone());
        }
    }
    for form in base.plurals.keys() {
        if !target.plurals.contains_key(form) {
            remove_plurals.insert(form.clone());
        }
    }

    let mut upsert_variants = BTreeMap::new();
    let mut remove_variants = BTreeSet::new();
    for (variant, val) in &target.variants {
        if base.variants.get(variant) != Some(val) {
            upsert_variants.insert(variant.clone(), val.clone());
        }
    }
    for variant in base.variants.keys() {
        if !target.variants.contains_key(variant) {
            remove_variants.insert(variant.clone());
        }
    }

    LocEntryModification {
        text: (base.text != target.text).then(|| target.text.clone()),
        context: diff_optional_string(&base.context, &target.context),
        upsert_plurals,
        remove_plurals,
        upsert_variants,
        remove_variants,
    }
}

fn apply_metadata_delta(metadata: &mut LocRonMetadata, delta: &LocMetadataDelta) {
    if let Some(domain) = &delta.domain {
        apply_optional_field_delta(&mut metadata.domain, domain);
    }
    if let Some(author) = &delta.author {
        apply_optional_field_delta(&mut metadata.author, author);
    }
    if let Some(fallback) = &delta.fallback_locale {
        apply_optional_field_delta(&mut metadata.fallback_locale, fallback);
    }
    if let Some(revision) = delta.revision {
        metadata.revision = revision;
    }
    for tag in &delta.removed_tags {
        metadata.tags.remove(tag);
    }
    for tag in &delta.added_tags {
        metadata.tags.insert(tag.clone());
    }
}

fn apply_optional_field_delta(slot: &mut Option<String>, delta: &LocOptionalFieldDelta) {
    match delta {
        LocOptionalFieldDelta::Set(value) => *slot = Some(value.clone()),
        LocOptionalFieldDelta::Clear => *slot = None,
    }
}

fn validate_digest_hex(field: &str, value: &str) -> Result<(), DeltaError> {
    let valid = value.len() == DIGEST_HEX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if valid {
        Ok(())
    } else {
        Err(DeltaError::new(
            DeltaFailureKind::Failed,
            "LOC_DELTA_INVALID_DIGEST_HEX",
            format!("invalid 64-char lowercase BLAKE3 hex digest in {field} ({value:?})"),
        ))
    }
}

fn validate_entry_key(key: &str) -> Result<(), String> {
    if key.is_empty() {
        return Err(String::from("entry key must not be empty"));
    }
    if key.len() > MAX_KEY_LEN {
        return Err(format!(
            "entry key exceeds maximum length of {MAX_KEY_LEN} bytes"
        ));
    }
    if key.trim() != key {
        return Err(String::from(
            "entry key must not have leading or trailing whitespace",
        ));
    }
    let valid_chars = key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'));
    if !valid_chars {
        return Err(format!(
            "entry key {key:?} must contain only ASCII alphanumeric characters or '.', '_', '-', '/', ':'"
        ));
    }
    Ok(())
}

fn validate_plural_form(key: &str, form: &str) -> Result<(), String> {
    if VALID_CLDR_PLURAL_FORMS.contains(&form) {
        Ok(())
    } else {
        Err(format!("invalid CLDR plural form {form:?} for key {key:?}"))
    }
}

fn validate_variant_key(key: &str, variant: &str) -> Result<(), String> {
    if variant.is_empty() {
        return Err(format!("variant key for {key:?} must not be empty"));
    }
    if variant.len() > MAX_KEY_LEN {
        return Err(format!(
            "variant key {variant:?} for {key:?} exceeds maximum length of {MAX_KEY_LEN} bytes"
        ));
    }
    if !variant
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!(
            "variant key {variant:?} for {key:?} must contain only ASCII alphanumeric characters or '_', '-', '.'"
        ));
    }
    Ok(())
}

fn validate_bcp47_locale(tag: &str, field: &str) -> Result<String, String> {
    if tag.is_empty() {
        return Err(format!(
            "invalid BCP-47 locale in {field} ({tag:?}): locale tag must not be empty"
        ));
    }
    if tag.len() > MAX_LOCALE_TAG_LEN {
        return Err(format!(
            "invalid BCP-47 locale in {field} ({tag:?}): exceeds maximum length of {MAX_LOCALE_TAG_LEN} bytes"
        ));
    }
    if !tag.is_ascii() {
        return Err(format!(
            "invalid BCP-47 locale in {field} ({tag:?}): must contain only ASCII characters"
        ));
    }

    let subtags: Vec<&str> = tag.split('-').collect();
    if subtags.iter().any(|s| s.is_empty()) {
        return Err(format!(
            "invalid BCP-47 locale in {field} ({tag:?}): empty subtag"
        ));
    }

    let primary = subtags[0];
    let primary_valid = ((2..=3).contains(&primary.len()) || (5..=8).contains(&primary.len()))
        && primary.bytes().all(|b| b.is_ascii_alphabetic());
    if !primary_valid {
        return Err(format!(
            "invalid BCP-47 locale in {field} ({tag:?}): primary language subtag {primary:?} must be 2-3 or 5-8 ASCII letters"
        ));
    }

    let mut normalized = Vec::with_capacity(subtags.len());
    normalized.push(primary.to_ascii_lowercase());
    let mut idx = 1_usize;

    if idx < subtags.len()
        && subtags[idx].len() == 4
        && subtags[idx].bytes().all(|b| b.is_ascii_alphabetic())
    {
        let script = subtags[idx];
        let mut formatted = String::with_capacity(4);
        let mut chars = script.chars();
        if let Some(first) = chars.next() {
            formatted.push(first.to_ascii_uppercase());
            for ch in chars {
                formatted.push(ch.to_ascii_lowercase());
            }
        }
        normalized.push(formatted);
        idx += 1;
    }

    if idx < subtags.len() {
        let candidate = subtags[idx];
        let is_alpha_region =
            candidate.len() == 2 && candidate.bytes().all(|b| b.is_ascii_alphabetic());
        let is_numeric_region =
            candidate.len() == 3 && candidate.bytes().all(|b| b.is_ascii_digit());
        if is_alpha_region {
            normalized.push(candidate.to_ascii_uppercase());
            idx += 1;
        } else if is_numeric_region {
            normalized.push(candidate.to_owned());
            idx += 1;
        }
    }

    while idx < subtags.len() {
        let sub = subtags[idx];
        if is_valid_bcp47_variant(sub) {
            normalized.push(sub.to_ascii_lowercase());
            idx += 1;
        } else {
            break;
        }
    }

    let mut seen_extensions = BTreeSet::new();
    while idx < subtags.len() {
        let singleton = subtags[idx];
        if singleton.len() != 1 || !singleton.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(format!(
                "invalid BCP-47 locale in {field} ({tag:?}): invalid subtag {singleton:?}"
            ));
        }
        let singleton_lower = singleton.to_ascii_lowercase();
        if singleton_lower == "x" {
            normalized.push(singleton_lower);
            idx += 1;
            if idx >= subtags.len() {
                return Err(format!(
                    "invalid BCP-47 locale in {field} ({tag:?}): private-use '-x' requires subtags"
                ));
            }
            while idx < subtags.len() {
                let priv_sub = subtags[idx];
                if !(1..=8).contains(&priv_sub.len())
                    || !priv_sub.bytes().all(|b| b.is_ascii_alphanumeric())
                {
                    return Err(format!(
                        "invalid BCP-47 locale in {field} ({tag:?}): invalid private-use subtag {priv_sub:?}"
                    ));
                }
                normalized.push(priv_sub.to_ascii_lowercase());
                idx += 1;
            }
            break;
        }
        if !seen_extensions.insert(singleton_lower.clone()) {
            return Err(format!(
                "invalid BCP-47 locale in {field} ({tag:?}): duplicate extension singleton {singleton_lower:?}"
            ));
        }
        normalized.push(singleton_lower);
        idx += 1;
        let mut ext_count = 0_usize;
        while idx < subtags.len() {
            let ext_sub = subtags[idx];
            if ext_sub.len() == 1 {
                break;
            }
            if !(2..=8).contains(&ext_sub.len())
                || !ext_sub.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return Err(format!(
                    "invalid BCP-47 locale in {field} ({tag:?}): invalid extension subtag {ext_sub:?}"
                ));
            }
            normalized.push(ext_sub.to_ascii_lowercase());
            ext_count += 1;
            idx += 1;
        }
        if ext_count == 0 {
            return Err(format!(
                "invalid BCP-47 locale in {field} ({tag:?}): extension singleton {singleton:?} requires at least one subtag"
            ));
        }
    }
    Ok(normalized.join("-"))
}

fn is_valid_bcp47_variant(sub: &str) -> bool {
    let bytes = sub.as_bytes();
    if (5..=8).contains(&bytes.len()) {
        return bytes.iter().all(u8::is_ascii_alphanumeric);
    }
    if bytes.len() == 4 {
        return bytes[0].is_ascii_digit() && bytes[1..].iter().all(u8::is_ascii_alphanumeric);
    }
    false
}

fn push_ron_indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str(RON_INDENT);
    }
}

fn write_ron_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_ron_option_string(out: &mut String, value: Option<&String>) {
    match value {
        Some(text) => {
            out.push_str("Some(");
            write_ron_string(out, text);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn write_ron_string_set(out: &mut String, set: &BTreeSet<String>, level: usize) {
    if set.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for item in set {
        push_ron_indent(out, level + 1);
        write_ron_string(out, item);
        out.push_str(",\n");
    }
    push_ron_indent(out, level);
    out.push(']');
}

fn write_ron_string_map(out: &mut String, map: &BTreeMap<String, String>, level: usize) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    for (k, v) in map {
        push_ron_indent(out, level + 1);
        write_ron_string(out, k);
        out.push_str(": ");
        write_ron_string(out, v);
        out.push_str(",\n");
    }
    push_ron_indent(out, level);
    out.push('}');
}

fn write_ron_optional_field_delta(out: &mut String, delta: Option<&LocOptionalFieldDelta>) {
    match delta {
        None => out.push_str("None"),
        Some(LocOptionalFieldDelta::Set(val)) => {
            out.push_str("Some(Set(");
            write_ron_string(out, val);
            out.push_str("))");
        }
        Some(LocOptionalFieldDelta::Clear) => out.push_str("Some(Clear)"),
    }
}

fn write_loc_ron_entry(entry: &LocRonEntry, out: &mut String, level: usize) {
    out.push_str("(\n");
    push_ron_indent(out, level + 1);
    out.push_str("text: ");
    write_ron_string(out, &entry.text);
    out.push_str(",\n");

    push_ron_indent(out, level + 1);
    out.push_str("plurals: ");
    write_ron_string_map(out, &entry.plurals, level + 1);
    out.push_str(",\n");

    push_ron_indent(out, level + 1);
    out.push_str("variants: ");
    write_ron_string_map(out, &entry.variants, level + 1);
    out.push_str(",\n");

    push_ron_indent(out, level + 1);
    out.push_str("context: ");
    write_ron_option_string(out, entry.context.as_ref());
    out.push_str(",\n");

    push_ron_indent(out, level);
    out.push(')');
}

fn write_loc_ron_bundle(bundle: &LocRonBundle, out: &mut String) {
    out.push_str("(\n");
    push_ron_indent(out, 1);
    let _ = writeln!(out, "schema_version: {},", bundle.schema_version);

    push_ron_indent(out, 1);
    out.push_str("locale: ");
    write_ron_string(out, &bundle.locale);
    out.push_str(",\n");

    push_ron_indent(out, 1);
    out.push_str("metadata: (\n");
    push_ron_indent(out, 2);
    out.push_str("domain: ");
    write_ron_option_string(out, bundle.metadata.domain.as_ref());
    out.push_str(",\n");
    push_ron_indent(out, 2);
    out.push_str("author: ");
    write_ron_option_string(out, bundle.metadata.author.as_ref());
    out.push_str(",\n");
    push_ron_indent(out, 2);
    out.push_str("fallback_locale: ");
    write_ron_option_string(out, bundle.metadata.fallback_locale.as_ref());
    out.push_str(",\n");
    push_ron_indent(out, 2);
    let _ = writeln!(out, "revision: {},", bundle.metadata.revision);
    push_ron_indent(out, 2);
    out.push_str("tags: ");
    write_ron_string_set(out, &bundle.metadata.tags, 2);
    out.push_str(",\n");
    push_ron_indent(out, 1);
    out.push_str("),\n");

    push_ron_indent(out, 1);
    out.push_str("entries: ");
    if bundle.entries.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (key, entry) in &bundle.entries {
            push_ron_indent(out, 2);
            write_ron_string(out, key);
            out.push_str(": ");
            write_loc_ron_entry(entry, out, 2);
            out.push_str(",\n");
        }
        push_ron_indent(out, 1);
        out.push_str("},\n");
    }
    out.push_str(")\n");
}

fn write_loc_delta_patch_ron(patch: &LocDeltaPatch, out: &mut String) {
    out.push_str("(\n");
    push_ron_indent(out, 1);
    let _ = writeln!(out, "schema_version: {},", patch.schema_version);

    push_ron_indent(out, 1);
    out.push_str("locale: ");
    write_ron_string(out, &patch.locale);
    out.push_str(",\n");

    push_ron_indent(out, 1);
    out.push_str("base_digest_hex: ");
    write_ron_string(out, &patch.base_digest_hex);
    out.push_str(",\n");

    push_ron_indent(out, 1);
    out.push_str("target_digest_hex: ");
    write_ron_string(out, &patch.target_digest_hex);
    out.push_str(",\n");

    push_ron_indent(out, 1);
    out.push_str("metadata: (\n");
    push_ron_indent(out, 2);
    out.push_str("domain: ");
    write_ron_optional_field_delta(out, patch.metadata.domain.as_ref());
    out.push_str(",\n");
    push_ron_indent(out, 2);
    out.push_str("author: ");
    write_ron_optional_field_delta(out, patch.metadata.author.as_ref());
    out.push_str(",\n");
    push_ron_indent(out, 2);
    out.push_str("fallback_locale: ");
    write_ron_optional_field_delta(out, patch.metadata.fallback_locale.as_ref());
    out.push_str(",\n");
    push_ron_indent(out, 2);
    out.push_str("revision: ");
    match patch.metadata.revision {
        Some(rev) => {
            let _ = writeln!(out, "Some({rev}),");
        }
        None => out.push_str("None,\n"),
    }
    push_ron_indent(out, 2);
    out.push_str("added_tags: ");
    write_ron_string_set(out, &patch.metadata.added_tags, 2);
    out.push_str(",\n");
    push_ron_indent(out, 2);
    out.push_str("removed_tags: ");
    write_ron_string_set(out, &patch.metadata.removed_tags, 2);
    out.push_str(",\n");
    push_ron_indent(out, 1);
    out.push_str("),\n");

    push_ron_indent(out, 1);
    out.push_str("operations: ");
    if patch.operations.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for op in &patch.operations {
            push_ron_indent(out, 2);
            match op {
                LocDeltaOp::Add { key, entry } => {
                    out.push_str("Add(\n");
                    push_ron_indent(out, 3);
                    out.push_str("key: ");
                    write_ron_string(out, key);
                    out.push_str(",\n");
                    push_ron_indent(out, 3);
                    out.push_str("entry: ");
                    write_loc_ron_entry(entry, out, 3);
                    out.push_str(",\n");
                    push_ron_indent(out, 2);
                    out.push_str("),\n");
                }
                LocDeltaOp::Modify { key, changes } => {
                    out.push_str("Modify(\n");
                    push_ron_indent(out, 3);
                    out.push_str("key: ");
                    write_ron_string(out, key);
                    out.push_str(",\n");
                    push_ron_indent(out, 3);
                    out.push_str("changes: (\n");
                    push_ron_indent(out, 4);
                    out.push_str("text: ");
                    write_ron_option_string(out, changes.text.as_ref());
                    out.push_str(",\n");
                    push_ron_indent(out, 4);
                    out.push_str("context: ");
                    write_ron_optional_field_delta(out, changes.context.as_ref());
                    out.push_str(",\n");
                    push_ron_indent(out, 4);
                    out.push_str("upsert_plurals: ");
                    write_ron_string_map(out, &changes.upsert_plurals, 4);
                    out.push_str(",\n");
                    push_ron_indent(out, 4);
                    out.push_str("remove_plurals: ");
                    write_ron_string_set(out, &changes.remove_plurals, 4);
                    out.push_str(",\n");
                    push_ron_indent(out, 4);
                    out.push_str("upsert_variants: ");
                    write_ron_string_map(out, &changes.upsert_variants, 4);
                    out.push_str(",\n");
                    push_ron_indent(out, 4);
                    out.push_str("remove_variants: ");
                    write_ron_string_set(out, &changes.remove_variants, 4);
                    out.push_str(",\n");
                    push_ron_indent(out, 3);
                    out.push_str("),\n");
                    push_ron_indent(out, 2);
                    out.push_str("),\n");
                }
                LocDeltaOp::Remove { key } => {
                    out.push_str("Remove(\n");
                    push_ron_indent(out, 3);
                    out.push_str("key: ");
                    write_ron_string(out, key);
                    out.push_str(",\n");
                    push_ron_indent(out, 2);
                    out.push_str("),\n");
                }
            }
        }
        push_ron_indent(out, 1);
        out.push_str("],\n");
    }
    out.push_str(")\n");
}

fn write_loc_rollback_journal_ron(journal: &LocRollbackJournal, out: &mut String) {
    out.push_str("(\n");
    push_ron_indent(out, 1);
    let _ = writeln!(out, "schema_version: {},", journal.schema_version);
    push_ron_indent(out, 1);
    let _ = writeln!(out, "state: {},", journal.state.as_ron_variant());
    push_ron_indent(out, 1);
    out.push_str("locale: ");
    write_ron_string(out, &journal.locale);
    out.push_str(",\n");
    push_ron_indent(out, 1);
    out.push_str("target_path: ");
    write_ron_string(out, &journal.target_path);
    out.push_str(",\n");
    push_ron_indent(out, 1);
    out.push_str("base_digest_hex: ");
    write_ron_string(out, &journal.base_digest_hex);
    out.push_str(",\n");
    push_ron_indent(out, 1);
    out.push_str("target_digest_hex: ");
    write_ron_string(out, &journal.target_digest_hex);
    out.push_str(",\n");
    push_ron_indent(out, 1);
    out.push_str("patch_digest_hex: ");
    write_ron_string(out, &journal.patch_digest_hex);
    out.push_str(",\n");
    push_ron_indent(out, 1);
    out.push_str("backup_content: ");
    write_ron_string(out, &journal.backup_content);
    out.push_str(",\n");
    push_ron_indent(out, 1);
    out.push_str("failure_reason: ");
    write_ron_option_string(out, journal.failure_reason.as_ref());
    out.push_str(",\n");
    out.push_str(")\n");
}

fn write_json_indent(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn write_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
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

fn write_optional_field_delta_json(out: &mut String, delta: Option<&LocOptionalFieldDelta>) {
    match delta {
        None => out.push_str("null"),
        Some(LocOptionalFieldDelta::Set(value)) => {
            out.push_str("{\"set\": ");
            write_json_string(out, value);
            out.push('}');
        }
        Some(LocOptionalFieldDelta::Clear) => out.push_str("{\"clear\": true}"),
    }
}

fn write_string_set_json(out: &mut String, values: &BTreeSet<String>, indent: usize) {
    if values.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let total = values.len();
    for (idx, item) in values.iter().enumerate() {
        write_json_indent(out, indent + 2);
        write_json_string(out, item);
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_json_indent(out, indent);
    out.push(']');
}

fn write_string_map_json(out: &mut String, map: &BTreeMap<String, String>, indent: usize) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let total = map.len();
    for (idx, (k, v)) in map.iter().enumerate() {
        write_json_indent(out, indent + 2);
        write_json_string(out, k);
        out.push_str(": ");
        write_json_string(out, v);
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_json_indent(out, indent);
    out.push('}');
}

fn write_loc_delta_patch_json(patch: &LocDeltaPatch, out: &mut String) {
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", patch.schema_version);
    out.push_str("  \"locale\": ");
    write_json_string(out, &patch.locale);
    out.push_str(",\n");
    out.push_str("  \"base_digest_hex\": ");
    write_json_string(out, &patch.base_digest_hex);
    out.push_str(",\n");
    out.push_str("  \"target_digest_hex\": ");
    write_json_string(out, &patch.target_digest_hex);
    out.push_str(",\n");
    out.push_str("  \"metadata\": {\n");
    out.push_str("    \"domain\": ");
    write_optional_field_delta_json(out, patch.metadata.domain.as_ref());
    out.push_str(",\n");
    out.push_str("    \"author\": ");
    write_optional_field_delta_json(out, patch.metadata.author.as_ref());
    out.push_str(",\n");
    out.push_str("    \"fallback_locale\": ");
    write_optional_field_delta_json(out, patch.metadata.fallback_locale.as_ref());
    out.push_str(",\n");
    match patch.metadata.revision {
        Some(rev) => {
            let _ = writeln!(out, "    \"revision\": {rev},");
        }
        None => out.push_str("    \"revision\": null,\n"),
    }
    out.push_str("    \"added_tags\": ");
    write_string_set_json(out, &patch.metadata.added_tags, 4);
    out.push_str(",\n");
    out.push_str("    \"removed_tags\": ");
    write_string_set_json(out, &patch.metadata.removed_tags, 4);
    out.push_str("\n  },\n");
    out.push_str("  \"operations\": ");
    if patch.operations.is_empty() {
        out.push_str("[]\n");
    } else {
        out.push_str("[\n");
        let total = patch.operations.len();
        for (idx, op) in patch.operations.iter().enumerate() {
            write_json_indent(out, 4);
            out.push_str("{\n");
            match op {
                LocDeltaOp::Add { key, entry } => {
                    out.push_str("      \"kind\": \"add\",\n");
                    out.push_str("      \"key\": ");
                    write_json_string(out, key);
                    out.push_str(",\n");
                    out.push_str("      \"entry\": {\n");
                    out.push_str("        \"text\": ");
                    write_json_string(out, &entry.text);
                    out.push_str(",\n");
                    out.push_str("        \"plurals\": ");
                    write_string_map_json(out, &entry.plurals, 8);
                    out.push_str(",\n");
                    out.push_str("        \"variants\": ");
                    write_string_map_json(out, &entry.variants, 8);
                    out.push_str(",\n");
                    out.push_str("        \"context\": ");
                    match &entry.context {
                        Some(ctx) => write_json_string(out, ctx),
                        None => out.push_str("null"),
                    }
                    out.push_str("\n      }\n");
                }
                LocDeltaOp::Modify { key, changes } => {
                    out.push_str("      \"kind\": \"modify\",\n");
                    out.push_str("      \"key\": ");
                    write_json_string(out, key);
                    out.push_str(",\n");
                    out.push_str("      \"changes\": {\n");
                    out.push_str("        \"text\": ");
                    match &changes.text {
                        Some(text) => write_json_string(out, text),
                        None => out.push_str("null"),
                    }
                    out.push_str(",\n");
                    out.push_str("        \"context\": ");
                    write_optional_field_delta_json(out, changes.context.as_ref());
                    out.push_str(",\n");
                    out.push_str("        \"upsert_plurals\": ");
                    write_string_map_json(out, &changes.upsert_plurals, 8);
                    out.push_str(",\n");
                    out.push_str("        \"remove_plurals\": ");
                    write_string_set_json(out, &changes.remove_plurals, 8);
                    out.push_str(",\n");
                    out.push_str("        \"upsert_variants\": ");
                    write_string_map_json(out, &changes.upsert_variants, 8);
                    out.push_str(",\n");
                    out.push_str("        \"remove_variants\": ");
                    write_string_set_json(out, &changes.remove_variants, 8);
                    out.push_str("\n      }\n");
                }
                LocDeltaOp::Remove { key } => {
                    out.push_str("      \"kind\": \"remove\",\n");
                    out.push_str("      \"key\": ");
                    write_json_string(out, key);
                    out.push('\n');
                }
            }
            write_json_indent(out, 4);
            out.push('}');
            if idx + 1 < total {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ]\n");
    }
    out.push_str("}\n");
}

fn optional_field_delta_to_json_value(delta: Option<&LocOptionalFieldDelta>) -> JsonValue {
    match delta {
        None => JsonValue::Null,
        Some(LocOptionalFieldDelta::Set(val)) => {
            JsonValue::object([("set", JsonValue::string(val))])
        }
        Some(LocOptionalFieldDelta::Clear) => JsonValue::object([("clear", JsonValue::Bool(true))]),
    }
}

fn metadata_delta_to_json_value(metadata: &LocMetadataDelta) -> JsonValue {
    JsonValue::object([
        (
            "added_tags",
            JsonValue::Array(metadata.added_tags.iter().map(JsonValue::string).collect()),
        ),
        (
            "author",
            optional_field_delta_to_json_value(metadata.author.as_ref()),
        ),
        (
            "domain",
            optional_field_delta_to_json_value(metadata.domain.as_ref()),
        ),
        (
            "fallback_locale",
            optional_field_delta_to_json_value(metadata.fallback_locale.as_ref()),
        ),
        (
            "removed_tags",
            JsonValue::Array(
                metadata
                    .removed_tags
                    .iter()
                    .map(JsonValue::string)
                    .collect(),
            ),
        ),
        (
            "revision",
            match metadata.revision {
                Some(rev) => JsonValue::U64(rev),
                None => JsonValue::Null,
            },
        ),
    ])
}

fn delta_op_to_json_value(op: &LocDeltaOp) -> JsonValue {
    match op {
        LocDeltaOp::Add { key, entry } => {
            let entry_val = JsonValue::object([
                (
                    "context",
                    match &entry.context {
                        Some(ctx) => JsonValue::string(ctx),
                        None => JsonValue::Null,
                    },
                ),
                (
                    "plurals",
                    JsonValue::object(
                        entry
                            .plurals
                            .iter()
                            .map(|(k, v)| (k.clone(), JsonValue::string(v))),
                    ),
                ),
                ("text", JsonValue::string(&entry.text)),
                (
                    "variants",
                    JsonValue::object(
                        entry
                            .variants
                            .iter()
                            .map(|(k, v)| (k.clone(), JsonValue::string(v))),
                    ),
                ),
            ]);
            JsonValue::object([
                ("entry", entry_val),
                ("key", JsonValue::string(key)),
                ("kind", JsonValue::string("add")),
            ])
        }
        LocDeltaOp::Modify { key, changes } => {
            let changes_val = JsonValue::object([
                (
                    "context",
                    optional_field_delta_to_json_value(changes.context.as_ref()),
                ),
                (
                    "remove_plurals",
                    JsonValue::Array(
                        changes
                            .remove_plurals
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                (
                    "remove_variants",
                    JsonValue::Array(
                        changes
                            .remove_variants
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                (
                    "text",
                    match &changes.text {
                        Some(text) => JsonValue::string(text),
                        None => JsonValue::Null,
                    },
                ),
                (
                    "upsert_plurals",
                    JsonValue::object(
                        changes
                            .upsert_plurals
                            .iter()
                            .map(|(k, v)| (k.clone(), JsonValue::string(v))),
                    ),
                ),
                (
                    "upsert_variants",
                    JsonValue::object(
                        changes
                            .upsert_variants
                            .iter()
                            .map(|(k, v)| (k.clone(), JsonValue::string(v))),
                    ),
                ),
            ]);
            JsonValue::object([
                ("changes", changes_val),
                ("key", JsonValue::string(key)),
                ("kind", JsonValue::string("modify")),
            ])
        }
        LocDeltaOp::Remove { key } => JsonValue::object([
            ("key", JsonValue::string(key)),
            ("kind", JsonValue::string("remove")),
        ]),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RonValue {
    U64(u64),
    String(String),
    List(Vec<RonValue>),
    Map(BTreeMap<String, RonValue>),
    Struct(BTreeMap<String, RonValue>),
    EnumUnit(String),
    EnumTuple(String, Vec<RonValue>),
    EnumStruct(String, BTreeMap<String, RonValue>),
}

struct RonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    max_depth: usize,
}

impl<'a> RonParser<'a> {
    const fn new(src: &'a str, max_depth: usize) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            max_depth,
        }
    }

    fn err(&self, message: impl Into<String>) -> String {
        format!("RON parse error at byte {}: {}", self.pos, message.into())
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace() {
                self.pos += 1;
                continue;
            }
            if b == b'/' && self.pos + 1 < self.bytes.len() {
                if self.bytes[self.pos + 1] == b'/' {
                    self.pos += 2;
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                    continue;
                }
                if self.bytes[self.pos + 1] == b'*' {
                    self.pos += 2;
                    let mut depth = 1_usize;
                    while self.pos < self.bytes.len() && depth > 0 {
                        if self.pos + 1 < self.bytes.len()
                            && self.bytes[self.pos] == b'/'
                            && self.bytes[self.pos + 1] == b'*'
                        {
                            depth += 1;
                            self.pos += 2;
                        } else if self.pos + 1 < self.bytes.len()
                            && self.bytes[self.pos] == b'*'
                            && self.bytes[self.pos + 1] == b'/'
                        {
                            depth -= 1;
                            self.pos += 2;
                        } else {
                            self.pos += 1;
                        }
                    }
                    if depth != 0 {
                        return Err(self.err("unterminated block comment"));
                    }
                    continue;
                }
            }
            break;
        }
        Ok(())
    }

    fn parse_root(&mut self) -> Result<RonValue, String> {
        self.skip_ws_and_comments()?;
        let val = self.parse_value(0)?;
        self.skip_ws_and_comments()?;
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing content after RON root value"));
        }
        Ok(val)
    }

    fn parse_value(&mut self, depth: usize) -> Result<RonValue, String> {
        if depth > self.max_depth {
            return Err(format!(
                "RON nesting depth {depth} exceeds maximum allowed {}",
                self.max_depth
            ));
        }
        self.skip_ws_and_comments()?;
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(self.err("unexpected end of RON input"));
        };
        match b {
            b'"' => self.parse_string().map(RonValue::String),
            b'(' => self.parse_struct_body(depth + 1).map(RonValue::Struct),
            b'[' => self.parse_list(depth + 1),
            b'{' => self.parse_map(depth + 1),
            b'0'..=b'9' => self.parse_u64().map(RonValue::U64),
            b'r' if self.is_raw_string_start() => self.parse_raw_string().map(RonValue::String),
            c if c.is_ascii_alphabetic() || c == b'_' => self.parse_ident_or_enum(depth + 1),
            _ => Err(self.err(format!("unexpected byte 0x{b:02x}"))),
        }
    }

    fn is_raw_string_start(&self) -> bool {
        if self.bytes.get(self.pos) != Some(&b'r') {
            return false;
        }
        let mut idx = self.pos + 1;
        while idx < self.bytes.len() && self.bytes[idx] == b'#' {
            idx += 1;
        }
        idx < self.bytes.len() && self.bytes[idx] == b'"'
    }

    fn parse_raw_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut hashes = 0_usize;
        while self.pos < self.bytes.len() && self.bytes[self.pos] == b'#' {
            hashes += 1;
            self.pos += 1;
        }
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(self.err("expected '\"' in raw string"));
        }
        self.pos += 1;
        let start = self.pos;
        while self.pos < self.bytes.len() {
            if self.bytes[self.pos] == b'"' {
                let mut matched = 0_usize;
                while matched < hashes && self.pos + 1 + matched < self.bytes.len() {
                    if self.bytes[self.pos + 1 + matched] == b'#' {
                        matched += 1;
                    } else {
                        break;
                    }
                }
                if matched == hashes {
                    let text = &self.src[start..self.pos];
                    self.pos += 1 + hashes;
                    return Ok(text.to_owned());
                }
            }
            self.pos += 1;
        }
        Err(self.err("unterminated raw string literal"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(self.err("expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err(self.err("unterminated escape sequence"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'0' => out.push('\0'),
                    b'\'' => out.push('\''),
                    b'x' => {
                        let hex = self.take_ascii_slice(2)?;
                        let byte = u8::from_str_radix(hex, 16)
                            .map_err(|_| self.err("invalid \\xNN escape"))?;
                        out.push(char::from(byte));
                    }
                    b'u' => {
                        if self.bytes.get(self.pos) == Some(&b'{') {
                            self.pos += 1;
                            let start = self.pos;
                            while self.pos < self.bytes.len() && self.bytes[self.pos] != b'}' {
                                self.pos += 1;
                            }
                            if self.bytes.get(self.pos) != Some(&b'}') {
                                return Err(self.err("unterminated \\u{...} escape"));
                            }
                            let hex = &self.src[start..self.pos];
                            self.pos += 1;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| self.err("invalid \\u{...} hex"))?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| self.err("invalid Unicode scalar in \\u{...}"))?;
                            out.push(ch);
                        } else {
                            let hex = self.take_ascii_slice(4)?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| self.err("invalid \\uXXXX hex"))?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| self.err("invalid Unicode scalar in \\uXXXX"))?;
                            out.push(ch);
                        }
                    }
                    _ => {
                        return Err(self.err(format!("unsupported escape `\\{}`", char::from(esc))));
                    }
                }
                continue;
            }
            let remaining = &self.src[self.pos..];
            let Some(ch) = remaining.chars().next() else {
                return Err(self.err("unexpected end of string"));
            };
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err(self.err("unterminated string literal"))
    }

    fn take_ascii_slice(&mut self, len: usize) -> Result<&'a str, String> {
        let end = self.pos.saturating_add(len);
        if end > self.bytes.len() {
            return Err(self.err("truncated escape sequence"));
        }
        let slice = &self.src[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_digit() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        let raw = &self.src[start..self.pos];
        let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
        cleaned
            .parse::<u64>()
            .map_err(|err| self.err(format!("invalid u64 literal `{raw}`: {err}")))
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if start == self.pos {
            return Err(self.err("expected identifier"));
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_ident_or_enum(&mut self, depth: usize) -> Result<RonValue, String> {
        let ident = self.parse_ident()?;
        self.skip_ws_and_comments()?;
        if self.bytes.get(self.pos) != Some(&b'(') {
            return Ok(RonValue::EnumUnit(ident));
        }

        let saved_pos = self.pos;
        self.pos += 1;
        self.skip_ws_and_comments()?;
        if self.bytes.get(self.pos) == Some(&b')') {
            self.pos += 1;
            return Ok(RonValue::EnumTuple(ident, Vec::new()));
        }

        let is_named_struct = self.peek_struct_field();
        self.pos = saved_pos;
        if is_named_struct {
            let fields = self.parse_struct_body(depth)?;
            Ok(RonValue::EnumStruct(ident, fields))
        } else {
            self.pos += 1;
            let mut items = Vec::new();
            loop {
                self.skip_ws_and_comments()?;
                if self.bytes.get(self.pos) == Some(&b')') {
                    self.pos += 1;
                    break;
                }
                let item = self.parse_value(depth)?;
                items.push(item);
                self.skip_ws_and_comments()?;
                match self.bytes.get(self.pos) {
                    Some(&b',') => self.pos += 1,
                    Some(&b')') => {
                        self.pos += 1;
                        break;
                    }
                    _ => return Err(self.err("expected ',' or ')' in tuple variant")),
                }
            }
            Ok(RonValue::EnumTuple(ident, items))
        }
    }

    fn peek_struct_field(&self) -> bool {
        let mut p = self.pos;
        if p >= self.bytes.len() || !(self.bytes[p].is_ascii_alphabetic() || self.bytes[p] == b'_')
        {
            return false;
        }
        while p < self.bytes.len()
            && (self.bytes[p].is_ascii_alphanumeric() || self.bytes[p] == b'_')
        {
            p += 1;
        }
        while p < self.bytes.len() && self.bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        self.bytes.get(p) == Some(&b':')
    }

    fn parse_struct_body(&mut self, depth: usize) -> Result<BTreeMap<String, RonValue>, String> {
        if depth > self.max_depth {
            return Err(format!(
                "RON nesting depth {depth} exceeds maximum allowed {}",
                self.max_depth
            ));
        }
        if self.bytes.get(self.pos) != Some(&b'(') {
            return Err(self.err("expected '(' to start RON struct"));
        }
        self.pos += 1;
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.bytes.get(self.pos) == Some(&b')') {
                self.pos += 1;
                return Ok(fields);
            }
            let key = self.parse_ident()?;
            self.skip_ws_and_comments()?;
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(self.err(format!("expected ':' after field `{key}`")));
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            if fields.insert(key.clone(), value).is_some() {
                return Err(self.err(format!("duplicate RON struct field `{key}`")));
            }
            self.skip_ws_and_comments()?;
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b')') => {
                    self.pos += 1;
                    return Ok(fields);
                }
                _ => return Err(self.err("expected ',' or ')' in RON struct")),
            }
        }
    }

    fn parse_list(&mut self, depth: usize) -> Result<RonValue, String> {
        if depth > self.max_depth {
            return Err(format!(
                "RON nesting depth {depth} exceeds maximum allowed {}",
                self.max_depth
            ));
        }
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.bytes.get(self.pos) == Some(&b']') {
                self.pos += 1;
                return Ok(RonValue::List(items));
            }
            let item = self.parse_value(depth)?;
            items.push(item);
            self.skip_ws_and_comments()?;
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(RonValue::List(items));
                }
                _ => return Err(self.err("expected ',' or ']' in RON list")),
            }
        }
    }

    fn parse_map(&mut self, depth: usize) -> Result<RonValue, String> {
        if depth > self.max_depth {
            return Err(format!(
                "RON nesting depth {depth} exceeds maximum allowed {}",
                self.max_depth
            ));
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.bytes.get(self.pos) == Some(&b'}') {
                self.pos += 1;
                return Ok(RonValue::Map(map));
            }
            let key = self.parse_string()?;
            self.skip_ws_and_comments()?;
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(self.err(format!("expected ':' after map key {key:?}")));
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(self.err(format!("duplicate RON map key {key:?}")));
            }
            self.skip_ws_and_comments()?;
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(RonValue::Map(map));
                }
                _ => return Err(self.err("expected ',' or '}' in RON map")),
            }
        }
    }
}

fn ron_expect_struct<'a>(
    value: &'a RonValue,
    context: &str,
    allowed_fields: &[&str],
) -> Result<&'a BTreeMap<String, RonValue>, String> {
    let fields = match value {
        RonValue::Struct(map) | RonValue::EnumStruct(_, map) => map,
        _ => return Err(format!("{context}: expected RON struct")),
    };
    for key in fields.keys() {
        if !allowed_fields.contains(&key.as_str()) {
            return Err(format!("{context}: unknown field `{key}`"));
        }
    }
    Ok(fields)
}

fn ron_required_u32(
    map: &BTreeMap<String, RonValue>,
    field: &str,
    context: &str,
) -> Result<u32, String> {
    match map.get(field) {
        Some(RonValue::U64(n)) => {
            u32::try_from(*n).map_err(|_| format!("{context}: field `{field}` out of u32 range"))
        }
        _ => Err(format!("{context}: missing or invalid u32 field `{field}`")),
    }
}

fn ron_optional_u64_default(
    map: &BTreeMap<String, RonValue>,
    field: &str,
    context: &str,
) -> Result<u64, String> {
    match map.get(field) {
        None => Ok(0),
        Some(RonValue::U64(n)) => Ok(*n),
        _ => Err(format!("{context}: invalid u64 field `{field}`")),
    }
}

fn ron_optional_option_u64(
    map: &BTreeMap<String, RonValue>,
    field: &str,
    context: &str,
) -> Result<Option<u64>, String> {
    match map.get(field) {
        None => Ok(None),
        Some(RonValue::EnumUnit(name)) if name == "None" => Ok(None),
        Some(RonValue::EnumTuple(name, items)) if name == "Some" && items.len() == 1 => {
            match &items[0] {
                RonValue::U64(n) => Ok(Some(*n)),
                _ => Err(format!(
                    "{context}: expected u64 inside Some(...) for `{field}`"
                )),
            }
        }
        Some(RonValue::U64(n)) => Ok(Some(*n)),
        _ => Err(format!("{context}: invalid Option<u64> field `{field}`")),
    }
}

fn ron_required_string(
    map: &BTreeMap<String, RonValue>,
    field: &str,
    context: &str,
) -> Result<String, String> {
    match map.get(field) {
        Some(RonValue::String(s)) => Ok(s.clone()),
        _ => Err(format!("{context}: missing or non-string field `{field}`")),
    }
}

fn ron_optional_option_string(
    map: &BTreeMap<String, RonValue>,
    field: &str,
    context: &str,
) -> Result<Option<String>, String> {
    match map.get(field) {
        None => Ok(None),
        Some(RonValue::EnumUnit(name)) if name == "None" => Ok(None),
        Some(RonValue::EnumTuple(name, items)) if name == "Some" && items.len() == 1 => {
            match &items[0] {
                RonValue::String(s) => Ok(Some(s.clone())),
                _ => Err(format!(
                    "{context}: expected string inside Some(...) for `{field}`"
                )),
            }
        }
        Some(RonValue::String(s)) => Ok(Some(s.clone())),
        _ => Err(format!("{context}: invalid Option<String> field `{field}`")),
    }
}

fn ron_string_set(
    map: &BTreeMap<String, RonValue>,
    field: &str,
    context: &str,
) -> Result<BTreeSet<String>, String> {
    let Some(val) = map.get(field) else {
        return Ok(BTreeSet::new());
    };
    let RonValue::List(items) = val else {
        return Err(format!("{context}: field `{field}` must be a RON list"));
    };
    let mut set = BTreeSet::new();
    for item in items {
        let RonValue::String(s) = item else {
            return Err(format!("{context}: non-string element in `{field}`"));
        };
        set.insert(s.clone());
    }
    Ok(set)
}

fn ron_string_map(
    map: &BTreeMap<String, RonValue>,
    field: &str,
    context: &str,
) -> Result<BTreeMap<String, String>, String> {
    let Some(val) = map.get(field) else {
        return Ok(BTreeMap::new());
    };
    let RonValue::Map(entries) = val else {
        return Err(format!("{context}: field `{field}` must be a RON map"));
    };
    let mut out = BTreeMap::new();
    for (k, v) in entries {
        let RonValue::String(s) = v else {
            return Err(format!(
                "{context}: non-string value in `{field}` for {k:?}"
            ));
        };
        out.insert(k.clone(), s.clone());
    }
    Ok(out)
}

fn ron_optional_field_delta(
    map: &BTreeMap<String, RonValue>,
    field: &str,
    context: &str,
) -> Result<Option<LocOptionalFieldDelta>, String> {
    let Some(val) = map.get(field) else {
        return Ok(None);
    };
    match val {
        RonValue::EnumUnit(name) if name == "None" => Ok(None),
        RonValue::EnumTuple(name, items) if name == "Some" && items.len() == 1 => {
            decode_ron_field_delta(&items[0], field, context).map(Some)
        }
        other => decode_ron_field_delta(other, field, context).map(Some),
    }
}

fn decode_ron_field_delta(
    val: &RonValue,
    field: &str,
    context: &str,
) -> Result<LocOptionalFieldDelta, String> {
    match val {
        RonValue::EnumUnit(name) if name == "Clear" => Ok(LocOptionalFieldDelta::Clear),
        RonValue::EnumTuple(name, items) if name == "Set" && items.len() == 1 => match &items[0] {
            RonValue::String(s) => Ok(LocOptionalFieldDelta::Set(s.clone())),
            _ => Err(format!(
                "{context}: expected string inside Set(...) for `{field}`"
            )),
        },
        _ => Err(format!(
            "{context}: invalid LocOptionalFieldDelta for `{field}`"
        )),
    }
}

fn decode_ron_entry(value: &RonValue, context: &str) -> Result<LocRonEntry, String> {
    let fields = ron_expect_struct(value, context, &["text", "plurals", "variants", "context"])?;
    Ok(LocRonEntry {
        text: ron_required_string(fields, "text", context)?,
        plurals: ron_string_map(fields, "plurals", context)?,
        variants: ron_string_map(fields, "variants", context)?,
        context: ron_optional_option_string(fields, "context", context)?,
    })
}

pub fn parse_loc_ron_str(input: &str, context: &str) -> Result<LocRonBundle, String> {
    let mut parser = RonParser::new(input, MAX_I18N_DELTA_NESTING_DEPTH);
    let root = parser.parse_root()?;
    let fields = ron_expect_struct(
        &root,
        context,
        &["schema_version", "locale", "metadata", "entries"],
    )?;
    let schema_version = ron_required_u32(fields, "schema_version", context)?;
    let locale = ron_required_string(fields, "locale", context)?;
    let metadata = if let Some(meta_val) = fields.get("metadata") {
        let meta_fields = ron_expect_struct(
            meta_val,
            context,
            &["domain", "author", "fallback_locale", "revision", "tags"],
        )?;
        LocRonMetadata {
            domain: ron_optional_option_string(meta_fields, "domain", context)?,
            author: ron_optional_option_string(meta_fields, "author", context)?,
            fallback_locale: ron_optional_option_string(meta_fields, "fallback_locale", context)?,
            revision: ron_optional_u64_default(meta_fields, "revision", context)?,
            tags: ron_string_set(meta_fields, "tags", context)?,
        }
    } else {
        LocRonMetadata::default()
    };

    let Some(RonValue::Map(raw_entries)) = fields.get("entries") else {
        return Err(format!("{context}: missing or non-map `entries` field"));
    };
    let mut entries = BTreeMap::new();
    for (k, v) in raw_entries {
        let entry = decode_ron_entry(v, context)?;
        entries.insert(k.clone(), entry);
    }

    let bundle = LocRonBundle {
        schema_version,
        locale,
        metadata,
        entries,
    };
    bundle.validate()?;
    Ok(bundle)
}

fn parse_loc_delta_patch_str(
    input: &str,
    context: &str,
    format: I18nDeltaPatchInputFormat,
) -> Result<LocDeltaPatch, DeltaError> {
    let detected = match format {
        I18nDeltaPatchInputFormat::Auto => {
            if input.trim_start().starts_with('{') {
                I18nDeltaPatchEncoding::Json
            } else {
                I18nDeltaPatchEncoding::Ron
            }
        }
        I18nDeltaPatchInputFormat::Ron => I18nDeltaPatchEncoding::Ron,
        I18nDeltaPatchInputFormat::Json => I18nDeltaPatchEncoding::Json,
    };

    let patch = match detected {
        I18nDeltaPatchEncoding::Ron => parse_loc_delta_patch_ron_str(input, context)?,
        I18nDeltaPatchEncoding::Json => parse_loc_delta_patch_json_str(input, context)?,
    };
    patch.validate()?;
    Ok(patch)
}

fn parse_loc_delta_patch_ron_str(input: &str, context: &str) -> Result<LocDeltaPatch, DeltaError> {
    let mut parser = RonParser::new(input, MAX_I18N_DELTA_NESTING_DEPTH);
    let root = parser.parse_root().map_err(|msg| {
        DeltaError::new(
            DeltaFailureKind::Failed,
            "LOC_DELTA_RON_CODEC_ERROR",
            format!("{context}: {msg}"),
        )
    })?;
    let map_err =
        |msg: String| DeltaError::new(DeltaFailureKind::Failed, "LOC_DELTA_RON_CODEC_ERROR", msg);
    let fields = ron_expect_struct(
        &root,
        context,
        &[
            "schema_version",
            "locale",
            "base_digest_hex",
            "target_digest_hex",
            "metadata",
            "operations",
        ],
    )
    .map_err(map_err)?;

    let schema_version = ron_required_u32(fields, "schema_version", context).map_err(map_err)?;
    let locale = ron_required_string(fields, "locale", context).map_err(map_err)?;
    let base_digest_hex =
        ron_required_string(fields, "base_digest_hex", context).map_err(map_err)?;
    let target_digest_hex =
        ron_required_string(fields, "target_digest_hex", context).map_err(map_err)?;

    let metadata = if let Some(meta_val) = fields.get("metadata") {
        let meta_fields = ron_expect_struct(
            meta_val,
            context,
            &[
                "domain",
                "author",
                "fallback_locale",
                "revision",
                "added_tags",
                "removed_tags",
            ],
        )
        .map_err(map_err)?;
        LocMetadataDelta {
            domain: ron_optional_field_delta(meta_fields, "domain", context).map_err(map_err)?,
            author: ron_optional_field_delta(meta_fields, "author", context).map_err(map_err)?,
            fallback_locale: ron_optional_field_delta(meta_fields, "fallback_locale", context)
                .map_err(map_err)?,
            revision: ron_optional_option_u64(meta_fields, "revision", context).map_err(map_err)?,
            added_tags: ron_string_set(meta_fields, "added_tags", context).map_err(map_err)?,
            removed_tags: ron_string_set(meta_fields, "removed_tags", context).map_err(map_err)?,
        }
    } else {
        LocMetadataDelta::default()
    };

    let Some(RonValue::List(ops_list)) = fields.get("operations") else {
        return Err(map_err(format!(
            "{context}: missing or non-list `operations` field"
        )));
    };
    let mut operations = Vec::with_capacity(ops_list.len());
    for op_val in ops_list {
        let RonValue::EnumStruct(variant, op_fields) = op_val else {
            return Err(map_err(format!(
                "{context}: expected Add/Modify/Remove enum struct in `operations`"
            )));
        };
        match variant.as_str() {
            "Add" => {
                for k in op_fields.keys() {
                    if k != "key" && k != "entry" {
                        return Err(map_err(format!("{context}: unknown field `{k}` in Add")));
                    }
                }
                let key = ron_required_string(op_fields, "key", context).map_err(map_err)?;
                let Some(entry_val) = op_fields.get("entry") else {
                    return Err(map_err(format!("{context}: Add missing `entry`")));
                };
                let entry = decode_ron_entry(entry_val, context).map_err(map_err)?;
                operations.push(LocDeltaOp::Add { key, entry });
            }
            "Modify" => {
                for k in op_fields.keys() {
                    if k != "key" && k != "changes" {
                        return Err(map_err(format!("{context}: unknown field `{k}` in Modify")));
                    }
                }
                let key = ron_required_string(op_fields, "key", context).map_err(map_err)?;
                let Some(changes_val) = op_fields.get("changes") else {
                    return Err(map_err(format!("{context}: Modify missing `changes`")));
                };
                let changes_fields = ron_expect_struct(
                    changes_val,
                    context,
                    &[
                        "text",
                        "context",
                        "upsert_plurals",
                        "remove_plurals",
                        "upsert_variants",
                        "remove_variants",
                    ],
                )
                .map_err(map_err)?;
                let changes = LocEntryModification {
                    text: ron_optional_option_string(changes_fields, "text", context)
                        .map_err(map_err)?,
                    context: ron_optional_field_delta(changes_fields, "context", context)
                        .map_err(map_err)?,
                    upsert_plurals: ron_string_map(changes_fields, "upsert_plurals", context)
                        .map_err(map_err)?,
                    remove_plurals: ron_string_set(changes_fields, "remove_plurals", context)
                        .map_err(map_err)?,
                    upsert_variants: ron_string_map(changes_fields, "upsert_variants", context)
                        .map_err(map_err)?,
                    remove_variants: ron_string_set(changes_fields, "remove_variants", context)
                        .map_err(map_err)?,
                };
                operations.push(LocDeltaOp::Modify { key, changes });
            }
            "Remove" => {
                for k in op_fields.keys() {
                    if k != "key" {
                        return Err(map_err(format!("{context}: unknown field `{k}` in Remove")));
                    }
                }
                let key = ron_required_string(op_fields, "key", context).map_err(map_err)?;
                operations.push(LocDeltaOp::Remove { key });
            }
            other => {
                return Err(map_err(format!(
                    "{context}: unknown delta operation variant `{other}`"
                )));
            }
        }
    }

    Ok(LocDeltaPatch {
        schema_version,
        locale,
        base_digest_hex,
        target_digest_hex,
        metadata,
        operations,
    })
}

fn parse_loc_rollback_journal_ron_str(
    input: &str,
    context: &str,
) -> Result<LocRollbackJournal, DeltaError> {
    let mut parser = RonParser::new(input, MAX_I18N_DELTA_NESTING_DEPTH);
    let root = parser.parse_root().map_err(|msg| {
        let mut err = DeltaError::new(
            DeltaFailureKind::RecoveryFailed,
            "LOC_DELTA_ROLLBACK_FAILED",
            format!("{context}: {msg}"),
        );
        err.journal_path = Some(context.to_owned());
        err
    })?;
    let map_err = |msg: String| {
        let mut err = DeltaError::new(
            DeltaFailureKind::RecoveryFailed,
            "LOC_DELTA_ROLLBACK_FAILED",
            msg,
        );
        err.journal_path = Some(context.to_owned());
        err
    };

    let fields = ron_expect_struct(
        &root,
        context,
        &[
            "schema_version",
            "state",
            "locale",
            "target_path",
            "base_digest_hex",
            "target_digest_hex",
            "patch_digest_hex",
            "backup_content",
            "failure_reason",
        ],
    )
    .map_err(map_err)?;

    let schema_version = ron_required_u32(fields, "schema_version", context).map_err(map_err)?;
    let state = match fields.get("state") {
        Some(RonValue::EnumUnit(s)) if s == "Prepared" => LocRollbackJournalState::Prepared,
        Some(RonValue::EnumUnit(s)) if s == "Committed" => LocRollbackJournalState::Committed,
        Some(RonValue::EnumUnit(s)) if s == "RolledBack" => LocRollbackJournalState::RolledBack,
        _ => {
            return Err(map_err(format!(
                "{context}: missing or invalid rollback journal `state`"
            )));
        }
    };
    let locale = ron_required_string(fields, "locale", context).map_err(map_err)?;
    let target_path = ron_required_string(fields, "target_path", context).map_err(map_err)?;
    let base_digest_hex =
        ron_required_string(fields, "base_digest_hex", context).map_err(map_err)?;
    let target_digest_hex =
        ron_required_string(fields, "target_digest_hex", context).map_err(map_err)?;
    let patch_digest_hex =
        ron_required_string(fields, "patch_digest_hex", context).map_err(map_err)?;
    let backup_content = ron_required_string(fields, "backup_content", context).map_err(map_err)?;
    let failure_reason =
        ron_optional_option_string(fields, "failure_reason", context).map_err(map_err)?;

    let journal = LocRollbackJournal {
        schema_version,
        state,
        locale,
        target_path,
        base_digest_hex,
        target_digest_hex,
        patch_digest_hex,
        backup_content,
        failure_reason,
    };
    journal.validate(context)?;
    Ok(journal)
}

fn json_err(context: &str, message: impl Into<String>) -> DeltaError {
    DeltaError::new(
        DeltaFailureKind::Failed,
        "LOC_DELTA_JSON_CODEC_ERROR",
        format!("{context}: {}", message.into()),
    )
}

fn json_expect_obj<'a>(
    value: &'a ParsedJson,
    context: &str,
    allowed: &[&str],
) -> Result<&'a BTreeMap<String, ParsedJson>, DeltaError> {
    let Ok(map) = value.as_object() else {
        return Err(json_err(context, "expected JSON object"));
    };
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(context, format!("unknown JSON field {key:?}")));
        }
    }
    Ok(map)
}

fn json_required_str(
    map: &BTreeMap<String, ParsedJson>,
    field: &str,
    context: &str,
) -> Result<String, DeltaError> {
    match map.get(field).and_then(|v| v.as_str().ok()) {
        Some(s) => Ok(s.to_owned()),
        None => Err(json_err(
            context,
            format!("missing or non-string field {field:?}"),
        )),
    }
}

fn json_optional_str(
    map: &BTreeMap<String, ParsedJson>,
    field: &str,
    context: &str,
) -> Result<Option<String>, DeltaError> {
    match map.get(field) {
        None | Some(ParsedJson::Null) => Ok(None),
        Some(ParsedJson::String(s)) => Ok(Some(s.clone())),
        _ => Err(json_err(
            context,
            format!("field {field:?} must be string or null"),
        )),
    }
}

fn json_optional_u64(
    map: &BTreeMap<String, ParsedJson>,
    field: &str,
    context: &str,
) -> Result<Option<u64>, DeltaError> {
    match map.get(field) {
        None | Some(ParsedJson::Null) => Ok(None),
        Some(val) => val
            .as_u64()
            .map(Some)
            .map_err(|_| json_err(context, format!("field {field:?} must be u64 or null"))),
    }
}

fn json_string_set(
    map: &BTreeMap<String, ParsedJson>,
    field: &str,
    context: &str,
) -> Result<BTreeSet<String>, DeltaError> {
    let Some(val) = map.get(field) else {
        return Ok(BTreeSet::new());
    };
    let Ok(arr) = val.as_array() else {
        return Err(json_err(context, format!("field {field:?} must be array")));
    };
    let mut set = BTreeSet::new();
    for item in arr {
        let Ok(s) = item.as_str() else {
            return Err(json_err(
                context,
                format!("non-string element in {field:?}"),
            ));
        };
        set.insert(s.to_owned());
    }
    Ok(set)
}

fn json_string_map(
    map: &BTreeMap<String, ParsedJson>,
    field: &str,
    context: &str,
) -> Result<BTreeMap<String, String>, DeltaError> {
    let Some(val) = map.get(field) else {
        return Ok(BTreeMap::new());
    };
    let Ok(obj) = val.as_object() else {
        return Err(json_err(context, format!("field {field:?} must be object")));
    };
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let Ok(s) = v.as_str() else {
            return Err(json_err(
                context,
                format!("non-string value in {field}.{k}"),
            ));
        };
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}

fn json_optional_field_delta(
    map: &BTreeMap<String, ParsedJson>,
    field: &str,
    context: &str,
) -> Result<Option<LocOptionalFieldDelta>, DeltaError> {
    let Some(val) = map.get(field) else {
        return Ok(None);
    };
    if matches!(val, ParsedJson::Null) {
        return Ok(None);
    }
    let obj = json_expect_obj(val, context, &["set", "clear"])?;
    match (obj.get("set"), obj.get("clear")) {
        (Some(ParsedJson::String(s)), None) => Ok(Some(LocOptionalFieldDelta::Set(s.clone()))),
        (None, Some(ParsedJson::Bool(true))) => Ok(Some(LocOptionalFieldDelta::Clear)),
        _ => Err(json_err(
            context,
            format!("field {field:?} must be null, {{\"set\": string}}, or {{\"clear\": true}}"),
        )),
    }
}

fn parse_loc_delta_patch_json_str(input: &str, context: &str) -> Result<LocDeltaPatch, DeltaError> {
    let parsed = ParsedJson::parse(input).map_err(|err| json_err(context, err))?;
    let root = json_expect_obj(
        &parsed,
        context,
        &[
            "schema_version",
            "locale",
            "base_digest_hex",
            "target_digest_hex",
            "metadata",
            "operations",
        ],
    )?;

    let schema_version = root
        .get("schema_version")
        .and_then(|v| v.as_u64().ok())
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| json_err(context, "missing or invalid schema_version"))?;
    let locale = json_required_str(root, "locale", context)?;
    let base_digest_hex = json_required_str(root, "base_digest_hex", context)?;
    let target_digest_hex = json_required_str(root, "target_digest_hex", context)?;

    let metadata = if let Some(meta_val) = root.get("metadata") {
        let meta_obj = json_expect_obj(
            meta_val,
            context,
            &[
                "domain",
                "author",
                "fallback_locale",
                "revision",
                "added_tags",
                "removed_tags",
            ],
        )?;
        LocMetadataDelta {
            domain: json_optional_field_delta(meta_obj, "domain", context)?,
            author: json_optional_field_delta(meta_obj, "author", context)?,
            fallback_locale: json_optional_field_delta(meta_obj, "fallback_locale", context)?,
            revision: json_optional_u64(meta_obj, "revision", context)?,
            added_tags: json_string_set(meta_obj, "added_tags", context)?,
            removed_tags: json_string_set(meta_obj, "removed_tags", context)?,
        }
    } else {
        LocMetadataDelta::default()
    };

    let Some(ops_arr) = root.get("operations").and_then(|v| v.as_array().ok()) else {
        return Err(json_err(context, "missing or non-array operations field"));
    };
    let mut operations = Vec::with_capacity(ops_arr.len());
    for op_val in ops_arr {
        let op_obj = json_expect_obj(op_val, context, &["kind", "key", "entry", "changes"])?;
        let kind = json_required_str(op_obj, "kind", context)?;
        let key = json_required_str(op_obj, "key", context)?;
        match kind.as_str() {
            "add" => {
                if op_obj.contains_key("changes") {
                    return Err(json_err(context, "add operation must not contain changes"));
                }
                let Some(entry_val) = op_obj.get("entry") else {
                    return Err(json_err(context, "add operation requires entry object"));
                };
                let entry_obj = json_expect_obj(
                    entry_val,
                    context,
                    &["text", "plurals", "variants", "context"],
                )?;
                let entry = LocRonEntry {
                    text: json_required_str(entry_obj, "text", context)?,
                    plurals: json_string_map(entry_obj, "plurals", context)?,
                    variants: json_string_map(entry_obj, "variants", context)?,
                    context: json_optional_str(entry_obj, "context", context)?,
                };
                operations.push(LocDeltaOp::Add { key, entry });
            }
            "modify" => {
                if op_obj.contains_key("entry") {
                    return Err(json_err(context, "modify operation must not contain entry"));
                }
                let Some(changes_val) = op_obj.get("changes") else {
                    return Err(json_err(
                        context,
                        "modify operation requires changes object",
                    ));
                };
                let changes_obj = json_expect_obj(
                    changes_val,
                    context,
                    &[
                        "text",
                        "context",
                        "upsert_plurals",
                        "remove_plurals",
                        "upsert_variants",
                        "remove_variants",
                    ],
                )?;
                let changes = LocEntryModification {
                    text: json_optional_str(changes_obj, "text", context)?,
                    context: json_optional_field_delta(changes_obj, "context", context)?,
                    upsert_plurals: json_string_map(changes_obj, "upsert_plurals", context)?,
                    remove_plurals: json_string_set(changes_obj, "remove_plurals", context)?,
                    upsert_variants: json_string_map(changes_obj, "upsert_variants", context)?,
                    remove_variants: json_string_set(changes_obj, "remove_variants", context)?,
                };
                operations.push(LocDeltaOp::Modify { key, changes });
            }
            "remove" => {
                if op_obj.contains_key("entry") || op_obj.contains_key("changes") {
                    return Err(json_err(
                        context,
                        "remove operation must not contain entry or changes",
                    ));
                }
                operations.push(LocDeltaOp::Remove { key });
            }
            other => {
                return Err(json_err(
                    context,
                    format!("unknown delta operation kind {other:?}"),
                ));
            }
        }
    }

    Ok(LocDeltaPatch {
        schema_version,
        locale,
        base_digest_hex,
        target_digest_hex,
        metadata,
        operations,
    })
}
