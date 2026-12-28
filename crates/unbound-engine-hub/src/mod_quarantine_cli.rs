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
    EXIT_IO, EXIT_MOD_QUARANTINE_CONFLICT, EXIT_MOD_QUARANTINE_CORRUPTED,
    EXIT_MOD_QUARANTINE_CRASH_SIMULATED, EXIT_MOD_QUARANTINE_FAILED, EXIT_MOD_QUARANTINE_NOT_FOUND,
    EXIT_MOD_QUARANTINE_RECOVERY_FAILED, EXIT_MOD_QUARANTINE_ROLLED_BACK, EXIT_OK, HubError,
};

pub const MOD_QUARANTINE_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const MOD_QUARANTINE_STORE_SCHEMA_VERSION: u32 = 1;
pub const MOD_QUARANTINE_JOURNAL_SCHEMA_VERSION: u32 = 1;

pub const MOD_QUARANTINE_DIR_NAME: &str = "mod_quarantine";
pub const MOD_QUARANTINE_CATALOG_FILE_NAME: &str = "catalog.ron";
pub const MOD_QUARANTINE_ENTRIES_DIR_NAME: &str = "entries";
pub const MOD_QUARANTINE_JOURNALS_DIR_NAME: &str = "journals";
pub const MOD_QUARANTINE_ENTRY_FILE_EXTENSION: &str = ".quarantine.ron";
pub const MOD_QUARANTINE_JOURNAL_FILE_EXTENSION: &str = ".journal.ron";
pub const MOD_QUARANTINE_SAVE_FILE_EXTENSION: &str = "ubnd";

pub const MOD_QUARANTINE_CATALOG_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-quarantine-catalog:v1\0";
pub const MOD_QUARANTINE_ENTRY_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-quarantine-entry:v1\0";
pub const MOD_QUARANTINE_JOURNAL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-quarantine-journal:v1\0";
pub const MOD_QUARANTINE_ID_DOMAIN: &[u8] = b"unbound-engine-persist:mod-quarantine-id:v1\0";

pub const MAX_MOD_QUARANTINE_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_MOD_QUARANTINE_NESTING_DEPTH: usize = 64;

const DIGEST_HEX_LEN: usize = 64;
const QUARANTINE_ID_HEX_PREFIX_LEN: usize = 16;
const MOD_ID_MIN_LEN: usize = 2;
const MOD_ID_MAX_LEN: usize = 64;
const RON_INDENT: &str = "    ";

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModQuarantineOutputFormat {
    #[default]
    Text,
    Json,
}

impl ModQuarantineOutputFormat {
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
                "invalid output format `{other}` (expected `text` or `json`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModQuarantineCatalogFormat {
    #[default]
    Ron,
    Json,
}

impl ModQuarantineCatalogFormat {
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
                "invalid catalog format `{other}` (expected `ron` or `json`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModQuarantineEntryStatus {
    Quarantined,
    Restored,
}

impl ModQuarantineEntryStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quarantined => "quarantined",
            Self::Restored => "restored",
        }
    }

    #[must_use]
    const fn ron_variant(self) -> &'static str {
        match self {
            Self::Quarantined => "Quarantined",
            Self::Restored => "Restored",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "quarantined" | "Quarantined" => Ok(Self::Quarantined),
            "restored" | "Restored" => Ok(Self::Restored),
            other => Err(format!(
                "invalid quarantine entry status `{other}` (expected `quarantined` or `restored`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum ModQuarantineSaveDecision {
    AllowReadWrite,
    AllowSoftDegraded,
    OpenQuarantineReadOnly,
    #[default]
    BlockAndQuarantine,
}

impl ModQuarantineSaveDecision {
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
    const fn ron_variant(self) -> &'static str {
        match self {
            Self::AllowReadWrite => "AllowReadWrite",
            Self::AllowSoftDegraded => "AllowSoftDegraded",
            Self::OpenQuarantineReadOnly => "OpenQuarantineReadOnly",
            Self::BlockAndQuarantine => "BlockAndQuarantine",
        }
    }

    #[must_use]
    pub const fn requires_quarantine_entry(self) -> bool {
        matches!(
            self,
            Self::OpenQuarantineReadOnly | Self::BlockAndQuarantine
        )
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "allow-read-write" | "allow_read_write" | "AllowReadWrite" => Ok(Self::AllowReadWrite),
            "allow-soft-degraded" | "allow_soft_degraded" | "AllowSoftDegraded" => {
                Ok(Self::AllowSoftDegraded)
            }
            "open-quarantine-read-only"
            | "open_quarantine_read_only"
            | "OpenQuarantineReadOnly" => Ok(Self::OpenQuarantineReadOnly),
            "block-and-quarantine" | "block_and_quarantine" | "BlockAndQuarantine" => {
                Ok(Self::BlockAndQuarantine)
            }
            other => Err(format!(
                "invalid save decision `{other}` (expected `allow-read-write`, `allow-soft-degraded`, `open-quarantine-read-only`, or `block-and-quarantine`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModQuarantineOperation {
    Quarantine,
    Restore,
}

impl ModQuarantineOperation {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quarantine => "quarantine",
            Self::Restore => "restore",
        }
    }

    #[must_use]
    const fn ron_variant(self) -> &'static str {
        match self {
            Self::Quarantine => "Quarantine",
            Self::Restore => "Restore",
        }
    }

    fn parse_ron(raw: &str) -> Result<Self, String> {
        match raw {
            "Quarantine" | "quarantine" => Ok(Self::Quarantine),
            "Restore" | "restore" => Ok(Self::Restore),
            other => Err(format!("invalid quarantine operation `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModQuarantineFaultMode {
    #[default]
    None,
    BeforeTargetWrite,
    AfterTargetWriteBeforeCommit,
    PostWriteVerificationFailure,
    CrashAfterTargetWriteBeforeCommit,
}

impl ModQuarantineFaultMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::BeforeTargetWrite => "before-write",
            Self::AfterTargetWriteBeforeCommit => "after-write",
            Self::PostWriteVerificationFailure => "post-verify",
            Self::CrashAfterTargetWriteBeforeCommit => "crash-after-write",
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
            "crash-after-write" | "crash_after_target_write_before_commit" => {
                Ok(Self::CrashAfterTargetWriteBeforeCommit)
            }
            other => Err(format!(
                "invalid fault mode `{other}` (expected `none`, `before-write`, `after-write`, `post-verify`, or `crash-after-write`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModQuarantineJournalState {
    Prepared,
    Committed,
    RolledBack,
}

impl ModQuarantineJournalState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Committed => "committed",
            Self::RolledBack => "rolled_back",
        }
    }

    #[must_use]
    const fn ron_variant(self) -> &'static str {
        match self {
            Self::Prepared => "Prepared",
            Self::Committed => "Committed",
            Self::RolledBack => "RolledBack",
        }
    }

    fn parse_ron(raw: &str) -> Result<Self, String> {
        match raw {
            "Prepared" | "prepared" => Ok(Self::Prepared),
            "Committed" | "committed" => Ok(Self::Committed),
            "RolledBack" | "rolled_back" => Ok(Self::RolledBack),
            other => Err(format!("invalid journal state `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModQuarantineRecoveryOutcome {
    AlreadyCommitted,
    RolledBackToOriginal,
    DryRunWouldRollBack,
}

impl ModQuarantineRecoveryOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AlreadyCommitted => "already_committed",
            Self::RolledBackToOriginal => "rolled_back_to_original",
            Self::DryRunWouldRollBack => "dry_run_would_roll_back",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineSlotInput {
    pub slot_name: String,
    pub decision: ModQuarantineSaveDecision,
    pub saved_stack_digest_hex: Option<String>,
    pub reason_codes: BTreeSet<String>,
    pub missing_mods: BTreeSet<String>,
    pub downgraded_mods: BTreeSet<String>,
    pub hash_drifted_mods: BTreeSet<String>,
    pub vfs_hash_drifted: bool,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineEntry {
    pub schema_version: u32,
    pub entry_id: String,
    pub slot_name: String,
    pub status: ModQuarantineEntryStatus,
    pub decision: ModQuarantineSaveDecision,
    pub read_only_allowed: bool,
    pub original_slot_rel_path: String,
    pub quarantined_payload_rel_path: String,
    pub original_byte_len: usize,
    pub content_digest_hex: String,
    pub saved_stack_digest_hex: Option<String>,
    pub reason_codes: BTreeSet<String>,
    pub missing_mods: BTreeSet<String>,
    pub downgraded_mods: BTreeSet<String>,
    pub hash_drifted_mods: BTreeSet<String>,
    pub affected_mods: BTreeSet<String>,
    pub vfs_hash_drifted: bool,
    pub logical_sequence: u64,
    pub restored_at_sequence: Option<u64>,
    pub summary: String,
    pub entry_digest: [u8; 32],
    pub entry_digest_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineCatalog {
    pub schema_version: u32,
    pub entries: BTreeMap<String, ModQuarantineEntry>,
    pub total_entries: usize,
    pub active_quarantined_count: usize,
    pub restored_count: usize,
    pub read_only_openable_count: usize,
    pub hard_blocked_count: usize,
    pub catalog_digest: [u8; 32],
    pub catalog_digest_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineRecoveryJournal {
    pub schema_version: u32,
    pub operation: ModQuarantineOperation,
    pub state: ModQuarantineJournalState,
    pub entry_id: String,
    pub slot_name: String,
    pub source_path: String,
    pub destination_path: String,
    pub content_digest_hex: String,
    pub byte_len: usize,
    pub logical_sequence: u64,
    pub remove_source_on_commit: bool,
    pub overwrite_target: bool,
    pub backup_hex: String,
    pub previous_target_backup_hex: Option<String>,
    pub previous_target_digest_hex: Option<String>,
    pub failure_reason: Option<String>,
    pub journal_digest: [u8; 32],
    pub journal_digest_hex: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModQuarantineFilter {
    pub slot_name: Option<String>,
    pub reason_code: Option<String>,
    pub mod_id: Option<String>,
    pub status: Option<ModQuarantineEntryStatus>,
    pub decision: Option<ModQuarantineSaveDecision>,
    pub max_logical_sequence: Option<u64>,
}

impl ModQuarantineFilter {
    #[must_use]
    pub fn matches(&self, entry: &ModQuarantineEntry) -> bool {
        if let Some(slot) = &self.slot_name
            && &entry.slot_name != slot
        {
            return false;
        }
        if let Some(code) = &self.reason_code
            && !entry.reason_codes.contains(code)
        {
            return false;
        }
        if let Some(mod_id) = &self.mod_id
            && !entry.affected_mods.contains(mod_id)
        {
            return false;
        }
        if let Some(status) = self.status
            && entry.status != status
        {
            return false;
        }
        if let Some(decision) = self.decision
            && entry.decision != decision
        {
            return false;
        }
        if let Some(max_seq) = self.max_logical_sequence
            && entry.logical_sequence > max_seq
        {
            return false;
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineArchiveOptions {
    pub save_root: PathBuf,
    pub store_root: Option<PathBuf>,
    pub slots: Vec<ModQuarantineSlotInput>,
    pub input_files: Vec<PathBuf>,
    pub logical_sequence: u64,
    pub remove_source_on_commit: bool,
    pub dry_run: bool,
    pub fault: ModQuarantineFaultMode,
    pub export_catalog_path: Option<PathBuf>,
    pub catalog_format: ModQuarantineCatalogFormat,
    pub format: ModQuarantineOutputFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineArchiveReport {
    pub save_root: String,
    pub store_root: String,
    pub dry_run: bool,
    pub quarantined_entries: BTreeMap<String, ModQuarantineEntry>,
    pub skipped_slots: BTreeSet<String>,
    pub catalog_digest_hex: String,
    pub exported_catalog_path: Option<String>,
    pub catalog_format: ModQuarantineCatalogFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineListOptions {
    pub save_root: Option<PathBuf>,
    pub store_root: Option<PathBuf>,
    pub filter: ModQuarantineFilter,
    pub verify_payloads: bool,
    pub export_catalog_path: Option<PathBuf>,
    pub catalog_format: ModQuarantineCatalogFormat,
    pub format: ModQuarantineOutputFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineListReport {
    pub store_root: String,
    pub catalog: ModQuarantineCatalog,
    pub verified_payload_count: usize,
    pub verify_payloads: bool,
    pub exported_catalog_path: Option<String>,
    pub catalog_format: ModQuarantineCatalogFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineRestoreOptions {
    pub save_root: PathBuf,
    pub store_root: Option<PathBuf>,
    pub entry_id: String,
    pub expected_digest_hex: Option<String>,
    pub logical_sequence: u64,
    pub overwrite_existing: bool,
    pub dry_run: bool,
    pub fault: ModQuarantineFaultMode,
    pub format: ModQuarantineOutputFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineRestoreReport {
    pub save_root: String,
    pub store_root: String,
    pub dry_run: bool,
    pub entry: ModQuarantineEntry,
    pub source_path: String,
    pub destination_path: String,
    pub journal_path: String,
    pub catalog_digest_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineRecoverOptions {
    pub save_root: Option<PathBuf>,
    pub store_root: Option<PathBuf>,
    pub journal_path: Option<PathBuf>,
    pub dry_run: bool,
    pub format: ModQuarantineOutputFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineRecoverItemReport {
    pub outcome: ModQuarantineRecoveryOutcome,
    pub operation: ModQuarantineOperation,
    pub entry_id: String,
    pub slot_name: String,
    pub journal_path: String,
    pub verified_path: String,
    pub verified_digest_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineRecoverReport {
    pub store_root: String,
    pub dry_run: bool,
    pub recovered_items: Vec<ModQuarantineRecoverItemReport>,
    pub catalog_digest_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantinePurgeOptions {
    pub save_root: Option<PathBuf>,
    pub store_root: Option<PathBuf>,
    pub entry_ids: BTreeSet<String>,
    pub expected_digest_hex: Option<String>,
    pub prune_before_sequence: Option<u64>,
    pub include_restored: bool,
    pub max_retained_entries: Option<usize>,
    pub dry_run: bool,
    pub format: ModQuarantineOutputFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantinePurgeReport {
    pub store_root: String,
    pub dry_run: bool,
    pub pruned_entry_ids: BTreeSet<String>,
    pub retained_entry_count: usize,
    pub removed_payload_files: usize,
    pub catalog_digest_hex: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuarantineFailureKind {
    Io,
    NotFound,
    Conflict,
    Corrupted,
    RolledBack,
    CrashSimulated,
    RecoveryFailed,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct QuarantineError {
    kind: QuarantineFailureKind,
    code: &'static str,
    message: String,
    entry_id: Option<String>,
    slot_name: Option<String>,
    journal_path: Option<String>,
    expected_digest: Option<String>,
    actual_digest: Option<String>,
}

impl QuarantineError {
    fn new(kind: QuarantineFailureKind, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            code,
            message: message.into(),
            entry_id: None,
            slot_name: None,
            journal_path: None,
            expected_digest: None,
            actual_digest: None,
        }
    }

    fn io(operation: &'static str, path: &Path, err: &std::io::Error) -> Self {
        Self::new(
            QuarantineFailureKind::Io,
            "MOD_QUARANTINE_IO_ERROR",
            format!(
                "I/O error during {operation} on `{}`: {err}",
                normalize_display_path(path)
            ),
        )
    }

    fn exit_code(&self) -> u8 {
        match self.kind {
            QuarantineFailureKind::Io => EXIT_IO,
            QuarantineFailureKind::NotFound => EXIT_MOD_QUARANTINE_NOT_FOUND,
            QuarantineFailureKind::Conflict => EXIT_MOD_QUARANTINE_CONFLICT,
            QuarantineFailureKind::Corrupted => EXIT_MOD_QUARANTINE_CORRUPTED,
            QuarantineFailureKind::RolledBack => EXIT_MOD_QUARANTINE_ROLLED_BACK,
            QuarantineFailureKind::CrashSimulated => EXIT_MOD_QUARANTINE_CRASH_SIMULATED,
            QuarantineFailureKind::RecoveryFailed => EXIT_MOD_QUARANTINE_RECOVERY_FAILED,
            QuarantineFailureKind::Failed => EXIT_MOD_QUARANTINE_FAILED,
        }
    }

    fn into_hub_error(self, command: &str, format: ModQuarantineOutputFormat) -> HubError {
        let code = self.code;
        let exit_code = self.exit_code();
        let report = match format {
            ModQuarantineOutputFormat::Json => {
                let mut entries: Vec<(&str, JsonValue)> = vec![
                    ("command", JsonValue::string(command)),
                    ("error_code", JsonValue::string(code)),
                    ("exit_code", JsonValue::U64(u64::from(exit_code))),
                    ("message", JsonValue::string(&self.message)),
                    (
                        "schema_version",
                        JsonValue::U64(MOD_QUARANTINE_CLI_JSON_SCHEMA_VERSION),
                    ),
                    ("status", JsonValue::string("failed")),
                ];
                if let Some(entry_id) = &self.entry_id {
                    entries.push(("entry_id", JsonValue::string(entry_id)));
                }
                if let Some(slot_name) = &self.slot_name {
                    entries.push(("slot_name", JsonValue::string(slot_name)));
                }
                if let Some(journal_path) = &self.journal_path {
                    entries.push(("journal_path", JsonValue::string(journal_path)));
                }
                if let Some(expected) = &self.expected_digest {
                    entries.push(("expected_digest", JsonValue::string(expected)));
                }
                if let Some(actual) = &self.actual_digest {
                    entries.push(("actual_digest", JsonValue::string(actual)));
                }
                JsonValue::object(entries).to_pretty_string()
            }
            ModQuarantineOutputFormat::Text => {
                let mut out = format!("{command}: status=failed code={code} {}", self.message);
                if let Some(entry_id) = &self.entry_id {
                    let _ = write!(out, "\nentry_id: {entry_id}");
                }
                if let Some(slot_name) = &self.slot_name {
                    let _ = write!(out, "\nslot_name: {slot_name}");
                }
                if let Some(journal_path) = &self.journal_path {
                    let _ = write!(out, "\njournal_path: {journal_path}");
                }
                if let Some(expected) = &self.expected_digest {
                    let _ = write!(out, "\nexpected_digest: {expected}");
                }
                if let Some(actual) = &self.actual_digest {
                    let _ = write!(out, "\nactual_digest: {actual}");
                }
                out
            }
        };

        match self.kind {
            QuarantineFailureKind::Io => HubError::ModQuarantineFailed {
                code,
                report,
                is_io: true,
            },
            QuarantineFailureKind::NotFound => HubError::ModQuarantineNotFound { code, report },
            QuarantineFailureKind::Conflict => HubError::ModQuarantineConflict { code, report },
            QuarantineFailureKind::Corrupted => HubError::ModQuarantineCorrupted { code, report },
            QuarantineFailureKind::RolledBack => HubError::ModQuarantineRolledBack { code, report },
            QuarantineFailureKind::CrashSimulated => {
                HubError::ModQuarantineCrashSimulated { code, report }
            }
            QuarantineFailureKind::RecoveryFailed => {
                HubError::ModQuarantineRecoveryFailed { code, report }
            }
            QuarantineFailureKind::Failed => HubError::ModQuarantineFailed {
                code,
                report,
                is_io: false,
            },
        }
    }
}

impl fmt::Display for QuarantineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

#[must_use]
pub fn mod_quarantine_usage_text() -> String {
    [
        "USAGE:",
        "  unbound-engine-hub mod-quarantine quarantine --save-root <dir> [--store <dir>] (--slot <slot_name> [--decision open-quarantine-read-only|block-and-quarantine] [--reason <code>]... [--missing-mod <id>]... [--downgraded-mod <id>]... [--hash-drifted-mod <id>]... [--saved-stack-digest <hex64>] [--vfs-hash-drifted] [--summary <text>] | --input <eval.json|eval.ron>...) [--sequence <u64>] [--keep-source] [--dry-run] [--fault none|before-write|after-write|post-verify|crash-after-write] [--export-catalog <path>] [--catalog-format ron|json] [--format text|json] [--json]",
        "  unbound-engine-hub mod-quarantine list (--save-root <dir> | --store <dir>) [--slot <slot_name>] [--reason <code>] [--mod-id <id>] [--status quarantined|restored] [--decision open-quarantine-read-only|block-and-quarantine] [--max-sequence <u64>] [--verify-payloads] [--out <path>] [--catalog-format ron|json] [--format text|json] [--json]",
        "  unbound-engine-hub mod-quarantine restore --save-root <dir> [--store <dir>] (--entry <entry_id> | <entry_id>) [--expected-digest <hex64>] [--sequence <u64>] [--overwrite] [--dry-run] [--fault none|before-write|after-write|post-verify|crash-after-write] [--format text|json] [--json]",
        "  unbound-engine-hub mod-quarantine recover [--save-root <dir>] [--store <dir>] [--journal <path.journal.ron>] [--dry-run] [--format text|json] [--json]",
        "  unbound-engine-hub mod-quarantine purge (--save-root <dir> | --store <dir>) [--entry <entry_id>]... [--expected-digest <hex64>] [--before-sequence <u64>] [--include-restored] [--max-retained <usize>] [--dry-run] [--format text|json] [--json]",
    ]
    .join("\n")
}

#[must_use]
pub fn derive_quarantine_entry_id(
    slot_name: &str,
    content_digest_hex: &str,
    saved_stack_digest_hex: Option<&str>,
    reason_codes: &BTreeSet<String>,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_QUARANTINE_ID_DOMAIN);
    hasher.write_bytes(slot_name.as_bytes());
    hasher.write_bytes(b"\0");
    hasher.write_bytes(content_digest_hex.as_bytes());
    hasher.write_bytes(b"\0");
    if let Some(stack_hex) = saved_stack_digest_hex {
        hasher.write_bytes(stack_hex.as_bytes());
    }
    hasher.write_bytes(b"\0");
    for code in reason_codes {
        hasher.write_bytes(code.as_bytes());
        hasher.write_bytes(b"\x1f");
    }
    let hex = hasher.finalize_hex();
    format!("{slot_name}__{}", &hex[..QUARANTINE_ID_HEX_PREFIX_LEN])
}

impl ModQuarantineEntry {
    pub fn validate(&self) -> Result<(), String> {
        validate_entry_internal(self).map_err(|err| err.to_string())
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::new();
        write_entry_ron(self, &mut out, 0);
        out.push('\n');
        out
    }

    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::new();
        write_entry_json(self, &mut out, 0);
        out.push('\n');
        out
    }
}

impl ModQuarantineCatalog {
    #[must_use]
    pub fn empty() -> Self {
        let mut catalog = Self {
            schema_version: MOD_QUARANTINE_STORE_SCHEMA_VERSION,
            entries: BTreeMap::new(),
            total_entries: 0,
            active_quarantined_count: 0,
            restored_count: 0,
            read_only_openable_count: 0,
            hard_blocked_count: 0,
            catalog_digest: [0u8; 32],
            catalog_digest_hex: String::new(),
        };
        let digest = compute_catalog_digest(&catalog);
        catalog.catalog_digest = digest;
        catalog.catalog_digest_hex = hash_to_hex(&digest);
        catalog
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::new();
        write_catalog_ron(self, &mut out);
        out.push('\n');
        out
    }

    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::new();
        write_catalog_json(self, &mut out);
        out.push('\n');
        out
    }
}

pub(crate) fn run_mod_quarantine_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some(action) = args.first().map(String::as_str) else {
        return Err(HubError::InvalidArguments(format!(
            "missing subcommand for `mod-quarantine`\n\n{}",
            mod_quarantine_usage_text()
        )));
    };
    let rest = &args[1..];
    match action {
        "quarantine" | "archive" => run_quarantine_cmd(rest),
        "list" => run_list_cmd(rest),
        "restore" => run_restore_cmd(rest),
        "recover" => run_recover_cmd(rest),
        "purge" | "prune" => run_purge_cmd(rest),
        "help" | "--help" | "-h" => Ok(mod_quarantine_usage_text()),
        other => Err(HubError::InvalidArguments(format!(
            "unknown `mod-quarantine` subcommand `{other}`\n\n{}",
            mod_quarantine_usage_text()
        ))),
    }
}

pub fn quarantine_slots_cli(
    options: &ModQuarantineArchiveOptions,
) -> Result<ModQuarantineArchiveReport, HubError> {
    quarantine_slots_internal(options)
        .map_err(|err| err.into_hub_error("mod-quarantine quarantine", options.format))
}

pub fn list_quarantine_cli(
    options: &ModQuarantineListOptions,
) -> Result<ModQuarantineListReport, HubError> {
    list_quarantine_internal(options)
        .map_err(|err| err.into_hub_error("mod-quarantine list", options.format))
}

pub fn restore_quarantine_cli(
    options: &ModQuarantineRestoreOptions,
) -> Result<ModQuarantineRestoreReport, HubError> {
    restore_quarantine_internal(options)
        .map_err(|err| err.into_hub_error("mod-quarantine restore", options.format))
}

pub fn recover_quarantine_cli(
    options: &ModQuarantineRecoverOptions,
) -> Result<ModQuarantineRecoverReport, HubError> {
    recover_quarantine_internal(options)
        .map_err(|err| err.into_hub_error("mod-quarantine recover", options.format))
}

pub fn purge_quarantine_cli(
    options: &ModQuarantinePurgeOptions,
) -> Result<ModQuarantinePurgeReport, HubError> {
    purge_quarantine_internal(options)
        .map_err(|err| err.into_hub_error("mod-quarantine purge", options.format))
}

struct StorePaths {
    save_root: Option<PathBuf>,
    store_root: PathBuf,
}

impl StorePaths {
    fn new(save_root: Option<&Path>, store_root: Option<&Path>) -> Result<Self, QuarantineError> {
        let resolved_store = match (save_root, store_root) {
            (_, Some(store)) => store.to_path_buf(),
            (Some(save), None) => save.join(MOD_QUARANTINE_DIR_NAME),
            (None, None) => {
                return Err(QuarantineError::new(
                    QuarantineFailureKind::Failed,
                    "MOD_QUARANTINE_MISSING_STORE",
                    "either `--save-root` or `--store` must be specified",
                ));
            }
        };
        Ok(Self {
            save_root: save_root.map(Path::to_path_buf),
            store_root: resolved_store,
        })
    }

    fn catalog_path(&self) -> PathBuf {
        self.store_root.join(MOD_QUARANTINE_CATALOG_FILE_NAME)
    }

    fn entries_dir(&self) -> PathBuf {
        self.store_root.join(MOD_QUARANTINE_ENTRIES_DIR_NAME)
    }

    fn journals_dir(&self) -> PathBuf {
        self.store_root.join(MOD_QUARANTINE_JOURNALS_DIR_NAME)
    }

    fn slot_path(&self, slot_name: &str) -> Result<PathBuf, QuarantineError> {
        validate_slot_name(slot_name)?;
        let Some(save_root) = &self.save_root else {
            return Err(QuarantineError::new(
                QuarantineFailureKind::Failed,
                "MOD_QUARANTINE_MISSING_SAVE_ROOT",
                "`--save-root` is required to resolve save slot file paths",
            ));
        };
        Ok(save_root.join(format!("{slot_name}.{MOD_QUARANTINE_SAVE_FILE_EXTENSION}")))
    }

    fn entry_payload_path(&self, entry_id: &str) -> Result<PathBuf, QuarantineError> {
        validate_entry_id(entry_id)?;
        Ok(self
            .entries_dir()
            .join(format!("{entry_id}.{MOD_QUARANTINE_SAVE_FILE_EXTENSION}")))
    }

    fn entry_metadata_path(&self, entry_id: &str) -> Result<PathBuf, QuarantineError> {
        validate_entry_id(entry_id)?;
        Ok(self
            .entries_dir()
            .join(format!("{entry_id}{MOD_QUARANTINE_ENTRY_FILE_EXTENSION}")))
    }

    fn journal_path_for(
        &self,
        operation: ModQuarantineOperation,
        entry_id: &str,
    ) -> Result<PathBuf, QuarantineError> {
        validate_entry_id(entry_id)?;
        Ok(self.journals_dir().join(format!(
            "{}_{}{MOD_QUARANTINE_JOURNAL_FILE_EXTENSION}",
            operation.as_str(),
            entry_id
        )))
    }

    fn load_catalog(&self) -> Result<ModQuarantineCatalog, QuarantineError> {
        let path = self.catalog_path();
        if !path.exists() {
            return Ok(ModQuarantineCatalog::empty());
        }
        let raw = read_bounded_bytes(&path, "read_catalog")?;
        let ctx = normalize_display_path(&path);
        let text = std::str::from_utf8(&raw).map_err(|err| {
            QuarantineError::new(
                QuarantineFailureKind::Corrupted,
                "MOD_QUARANTINE_INVALID_UTF8",
                format!(
                    "invalid UTF-8 in `{ctx}` at byte {}: {err}",
                    err.valid_up_to()
                ),
            )
        })?;
        parse_catalog_ron(text, &ctx)
    }

    fn write_catalog_atomic(&self, catalog: &ModQuarantineCatalog) -> Result<(), QuarantineError> {
        validate_catalog_internal(catalog)?;
        let encoded = catalog.to_canonical_ron();
        atomic_write_verified_bytes(
            &self.catalog_path(),
            ".mod-quarantine-catalog-",
            encoded.as_bytes(),
        )
    }

    fn remove_entry_from_catalog_if_present(&self, entry_id: &str) -> Result<(), QuarantineError> {
        if !self.catalog_path().exists() {
            return Ok(());
        }
        let catalog = self.load_catalog()?;
        if !catalog.entries.contains_key(entry_id) {
            return Ok(());
        }
        let mut next = catalog.entries;
        next.remove(entry_id);
        let updated = build_catalog_from_map(next)?;
        self.write_catalog_atomic(&updated)
    }
}

fn quarantine_slots_internal(
    options: &ModQuarantineArchiveOptions,
) -> Result<ModQuarantineArchiveReport, QuarantineError> {
    let store = StorePaths::new(Some(&options.save_root), options.store_root.as_deref())?;

    let mut all_inputs = options.slots.clone();
    for path in &options.input_files {
        let loaded = load_slot_inputs_from_file(path)?;
        all_inputs.extend(loaded);
    }
    if all_inputs.is_empty() {
        return Err(QuarantineError::new(
            QuarantineFailureKind::Failed,
            "MOD_QUARANTINE_NO_INPUTS",
            "no slot inputs provided (use `--slot <name>` or `--input <file>`)",
        ));
    }

    let mut ordered: BTreeMap<String, ModQuarantineSlotInput> = BTreeMap::new();
    for input in all_inputs {
        validate_slot_name(&input.slot_name)?;
        ordered.insert(input.slot_name.clone(), input);
    }

    if options.fault != ModQuarantineFaultMode::None && ordered.len() != 1 {
        return Err(QuarantineError::new(
            QuarantineFailureKind::Failed,
            "MOD_QUARANTINE_FAULT_MULTI_SLOT",
            "fault injection requires exactly one target slot",
        ));
    }

    let is_single_direct = options.input_files.is_empty() && ordered.len() == 1;
    let mut catalog = store.load_catalog()?;
    let mut quarantined_entries = BTreeMap::new();
    let mut skipped_slots = BTreeSet::new();

    for (slot_name, input) in ordered {
        if !input.decision.requires_quarantine_entry() {
            if is_single_direct {
                let mut err = QuarantineError::new(
                    QuarantineFailureKind::Conflict,
                    "MOD_QUARANTINE_NOT_REQUIRED",
                    format!(
                        "slot `{slot_name}` has decision `{}` and does not require quarantine",
                        input.decision.as_str()
                    ),
                );
                err.slot_name = Some(slot_name);
                return Err(err);
            }
            skipped_slots.insert(slot_name);
            continue;
        }

        let source_path = store.slot_path(&slot_name)?;
        if !source_path.exists() {
            let mut err = QuarantineError::new(
                QuarantineFailureKind::NotFound,
                "MOD_QUARANTINE_SLOT_NOT_FOUND",
                format!(
                    "save slot `{slot_name}` not found at `{}`",
                    normalize_display_path(&source_path)
                ),
            );
            err.slot_name = Some(slot_name);
            return Err(err);
        }

        let original_bytes = read_bounded_bytes(&source_path, "read_source_slot")?;
        let content_digest_hex = hash_to_hex(&raw_blake3(&original_bytes));
        let entry = build_entry_from_input(
            &input,
            original_bytes.len(),
            &content_digest_hex,
            options.logical_sequence,
        )?;

        if options.dry_run {
            let mut next_entries = catalog.entries.clone();
            next_entries.insert(entry.entry_id.clone(), entry.clone());
            catalog = build_catalog_from_map(next_entries)?;
            quarantined_entries.insert(entry.entry_id.clone(), entry);
            continue;
        }

        let committed_entry = execute_quarantine_tx(
            &store,
            &entry,
            &source_path,
            &original_bytes,
            options.logical_sequence,
            options.remove_source_on_commit,
            options.fault,
        )?;
        quarantined_entries.insert(committed_entry.entry_id.clone(), committed_entry);
        catalog = store.load_catalog()?;
    }

    let exported_catalog_path = if let Some(export_path) = &options.export_catalog_path {
        if !options.dry_run {
            let rendered = match options.catalog_format {
                ModQuarantineCatalogFormat::Ron => catalog.to_canonical_ron(),
                ModQuarantineCatalogFormat::Json => catalog.to_canonical_json(),
            };
            atomic_write_verified_bytes(
                export_path,
                ".mod-quarantine-export-",
                rendered.as_bytes(),
            )?;
        }
        Some(normalize_display_path(export_path))
    } else {
        None
    };

    Ok(ModQuarantineArchiveReport {
        save_root: normalize_display_path(&options.save_root),
        store_root: normalize_display_path(&store.store_root),
        dry_run: options.dry_run,
        quarantined_entries,
        skipped_slots,
        catalog_digest_hex: catalog.catalog_digest_hex,
        exported_catalog_path,
        catalog_format: options.catalog_format,
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_quarantine_tx(
    store: &StorePaths,
    entry: &ModQuarantineEntry,
    source_path: &Path,
    original_bytes: &[u8],
    logical_sequence: u64,
    remove_source_on_commit: bool,
    fault: ModQuarantineFaultMode,
) -> Result<ModQuarantineEntry, QuarantineError> {
    let destination_path = store.entry_payload_path(&entry.entry_id)?;
    let metadata_path = store.entry_metadata_path(&entry.entry_id)?;
    let journal_path =
        store.journal_path_for(ModQuarantineOperation::Quarantine, &entry.entry_id)?;

    let mut journal = ModQuarantineRecoveryJournal {
        schema_version: MOD_QUARANTINE_JOURNAL_SCHEMA_VERSION,
        operation: ModQuarantineOperation::Quarantine,
        state: ModQuarantineJournalState::Prepared,
        entry_id: entry.entry_id.clone(),
        slot_name: entry.slot_name.clone(),
        source_path: normalize_display_path(source_path),
        destination_path: normalize_display_path(&destination_path),
        content_digest_hex: entry.content_digest_hex.clone(),
        byte_len: original_bytes.len(),
        logical_sequence,
        remove_source_on_commit,
        overwrite_target: true,
        backup_hex: encode_hex(original_bytes),
        previous_target_backup_hex: None,
        previous_target_digest_hex: None,
        failure_reason: None,
        journal_digest: [0u8; 32],
        journal_digest_hex: String::new(),
    };
    refresh_journal_digest(&mut journal);
    write_journal_atomic(&journal_path, &journal)?;

    if fault == ModQuarantineFaultMode::BeforeTargetWrite {
        return rollback_quarantine_tx(
            store,
            source_path,
            &destination_path,
            &metadata_path,
            &journal_path,
            &mut journal,
            original_bytes,
            String::from("fault injected before quarantine payload write"),
        );
    }

    if matches!(
        fault,
        ModQuarantineFaultMode::AfterTargetWriteBeforeCommit
            | ModQuarantineFaultMode::CrashAfterTargetWriteBeforeCommit
    ) {
        let entries_dir = store.entries_dir();
        fs::create_dir_all(&entries_dir)
            .map_err(|err| QuarantineError::io("create_entries_dir", &entries_dir, &err))?;
        let partial_corrupt = b"UBND_PARTIAL_CORRUPT_QUARANTINE";
        let _ = fs::write(&destination_path, partial_corrupt);

        if fault == ModQuarantineFaultMode::CrashAfterTargetWriteBeforeCommit {
            let mut err = QuarantineError::new(
                QuarantineFailureKind::CrashSimulated,
                "MOD_QUARANTINE_CRASH_SIMULATED",
                format!(
                    "simulated crash after partial quarantine payload write for slot `{}` (entry `{}`); prepared journal left at `{}`",
                    entry.slot_name,
                    entry.entry_id,
                    normalize_display_path(&journal_path)
                ),
            );
            err.entry_id = Some(entry.entry_id.clone());
            err.slot_name = Some(entry.slot_name.clone());
            err.journal_path = Some(normalize_display_path(&journal_path));
            return Err(err);
        }

        return rollback_quarantine_tx(
            store,
            source_path,
            &destination_path,
            &metadata_path,
            &journal_path,
            &mut journal,
            original_bytes,
            String::from("fault injected after partial quarantine payload write before commit"),
        );
    }

    if let Err(err) = atomic_write_verified_bytes(
        &destination_path,
        ".mod-quarantine-payload-",
        original_bytes,
    ) {
        return rollback_quarantine_tx(
            store,
            source_path,
            &destination_path,
            &metadata_path,
            &journal_path,
            &mut journal,
            original_bytes,
            format!("atomic payload write failed: {err}"),
        );
    }

    let entry_ron = entry.to_canonical_ron();
    if let Err(err) = atomic_write_verified_bytes(
        &metadata_path,
        ".mod-quarantine-entry-",
        entry_ron.as_bytes(),
    ) {
        return rollback_quarantine_tx(
            store,
            source_path,
            &destination_path,
            &metadata_path,
            &journal_path,
            &mut journal,
            original_bytes,
            format!("atomic entry metadata write failed: {err}"),
        );
    }

    if fault == ModQuarantineFaultMode::PostWriteVerificationFailure {
        return rollback_quarantine_tx(
            store,
            source_path,
            &destination_path,
            &metadata_path,
            &journal_path,
            &mut journal,
            original_bytes,
            String::from("fault injected during post-write quarantine digest verification"),
        );
    }

    if let Err(reason) = verify_file_digest(&destination_path, &entry.content_digest_hex) {
        return rollback_quarantine_tx(
            store,
            source_path,
            &destination_path,
            &metadata_path,
            &journal_path,
            &mut journal,
            original_bytes,
            reason,
        );
    }

    let catalog = store.load_catalog()?;
    let mut next_entries = catalog.entries;
    next_entries.insert(entry.entry_id.clone(), entry.clone());
    let next_catalog = build_catalog_from_map(next_entries)?;
    if let Err(err) = store.write_catalog_atomic(&next_catalog) {
        return rollback_quarantine_tx(
            store,
            source_path,
            &destination_path,
            &metadata_path,
            &journal_path,
            &mut journal,
            original_bytes,
            format!("catalog commit failed: {err}"),
        );
    }

    if remove_source_on_commit && source_path.exists() {
        fs::remove_file(source_path)
            .map_err(|err| QuarantineError::io("remove_original_slot", source_path, &err))?;
    }

    journal.state = ModQuarantineJournalState::Committed;
    journal.failure_reason = None;
    refresh_journal_digest(&mut journal);
    write_journal_atomic(&journal_path, &journal)?;

    Ok(entry.clone())
}

#[allow(clippy::too_many_arguments)]
fn rollback_quarantine_tx(
    store: &StorePaths,
    source_path: &Path,
    destination_path: &Path,
    metadata_path: &Path,
    journal_path: &Path,
    journal: &mut ModQuarantineRecoveryJournal,
    original_bytes: &[u8],
    reason: String,
) -> Result<ModQuarantineEntry, QuarantineError> {
    let journal_display = normalize_display_path(journal_path);
    let _ = remove_if_exists(destination_path)?;
    let _ = remove_if_exists(metadata_path)?;

    atomic_write_verified_bytes(source_path, ".mod-quarantine-rollback-", original_bytes).map_err(
        |err| {
            let mut e = QuarantineError::new(
                QuarantineFailureKind::RecoveryFailed,
                "MOD_QUARANTINE_ROLLBACK_FAILED",
                format!("failed to restore source slot after ({reason}): {err}"),
            );
            e.journal_path = Some(journal_display.clone());
            e
        },
    )?;
    verify_file_digest(source_path, &journal.content_digest_hex).map_err(|verify_err| {
        let mut e = QuarantineError::new(
            QuarantineFailureKind::RecoveryFailed,
            "MOD_QUARANTINE_ROLLBACK_FAILED",
            format!("source slot verification failed after rollback: {verify_err}"),
        );
        e.journal_path = Some(journal_display.clone());
        e
    })?;

    store.remove_entry_from_catalog_if_present(&journal.entry_id)?;

    journal.state = ModQuarantineJournalState::RolledBack;
    journal.failure_reason = Some(reason.clone());
    refresh_journal_digest(journal);
    write_journal_atomic(journal_path, journal)?;

    let mut err = QuarantineError::new(
        QuarantineFailureKind::RolledBack,
        "MOD_QUARANTINE_ROLLED_BACK",
        format!(
            "quarantine transaction for slot `{}` (entry `{}`) rolled back via `{journal_display}`: {reason}",
            journal.slot_name, journal.entry_id
        ),
    );
    err.entry_id = Some(journal.entry_id.clone());
    err.slot_name = Some(journal.slot_name.clone());
    err.journal_path = Some(journal_display);
    Err(err)
}

fn list_quarantine_internal(
    options: &ModQuarantineListOptions,
) -> Result<ModQuarantineListReport, QuarantineError> {
    let store = StorePaths::new(options.save_root.as_deref(), options.store_root.as_deref())?;
    let full_catalog = store.load_catalog()?;

    let filtered_entries: BTreeMap<String, ModQuarantineEntry> = full_catalog
        .entries
        .into_iter()
        .filter(|(_, entry)| options.filter.matches(entry))
        .collect();
    let filtered = build_catalog_from_map(filtered_entries)?;

    let mut verified_payload_count = 0usize;
    if options.verify_payloads {
        for (entry_id, entry) in &filtered.entries {
            let meta_path = store.entry_metadata_path(entry_id)?;
            if !meta_path.exists() {
                let mut err = QuarantineError::new(
                    QuarantineFailureKind::Corrupted,
                    "MOD_QUARANTINE_METADATA_MISSING",
                    format!(
                        "entry metadata file missing for `{entry_id}` at `{}`",
                        normalize_display_path(&meta_path)
                    ),
                );
                err.entry_id = Some(entry_id.clone());
                return Err(err);
            }
            let meta_raw = read_bounded_bytes(&meta_path, "read_entry_metadata")?;
            let meta_ctx = normalize_display_path(&meta_path);
            let meta_text = std::str::from_utf8(&meta_raw).map_err(|err| {
                QuarantineError::new(
                    QuarantineFailureKind::Corrupted,
                    "MOD_QUARANTINE_INVALID_UTF8",
                    format!(
                        "invalid UTF-8 in `{meta_ctx}` at byte {}: {err}",
                        err.valid_up_to()
                    ),
                )
            })?;
            let disk_entry = parse_entry_ron(meta_text, &meta_ctx)?;
            if disk_entry.entry_digest_hex != entry.entry_digest_hex {
                let mut err = QuarantineError::new(
                    QuarantineFailureKind::Corrupted,
                    "MOD_QUARANTINE_DIGEST_MISMATCH",
                    format!(
                        "entry metadata digest mismatch between catalog and `{meta_ctx}` for `{entry_id}`"
                    ),
                );
                err.entry_id = Some(entry_id.clone());
                err.expected_digest = Some(entry.entry_digest_hex.clone());
                err.actual_digest = Some(disk_entry.entry_digest_hex);
                return Err(err);
            }

            if entry.status == ModQuarantineEntryStatus::Quarantined {
                let payload_path = store.entry_payload_path(entry_id)?;
                if !payload_path.exists() {
                    let mut err = QuarantineError::new(
                        QuarantineFailureKind::Corrupted,
                        "MOD_QUARANTINE_PAYLOAD_MISSING",
                        format!(
                            "quarantined payload missing for `{entry_id}` at `{}`",
                            normalize_display_path(&payload_path)
                        ),
                    );
                    err.entry_id = Some(entry_id.clone());
                    return Err(err);
                }
                let payload_bytes = read_bounded_bytes(&payload_path, "read_quarantined_payload")?;
                let actual_digest = hash_to_hex(&raw_blake3(&payload_bytes));
                if payload_bytes.len() != entry.original_byte_len
                    || actual_digest != entry.content_digest_hex
                {
                    let mut err = QuarantineError::new(
                        QuarantineFailureKind::Corrupted,
                        "MOD_QUARANTINE_DIGEST_MISMATCH",
                        format!(
                            "quarantined payload integrity mismatch for `{entry_id}` at `{}`",
                            normalize_display_path(&payload_path)
                        ),
                    );
                    err.entry_id = Some(entry_id.clone());
                    err.expected_digest = Some(entry.content_digest_hex.clone());
                    err.actual_digest = Some(actual_digest);
                    return Err(err);
                }
                verified_payload_count += 1;
            }
        }
    }

    let exported_catalog_path = if let Some(export_path) = &options.export_catalog_path {
        let rendered = match options.catalog_format {
            ModQuarantineCatalogFormat::Ron => filtered.to_canonical_ron(),
            ModQuarantineCatalogFormat::Json => filtered.to_canonical_json(),
        };
        atomic_write_verified_bytes(export_path, ".mod-quarantine-list-", rendered.as_bytes())?;
        Some(normalize_display_path(export_path))
    } else {
        None
    };

    Ok(ModQuarantineListReport {
        store_root: normalize_display_path(&store.store_root),
        catalog: filtered,
        verified_payload_count,
        verify_payloads: options.verify_payloads,
        exported_catalog_path,
        catalog_format: options.catalog_format,
    })
}

fn restore_quarantine_internal(
    options: &ModQuarantineRestoreOptions,
) -> Result<ModQuarantineRestoreReport, QuarantineError> {
    let store = StorePaths::new(Some(&options.save_root), options.store_root.as_deref())?;
    validate_entry_id(&options.entry_id)?;
    if let Some(expected) = &options.expected_digest_hex {
        validate_digest_hex("expected_digest_hex", expected)?;
    }

    let catalog = store.load_catalog()?;
    let Some(existing_entry) = catalog.entries.get(&options.entry_id).cloned() else {
        let mut err = QuarantineError::new(
            QuarantineFailureKind::NotFound,
            "MOD_QUARANTINE_ENTRY_NOT_FOUND",
            format!("quarantine entry `{}` not found", options.entry_id),
        );
        err.entry_id = Some(options.entry_id.clone());
        return Err(err);
    };

    if existing_entry.status != ModQuarantineEntryStatus::Quarantined {
        let mut err = QuarantineError::new(
            QuarantineFailureKind::Conflict,
            "MOD_QUARANTINE_ENTRY_NOT_ACTIVE",
            format!(
                "quarantine entry `{}` is in status `{}` and cannot be restored",
                options.entry_id,
                existing_entry.status.as_str()
            ),
        );
        err.entry_id = Some(options.entry_id.clone());
        err.slot_name = Some(existing_entry.slot_name);
        return Err(err);
    }

    if let Some(expected) = &options.expected_digest_hex
        && expected != &existing_entry.content_digest_hex
    {
        let mut err = QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_DIGEST_MISMATCH",
            format!(
                "expected content digest mismatch for entry `{}`",
                options.entry_id
            ),
        );
        err.entry_id = Some(options.entry_id.clone());
        err.expected_digest = Some(expected.clone());
        err.actual_digest = Some(existing_entry.content_digest_hex);
        return Err(err);
    }

    let source_path = store.entry_payload_path(&options.entry_id)?;
    let destination_path = store.slot_path(&existing_entry.slot_name)?;
    let metadata_path = store.entry_metadata_path(&options.entry_id)?;
    let journal_path =
        store.journal_path_for(ModQuarantineOperation::Restore, &options.entry_id)?;

    if !source_path.exists() {
        let mut err = QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_PAYLOAD_MISSING",
            format!(
                "quarantined payload missing for `{}` at `{}`",
                options.entry_id,
                normalize_display_path(&source_path)
            ),
        );
        err.entry_id = Some(options.entry_id.clone());
        return Err(err);
    }

    let payload_bytes = read_bounded_bytes(&source_path, "read_quarantined_payload")?;
    let actual_digest_hex = hash_to_hex(&raw_blake3(&payload_bytes));
    if actual_digest_hex != existing_entry.content_digest_hex {
        let mut err = QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_DIGEST_MISMATCH",
            format!(
                "quarantined payload digest mismatch for `{}`",
                options.entry_id
            ),
        );
        err.entry_id = Some(options.entry_id.clone());
        err.expected_digest = Some(existing_entry.content_digest_hex);
        err.actual_digest = Some(actual_digest_hex);
        return Err(err);
    }

    let previous_target_bytes = if destination_path.exists() {
        if !options.overwrite_existing {
            let mut err = QuarantineError::new(
                QuarantineFailureKind::Conflict,
                "MOD_QUARANTINE_RESTORE_TARGET_CONFLICT",
                format!(
                    "restore target for slot `{}` already exists at `{}` (pass `--overwrite` to replace)",
                    existing_entry.slot_name,
                    normalize_display_path(&destination_path)
                ),
            );
            err.entry_id = Some(options.entry_id.clone());
            err.slot_name = Some(existing_entry.slot_name);
            return Err(err);
        }
        Some(read_bounded_bytes(
            &destination_path,
            "read_existing_restore_target",
        )?)
    } else {
        None
    };

    let mut updated_entry = existing_entry.clone();
    updated_entry.status = ModQuarantineEntryStatus::Restored;
    updated_entry.restored_at_sequence = Some(options.logical_sequence);
    refresh_entry_digest(&mut updated_entry);

    if options.dry_run {
        let mut next_entries = catalog.entries;
        next_entries.insert(updated_entry.entry_id.clone(), updated_entry.clone());
        let next_catalog = build_catalog_from_map(next_entries)?;
        return Ok(ModQuarantineRestoreReport {
            save_root: normalize_display_path(&options.save_root),
            store_root: normalize_display_path(&store.store_root),
            dry_run: true,
            entry: updated_entry,
            source_path: normalize_display_path(&source_path),
            destination_path: normalize_display_path(&destination_path),
            journal_path: normalize_display_path(&journal_path),
            catalog_digest_hex: next_catalog.catalog_digest_hex,
        });
    }

    let (previous_target_backup_hex, previous_target_digest_hex) = match &previous_target_bytes {
        Some(bytes) => (
            Some(encode_hex(bytes)),
            Some(hash_to_hex(&raw_blake3(bytes))),
        ),
        None => (None, None),
    };

    let mut journal = ModQuarantineRecoveryJournal {
        schema_version: MOD_QUARANTINE_JOURNAL_SCHEMA_VERSION,
        operation: ModQuarantineOperation::Restore,
        state: ModQuarantineJournalState::Prepared,
        entry_id: existing_entry.entry_id.clone(),
        slot_name: existing_entry.slot_name.clone(),
        source_path: normalize_display_path(&source_path),
        destination_path: normalize_display_path(&destination_path),
        content_digest_hex: existing_entry.content_digest_hex.clone(),
        byte_len: payload_bytes.len(),
        logical_sequence: options.logical_sequence,
        remove_source_on_commit: true,
        overwrite_target: options.overwrite_existing,
        backup_hex: encode_hex(&payload_bytes),
        previous_target_backup_hex,
        previous_target_digest_hex,
        failure_reason: None,
        journal_digest: [0u8; 32],
        journal_digest_hex: String::new(),
    };
    refresh_journal_digest(&mut journal);
    write_journal_atomic(&journal_path, &journal)?;

    if options.fault == ModQuarantineFaultMode::BeforeTargetWrite {
        return rollback_restore_tx(
            &source_path,
            &destination_path,
            &journal_path,
            &mut journal,
            &payload_bytes,
            previous_target_bytes.as_deref(),
            String::from("fault injected before restore target write"),
        );
    }

    if matches!(
        options.fault,
        ModQuarantineFaultMode::AfterTargetWriteBeforeCommit
            | ModQuarantineFaultMode::CrashAfterTargetWriteBeforeCommit
    ) {
        if let Some(parent) = destination_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|err| QuarantineError::io("create_restore_parent", parent, &err))?;
        }
        let partial_corrupt = b"UBND_PARTIAL_CORRUPT_RESTORE";
        let _ = fs::write(&destination_path, partial_corrupt);

        if options.fault == ModQuarantineFaultMode::CrashAfterTargetWriteBeforeCommit {
            let mut err = QuarantineError::new(
                QuarantineFailureKind::CrashSimulated,
                "MOD_QUARANTINE_CRASH_SIMULATED",
                format!(
                    "simulated crash after partial restore target write for slot `{}` (entry `{}`); prepared journal left at `{}`",
                    existing_entry.slot_name,
                    existing_entry.entry_id,
                    normalize_display_path(&journal_path)
                ),
            );
            err.entry_id = Some(existing_entry.entry_id);
            err.slot_name = Some(existing_entry.slot_name);
            err.journal_path = Some(normalize_display_path(&journal_path));
            return Err(err);
        }

        return rollback_restore_tx(
            &source_path,
            &destination_path,
            &journal_path,
            &mut journal,
            &payload_bytes,
            previous_target_bytes.as_deref(),
            String::from("fault injected after partial restore target write before commit"),
        );
    }

    if let Err(err) = atomic_write_verified_bytes(
        &destination_path,
        ".mod-quarantine-restore-",
        &payload_bytes,
    ) {
        return rollback_restore_tx(
            &source_path,
            &destination_path,
            &journal_path,
            &mut journal,
            &payload_bytes,
            previous_target_bytes.as_deref(),
            format!("atomic restore write failed: {err}"),
        );
    }

    if options.fault == ModQuarantineFaultMode::PostWriteVerificationFailure {
        return rollback_restore_tx(
            &source_path,
            &destination_path,
            &journal_path,
            &mut journal,
            &payload_bytes,
            previous_target_bytes.as_deref(),
            String::from("fault injected during post-write restore digest verification"),
        );
    }

    if let Err(reason) = verify_file_digest(&destination_path, &existing_entry.content_digest_hex) {
        return rollback_restore_tx(
            &source_path,
            &destination_path,
            &journal_path,
            &mut journal,
            &payload_bytes,
            previous_target_bytes.as_deref(),
            reason,
        );
    }

    let updated_ron = updated_entry.to_canonical_ron();
    if let Err(err) = atomic_write_verified_bytes(
        &metadata_path,
        ".mod-quarantine-entry-",
        updated_ron.as_bytes(),
    ) {
        return rollback_restore_tx(
            &source_path,
            &destination_path,
            &journal_path,
            &mut journal,
            &payload_bytes,
            previous_target_bytes.as_deref(),
            format!("failed to update entry metadata on restore: {err}"),
        );
    }

    let mut next_entries = catalog.entries;
    next_entries.insert(updated_entry.entry_id.clone(), updated_entry.clone());
    let next_catalog = build_catalog_from_map(next_entries)?;
    if let Err(err) = store.write_catalog_atomic(&next_catalog) {
        return rollback_restore_tx(
            &source_path,
            &destination_path,
            &journal_path,
            &mut journal,
            &payload_bytes,
            previous_target_bytes.as_deref(),
            format!("failed to update catalog on restore: {err}"),
        );
    }

    if source_path.exists() {
        fs::remove_file(&source_path)
            .map_err(|err| QuarantineError::io("remove_quarantined_payload", &source_path, &err))?;
    }

    journal.state = ModQuarantineJournalState::Committed;
    journal.failure_reason = None;
    refresh_journal_digest(&mut journal);
    write_journal_atomic(&journal_path, &journal)?;

    Ok(ModQuarantineRestoreReport {
        save_root: normalize_display_path(&options.save_root),
        store_root: normalize_display_path(&store.store_root),
        dry_run: false,
        entry: updated_entry,
        source_path: normalize_display_path(&source_path),
        destination_path: normalize_display_path(&destination_path),
        journal_path: normalize_display_path(&journal_path),
        catalog_digest_hex: next_catalog.catalog_digest_hex,
    })
}

#[allow(clippy::too_many_arguments)]
fn rollback_restore_tx(
    source_path: &Path,
    destination_path: &Path,
    journal_path: &Path,
    journal: &mut ModQuarantineRecoveryJournal,
    payload_bytes: &[u8],
    previous_target_bytes: Option<&[u8]>,
    reason: String,
) -> Result<ModQuarantineRestoreReport, QuarantineError> {
    let journal_display = normalize_display_path(journal_path);
    if let Some(prev_bytes) = previous_target_bytes {
        atomic_write_verified_bytes(
            destination_path,
            ".mod-quarantine-rollback-prev-",
            prev_bytes,
        )
        .map_err(|err| {
            let mut e = QuarantineError::new(
                QuarantineFailureKind::RecoveryFailed,
                "MOD_QUARANTINE_ROLLBACK_FAILED",
                format!("failed to restore previous target slot after ({reason}): {err}"),
            );
            e.journal_path = Some(journal_display.clone());
            e
        })?;
        if let Some(expected_prev_digest) = &journal.previous_target_digest_hex {
            verify_file_digest(destination_path, expected_prev_digest).map_err(|verify_err| {
                let mut e = QuarantineError::new(
                    QuarantineFailureKind::RecoveryFailed,
                    "MOD_QUARANTINE_ROLLBACK_FAILED",
                    format!(
                        "previous target slot verification failed after rollback: {verify_err}"
                    ),
                );
                e.journal_path = Some(journal_display.clone());
                e
            })?;
        }
    } else {
        let _ = remove_if_exists(destination_path)?;
    }

    atomic_write_verified_bytes(source_path, ".mod-quarantine-rollback-src-", payload_bytes)
        .map_err(|err| {
            let mut e = QuarantineError::new(
                QuarantineFailureKind::RecoveryFailed,
                "MOD_QUARANTINE_ROLLBACK_FAILED",
                format!("failed to preserve quarantined payload after ({reason}): {err}"),
            );
            e.journal_path = Some(journal_display.clone());
            e
        })?;
    verify_file_digest(source_path, &journal.content_digest_hex).map_err(|verify_err| {
        let mut e = QuarantineError::new(
            QuarantineFailureKind::RecoveryFailed,
            "MOD_QUARANTINE_ROLLBACK_FAILED",
            format!("quarantined payload verification failed after rollback: {verify_err}"),
        );
        e.journal_path = Some(journal_display.clone());
        e
    })?;

    journal.state = ModQuarantineJournalState::RolledBack;
    journal.failure_reason = Some(reason.clone());
    refresh_journal_digest(journal);
    write_journal_atomic(journal_path, journal)?;

    let mut err = QuarantineError::new(
        QuarantineFailureKind::RolledBack,
        "MOD_QUARANTINE_ROLLED_BACK",
        format!(
            "restore transaction for slot `{}` (entry `{}`) rolled back via `{journal_display}`: {reason}",
            journal.slot_name, journal.entry_id
        ),
    );
    err.entry_id = Some(journal.entry_id.clone());
    err.slot_name = Some(journal.slot_name.clone());
    err.journal_path = Some(journal_display);
    Err(err)
}

fn recover_quarantine_internal(
    options: &ModQuarantineRecoverOptions,
) -> Result<ModQuarantineRecoverReport, QuarantineError> {
    let store_opt = if options.store_root.is_some() || options.save_root.is_some() {
        Some(StorePaths::new(
            options.save_root.as_deref(),
            options.store_root.as_deref(),
        )?)
    } else if let Some(journal_path) = &options.journal_path {
        let inferred_store = journal_path
            .parent()
            .and_then(|parent| {
                if parent
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == MOD_QUARANTINE_JOURNALS_DIR_NAME)
                {
                    parent.parent()
                } else {
                    Some(parent)
                }
            })
            .unwrap_or_else(|| Path::new("."));
        Some(StorePaths::new(None, Some(inferred_store))?)
    } else {
        return Err(QuarantineError::new(
            QuarantineFailureKind::Failed,
            "MOD_QUARANTINE_MISSING_STORE",
            "provide `--journal <path>`, `--save-root <dir>`, or `--store <dir>`",
        ));
    };

    let store = store_opt.expect("store resolved");
    let mut journal_paths = BTreeSet::new();

    if let Some(single_journal) = &options.journal_path {
        if !single_journal.exists() {
            let mut err = QuarantineError::new(
                QuarantineFailureKind::NotFound,
                "MOD_QUARANTINE_JOURNAL_NOT_FOUND",
                format!(
                    "recovery journal not found at `{}`",
                    normalize_display_path(single_journal)
                ),
            );
            err.journal_path = Some(normalize_display_path(single_journal));
            return Err(err);
        }
        journal_paths.insert(single_journal.clone());
    } else {
        let dir = store.journals_dir();
        if dir.exists() {
            for entry in fs::read_dir(&dir)
                .map_err(|err| QuarantineError::io("read_journals_dir", &dir, &err))?
            {
                let entry =
                    entry.map_err(|err| QuarantineError::io("read_journals_entry", &dir, &err))?;
                let path = entry.path();
                if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| name.ends_with(MOD_QUARANTINE_JOURNAL_FILE_EXTENSION))
                {
                    journal_paths.insert(path);
                }
            }
        }
    }

    let mut recovered_items = Vec::with_capacity(journal_paths.len());
    for journal_path in journal_paths {
        recovered_items.push(recover_single_journal(
            &store,
            &journal_path,
            options.dry_run,
        )?);
    }

    let catalog = store.load_catalog()?;
    Ok(ModQuarantineRecoverReport {
        store_root: normalize_display_path(&store.store_root),
        dry_run: options.dry_run,
        recovered_items,
        catalog_digest_hex: catalog.catalog_digest_hex,
    })
}

fn recover_single_journal(
    store: &StorePaths,
    journal_path: &Path,
    dry_run: bool,
) -> Result<ModQuarantineRecoverItemReport, QuarantineError> {
    let raw = read_bounded_bytes(journal_path, "read_recovery_journal")?;
    let journal_ctx = normalize_display_path(journal_path);
    let text = std::str::from_utf8(&raw).map_err(|err| {
        let mut e = QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_INVALID_UTF8",
            format!(
                "invalid UTF-8 in `{journal_ctx}` at byte {}: {err}",
                err.valid_up_to()
            ),
        );
        e.journal_path = Some(journal_ctx.clone());
        e
    })?;
    let mut journal = parse_journal_ron(text, &journal_ctx)?;

    let source_path = PathBuf::from(&journal.source_path);
    let destination_path = PathBuf::from(&journal.destination_path);

    if journal.state == ModQuarantineJournalState::Committed {
        if destination_path.exists() {
            verify_file_digest(&destination_path, &journal.content_digest_hex).map_err(
                |reason| {
                    let mut e = QuarantineError::new(
                        QuarantineFailureKind::RecoveryFailed,
                        "MOD_QUARANTINE_ROLLBACK_FAILED",
                        reason,
                    );
                    e.journal_path = Some(journal_ctx.clone());
                    e.entry_id = Some(journal.entry_id.clone());
                    e
                },
            )?;
        }
        return Ok(ModQuarantineRecoverItemReport {
            outcome: ModQuarantineRecoveryOutcome::AlreadyCommitted,
            operation: journal.operation,
            entry_id: journal.entry_id,
            slot_name: journal.slot_name,
            journal_path: journal_ctx,
            verified_path: normalize_display_path(&destination_path),
            verified_digest_hex: journal.content_digest_hex,
        });
    }

    if dry_run {
        return Ok(ModQuarantineRecoverItemReport {
            outcome: ModQuarantineRecoveryOutcome::DryRunWouldRollBack,
            operation: journal.operation,
            entry_id: journal.entry_id,
            slot_name: journal.slot_name,
            journal_path: journal_ctx,
            verified_path: normalize_display_path(&source_path),
            verified_digest_hex: journal.content_digest_hex,
        });
    }

    let backup_bytes = decode_hex("backup_hex", &journal.backup_hex)?;

    match journal.operation {
        ModQuarantineOperation::Quarantine => {
            atomic_write_verified_bytes(&source_path, ".mod-quarantine-recover-", &backup_bytes)
                .map_err(|err| {
                    let mut e = QuarantineError::new(
                        QuarantineFailureKind::RecoveryFailed,
                        "MOD_QUARANTINE_ROLLBACK_FAILED",
                        err.to_string(),
                    );
                    e.journal_path = Some(journal_ctx.clone());
                    e
                })?;
            verify_file_digest(&source_path, &journal.content_digest_hex).map_err(|reason| {
                let mut e = QuarantineError::new(
                    QuarantineFailureKind::RecoveryFailed,
                    "MOD_QUARANTINE_ROLLBACK_FAILED",
                    reason,
                );
                e.journal_path = Some(journal_ctx.clone());
                e
            })?;

            let _ = remove_if_exists(&destination_path)?;
            if let Ok(meta_path) = store.entry_metadata_path(&journal.entry_id) {
                let _ = remove_if_exists(&meta_path)?;
            }
            store.remove_entry_from_catalog_if_present(&journal.entry_id)?;

            journal.state = ModQuarantineJournalState::RolledBack;
            if journal.failure_reason.is_none() {
                journal.failure_reason = Some(String::from(
                    "recovered from prepared quarantine recovery journal",
                ));
            }
            refresh_journal_digest(&mut journal);
            write_journal_atomic(journal_path, &journal)?;

            Ok(ModQuarantineRecoverItemReport {
                outcome: ModQuarantineRecoveryOutcome::RolledBackToOriginal,
                operation: journal.operation,
                entry_id: journal.entry_id,
                slot_name: journal.slot_name,
                journal_path: journal_ctx,
                verified_path: normalize_display_path(&source_path),
                verified_digest_hex: journal.content_digest_hex,
            })
        }
        ModQuarantineOperation::Restore => {
            atomic_write_verified_bytes(&source_path, ".mod-quarantine-recover-", &backup_bytes)
                .map_err(|err| {
                    let mut e = QuarantineError::new(
                        QuarantineFailureKind::RecoveryFailed,
                        "MOD_QUARANTINE_ROLLBACK_FAILED",
                        err.to_string(),
                    );
                    e.journal_path = Some(journal_ctx.clone());
                    e
                })?;
            verify_file_digest(&source_path, &journal.content_digest_hex).map_err(|reason| {
                let mut e = QuarantineError::new(
                    QuarantineFailureKind::RecoveryFailed,
                    "MOD_QUARANTINE_ROLLBACK_FAILED",
                    reason,
                );
                e.journal_path = Some(journal_ctx.clone());
                e
            })?;

            if let (Some(prev_hex), Some(prev_digest)) = (
                &journal.previous_target_backup_hex,
                &journal.previous_target_digest_hex,
            ) {
                let prev_bytes = decode_hex("previous_target_backup_hex", prev_hex)?;
                atomic_write_verified_bytes(
                    &destination_path,
                    ".mod-quarantine-recover-prev-",
                    &prev_bytes,
                )
                .map_err(|err| {
                    let mut e = QuarantineError::new(
                        QuarantineFailureKind::RecoveryFailed,
                        "MOD_QUARANTINE_ROLLBACK_FAILED",
                        err.to_string(),
                    );
                    e.journal_path = Some(journal_ctx.clone());
                    e
                })?;
                verify_file_digest(&destination_path, prev_digest).map_err(|reason| {
                    let mut e = QuarantineError::new(
                        QuarantineFailureKind::RecoveryFailed,
                        "MOD_QUARANTINE_ROLLBACK_FAILED",
                        reason,
                    );
                    e.journal_path = Some(journal_ctx.clone());
                    e
                })?;
            } else {
                let _ = remove_if_exists(&destination_path)?;
            }

            journal.state = ModQuarantineJournalState::RolledBack;
            if journal.failure_reason.is_none() {
                journal.failure_reason = Some(String::from(
                    "recovered from prepared restore recovery journal",
                ));
            }
            refresh_journal_digest(&mut journal);
            write_journal_atomic(journal_path, &journal)?;

            Ok(ModQuarantineRecoverItemReport {
                outcome: ModQuarantineRecoveryOutcome::RolledBackToOriginal,
                operation: journal.operation,
                entry_id: journal.entry_id,
                slot_name: journal.slot_name,
                journal_path: journal_ctx,
                verified_path: normalize_display_path(&source_path),
                verified_digest_hex: journal.content_digest_hex,
            })
        }
    }
}

fn purge_quarantine_internal(
    options: &ModQuarantinePurgeOptions,
) -> Result<ModQuarantinePurgeReport, QuarantineError> {
    let store = StorePaths::new(options.save_root.as_deref(), options.store_root.as_deref())?;
    let has_policy = !options.entry_ids.is_empty()
        || options.prune_before_sequence.is_some()
        || options.include_restored
        || options.max_retained_entries.is_some();
    if !has_policy {
        return Err(QuarantineError::new(
            QuarantineFailureKind::Failed,
            "MOD_QUARANTINE_EMPTY_PURGE_POLICY",
            "specify at least one purge criterion (`--entry`, `--before-sequence`, `--include-restored`, or `--max-retained`)",
        ));
    }

    if let Some(expected) = &options.expected_digest_hex {
        validate_digest_hex("expected_digest_hex", expected)?;
        if options.entry_ids.len() != 1 {
            return Err(QuarantineError::new(
                QuarantineFailureKind::Failed,
                "MOD_QUARANTINE_EXPECTED_DIGEST_REQUIRES_SINGLE_ENTRY",
                "`--expected-digest` can only be used when purging exactly one `--entry`",
            ));
        }
    }

    for entry_id in &options.entry_ids {
        validate_entry_id(entry_id)?;
    }

    let catalog = store.load_catalog()?;

    for entry_id in &options.entry_ids {
        let Some(entry) = catalog.entries.get(entry_id) else {
            let mut err = QuarantineError::new(
                QuarantineFailureKind::NotFound,
                "MOD_QUARANTINE_ENTRY_NOT_FOUND",
                format!("quarantine entry `{entry_id}` not found"),
            );
            err.entry_id = Some(entry_id.clone());
            return Err(err);
        };
        if let Some(expected) = &options.expected_digest_hex
            && expected != &entry.content_digest_hex
        {
            let mut err = QuarantineError::new(
                QuarantineFailureKind::Corrupted,
                "MOD_QUARANTINE_DIGEST_MISMATCH",
                format!("expected content digest mismatch for entry `{entry_id}`"),
            );
            err.entry_id = Some(entry_id.clone());
            err.expected_digest = Some(expected.clone());
            err.actual_digest = Some(entry.content_digest_hex.clone());
            return Err(err);
        }
    }

    let mut pruned_ids = BTreeSet::new();
    let mut remaining: BTreeMap<String, ModQuarantineEntry> = BTreeMap::new();

    for (entry_id, entry) in catalog.entries {
        let explicit = options.entry_ids.contains(&entry_id);
        let expired_by_seq = options
            .prune_before_sequence
            .is_some_and(|cutoff| entry.logical_sequence < cutoff);
        let expired_by_status =
            options.include_restored && entry.status == ModQuarantineEntryStatus::Restored;
        if explicit || expired_by_seq || expired_by_status {
            pruned_ids.insert(entry_id);
        } else {
            remaining.insert(entry_id, entry);
        }
    }

    if let Some(max_keep) = options.max_retained_entries
        && remaining.len() > max_keep
    {
        let mut order_keys: Vec<(u64, String)> = remaining
            .values()
            .map(|entry| (entry.logical_sequence, entry.entry_id.clone()))
            .collect();
        order_keys.sort();
        let remove_count = remaining.len() - max_keep;
        for (_, id) in order_keys.into_iter().take(remove_count) {
            remaining.remove(&id);
            pruned_ids.insert(id);
        }
    }

    let mut removed_payload_files = 0usize;
    for entry_id in &pruned_ids {
        let payload_path = store.entry_payload_path(entry_id)?;
        if options.dry_run {
            if payload_path.exists() {
                removed_payload_files += 1;
            }
        } else {
            if remove_if_exists(&payload_path)? {
                removed_payload_files += 1;
            }
            let meta_path = store.entry_metadata_path(entry_id)?;
            let _ = remove_if_exists(&meta_path)?;
        }
    }

    let next_catalog = build_catalog_from_map(remaining)?;
    if !options.dry_run {
        store.write_catalog_atomic(&next_catalog)?;
    }

    Ok(ModQuarantinePurgeReport {
        store_root: normalize_display_path(&store.store_root),
        dry_run: options.dry_run,
        pruned_entry_ids: pruned_ids,
        retained_entry_count: next_catalog.total_entries,
        removed_payload_files,
        catalog_digest_hex: next_catalog.catalog_digest_hex,
    })
}

fn run_quarantine_cmd(args: &[String]) -> Result<String, HubError> {
    let mut save_root: Option<PathBuf> = None;
    let mut store_root: Option<PathBuf> = None;
    let mut slot_name: Option<String> = None;
    let mut decision = ModQuarantineSaveDecision::BlockAndQuarantine;
    let mut reason_codes = BTreeSet::new();
    let mut missing_mods = BTreeSet::new();
    let mut downgraded_mods = BTreeSet::new();
    let mut hash_drifted_mods = BTreeSet::new();
    let mut saved_stack_digest_hex: Option<String> = None;
    let mut vfs_hash_drifted = false;
    let mut summary: Option<String> = None;
    let mut input_files: Vec<PathBuf> = Vec::new();
    let mut logical_sequence: u64 = 1;
    let mut remove_source_on_commit = true;
    let mut dry_run = false;
    let mut fault = ModQuarantineFaultMode::None;
    let mut export_catalog_path: Option<PathBuf> = None;
    let mut catalog_format = ModQuarantineCatalogFormat::Ron;
    let mut format = ModQuarantineOutputFormat::Text;

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_quarantine_usage_text());
        } else if arg == "--save-root" {
            save_root = Some(PathBuf::from(next_arg(args, &mut idx, "--save-root")?));
        } else if let Some(val) = arg.strip_prefix("--save-root=") {
            save_root = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--store" {
            store_root = Some(PathBuf::from(next_arg(args, &mut idx, "--store")?));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_root = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--slot" {
            slot_name = Some(next_arg(args, &mut idx, "--slot")?.to_owned());
        } else if let Some(val) = arg.strip_prefix("--slot=") {
            slot_name = Some(val.to_owned());
            idx += 1;
        } else if arg == "--decision" {
            let val = next_arg(args, &mut idx, "--decision")?;
            decision = ModQuarantineSaveDecision::parse(val).map_err(HubError::InvalidArguments)?;
        } else if let Some(val) = arg.strip_prefix("--decision=") {
            decision = ModQuarantineSaveDecision::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--reason" {
            reason_codes.insert(next_arg(args, &mut idx, "--reason")?.to_owned());
        } else if let Some(val) = arg.strip_prefix("--reason=") {
            reason_codes.insert(val.to_owned());
            idx += 1;
        } else if arg == "--missing-mod" {
            missing_mods.insert(next_arg(args, &mut idx, "--missing-mod")?.to_owned());
        } else if let Some(val) = arg.strip_prefix("--missing-mod=") {
            missing_mods.insert(val.to_owned());
            idx += 1;
        } else if arg == "--downgraded-mod" {
            downgraded_mods.insert(next_arg(args, &mut idx, "--downgraded-mod")?.to_owned());
        } else if let Some(val) = arg.strip_prefix("--downgraded-mod=") {
            downgraded_mods.insert(val.to_owned());
            idx += 1;
        } else if arg == "--hash-drifted-mod" {
            hash_drifted_mods.insert(next_arg(args, &mut idx, "--hash-drifted-mod")?.to_owned());
        } else if let Some(val) = arg.strip_prefix("--hash-drifted-mod=") {
            hash_drifted_mods.insert(val.to_owned());
            idx += 1;
        } else if arg == "--saved-stack-digest" {
            saved_stack_digest_hex =
                Some(next_arg(args, &mut idx, "--saved-stack-digest")?.to_owned());
        } else if let Some(val) = arg.strip_prefix("--saved-stack-digest=") {
            saved_stack_digest_hex = Some(val.to_owned());
            idx += 1;
        } else if arg == "--vfs-hash-drifted" {
            vfs_hash_drifted = true;
            idx += 1;
        } else if arg == "--summary" {
            summary = Some(next_arg(args, &mut idx, "--summary")?.to_owned());
        } else if let Some(val) = arg.strip_prefix("--summary=") {
            summary = Some(val.to_owned());
            idx += 1;
        } else if arg == "--input" {
            input_files.push(PathBuf::from(next_arg(args, &mut idx, "--input")?));
        } else if let Some(val) = arg.strip_prefix("--input=") {
            input_files.push(PathBuf::from(val));
            idx += 1;
        } else if arg == "--sequence" {
            let val = next_arg(args, &mut idx, "--sequence")?;
            logical_sequence = parse_u64_arg("--sequence", val)?;
        } else if let Some(val) = arg.strip_prefix("--sequence=") {
            logical_sequence = parse_u64_arg("--sequence", val)?;
            idx += 1;
        } else if arg == "--keep-source" {
            remove_source_on_commit = false;
            idx += 1;
        } else if arg == "--dry-run" {
            dry_run = true;
            idx += 1;
        } else if arg == "--fault" {
            let val = next_arg(args, &mut idx, "--fault")?;
            fault = ModQuarantineFaultMode::parse(val).map_err(HubError::InvalidArguments)?;
        } else if let Some(val) = arg.strip_prefix("--fault=") {
            fault = ModQuarantineFaultMode::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--export-catalog" || arg == "--out" {
            export_catalog_path = Some(PathBuf::from(next_arg(args, &mut idx, arg)?));
        } else if let Some(val) = arg
            .strip_prefix("--export-catalog=")
            .or_else(|| arg.strip_prefix("--out="))
        {
            export_catalog_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--catalog-format" {
            let val = next_arg(args, &mut idx, "--catalog-format")?;
            catalog_format =
                ModQuarantineCatalogFormat::parse(val).map_err(HubError::InvalidArguments)?;
        } else if let Some(val) = arg.strip_prefix("--catalog-format=") {
            catalog_format =
                ModQuarantineCatalogFormat::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--format" {
            let val = next_arg(args, &mut idx, "--format")?;
            format = ModQuarantineOutputFormat::parse(val).map_err(HubError::InvalidArguments)?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = ModQuarantineOutputFormat::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--json" {
            format = ModQuarantineOutputFormat::Json;
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unknown argument `{arg}` for `mod-quarantine quarantine`"
            )));
        }
    }

    let Some(save_root) = save_root else {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--save-root <dir>` for `mod-quarantine quarantine`\n\n{}",
            mod_quarantine_usage_text()
        )));
    };

    let mut slots = Vec::new();
    if let Some(slot_name) = slot_name {
        if reason_codes.is_empty() && decision.requires_quarantine_entry() {
            let default_code = match decision {
                ModQuarantineSaveDecision::OpenQuarantineReadOnly => {
                    "MOD_POLICY_QUARANTINE_READ_ONLY"
                }
                _ => "MOD_POLICY_STRICT_BLOCKED",
            };
            reason_codes.insert(String::from(default_code));
        }
        let resolved_summary = summary
            .unwrap_or_else(|| format!("quarantined slot `{slot_name}` ({})", decision.as_str()));
        slots.push(ModQuarantineSlotInput {
            slot_name,
            decision,
            saved_stack_digest_hex,
            reason_codes,
            missing_mods,
            downgraded_mods,
            hash_drifted_mods,
            vfs_hash_drifted,
            summary: resolved_summary,
        });
    }

    if slots.is_empty() && input_files.is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "either `--slot <slot_name>` or `--input <file>` is required for `mod-quarantine quarantine`\n\n{}",
            mod_quarantine_usage_text()
        )));
    }

    let options = ModQuarantineArchiveOptions {
        save_root,
        store_root,
        slots,
        input_files,
        logical_sequence,
        remove_source_on_commit,
        dry_run,
        fault,
        export_catalog_path,
        catalog_format,
        format,
    };
    let report = quarantine_slots_cli(&options)?;
    Ok(format_archive_report(&report, format))
}

fn run_list_cmd(args: &[String]) -> Result<String, HubError> {
    let mut save_root: Option<PathBuf> = None;
    let mut store_root: Option<PathBuf> = None;
    let mut filter = ModQuarantineFilter::default();
    let mut verify_payloads = false;
    let mut export_catalog_path: Option<PathBuf> = None;
    let mut catalog_format = ModQuarantineCatalogFormat::Ron;
    let mut format = ModQuarantineOutputFormat::Text;

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_quarantine_usage_text());
        } else if arg == "--save-root" {
            save_root = Some(PathBuf::from(next_arg(args, &mut idx, "--save-root")?));
        } else if let Some(val) = arg.strip_prefix("--save-root=") {
            save_root = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--store" {
            store_root = Some(PathBuf::from(next_arg(args, &mut idx, "--store")?));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_root = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--slot" {
            filter.slot_name = Some(next_arg(args, &mut idx, "--slot")?.to_owned());
        } else if let Some(val) = arg.strip_prefix("--slot=") {
            filter.slot_name = Some(val.to_owned());
            idx += 1;
        } else if arg == "--reason" {
            filter.reason_code = Some(next_arg(args, &mut idx, "--reason")?.to_owned());
        } else if let Some(val) = arg.strip_prefix("--reason=") {
            filter.reason_code = Some(val.to_owned());
            idx += 1;
        } else if arg == "--mod-id" {
            filter.mod_id = Some(next_arg(args, &mut idx, "--mod-id")?.to_owned());
        } else if let Some(val) = arg.strip_prefix("--mod-id=") {
            filter.mod_id = Some(val.to_owned());
            idx += 1;
        } else if arg == "--status" {
            let val = next_arg(args, &mut idx, "--status")?;
            filter.status =
                Some(ModQuarantineEntryStatus::parse(val).map_err(HubError::InvalidArguments)?);
        } else if let Some(val) = arg.strip_prefix("--status=") {
            filter.status =
                Some(ModQuarantineEntryStatus::parse(val).map_err(HubError::InvalidArguments)?);
            idx += 1;
        } else if arg == "--decision" {
            let val = next_arg(args, &mut idx, "--decision")?;
            filter.decision =
                Some(ModQuarantineSaveDecision::parse(val).map_err(HubError::InvalidArguments)?);
        } else if let Some(val) = arg.strip_prefix("--decision=") {
            filter.decision =
                Some(ModQuarantineSaveDecision::parse(val).map_err(HubError::InvalidArguments)?);
            idx += 1;
        } else if arg == "--max-sequence" {
            let val = next_arg(args, &mut idx, "--max-sequence")?;
            filter.max_logical_sequence = Some(parse_u64_arg("--max-sequence", val)?);
        } else if let Some(val) = arg.strip_prefix("--max-sequence=") {
            filter.max_logical_sequence = Some(parse_u64_arg("--max-sequence", val)?);
            idx += 1;
        } else if arg == "--verify-payloads" {
            verify_payloads = true;
            idx += 1;
        } else if arg == "--out" || arg == "--export-catalog" {
            export_catalog_path = Some(PathBuf::from(next_arg(args, &mut idx, arg)?));
        } else if let Some(val) = arg
            .strip_prefix("--out=")
            .or_else(|| arg.strip_prefix("--export-catalog="))
        {
            export_catalog_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--catalog-format" {
            let val = next_arg(args, &mut idx, "--catalog-format")?;
            catalog_format =
                ModQuarantineCatalogFormat::parse(val).map_err(HubError::InvalidArguments)?;
        } else if let Some(val) = arg.strip_prefix("--catalog-format=") {
            catalog_format =
                ModQuarantineCatalogFormat::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--format" {
            let val = next_arg(args, &mut idx, "--format")?;
            format = ModQuarantineOutputFormat::parse(val).map_err(HubError::InvalidArguments)?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = ModQuarantineOutputFormat::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--json" {
            format = ModQuarantineOutputFormat::Json;
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unknown argument `{arg}` for `mod-quarantine list`"
            )));
        }
    }

    if save_root.is_none() && store_root.is_none() {
        return Err(HubError::InvalidArguments(format!(
            "either `--save-root <dir>` or `--store <dir>` is required for `mod-quarantine list`\n\n{}",
            mod_quarantine_usage_text()
        )));
    }

    let options = ModQuarantineListOptions {
        save_root,
        store_root,
        filter,
        verify_payloads,
        export_catalog_path,
        catalog_format,
        format,
    };
    let report = list_quarantine_cli(&options)?;
    Ok(format_list_report(&report, format))
}

fn run_restore_cmd(args: &[String]) -> Result<String, HubError> {
    let mut save_root: Option<PathBuf> = None;
    let mut store_root: Option<PathBuf> = None;
    let mut entry_id: Option<String> = None;
    let mut expected_digest_hex: Option<String> = None;
    let mut logical_sequence: u64 = 1;
    let mut overwrite_existing = false;
    let mut dry_run = false;
    let mut fault = ModQuarantineFaultMode::None;
    let mut format = ModQuarantineOutputFormat::Text;

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_quarantine_usage_text());
        } else if arg == "--save-root" {
            save_root = Some(PathBuf::from(next_arg(args, &mut idx, "--save-root")?));
        } else if let Some(val) = arg.strip_prefix("--save-root=") {
            save_root = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--store" {
            store_root = Some(PathBuf::from(next_arg(args, &mut idx, "--store")?));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_root = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--entry" {
            entry_id = Some(next_arg(args, &mut idx, "--entry")?.to_owned());
        } else if let Some(val) = arg.strip_prefix("--entry=") {
            entry_id = Some(val.to_owned());
            idx += 1;
        } else if arg == "--expected-digest" {
            expected_digest_hex = Some(next_arg(args, &mut idx, "--expected-digest")?.to_owned());
        } else if let Some(val) = arg.strip_prefix("--expected-digest=") {
            expected_digest_hex = Some(val.to_owned());
            idx += 1;
        } else if arg == "--sequence" {
            let val = next_arg(args, &mut idx, "--sequence")?;
            logical_sequence = parse_u64_arg("--sequence", val)?;
        } else if let Some(val) = arg.strip_prefix("--sequence=") {
            logical_sequence = parse_u64_arg("--sequence", val)?;
            idx += 1;
        } else if arg == "--overwrite" {
            overwrite_existing = true;
            idx += 1;
        } else if arg == "--dry-run" {
            dry_run = true;
            idx += 1;
        } else if arg == "--fault" {
            let val = next_arg(args, &mut idx, "--fault")?;
            fault = ModQuarantineFaultMode::parse(val).map_err(HubError::InvalidArguments)?;
        } else if let Some(val) = arg.strip_prefix("--fault=") {
            fault = ModQuarantineFaultMode::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--format" {
            let val = next_arg(args, &mut idx, "--format")?;
            format = ModQuarantineOutputFormat::parse(val).map_err(HubError::InvalidArguments)?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = ModQuarantineOutputFormat::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--json" {
            format = ModQuarantineOutputFormat::Json;
            idx += 1;
        } else if !arg.starts_with('-') && entry_id.is_none() {
            entry_id = Some(arg.to_owned());
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unknown argument `{arg}` for `mod-quarantine restore`"
            )));
        }
    }

    let Some(save_root) = save_root else {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--save-root <dir>` for `mod-quarantine restore`\n\n{}",
            mod_quarantine_usage_text()
        )));
    };
    let Some(entry_id) = entry_id else {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--entry <entry_id>` for `mod-quarantine restore`\n\n{}",
            mod_quarantine_usage_text()
        )));
    };

    let options = ModQuarantineRestoreOptions {
        save_root,
        store_root,
        entry_id,
        expected_digest_hex,
        logical_sequence,
        overwrite_existing,
        dry_run,
        fault,
        format,
    };
    let report = restore_quarantine_cli(&options)?;
    Ok(format_restore_report(&report, format))
}

fn run_recover_cmd(args: &[String]) -> Result<String, HubError> {
    let mut save_root: Option<PathBuf> = None;
    let mut store_root: Option<PathBuf> = None;
    let mut journal_path: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut format = ModQuarantineOutputFormat::Text;

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_quarantine_usage_text());
        } else if arg == "--save-root" {
            save_root = Some(PathBuf::from(next_arg(args, &mut idx, "--save-root")?));
        } else if let Some(val) = arg.strip_prefix("--save-root=") {
            save_root = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--store" {
            store_root = Some(PathBuf::from(next_arg(args, &mut idx, "--store")?));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_root = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--journal" {
            journal_path = Some(PathBuf::from(next_arg(args, &mut idx, "--journal")?));
        } else if let Some(val) = arg.strip_prefix("--journal=") {
            journal_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--dry-run" {
            dry_run = true;
            idx += 1;
        } else if arg == "--format" {
            let val = next_arg(args, &mut idx, "--format")?;
            format = ModQuarantineOutputFormat::parse(val).map_err(HubError::InvalidArguments)?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = ModQuarantineOutputFormat::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--json" {
            format = ModQuarantineOutputFormat::Json;
            idx += 1;
        } else if !arg.starts_with('-') && journal_path.is_none() {
            journal_path = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unknown argument `{arg}` for `mod-quarantine recover`"
            )));
        }
    }

    if save_root.is_none() && store_root.is_none() && journal_path.is_none() {
        return Err(HubError::InvalidArguments(format!(
            "provide `--journal <path>`, `--save-root <dir>`, or `--store <dir>` for `mod-quarantine recover`\n\n{}",
            mod_quarantine_usage_text()
        )));
    }

    let options = ModQuarantineRecoverOptions {
        save_root,
        store_root,
        journal_path,
        dry_run,
        format,
    };
    let report = recover_quarantine_cli(&options)?;
    Ok(format_recover_report(&report, format))
}

fn run_purge_cmd(args: &[String]) -> Result<String, HubError> {
    let mut save_root: Option<PathBuf> = None;
    let mut store_root: Option<PathBuf> = None;
    let mut entry_ids = BTreeSet::new();
    let mut expected_digest_hex: Option<String> = None;
    let mut prune_before_sequence: Option<u64> = None;
    let mut include_restored = false;
    let mut max_retained_entries: Option<usize> = None;
    let mut dry_run = false;
    let mut format = ModQuarantineOutputFormat::Text;

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_quarantine_usage_text());
        } else if arg == "--save-root" {
            save_root = Some(PathBuf::from(next_arg(args, &mut idx, "--save-root")?));
        } else if let Some(val) = arg.strip_prefix("--save-root=") {
            save_root = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--store" {
            store_root = Some(PathBuf::from(next_arg(args, &mut idx, "--store")?));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_root = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--entry" {
            entry_ids.insert(next_arg(args, &mut idx, "--entry")?.to_owned());
        } else if let Some(val) = arg.strip_prefix("--entry=") {
            entry_ids.insert(val.to_owned());
            idx += 1;
        } else if arg == "--expected-digest" {
            expected_digest_hex = Some(next_arg(args, &mut idx, "--expected-digest")?.to_owned());
        } else if let Some(val) = arg.strip_prefix("--expected-digest=") {
            expected_digest_hex = Some(val.to_owned());
            idx += 1;
        } else if arg == "--before-sequence" {
            let val = next_arg(args, &mut idx, "--before-sequence")?;
            prune_before_sequence = Some(parse_u64_arg("--before-sequence", val)?);
        } else if let Some(val) = arg.strip_prefix("--before-sequence=") {
            prune_before_sequence = Some(parse_u64_arg("--before-sequence", val)?);
            idx += 1;
        } else if arg == "--include-restored" {
            include_restored = true;
            idx += 1;
        } else if arg == "--max-retained" {
            let val = next_arg(args, &mut idx, "--max-retained")?;
            max_retained_entries = Some(parse_usize_arg("--max-retained", val)?);
        } else if let Some(val) = arg.strip_prefix("--max-retained=") {
            max_retained_entries = Some(parse_usize_arg("--max-retained", val)?);
            idx += 1;
        } else if arg == "--dry-run" {
            dry_run = true;
            idx += 1;
        } else if arg == "--format" {
            let val = next_arg(args, &mut idx, "--format")?;
            format = ModQuarantineOutputFormat::parse(val).map_err(HubError::InvalidArguments)?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = ModQuarantineOutputFormat::parse(val).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--json" {
            format = ModQuarantineOutputFormat::Json;
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unknown argument `{arg}` for `mod-quarantine purge`"
            )));
        }
    }

    if save_root.is_none() && store_root.is_none() {
        return Err(HubError::InvalidArguments(format!(
            "either `--save-root <dir>` or `--store <dir>` is required for `mod-quarantine purge`\n\n{}",
            mod_quarantine_usage_text()
        )));
    }

    let options = ModQuarantinePurgeOptions {
        save_root,
        store_root,
        entry_ids,
        expected_digest_hex,
        prune_before_sequence,
        include_restored,
        max_retained_entries,
        dry_run,
        format,
    };
    let report = purge_quarantine_cli(&options)?;
    Ok(format_purge_report(&report, format))
}

fn next_arg<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, HubError> {
    let Some(val) = args.get(*idx + 1).map(String::as_str) else {
        return Err(HubError::InvalidArguments(format!(
            "missing value for `{flag}`"
        )));
    };
    *idx += 2;
    Ok(val)
}

fn parse_u64_arg(flag: &str, raw: &str) -> Result<u64, HubError> {
    raw.parse::<u64>().map_err(|_| {
        HubError::InvalidArguments(format!("invalid integer value `{raw}` for `{flag}`"))
    })
}

fn parse_usize_arg(flag: &str, raw: &str) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        HubError::InvalidArguments(format!("invalid integer value `{raw}` for `{flag}`"))
    })
}

fn format_archive_report(
    report: &ModQuarantineArchiveReport,
    format: ModQuarantineOutputFormat,
) -> String {
    match format {
        ModQuarantineOutputFormat::Json => {
            let entries_map: BTreeMap<String, JsonValue> = report
                .quarantined_entries
                .iter()
                .map(|(k, v)| (k.clone(), entry_to_json_value(v)))
                .collect();
            let skipped: Vec<JsonValue> =
                report.skipped_slots.iter().map(JsonValue::string).collect();
            JsonValue::object([
                (
                    "catalog_digest_hex",
                    JsonValue::string(&report.catalog_digest_hex),
                ),
                (
                    "catalog_format",
                    JsonValue::string(report.catalog_format.as_str()),
                ),
                ("command", JsonValue::string("mod-quarantine quarantine")),
                ("dry_run", JsonValue::Bool(report.dry_run)),
                ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
                (
                    "exported_catalog_path",
                    report
                        .exported_catalog_path
                        .as_deref()
                        .map_or(JsonValue::Null, JsonValue::string),
                ),
                (
                    "quarantined_count",
                    JsonValue::usize(report.quarantined_entries.len()),
                ),
                ("quarantined_entries", JsonValue::Object(entries_map)),
                ("save_root", JsonValue::string(&report.save_root)),
                (
                    "schema_version",
                    JsonValue::U64(MOD_QUARANTINE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("skipped_slots", JsonValue::Array(skipped)),
                ("status", JsonValue::string("ok")),
                ("store_root", JsonValue::string(&report.store_root)),
            ])
            .to_pretty_string()
        }
        ModQuarantineOutputFormat::Text => {
            let mut lines = Vec::new();
            lines.push(format!(
                "mod-quarantine quarantine: status=ok dry_run={} quarantined={} skipped={}",
                report.dry_run,
                report.quarantined_entries.len(),
                report.skipped_slots.len()
            ));
            lines.push(format!("save_root: {}", report.save_root));
            lines.push(format!("store_root: {}", report.store_root));
            lines.push(format!("catalog_digest_hex: {}", report.catalog_digest_hex));
            if let Some(exported) = &report.exported_catalog_path {
                lines.push(format!(
                    "exported_catalog: {} ({})",
                    exported,
                    report.catalog_format.as_str()
                ));
            }
            for entry in report.quarantined_entries.values() {
                lines.push(format!(
                    "  - entry_id={} slot={} decision={} digest={}",
                    entry.entry_id,
                    entry.slot_name,
                    entry.decision.as_str(),
                    entry.content_digest_hex
                ));
            }
            lines.join("\n")
        }
    }
}

fn format_list_report(
    report: &ModQuarantineListReport,
    format: ModQuarantineOutputFormat,
) -> String {
    match format {
        ModQuarantineOutputFormat::Json => {
            let entries_map: BTreeMap<String, JsonValue> = report
                .catalog
                .entries
                .iter()
                .map(|(k, v)| (k.clone(), entry_to_json_value(v)))
                .collect();
            JsonValue::object([
                (
                    "active_quarantined_count",
                    JsonValue::usize(report.catalog.active_quarantined_count),
                ),
                (
                    "catalog_digest_hex",
                    JsonValue::string(&report.catalog.catalog_digest_hex),
                ),
                (
                    "catalog_format",
                    JsonValue::string(report.catalog_format.as_str()),
                ),
                ("command", JsonValue::string("mod-quarantine list")),
                ("entries", JsonValue::Object(entries_map)),
                ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
                (
                    "exported_catalog_path",
                    report
                        .exported_catalog_path
                        .as_deref()
                        .map_or(JsonValue::Null, JsonValue::string),
                ),
                (
                    "hard_blocked_count",
                    JsonValue::usize(report.catalog.hard_blocked_count),
                ),
                (
                    "read_only_openable_count",
                    JsonValue::usize(report.catalog.read_only_openable_count),
                ),
                (
                    "restored_count",
                    JsonValue::usize(report.catalog.restored_count),
                ),
                (
                    "schema_version",
                    JsonValue::U64(MOD_QUARANTINE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string("ok")),
                ("store_root", JsonValue::string(&report.store_root)),
                (
                    "total_entries",
                    JsonValue::usize(report.catalog.total_entries),
                ),
                (
                    "verified_payload_count",
                    JsonValue::usize(report.verified_payload_count),
                ),
                ("verify_payloads", JsonValue::Bool(report.verify_payloads)),
            ])
            .to_pretty_string()
        }
        ModQuarantineOutputFormat::Text => {
            let mut lines = Vec::new();
            lines.push(format!(
                "mod-quarantine list: status=ok total={} active={} restored={} verified_payloads={}",
                report.catalog.total_entries,
                report.catalog.active_quarantined_count,
                report.catalog.restored_count,
                report.verified_payload_count
            ));
            lines.push(format!("store_root: {}", report.store_root));
            lines.push(format!(
                "catalog_digest_hex: {}",
                report.catalog.catalog_digest_hex
            ));
            if let Some(exported) = &report.exported_catalog_path {
                lines.push(format!(
                    "exported_catalog: {} ({})",
                    exported,
                    report.catalog_format.as_str()
                ));
            }
            for entry in report.catalog.entries.values() {
                lines.push(format!(
                    "  - entry_id={} slot={} status={} decision={} seq={} digest={}",
                    entry.entry_id,
                    entry.slot_name,
                    entry.status.as_str(),
                    entry.decision.as_str(),
                    entry.logical_sequence,
                    entry.content_digest_hex
                ));
            }
            lines.join("\n")
        }
    }
}

fn format_restore_report(
    report: &ModQuarantineRestoreReport,
    format: ModQuarantineOutputFormat,
) -> String {
    match format {
        ModQuarantineOutputFormat::Json => JsonValue::object([
            (
                "catalog_digest_hex",
                JsonValue::string(&report.catalog_digest_hex),
            ),
            ("command", JsonValue::string("mod-quarantine restore")),
            (
                "destination_path",
                JsonValue::string(&report.destination_path),
            ),
            ("dry_run", JsonValue::Bool(report.dry_run)),
            ("entry", entry_to_json_value(&report.entry)),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("journal_path", JsonValue::string(&report.journal_path)),
            ("save_root", JsonValue::string(&report.save_root)),
            (
                "schema_version",
                JsonValue::U64(MOD_QUARANTINE_CLI_JSON_SCHEMA_VERSION),
            ),
            ("source_path", JsonValue::string(&report.source_path)),
            ("status", JsonValue::string("ok")),
            ("store_root", JsonValue::string(&report.store_root)),
        ])
        .to_pretty_string(),
        ModQuarantineOutputFormat::Text => [
            format!(
                "mod-quarantine restore: status=ok dry_run={} entry_id={} slot={}",
                report.dry_run, report.entry.entry_id, report.entry.slot_name
            ),
            format!("destination_path: {}", report.destination_path),
            format!("journal_path: {}", report.journal_path),
            format!("content_digest_hex: {}", report.entry.content_digest_hex),
            format!("catalog_digest_hex: {}", report.catalog_digest_hex),
        ]
        .join("\n"),
    }
}

fn format_recover_report(
    report: &ModQuarantineRecoverReport,
    format: ModQuarantineOutputFormat,
) -> String {
    match format {
        ModQuarantineOutputFormat::Json => {
            let items: Vec<JsonValue> = report
                .recovered_items
                .iter()
                .map(|item| {
                    JsonValue::object([
                        ("entry_id", JsonValue::string(&item.entry_id)),
                        ("journal_path", JsonValue::string(&item.journal_path)),
                        ("operation", JsonValue::string(item.operation.as_str())),
                        ("outcome", JsonValue::string(item.outcome.as_str())),
                        ("slot_name", JsonValue::string(&item.slot_name)),
                        (
                            "verified_digest_hex",
                            JsonValue::string(&item.verified_digest_hex),
                        ),
                        ("verified_path", JsonValue::string(&item.verified_path)),
                    ])
                })
                .collect();
            JsonValue::object([
                (
                    "catalog_digest_hex",
                    JsonValue::string(&report.catalog_digest_hex),
                ),
                ("command", JsonValue::string("mod-quarantine recover")),
                ("dry_run", JsonValue::Bool(report.dry_run)),
                ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
                ("recovered_count", JsonValue::usize(items.len())),
                ("recovered_items", JsonValue::Array(items)),
                (
                    "schema_version",
                    JsonValue::U64(MOD_QUARANTINE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string("ok")),
                ("store_root", JsonValue::string(&report.store_root)),
            ])
            .to_pretty_string()
        }
        ModQuarantineOutputFormat::Text => {
            let mut lines = Vec::new();
            lines.push(format!(
                "mod-quarantine recover: status=ok dry_run={} recovered={}",
                report.dry_run,
                report.recovered_items.len()
            ));
            lines.push(format!("store_root: {}", report.store_root));
            lines.push(format!("catalog_digest_hex: {}", report.catalog_digest_hex));
            for item in &report.recovered_items {
                lines.push(format!(
                    "  - entry_id={} op={} outcome={} verified_digest={}",
                    item.entry_id,
                    item.operation.as_str(),
                    item.outcome.as_str(),
                    item.verified_digest_hex
                ));
            }
            lines.join("\n")
        }
    }
}

fn format_purge_report(
    report: &ModQuarantinePurgeReport,
    format: ModQuarantineOutputFormat,
) -> String {
    match format {
        ModQuarantineOutputFormat::Json => {
            let pruned: Vec<JsonValue> = report
                .pruned_entry_ids
                .iter()
                .map(JsonValue::string)
                .collect();
            JsonValue::object([
                (
                    "catalog_digest_hex",
                    JsonValue::string(&report.catalog_digest_hex),
                ),
                ("command", JsonValue::string("mod-quarantine purge")),
                ("dry_run", JsonValue::Bool(report.dry_run)),
                ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
                ("pruned_count", JsonValue::usize(pruned.len())),
                ("pruned_entry_ids", JsonValue::Array(pruned)),
                (
                    "removed_payload_files",
                    JsonValue::usize(report.removed_payload_files),
                ),
                (
                    "retained_entry_count",
                    JsonValue::usize(report.retained_entry_count),
                ),
                (
                    "schema_version",
                    JsonValue::U64(MOD_QUARANTINE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string("ok")),
                ("store_root", JsonValue::string(&report.store_root)),
            ])
            .to_pretty_string()
        }
        ModQuarantineOutputFormat::Text => {
            let mut lines = Vec::new();
            lines.push(format!(
                "mod-quarantine purge: status=ok dry_run={} pruned={} retained={} removed_payload_files={}",
                report.dry_run,
                report.pruned_entry_ids.len(),
                report.retained_entry_count,
                report.removed_payload_files
            ));
            lines.push(format!("store_root: {}", report.store_root));
            lines.push(format!("catalog_digest_hex: {}", report.catalog_digest_hex));
            for id in &report.pruned_entry_ids {
                lines.push(format!("  - pruned={id}"));
            }
            lines.join("\n")
        }
    }
}

fn entry_to_json_value(entry: &ModQuarantineEntry) -> JsonValue {
    JsonValue::object([
        (
            "affected_mods",
            JsonValue::Array(entry.affected_mods.iter().map(JsonValue::string).collect()),
        ),
        (
            "content_digest_hex",
            JsonValue::string(&entry.content_digest_hex),
        ),
        ("decision", JsonValue::string(entry.decision.as_str())),
        (
            "downgraded_mods",
            JsonValue::Array(
                entry
                    .downgraded_mods
                    .iter()
                    .map(JsonValue::string)
                    .collect(),
            ),
        ),
        (
            "entry_digest_hex",
            JsonValue::string(&entry.entry_digest_hex),
        ),
        ("entry_id", JsonValue::string(&entry.entry_id)),
        (
            "hash_drifted_mods",
            JsonValue::Array(
                entry
                    .hash_drifted_mods
                    .iter()
                    .map(JsonValue::string)
                    .collect(),
            ),
        ),
        ("logical_sequence", JsonValue::U64(entry.logical_sequence)),
        (
            "missing_mods",
            JsonValue::Array(entry.missing_mods.iter().map(JsonValue::string).collect()),
        ),
        (
            "original_byte_len",
            JsonValue::usize(entry.original_byte_len),
        ),
        (
            "original_slot_rel_path",
            JsonValue::string(&entry.original_slot_rel_path),
        ),
        (
            "quarantined_payload_rel_path",
            JsonValue::string(&entry.quarantined_payload_rel_path),
        ),
        (
            "read_only_allowed",
            JsonValue::Bool(entry.read_only_allowed),
        ),
        (
            "reason_codes",
            JsonValue::Array(entry.reason_codes.iter().map(JsonValue::string).collect()),
        ),
        (
            "restored_at_sequence",
            entry
                .restored_at_sequence
                .map_or(JsonValue::Null, JsonValue::U64),
        ),
        (
            "saved_stack_digest_hex",
            entry
                .saved_stack_digest_hex
                .as_deref()
                .map_or(JsonValue::Null, JsonValue::string),
        ),
        (
            "schema_version",
            JsonValue::U64(u64::from(entry.schema_version)),
        ),
        ("slot_name", JsonValue::string(&entry.slot_name)),
        ("status", JsonValue::string(entry.status.as_str())),
        ("summary", JsonValue::string(&entry.summary)),
        ("vfs_hash_drifted", JsonValue::Bool(entry.vfs_hash_drifted)),
    ])
}

fn build_entry_from_input(
    input: &ModQuarantineSlotInput,
    original_byte_len: usize,
    content_digest_hex: &str,
    logical_sequence: u64,
) -> Result<ModQuarantineEntry, QuarantineError> {
    validate_slot_name(&input.slot_name)?;
    validate_digest_hex("content_digest_hex", content_digest_hex)?;
    if let Some(saved) = &input.saved_stack_digest_hex {
        validate_digest_hex("saved_stack_digest_hex", saved)?;
    }

    let mut affected_mods = BTreeSet::new();
    affected_mods.extend(input.missing_mods.iter().cloned());
    affected_mods.extend(input.downgraded_mods.iter().cloned());
    affected_mods.extend(input.hash_drifted_mods.iter().cloned());
    for mod_id in &affected_mods {
        validate_mod_id(mod_id)?;
    }

    let entry_id = derive_quarantine_entry_id(
        &input.slot_name,
        content_digest_hex,
        input.saved_stack_digest_hex.as_deref(),
        &input.reason_codes,
    );

    let mut entry = ModQuarantineEntry {
        schema_version: MOD_QUARANTINE_STORE_SCHEMA_VERSION,
        entry_id: entry_id.clone(),
        slot_name: input.slot_name.clone(),
        status: ModQuarantineEntryStatus::Quarantined,
        decision: input.decision,
        read_only_allowed: input.decision == ModQuarantineSaveDecision::OpenQuarantineReadOnly,
        original_slot_rel_path: format!("{}.{MOD_QUARANTINE_SAVE_FILE_EXTENSION}", input.slot_name),
        quarantined_payload_rel_path: format!(
            "{MOD_QUARANTINE_ENTRIES_DIR_NAME}/{entry_id}.{MOD_QUARANTINE_SAVE_FILE_EXTENSION}"
        ),
        original_byte_len,
        content_digest_hex: content_digest_hex.to_owned(),
        saved_stack_digest_hex: input.saved_stack_digest_hex.clone(),
        reason_codes: input.reason_codes.clone(),
        missing_mods: input.missing_mods.clone(),
        downgraded_mods: input.downgraded_mods.clone(),
        hash_drifted_mods: input.hash_drifted_mods.clone(),
        affected_mods,
        vfs_hash_drifted: input.vfs_hash_drifted,
        logical_sequence,
        restored_at_sequence: None,
        summary: input.summary.clone(),
        entry_digest: [0u8; 32],
        entry_digest_hex: String::new(),
    };
    refresh_entry_digest(&mut entry);
    validate_entry_internal(&entry)?;
    Ok(entry)
}

fn build_catalog_from_map(
    entries: BTreeMap<String, ModQuarantineEntry>,
) -> Result<ModQuarantineCatalog, QuarantineError> {
    let mut active_quarantined_count = 0usize;
    let mut restored_count = 0usize;
    let mut read_only_openable_count = 0usize;
    let mut hard_blocked_count = 0usize;

    for (key, entry) in &entries {
        validate_entry_internal(entry)?;
        if key != &entry.entry_id {
            return Err(QuarantineError::new(
                QuarantineFailureKind::Corrupted,
                "MOD_QUARANTINE_INVALID_ENTRY_ID",
                format!(
                    "catalog key `{key}` does not match entry_id `{}`",
                    entry.entry_id
                ),
            ));
        }
        match entry.status {
            ModQuarantineEntryStatus::Quarantined => {
                active_quarantined_count += 1;
                if entry.read_only_allowed {
                    read_only_openable_count += 1;
                } else {
                    hard_blocked_count += 1;
                }
            }
            ModQuarantineEntryStatus::Restored => {
                restored_count += 1;
            }
        }
    }

    let mut catalog = ModQuarantineCatalog {
        schema_version: MOD_QUARANTINE_STORE_SCHEMA_VERSION,
        total_entries: entries.len(),
        entries,
        active_quarantined_count,
        restored_count,
        read_only_openable_count,
        hard_blocked_count,
        catalog_digest: [0u8; 32],
        catalog_digest_hex: String::new(),
    };
    let digest = compute_catalog_digest(&catalog);
    catalog.catalog_digest = digest;
    catalog.catalog_digest_hex = hash_to_hex(&digest);
    Ok(catalog)
}

fn validate_entry_internal(entry: &ModQuarantineEntry) -> Result<(), QuarantineError> {
    if entry.schema_version != MOD_QUARANTINE_STORE_SCHEMA_VERSION {
        return Err(QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_UNSUPPORTED_SCHEMA_VERSION",
            format!(
                "unsupported mod_quarantine_entry schema_version {} (expected {MOD_QUARANTINE_STORE_SCHEMA_VERSION})",
                entry.schema_version
            ),
        ));
    }
    validate_slot_name(&entry.slot_name)?;
    validate_entry_id(&entry.entry_id)?;
    validate_digest_hex("content_digest_hex", &entry.content_digest_hex)?;
    if let Some(saved) = &entry.saved_stack_digest_hex {
        validate_digest_hex("saved_stack_digest_hex", saved)?;
    }
    validate_digest_hex("entry_digest_hex", &entry.entry_digest_hex)?;
    for mod_id in &entry.affected_mods {
        validate_mod_id(mod_id)?;
    }
    let expected = compute_entry_digest(entry);
    let expected_hex = hash_to_hex(&expected);
    if entry.entry_digest != expected || entry.entry_digest_hex != expected_hex {
        let mut err = QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_DIGEST_MISMATCH",
            format!(
                "digest mismatch for mod_quarantine_entry:{}",
                entry.entry_id
            ),
        );
        err.entry_id = Some(entry.entry_id.clone());
        err.expected_digest = Some(expected_hex);
        err.actual_digest = Some(entry.entry_digest_hex.clone());
        return Err(err);
    }
    Ok(())
}

fn validate_catalog_internal(catalog: &ModQuarantineCatalog) -> Result<(), QuarantineError> {
    if catalog.schema_version != MOD_QUARANTINE_STORE_SCHEMA_VERSION {
        return Err(QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_UNSUPPORTED_SCHEMA_VERSION",
            format!(
                "unsupported mod_quarantine_catalog schema_version {} (expected {MOD_QUARANTINE_STORE_SCHEMA_VERSION})",
                catalog.schema_version
            ),
        ));
    }
    validate_digest_hex("catalog_digest_hex", &catalog.catalog_digest_hex)?;
    let recomputed = build_catalog_from_map(catalog.entries.clone())?;
    if catalog.total_entries != recomputed.total_entries
        || catalog.active_quarantined_count != recomputed.active_quarantined_count
        || catalog.restored_count != recomputed.restored_count
        || catalog.read_only_openable_count != recomputed.read_only_openable_count
        || catalog.hard_blocked_count != recomputed.hard_blocked_count
        || catalog.catalog_digest != recomputed.catalog_digest
        || catalog.catalog_digest_hex != recomputed.catalog_digest_hex
    {
        let mut err = QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_DIGEST_MISMATCH",
            String::from("digest or counter mismatch for mod_quarantine_catalog"),
        );
        err.expected_digest = Some(recomputed.catalog_digest_hex);
        err.actual_digest = Some(catalog.catalog_digest_hex.clone());
        return Err(err);
    }
    Ok(())
}

fn validate_journal_internal(
    journal: &ModQuarantineRecoveryJournal,
) -> Result<(), QuarantineError> {
    if journal.schema_version != MOD_QUARANTINE_JOURNAL_SCHEMA_VERSION {
        return Err(QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_UNSUPPORTED_SCHEMA_VERSION",
            format!(
                "unsupported mod_quarantine_journal schema_version {} (expected {MOD_QUARANTINE_JOURNAL_SCHEMA_VERSION})",
                journal.schema_version
            ),
        ));
    }
    validate_slot_name(&journal.slot_name)?;
    validate_entry_id(&journal.entry_id)?;
    validate_digest_hex("content_digest_hex", &journal.content_digest_hex)?;
    validate_digest_hex("journal_digest_hex", &journal.journal_digest_hex)?;

    if journal.source_path.is_empty() || journal.destination_path.is_empty() {
        return Err(QuarantineError::new(
            QuarantineFailureKind::RecoveryFailed,
            "MOD_QUARANTINE_ROLLBACK_FAILED",
            String::from("journal source_path and destination_path must not be empty"),
        ));
    }

    let backup_bytes = decode_hex("backup_hex", &journal.backup_hex)?;
    if backup_bytes.len() != journal.byte_len {
        return Err(QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_DIGEST_MISMATCH",
            format!(
                "journal backup_hex byte length mismatch: expected {}, got {}",
                journal.byte_len,
                backup_bytes.len()
            ),
        ));
    }
    let actual_backup_hex = hash_to_hex(&raw_blake3(&backup_bytes));
    if actual_backup_hex != journal.content_digest_hex {
        let mut err = QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_DIGEST_MISMATCH",
            String::from("journal backup_hex digest mismatch"),
        );
        err.expected_digest = Some(journal.content_digest_hex.clone());
        err.actual_digest = Some(actual_backup_hex);
        return Err(err);
    }

    match (
        &journal.previous_target_backup_hex,
        &journal.previous_target_digest_hex,
    ) {
        (Some(prev_hex), Some(prev_digest)) => {
            validate_digest_hex("previous_target_digest_hex", prev_digest)?;
            let prev_bytes = decode_hex("previous_target_backup_hex", prev_hex)?;
            let actual_prev = hash_to_hex(&raw_blake3(&prev_bytes));
            if &actual_prev != prev_digest {
                let mut err = QuarantineError::new(
                    QuarantineFailureKind::Corrupted,
                    "MOD_QUARANTINE_DIGEST_MISMATCH",
                    String::from("journal previous_target_backup_hex digest mismatch"),
                );
                err.expected_digest = Some(prev_digest.clone());
                err.actual_digest = Some(actual_prev);
                return Err(err);
            }
        }
        (None, None) => {}
        _ => {
            return Err(QuarantineError::new(
                QuarantineFailureKind::Corrupted,
                "MOD_QUARANTINE_ROLLBACK_FAILED",
                String::from(
                    "previous_target_backup_hex and previous_target_digest_hex must both be present or both absent",
                ),
            ));
        }
    }

    let expected = compute_journal_digest(journal);
    let expected_hex = hash_to_hex(&expected);
    if journal.journal_digest != expected || journal.journal_digest_hex != expected_hex {
        let mut err = QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_DIGEST_MISMATCH",
            format!(
                "digest mismatch for mod_quarantine_journal:{}",
                journal.entry_id
            ),
        );
        err.entry_id = Some(journal.entry_id.clone());
        err.expected_digest = Some(expected_hex);
        err.actual_digest = Some(journal.journal_digest_hex.clone());
        return Err(err);
    }
    Ok(())
}

fn validate_slot_name(slot: &str) -> Result<(), QuarantineError> {
    let valid_chars = !slot.is_empty()
        && slot.len() <= 64
        && slot
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    let reserved_windows = matches!(
        slot.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if valid_chars && !reserved_windows {
        Ok(())
    } else {
        Err(QuarantineError::new(
            QuarantineFailureKind::Failed,
            "MOD_QUARANTINE_INVALID_SLOT_NAME",
            format!("invalid save slot name `{slot}`"),
        ))
    }
}

fn validate_entry_id(entry_id: &str) -> Result<(), QuarantineError> {
    if entry_id.is_empty()
        || entry_id.len() > 128
        || entry_id.contains("..")
        || !entry_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(QuarantineError::new(
            QuarantineFailureKind::Failed,
            "MOD_QUARANTINE_INVALID_ENTRY_ID",
            format!("invalid quarantine entry_id `{entry_id}`"),
        ));
    }
    Ok(())
}

fn validate_mod_id(id: &str) -> Result<(), QuarantineError> {
    let bytes = id.as_bytes();
    if bytes.len() < MOD_ID_MIN_LEN || bytes.len() > MOD_ID_MAX_LEN {
        return Err(QuarantineError::new(
            QuarantineFailureKind::Failed,
            "MOD_QUARANTINE_INVALID_MOD_ID",
            format!("mod_id `{id}` length must be within {MOD_ID_MIN_LEN}..={MOD_ID_MAX_LEN}"),
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(QuarantineError::new(
            QuarantineFailureKind::Failed,
            "MOD_QUARANTINE_INVALID_MOD_ID",
            format!("mod_id `{id}` must start with lowercase ASCII alphanumeric"),
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(QuarantineError::new(
            QuarantineFailureKind::Failed,
            "MOD_QUARANTINE_INVALID_MOD_ID",
            format!("mod_id `{id}` contains unsupported character"),
        ));
    }
    Ok(())
}

fn validate_digest_hex(field: &'static str, value: &str) -> Result<(), QuarantineError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_INVALID_HEX",
            format!(
                "invalid hex field `{field}`: expected {DIGEST_HEX_LEN} lowercase hex chars, got len {}",
                value.len()
            ),
        ));
    }
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_hex(field: &'static str, hex: &str) -> Result<Vec<u8>, QuarantineError> {
    if !hex.len().is_multiple_of(2) {
        return Err(QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_INVALID_HEX",
            format!("odd hex length {} for `{field}`", hex.len()),
        ));
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = decode_hex_nibble(field, pair[0])?;
        let lo = decode_hex_nibble(field, pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_hex_nibble(field: &'static str, byte: u8) -> Result<u8, QuarantineError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_INVALID_HEX",
            format!("invalid hex byte 0x{byte:02x} in `{field}`"),
        )),
    }
}

fn raw_blake3(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(bytes);
    hasher.finalize()
}

fn compute_domain_ron_digest(domain: &[u8], canonical_ron: &str) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(domain);
    hasher.write_bytes(canonical_ron.as_bytes());
    hasher.finalize()
}

fn compute_entry_digest(entry: &ModQuarantineEntry) -> [u8; 32] {
    let mut payload = String::with_capacity(512);
    write_entry_digest_payload_ron(entry, &mut payload);
    compute_domain_ron_digest(MOD_QUARANTINE_ENTRY_DIGEST_DOMAIN, &payload)
}

fn refresh_entry_digest(entry: &mut ModQuarantineEntry) {
    let digest = compute_entry_digest(entry);
    entry.entry_digest = digest;
    entry.entry_digest_hex = hash_to_hex(&digest);
}

fn compute_catalog_digest(catalog: &ModQuarantineCatalog) -> [u8; 32] {
    let mut payload = String::with_capacity(1024);
    write_catalog_digest_payload_ron(catalog, &mut payload);
    compute_domain_ron_digest(MOD_QUARANTINE_CATALOG_DIGEST_DOMAIN, &payload)
}

fn compute_journal_digest(journal: &ModQuarantineRecoveryJournal) -> [u8; 32] {
    let mut payload = String::with_capacity(1024);
    write_journal_digest_payload_ron(journal, &mut payload);
    compute_domain_ron_digest(MOD_QUARANTINE_JOURNAL_DIGEST_DOMAIN, &payload)
}

fn refresh_journal_digest(journal: &mut ModQuarantineRecoveryJournal) {
    let digest = compute_journal_digest(journal);
    journal.journal_digest = digest;
    journal.journal_digest_hex = hash_to_hex(&digest);
}

fn read_bounded_bytes(path: &Path, operation: &'static str) -> Result<Vec<u8>, QuarantineError> {
    let meta = fs::metadata(path).map_err(|err| QuarantineError::io(operation, path, &err))?;
    if meta.len() > MAX_MOD_QUARANTINE_FILE_BYTES {
        return Err(QuarantineError::new(
            QuarantineFailureKind::Failed,
            "MOD_QUARANTINE_FILE_TOO_LARGE",
            format!(
                "file `{}` size {} exceeds maximum allowed {} bytes",
                normalize_display_path(path),
                meta.len(),
                MAX_MOD_QUARANTINE_FILE_BYTES
            ),
        ));
    }
    fs::read(path).map_err(|err| QuarantineError::io(operation, path, &err))
}

fn verify_file_digest(path: &Path, expected_digest_hex: &str) -> Result<(), String> {
    let bytes = fs::read(path)
        .map_err(|err| format!("failed to read `{}`: {err}", normalize_display_path(path)))?;
    let actual = hash_to_hex(&raw_blake3(&bytes));
    if actual != expected_digest_hex {
        return Err(format!(
            "disk digest mismatch for `{}`: expected {expected_digest_hex}, got {actual}",
            normalize_display_path(path)
        ));
    }
    Ok(())
}

fn remove_if_exists(path: &Path) -> Result<bool, QuarantineError> {
    if !path.exists() {
        return Ok(false);
    }
    fs::remove_file(path).map_err(|err| QuarantineError::io("remove_file", path, &err))?;
    Ok(true)
}

fn write_journal_atomic(
    journal_path: &Path,
    journal: &ModQuarantineRecoveryJournal,
) -> Result<(), QuarantineError> {
    validate_journal_internal(journal)?;
    let mut encoded = String::with_capacity(1024);
    write_journal_ron(journal, &mut encoded);
    encoded.push('\n');
    atomic_write_verified_bytes(journal_path, ".mod-quarantine-journal-", encoded.as_bytes())
}

fn atomic_write_verified_bytes(
    path: &Path,
    prefix: &str,
    bytes: &[u8],
) -> Result<(), QuarantineError> {
    let expected_raw_digest = raw_blake3(bytes);
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)
        .map_err(|err| QuarantineError::io("create_dir_all", parent, &err))?;

    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_name = format!("{prefix}{pid}-{seq}.tmp");
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> Result<(), QuarantineError> {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|err| QuarantineError::io("create_temp_file", &tmp_path, &err))?;
        file.write_all(bytes)
            .map_err(|err| QuarantineError::io("write_temp_file", &tmp_path, &err))?;
        file.flush()
            .map_err(|err| QuarantineError::io("flush_temp_file", &tmp_path, &err))?;
        file.sync_all()
            .map_err(|err| QuarantineError::io("fsync_temp_file", &tmp_path, &err))?;

        let mut verify_buf = Vec::with_capacity(bytes.len());
        file.seek(SeekFrom::Start(0))
            .map_err(|err| QuarantineError::io("seek_temp_file", &tmp_path, &err))?;
        file.read_to_end(&mut verify_buf)
            .map_err(|err| QuarantineError::io("verify_read_temp_file", &tmp_path, &err))?;
        drop(file);

        let actual_raw_digest = raw_blake3(&verify_buf);
        if actual_raw_digest != expected_raw_digest {
            let mut err = QuarantineError::new(
                QuarantineFailureKind::Corrupted,
                "MOD_QUARANTINE_DIGEST_MISMATCH",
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
                    .map_err(|err| QuarantineError::io("rename_temp_file", path, &err))?;
            } else {
                return Err(QuarantineError::io("rename_temp_file", path, &rename_err));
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

// =============================================================================
// Canonical RON & JSON Serializers (Wire-compatible with unbound-engine-persist)
// =============================================================================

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

fn write_ron_option_string(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => {
            out.push_str("Some(");
            write_ron_string(out, text);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn write_ron_option_u64(out: &mut String, value: Option<u64>) {
    match value {
        Some(v) => {
            let _ = write!(out, "Some({v})");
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

fn write_ron_digest_tuple(out: &mut String, bytes: &[u8; 32], level: usize) {
    out.push_str("(\n");
    for b in bytes {
        push_ron_indent(out, level + 1);
        let _ = writeln!(out, "{b},");
    }
    push_ron_indent(out, level);
    out.push(')');
}

fn write_entry_common_fields_ron(entry: &ModQuarantineEntry, out: &mut String, level: usize) {
    let field_level = level + 1;
    push_ron_indent(out, field_level);
    let _ = writeln!(out, "schema_version: {},", entry.schema_version);

    push_ron_indent(out, field_level);
    out.push_str("entry_id: ");
    write_ron_string(out, &entry.entry_id);
    out.push_str(",\n");

    push_ron_indent(out, field_level);
    out.push_str("slot_name: ");
    write_ron_string(out, &entry.slot_name);
    out.push_str(",\n");

    push_ron_indent(out, field_level);
    let _ = writeln!(out, "status: {},", entry.status.ron_variant());

    push_ron_indent(out, field_level);
    let _ = writeln!(out, "decision: {},", entry.decision.ron_variant());

    push_ron_indent(out, field_level);
    let _ = writeln!(out, "read_only_allowed: {},", entry.read_only_allowed);

    push_ron_indent(out, field_level);
    out.push_str("original_slot_rel_path: ");
    write_ron_string(out, &entry.original_slot_rel_path);
    out.push_str(",\n");

    push_ron_indent(out, field_level);
    out.push_str("quarantined_payload_rel_path: ");
    write_ron_string(out, &entry.quarantined_payload_rel_path);
    out.push_str(",\n");

    push_ron_indent(out, field_level);
    let _ = writeln!(out, "original_byte_len: {},", entry.original_byte_len);

    push_ron_indent(out, field_level);
    out.push_str("content_digest_hex: ");
    write_ron_string(out, &entry.content_digest_hex);
    out.push_str(",\n");

    push_ron_indent(out, field_level);
    out.push_str("saved_stack_digest_hex: ");
    write_ron_option_string(out, entry.saved_stack_digest_hex.as_deref());
    out.push_str(",\n");

    push_ron_indent(out, field_level);
    out.push_str("reason_codes: ");
    write_ron_string_set(out, &entry.reason_codes, field_level);
    out.push_str(",\n");

    push_ron_indent(out, field_level);
    out.push_str("missing_mods: ");
    write_ron_string_set(out, &entry.missing_mods, field_level);
    out.push_str(",\n");

    push_ron_indent(out, field_level);
    out.push_str("downgraded_mods: ");
    write_ron_string_set(out, &entry.downgraded_mods, field_level);
    out.push_str(",\n");

    push_ron_indent(out, field_level);
    out.push_str("hash_drifted_mods: ");
    write_ron_string_set(out, &entry.hash_drifted_mods, field_level);
    out.push_str(",\n");

    push_ron_indent(out, field_level);
    out.push_str("affected_mods: ");
    write_ron_string_set(out, &entry.affected_mods, field_level);
    out.push_str(",\n");

    push_ron_indent(out, field_level);
    let _ = writeln!(out, "vfs_hash_drifted: {},", entry.vfs_hash_drifted);

    push_ron_indent(out, field_level);
    let _ = writeln!(out, "logical_sequence: {},", entry.logical_sequence);

    push_ron_indent(out, field_level);
    out.push_str("restored_at_sequence: ");
    write_ron_option_u64(out, entry.restored_at_sequence);
    out.push_str(",\n");

    push_ron_indent(out, field_level);
    out.push_str("summary: ");
    write_ron_string(out, &entry.summary);
    out.push_str(",\n");
}

fn write_entry_digest_payload_ron(entry: &ModQuarantineEntry, out: &mut String) {
    out.push_str("(\n");
    write_entry_common_fields_ron(entry, out, 0);
    out.push(')');
}

fn write_entry_ron(entry: &ModQuarantineEntry, out: &mut String, level: usize) {
    let field_level = level + 1;
    out.push_str("(\n");
    write_entry_common_fields_ron(entry, out, level);

    push_ron_indent(out, field_level);
    out.push_str("entry_digest: ");
    write_ron_digest_tuple(out, &entry.entry_digest, field_level);
    out.push_str(",\n");

    push_ron_indent(out, field_level);
    out.push_str("entry_digest_hex: ");
    write_ron_string(out, &entry.entry_digest_hex);
    out.push_str(",\n");

    push_ron_indent(out, level);
    out.push(')');
}

fn write_catalog_common_fields_ron(catalog: &ModQuarantineCatalog, out: &mut String) {
    push_ron_indent(out, 1);
    let _ = writeln!(out, "schema_version: {},", catalog.schema_version);

    push_ron_indent(out, 1);
    out.push_str("entries: ");
    if catalog.entries.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (key, entry) in &catalog.entries {
            push_ron_indent(out, 2);
            write_ron_string(out, key);
            out.push_str(": ");
            write_entry_ron(entry, out, 2);
            out.push_str(",\n");
        }
        push_ron_indent(out, 1);
        out.push_str("},\n");
    }

    push_ron_indent(out, 1);
    let _ = writeln!(out, "total_entries: {},", catalog.total_entries);

    push_ron_indent(out, 1);
    let _ = writeln!(
        out,
        "active_quarantined_count: {},",
        catalog.active_quarantined_count
    );

    push_ron_indent(out, 1);
    let _ = writeln!(out, "restored_count: {},", catalog.restored_count);

    push_ron_indent(out, 1);
    let _ = writeln!(
        out,
        "read_only_openable_count: {},",
        catalog.read_only_openable_count
    );

    push_ron_indent(out, 1);
    let _ = writeln!(out, "hard_blocked_count: {},", catalog.hard_blocked_count);
}

fn write_catalog_digest_payload_ron(catalog: &ModQuarantineCatalog, out: &mut String) {
    out.push_str("(\n");
    write_catalog_common_fields_ron(catalog, out);
    out.push(')');
}

fn write_catalog_ron(catalog: &ModQuarantineCatalog, out: &mut String) {
    out.push_str("(\n");
    write_catalog_common_fields_ron(catalog, out);

    push_ron_indent(out, 1);
    out.push_str("catalog_digest: ");
    write_ron_digest_tuple(out, &catalog.catalog_digest, 1);
    out.push_str(",\n");

    push_ron_indent(out, 1);
    out.push_str("catalog_digest_hex: ");
    write_ron_string(out, &catalog.catalog_digest_hex);
    out.push_str(",\n");

    out.push(')');
}

fn write_journal_common_fields_ron(journal: &ModQuarantineRecoveryJournal, out: &mut String) {
    push_ron_indent(out, 1);
    let _ = writeln!(out, "schema_version: {},", journal.schema_version);

    push_ron_indent(out, 1);
    let _ = writeln!(out, "operation: {},", journal.operation.ron_variant());

    push_ron_indent(out, 1);
    let _ = writeln!(out, "state: {},", journal.state.ron_variant());

    push_ron_indent(out, 1);
    out.push_str("entry_id: ");
    write_ron_string(out, &journal.entry_id);
    out.push_str(",\n");

    push_ron_indent(out, 1);
    out.push_str("slot_name: ");
    write_ron_string(out, &journal.slot_name);
    out.push_str(",\n");

    push_ron_indent(out, 1);
    out.push_str("source_path: ");
    write_ron_string(out, &journal.source_path);
    out.push_str(",\n");

    push_ron_indent(out, 1);
    out.push_str("destination_path: ");
    write_ron_string(out, &journal.destination_path);
    out.push_str(",\n");

    push_ron_indent(out, 1);
    out.push_str("content_digest_hex: ");
    write_ron_string(out, &journal.content_digest_hex);
    out.push_str(",\n");

    push_ron_indent(out, 1);
    let _ = writeln!(out, "byte_len: {},", journal.byte_len);

    push_ron_indent(out, 1);
    let _ = writeln!(out, "logical_sequence: {},", journal.logical_sequence);

    push_ron_indent(out, 1);
    let _ = writeln!(
        out,
        "remove_source_on_commit: {},",
        journal.remove_source_on_commit
    );

    push_ron_indent(out, 1);
    let _ = writeln!(out, "overwrite_target: {},", journal.overwrite_target);

    push_ron_indent(out, 1);
    out.push_str("backup_hex: ");
    write_ron_string(out, &journal.backup_hex);
    out.push_str(",\n");

    push_ron_indent(out, 1);
    out.push_str("previous_target_backup_hex: ");
    write_ron_option_string(out, journal.previous_target_backup_hex.as_deref());
    out.push_str(",\n");

    push_ron_indent(out, 1);
    out.push_str("previous_target_digest_hex: ");
    write_ron_option_string(out, journal.previous_target_digest_hex.as_deref());
    out.push_str(",\n");

    push_ron_indent(out, 1);
    out.push_str("failure_reason: ");
    write_ron_option_string(out, journal.failure_reason.as_deref());
    out.push_str(",\n");
}

fn write_journal_digest_payload_ron(journal: &ModQuarantineRecoveryJournal, out: &mut String) {
    out.push_str("(\n");
    write_journal_common_fields_ron(journal, out);
    out.push(')');
}

fn write_journal_ron(journal: &ModQuarantineRecoveryJournal, out: &mut String) {
    out.push_str("(\n");
    write_journal_common_fields_ron(journal, out);

    push_ron_indent(out, 1);
    out.push_str("journal_digest: ");
    write_ron_digest_tuple(out, &journal.journal_digest, 1);
    out.push_str(",\n");

    push_ron_indent(out, 1);
    out.push_str("journal_digest_hex: ");
    write_ron_string(out, &journal.journal_digest_hex);
    out.push_str(",\n");

    out.push(')');
}

fn write_json_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push(' ');
    }
}

fn write_json_string(out: &mut String, value: &str) {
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

fn write_optional_json_string(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => write_json_string(out, text),
        None => out.push_str("null"),
    }
}

fn write_string_set_json(out: &mut String, values: &BTreeSet<String>, indent: usize) {
    if values.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (idx, value) in values.iter().enumerate() {
        write_json_indent(out, indent + 2);
        write_json_string(out, value);
        if idx + 1 < values.len() {
            out.push(',');
        }
        out.push('\n');
    }
    write_json_indent(out, indent);
    out.push(']');
}

fn write_entry_json(entry: &ModQuarantineEntry, out: &mut String, indent: usize) {
    let field_indent = indent + 2;
    out.push_str("{\n");

    write_json_indent(out, field_indent);
    let _ = writeln!(out, "\"schema_version\": {},", entry.schema_version);

    write_json_indent(out, field_indent);
    out.push_str("\"entry_id\": ");
    write_json_string(out, &entry.entry_id);
    out.push_str(",\n");

    write_json_indent(out, field_indent);
    out.push_str("\"slot_name\": ");
    write_json_string(out, &entry.slot_name);
    out.push_str(",\n");

    write_json_indent(out, field_indent);
    out.push_str("\"status\": ");
    write_json_string(out, entry.status.as_str());
    out.push_str(",\n");

    write_json_indent(out, field_indent);
    out.push_str("\"decision\": ");
    write_json_string(out, entry.decision.as_str());
    out.push_str(",\n");

    write_json_indent(out, field_indent);
    let _ = writeln!(out, "\"read_only_allowed\": {},", entry.read_only_allowed);

    write_json_indent(out, field_indent);
    out.push_str("\"original_slot_rel_path\": ");
    write_json_string(out, &entry.original_slot_rel_path);
    out.push_str(",\n");

    write_json_indent(out, field_indent);
    out.push_str("\"quarantined_payload_rel_path\": ");
    write_json_string(out, &entry.quarantined_payload_rel_path);
    out.push_str(",\n");

    write_json_indent(out, field_indent);
    let _ = writeln!(out, "\"original_byte_len\": {},", entry.original_byte_len);

    write_json_indent(out, field_indent);
    out.push_str("\"content_digest_hex\": ");
    write_json_string(out, &entry.content_digest_hex);
    out.push_str(",\n");

    write_json_indent(out, field_indent);
    out.push_str("\"saved_stack_digest_hex\": ");
    write_optional_json_string(out, entry.saved_stack_digest_hex.as_deref());
    out.push_str(",\n");

    write_json_indent(out, field_indent);
    out.push_str("\"reason_codes\": ");
    write_string_set_json(out, &entry.reason_codes, field_indent);
    out.push_str(",\n");

    write_json_indent(out, field_indent);
    out.push_str("\"missing_mods\": ");
    write_string_set_json(out, &entry.missing_mods, field_indent);
    out.push_str(",\n");

    write_json_indent(out, field_indent);
    out.push_str("\"downgraded_mods\": ");
    write_string_set_json(out, &entry.downgraded_mods, field_indent);
    out.push_str(",\n");

    write_json_indent(out, field_indent);
    out.push_str("\"hash_drifted_mods\": ");
    write_string_set_json(out, &entry.hash_drifted_mods, field_indent);
    out.push_str(",\n");

    write_json_indent(out, field_indent);
    out.push_str("\"affected_mods\": ");
    write_string_set_json(out, &entry.affected_mods, field_indent);
    out.push_str(",\n");

    write_json_indent(out, field_indent);
    let _ = writeln!(out, "\"vfs_hash_drifted\": {},", entry.vfs_hash_drifted);

    write_json_indent(out, field_indent);
    let _ = writeln!(out, "\"logical_sequence\": {},", entry.logical_sequence);

    write_json_indent(out, field_indent);
    match entry.restored_at_sequence {
        Some(seq) => {
            let _ = writeln!(out, "\"restored_at_sequence\": {seq},");
        }
        None => out.push_str("\"restored_at_sequence\": null,\n"),
    }

    write_json_indent(out, field_indent);
    out.push_str("\"summary\": ");
    write_json_string(out, &entry.summary);
    out.push_str(",\n");

    write_json_indent(out, field_indent);
    out.push_str("\"entry_digest_hex\": ");
    write_json_string(out, &entry.entry_digest_hex);
    out.push('\n');

    write_json_indent(out, indent);
    out.push('}');
}

fn write_catalog_json(catalog: &ModQuarantineCatalog, out: &mut String) {
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", catalog.schema_version);
    let _ = writeln!(out, "  \"total_entries\": {},", catalog.total_entries);
    let _ = writeln!(
        out,
        "  \"active_quarantined_count\": {},",
        catalog.active_quarantined_count
    );
    let _ = writeln!(out, "  \"restored_count\": {},", catalog.restored_count);
    let _ = writeln!(
        out,
        "  \"read_only_openable_count\": {},",
        catalog.read_only_openable_count
    );
    let _ = writeln!(
        out,
        "  \"hard_blocked_count\": {},",
        catalog.hard_blocked_count
    );
    out.push_str("  \"catalog_digest_hex\": ");
    write_json_string(out, &catalog.catalog_digest_hex);
    out.push_str(",\n");

    out.push_str("  \"entries\": ");
    if catalog.entries.is_empty() {
        out.push_str("{}\n");
    } else {
        out.push_str("{\n");
        let total = catalog.entries.len();
        for (idx, (entry_id, entry)) in catalog.entries.iter().enumerate() {
            write_json_indent(out, 4);
            write_json_string(out, entry_id);
            out.push_str(": ");
            write_entry_json(entry, out, 4);
            if idx + 1 < total {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  }\n");
    }
    out.push('}');
}

// =============================================================================
// Strict Depth-Bounded RON Parser & Batch Evaluation Loader
// =============================================================================

#[derive(Debug, Clone)]
enum RonValue {
    Bool(bool),
    Uint(u64),
    Str(String),
    Ident(String),
    Option(Option<Box<RonValue>>),
    Seq(Vec<RonValue>),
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

    fn parse_document(input: &'a str, context: &str) -> Result<RonValue, QuarantineError> {
        let mut parser = Self::new(input);
        let value = parser.parse_value().map_err(|msg| {
            QuarantineError::new(
                QuarantineFailureKind::Corrupted,
                "MOD_QUARANTINE_RON_DECODE",
                format!("failed to decode RON for `{context}`: {msg}"),
            )
        })?;
        parser.skip_ws_and_comments().map_err(|msg| {
            QuarantineError::new(
                QuarantineFailureKind::Corrupted,
                "MOD_QUARANTINE_RON_DECODE",
                format!("failed to decode RON for `{context}`: {msg}"),
            )
        })?;
        if parser.pos != parser.bytes.len() {
            return Err(QuarantineError::new(
                QuarantineFailureKind::Corrupted,
                "MOD_QUARANTINE_RON_DECODE",
                format!(
                    "failed to decode RON for `{context}`: trailing tokens at byte {}",
                    parser.pos
                ),
            ));
        }
        Ok(value)
    }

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
            if self.pos + 1 < self.bytes.len() && self.bytes[self.pos] == b'/' {
                if self.bytes[self.pos + 1] == b'/' {
                    self.pos += 2;
                    while let Some(b) = self.peek() {
                        self.pos += 1;
                        if b == b'\n' {
                            break;
                        }
                    }
                    continue;
                } else if self.bytes[self.pos + 1] == b'*' {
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
                        return Err(String::from("unterminated block comment"));
                    }
                    continue;
                }
            }
            break;
        }
        Ok(())
    }

    fn enter_depth(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_MOD_QUARANTINE_NESTING_DEPTH {
            return Err(format!(
                "nesting depth exceeds limit of {MAX_MOD_QUARANTINE_NESTING_DEPTH}"
            ));
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_value(&mut self) -> Result<RonValue, String> {
        self.skip_ws_and_comments()?;
        let Some(b) = self.peek() else {
            return Err(String::from("unexpected EOF"));
        };
        match b {
            b'"' => self.parse_string().map(RonValue::Str),
            b'[' => self.parse_seq(b'[', b']'),
            b'{' => self.parse_map(),
            b'(' => self.parse_paren(),
            b'0'..=b'9' => self.parse_uint().map(RonValue::Uint),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => self.parse_ident_or_option(),
            other => Err(format!(
                "unexpected byte 0x{other:02x} at offset {}",
                self.pos
            )),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected `\"` at offset {}", self.pos));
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
                let Some(esc) = self.peek() else {
                    return Err(String::from("unterminated string escape"));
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
                        if self.peek() != Some(b'{') {
                            return Err(format!(
                                "expected `{{` after `\\u` at offset {}",
                                self.pos
                            ));
                        }
                        self.pos += 1;
                        let start = self.pos;
                        while let Some(hb) = self.peek() {
                            if hb == b'}' {
                                break;
                            }
                            self.pos += 1;
                        }
                        if self.peek() != Some(b'}') {
                            return Err(String::from("unterminated unicode escape"));
                        }
                        let hex_str = std::str::from_utf8(&self.bytes[start..self.pos])
                            .map_err(|err| err.to_string())?;
                        self.pos += 1;
                        let code = u32::from_str_radix(hex_str, 16)
                            .map_err(|_| format!("invalid unicode escape `\\u{{{hex_str}}}`"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| format!("invalid unicode scalar 0x{code:x}"))?;
                        out.push(ch);
                    }
                    other => {
                        return Err(format!(
                            "unsupported escape `\\{}` at offset {}",
                            other as char, self.pos
                        ));
                    }
                }
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|err| format!("invalid UTF-8 in string: {err}"))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| String::from("unexpected EOF in string"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(String::from("unterminated string literal"))
    }

    fn parse_uint(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|err| err.to_string())?
            .replace('_', "");
        raw.parse::<u64>()
            .map_err(|_| format!("invalid unsigned integer `{raw}` at offset {start}"))
    }

    fn parse_ident_raw(&mut self) -> Result<String, String> {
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
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(str::to_owned)
            .map_err(|err| err.to_string())
    }

    fn parse_ident_or_option(&mut self) -> Result<RonValue, String> {
        let ident = self.parse_ident_raw()?;
        match ident.as_str() {
            "true" => Ok(RonValue::Bool(true)),
            "false" => Ok(RonValue::Bool(false)),
            "None" => Ok(RonValue::Option(None)),
            "Some" => {
                self.skip_ws_and_comments()?;
                if self.peek() != Some(b'(') {
                    return Err(format!("expected `(` after `Some` at offset {}", self.pos));
                }
                self.pos += 1;
                self.enter_depth()?;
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
                Ok(RonValue::Option(Some(Box::new(inner))))
            }
            _ => Ok(RonValue::Ident(ident)),
        }
    }

    fn parse_seq(&mut self, open: u8, close: u8) -> Result<RonValue, String> {
        if self.peek() != Some(open) {
            return Err(format!(
                "expected `{}` at offset {}",
                open as char, self.pos
            ));
        }
        self.pos += 1;
        self.enter_depth()?;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(close) {
                self.pos += 1;
                self.leave_depth();
                return Ok(RonValue::Seq(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(c) if c == close => {
                    self.pos += 1;
                    self.leave_depth();
                    return Ok(RonValue::Seq(items));
                }
                _ => {
                    return Err(format!(
                        "expected `,` or `{}` at offset {}",
                        close as char, self.pos
                    ));
                }
            }
        }
    }

    fn parse_map(&mut self) -> Result<RonValue, String> {
        if self.peek() != Some(b'{') {
            return Err(format!("expected `{{` at offset {}", self.pos));
        }
        self.pos += 1;
        self.enter_depth()?;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.leave_depth();
                return Ok(RonValue::Map(map));
            }
            let key = self.parse_string()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` after map key at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.leave_depth();
                    return Ok(RonValue::Map(map));
                }
                _ => return Err(format!("expected `,` or `}}` at offset {}", self.pos)),
            }
        }
    }

    fn parse_paren(&mut self) -> Result<RonValue, String> {
        let saved = self.pos;
        self.pos += 1;
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b')') {
            self.pos += 1;
            return Ok(RonValue::Struct(BTreeMap::new()));
        }

        // Look ahead to decide whether this is a struct `(field: val, ...)` or tuple `(val, ...)`.
        let is_struct = if self
            .peek()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        {
            let probe_pos = self.pos;
            let _ = self.parse_ident_raw();
            let _ = self.skip_ws_and_comments();
            let has_colon = self.peek() == Some(b':');
            self.pos = probe_pos;
            has_colon
        } else {
            false
        };

        self.pos = saved;
        if !is_struct {
            return self.parse_seq(b'(', b')');
        }

        self.pos += 1;
        self.enter_depth()?;
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                self.leave_depth();
                return Ok(RonValue::Struct(fields));
            }
            let key = self.parse_ident_raw()?;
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
                return Err(format!("duplicate field `{key}`"));
            }
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b')') => {
                    self.pos += 1;
                    self.leave_depth();
                    return Ok(RonValue::Struct(fields));
                }
                _ => return Err(format!("expected `,` or `)` at offset {}", self.pos)),
            }
        }
    }
}

fn ron_decode_err(context: &str, msg: impl Into<String>) -> QuarantineError {
    QuarantineError::new(
        QuarantineFailureKind::Corrupted,
        "MOD_QUARANTINE_RON_DECODE",
        format!("failed to decode RON for `{context}`: {}", msg.into()),
    )
}

fn take_ron_field(
    fields: &mut BTreeMap<String, RonValue>,
    name: &str,
    context: &str,
) -> Result<RonValue, QuarantineError> {
    fields
        .remove(name)
        .ok_or_else(|| ron_decode_err(context, format!("missing required field `{name}`")))
}

fn ensure_no_extra_ron_fields(
    fields: &BTreeMap<String, RonValue>,
    context: &str,
) -> Result<(), QuarantineError> {
    if let Some(first) = fields.keys().next() {
        return Err(ron_decode_err(context, format!("unknown field `{first}`")));
    }
    Ok(())
}

fn ron_as_u32(val: RonValue, field: &str, context: &str) -> Result<u32, QuarantineError> {
    match val {
        RonValue::Uint(v) => u32::try_from(v)
            .map_err(|_| ron_decode_err(context, format!("field `{field}` overflows u32"))),
        _ => Err(ron_decode_err(
            context,
            format!("field `{field}` must be an unsigned integer"),
        )),
    }
}

fn ron_as_u64(val: RonValue, field: &str, context: &str) -> Result<u64, QuarantineError> {
    match val {
        RonValue::Uint(v) => Ok(v),
        _ => Err(ron_decode_err(
            context,
            format!("field `{field}` must be an unsigned integer"),
        )),
    }
}

fn ron_as_usize(val: RonValue, field: &str, context: &str) -> Result<usize, QuarantineError> {
    match val {
        RonValue::Uint(v) => usize::try_from(v)
            .map_err(|_| ron_decode_err(context, format!("field `{field}` overflows usize"))),
        _ => Err(ron_decode_err(
            context,
            format!("field `{field}` must be an unsigned integer"),
        )),
    }
}

fn ron_as_bool(val: RonValue, field: &str, context: &str) -> Result<bool, QuarantineError> {
    match val {
        RonValue::Bool(b) => Ok(b),
        _ => Err(ron_decode_err(
            context,
            format!("field `{field}` must be a boolean"),
        )),
    }
}

fn ron_as_string(val: RonValue, field: &str, context: &str) -> Result<String, QuarantineError> {
    match val {
        RonValue::Str(s) => Ok(s),
        _ => Err(ron_decode_err(
            context,
            format!("field `{field}` must be a string"),
        )),
    }
}

fn ron_as_ident(val: RonValue, field: &str, context: &str) -> Result<String, QuarantineError> {
    match val {
        RonValue::Ident(s) | RonValue::Str(s) => Ok(s),
        _ => Err(ron_decode_err(
            context,
            format!("field `{field}` must be an enum identifier"),
        )),
    }
}

fn ron_as_opt_string(
    val: RonValue,
    field: &str,
    context: &str,
) -> Result<Option<String>, QuarantineError> {
    match val {
        RonValue::Option(None) => Ok(None),
        RonValue::Option(Some(inner)) => ron_as_string(*inner, field, context).map(Some),
        _ => Err(ron_decode_err(
            context,
            format!("field `{field}` must be `Some(\"...\")` or `None`"),
        )),
    }
}

fn ron_as_opt_u64(
    val: RonValue,
    field: &str,
    context: &str,
) -> Result<Option<u64>, QuarantineError> {
    match val {
        RonValue::Option(None) => Ok(None),
        RonValue::Option(Some(inner)) => ron_as_u64(*inner, field, context).map(Some),
        _ => Err(ron_decode_err(
            context,
            format!("field `{field}` must be `Some(u64)` or `None`"),
        )),
    }
}

fn ron_as_string_set(
    val: RonValue,
    field: &str,
    context: &str,
) -> Result<BTreeSet<String>, QuarantineError> {
    let RonValue::Seq(items) = val else {
        return Err(ron_decode_err(
            context,
            format!("field `{field}` must be a sequence of strings"),
        ));
    };
    let mut set = BTreeSet::new();
    for item in items {
        set.insert(ron_as_string(item, field, context)?);
    }
    Ok(set)
}

fn ron_as_digest_bytes(
    val: RonValue,
    field: &str,
    context: &str,
) -> Result<[u8; 32], QuarantineError> {
    let RonValue::Seq(items) = val else {
        return Err(ron_decode_err(
            context,
            format!("field `{field}` must be a 32-byte sequence/tuple"),
        ));
    };
    if items.len() != 32 {
        return Err(ron_decode_err(
            context,
            format!("field `{field}` must have 32 bytes, got {}", items.len()),
        ));
    }
    let mut out = [0u8; 32];
    for (idx, item) in items.into_iter().enumerate() {
        let v = ron_as_u64(item, field, context)?;
        out[idx] = u8::try_from(v)
            .map_err(|_| ron_decode_err(context, format!("field `{field}` byte out of range")))?;
    }
    Ok(out)
}

fn decode_entry_from_ron_value(
    val: RonValue,
    context: &str,
) -> Result<ModQuarantineEntry, QuarantineError> {
    let RonValue::Struct(mut fields) = val else {
        return Err(ron_decode_err(context, "expected entry struct"));
    };
    let schema_version = ron_as_u32(
        take_ron_field(&mut fields, "schema_version", context)?,
        "schema_version",
        context,
    )?;
    let entry_id = ron_as_string(
        take_ron_field(&mut fields, "entry_id", context)?,
        "entry_id",
        context,
    )?;
    let slot_name = ron_as_string(
        take_ron_field(&mut fields, "slot_name", context)?,
        "slot_name",
        context,
    )?;
    let status_raw = ron_as_ident(
        take_ron_field(&mut fields, "status", context)?,
        "status",
        context,
    )?;
    let status =
        ModQuarantineEntryStatus::parse(&status_raw).map_err(|msg| ron_decode_err(context, msg))?;
    let decision_raw = ron_as_ident(
        take_ron_field(&mut fields, "decision", context)?,
        "decision",
        context,
    )?;
    let decision = ModQuarantineSaveDecision::parse(&decision_raw)
        .map_err(|msg| ron_decode_err(context, msg))?;
    let read_only_allowed = ron_as_bool(
        take_ron_field(&mut fields, "read_only_allowed", context)?,
        "read_only_allowed",
        context,
    )?;
    let original_slot_rel_path = ron_as_string(
        take_ron_field(&mut fields, "original_slot_rel_path", context)?,
        "original_slot_rel_path",
        context,
    )?;
    let quarantined_payload_rel_path = ron_as_string(
        take_ron_field(&mut fields, "quarantined_payload_rel_path", context)?,
        "quarantined_payload_rel_path",
        context,
    )?;
    let original_byte_len = ron_as_usize(
        take_ron_field(&mut fields, "original_byte_len", context)?,
        "original_byte_len",
        context,
    )?;
    let content_digest_hex = ron_as_string(
        take_ron_field(&mut fields, "content_digest_hex", context)?,
        "content_digest_hex",
        context,
    )?;
    let saved_stack_digest_hex = ron_as_opt_string(
        take_ron_field(&mut fields, "saved_stack_digest_hex", context)?,
        "saved_stack_digest_hex",
        context,
    )?;
    let reason_codes = ron_as_string_set(
        take_ron_field(&mut fields, "reason_codes", context)?,
        "reason_codes",
        context,
    )?;
    let missing_mods = ron_as_string_set(
        take_ron_field(&mut fields, "missing_mods", context)?,
        "missing_mods",
        context,
    )?;
    let downgraded_mods = ron_as_string_set(
        take_ron_field(&mut fields, "downgraded_mods", context)?,
        "downgraded_mods",
        context,
    )?;
    let hash_drifted_mods = ron_as_string_set(
        take_ron_field(&mut fields, "hash_drifted_mods", context)?,
        "hash_drifted_mods",
        context,
    )?;
    let affected_mods = ron_as_string_set(
        take_ron_field(&mut fields, "affected_mods", context)?,
        "affected_mods",
        context,
    )?;
    let vfs_hash_drifted = ron_as_bool(
        take_ron_field(&mut fields, "vfs_hash_drifted", context)?,
        "vfs_hash_drifted",
        context,
    )?;
    let logical_sequence = ron_as_u64(
        take_ron_field(&mut fields, "logical_sequence", context)?,
        "logical_sequence",
        context,
    )?;
    let restored_at_sequence = match fields.remove("restored_at_sequence") {
        Some(v) => ron_as_opt_u64(v, "restored_at_sequence", context)?,
        None => None,
    };
    let summary = ron_as_string(
        take_ron_field(&mut fields, "summary", context)?,
        "summary",
        context,
    )?;
    let entry_digest = ron_as_digest_bytes(
        take_ron_field(&mut fields, "entry_digest", context)?,
        "entry_digest",
        context,
    )?;
    let entry_digest_hex = ron_as_string(
        take_ron_field(&mut fields, "entry_digest_hex", context)?,
        "entry_digest_hex",
        context,
    )?;
    ensure_no_extra_ron_fields(&fields, context)?;

    let entry = ModQuarantineEntry {
        schema_version,
        entry_id,
        slot_name,
        status,
        decision,
        read_only_allowed,
        original_slot_rel_path,
        quarantined_payload_rel_path,
        original_byte_len,
        content_digest_hex,
        saved_stack_digest_hex,
        reason_codes,
        missing_mods,
        downgraded_mods,
        hash_drifted_mods,
        affected_mods,
        vfs_hash_drifted,
        logical_sequence,
        restored_at_sequence,
        summary,
        entry_digest,
        entry_digest_hex,
    };
    validate_entry_internal(&entry)?;
    Ok(entry)
}

fn parse_entry_ron(input: &str, context: &str) -> Result<ModQuarantineEntry, QuarantineError> {
    let val = RonParser::parse_document(input, context)?;
    decode_entry_from_ron_value(val, context)
}

fn parse_catalog_ron(input: &str, context: &str) -> Result<ModQuarantineCatalog, QuarantineError> {
    let val = RonParser::parse_document(input, context)?;
    let RonValue::Struct(mut fields) = val else {
        return Err(ron_decode_err(context, "expected catalog struct"));
    };
    let schema_version = ron_as_u32(
        take_ron_field(&mut fields, "schema_version", context)?,
        "schema_version",
        context,
    )?;
    let RonValue::Map(raw_entries) = take_ron_field(&mut fields, "entries", context)? else {
        return Err(ron_decode_err(context, "field `entries` must be a map"));
    };
    let mut entries = BTreeMap::new();
    for (key, entry_val) in raw_entries {
        let entry = decode_entry_from_ron_value(entry_val, context)?;
        entries.insert(key, entry);
    }
    let total_entries = ron_as_usize(
        take_ron_field(&mut fields, "total_entries", context)?,
        "total_entries",
        context,
    )?;
    let active_quarantined_count = ron_as_usize(
        take_ron_field(&mut fields, "active_quarantined_count", context)?,
        "active_quarantined_count",
        context,
    )?;
    let restored_count = ron_as_usize(
        take_ron_field(&mut fields, "restored_count", context)?,
        "restored_count",
        context,
    )?;
    let read_only_openable_count = ron_as_usize(
        take_ron_field(&mut fields, "read_only_openable_count", context)?,
        "read_only_openable_count",
        context,
    )?;
    let hard_blocked_count = ron_as_usize(
        take_ron_field(&mut fields, "hard_blocked_count", context)?,
        "hard_blocked_count",
        context,
    )?;
    let catalog_digest = ron_as_digest_bytes(
        take_ron_field(&mut fields, "catalog_digest", context)?,
        "catalog_digest",
        context,
    )?;
    let catalog_digest_hex = ron_as_string(
        take_ron_field(&mut fields, "catalog_digest_hex", context)?,
        "catalog_digest_hex",
        context,
    )?;
    ensure_no_extra_ron_fields(&fields, context)?;

    let catalog = ModQuarantineCatalog {
        schema_version,
        entries,
        total_entries,
        active_quarantined_count,
        restored_count,
        read_only_openable_count,
        hard_blocked_count,
        catalog_digest,
        catalog_digest_hex,
    };
    validate_catalog_internal(&catalog)?;
    Ok(catalog)
}

fn parse_journal_ron(
    input: &str,
    context: &str,
) -> Result<ModQuarantineRecoveryJournal, QuarantineError> {
    let val = RonParser::parse_document(input, context)?;
    let RonValue::Struct(mut fields) = val else {
        return Err(ron_decode_err(context, "expected journal struct"));
    };
    let schema_version = ron_as_u32(
        take_ron_field(&mut fields, "schema_version", context)?,
        "schema_version",
        context,
    )?;
    let op_raw = ron_as_ident(
        take_ron_field(&mut fields, "operation", context)?,
        "operation",
        context,
    )?;
    let operation =
        ModQuarantineOperation::parse_ron(&op_raw).map_err(|msg| ron_decode_err(context, msg))?;
    let state_raw = ron_as_ident(
        take_ron_field(&mut fields, "state", context)?,
        "state",
        context,
    )?;
    let state = ModQuarantineJournalState::parse_ron(&state_raw)
        .map_err(|msg| ron_decode_err(context, msg))?;
    let entry_id = ron_as_string(
        take_ron_field(&mut fields, "entry_id", context)?,
        "entry_id",
        context,
    )?;
    let slot_name = ron_as_string(
        take_ron_field(&mut fields, "slot_name", context)?,
        "slot_name",
        context,
    )?;
    let source_path = ron_as_string(
        take_ron_field(&mut fields, "source_path", context)?,
        "source_path",
        context,
    )?;
    let destination_path = ron_as_string(
        take_ron_field(&mut fields, "destination_path", context)?,
        "destination_path",
        context,
    )?;
    let content_digest_hex = ron_as_string(
        take_ron_field(&mut fields, "content_digest_hex", context)?,
        "content_digest_hex",
        context,
    )?;
    let byte_len = ron_as_usize(
        take_ron_field(&mut fields, "byte_len", context)?,
        "byte_len",
        context,
    )?;
    let logical_sequence = ron_as_u64(
        take_ron_field(&mut fields, "logical_sequence", context)?,
        "logical_sequence",
        context,
    )?;
    let remove_source_on_commit = ron_as_bool(
        take_ron_field(&mut fields, "remove_source_on_commit", context)?,
        "remove_source_on_commit",
        context,
    )?;
    let overwrite_target = ron_as_bool(
        take_ron_field(&mut fields, "overwrite_target", context)?,
        "overwrite_target",
        context,
    )?;
    let backup_hex = ron_as_string(
        take_ron_field(&mut fields, "backup_hex", context)?,
        "backup_hex",
        context,
    )?;
    let previous_target_backup_hex = match fields.remove("previous_target_backup_hex") {
        Some(v) => ron_as_opt_string(v, "previous_target_backup_hex", context)?,
        None => None,
    };
    let previous_target_digest_hex = match fields.remove("previous_target_digest_hex") {
        Some(v) => ron_as_opt_string(v, "previous_target_digest_hex", context)?,
        None => None,
    };
    let failure_reason = match fields.remove("failure_reason") {
        Some(v) => ron_as_opt_string(v, "failure_reason", context)?,
        None => None,
    };
    let journal_digest = ron_as_digest_bytes(
        take_ron_field(&mut fields, "journal_digest", context)?,
        "journal_digest",
        context,
    )?;
    let journal_digest_hex = ron_as_string(
        take_ron_field(&mut fields, "journal_digest_hex", context)?,
        "journal_digest_hex",
        context,
    )?;
    ensure_no_extra_ron_fields(&fields, context)?;

    let journal = ModQuarantineRecoveryJournal {
        schema_version,
        operation,
        state,
        entry_id,
        slot_name,
        source_path,
        destination_path,
        content_digest_hex,
        byte_len,
        logical_sequence,
        remove_source_on_commit,
        overwrite_target,
        backup_hex,
        previous_target_backup_hex,
        previous_target_digest_hex,
        failure_reason,
        journal_digest,
        journal_digest_hex,
    };
    validate_journal_internal(&journal)?;
    Ok(journal)
}

fn load_slot_inputs_from_file(path: &Path) -> Result<Vec<ModQuarantineSlotInput>, QuarantineError> {
    let raw = read_bounded_bytes(path, "read_evaluation_input")?;
    let ctx = normalize_display_path(path);
    let text = std::str::from_utf8(&raw).map_err(|err| {
        QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_INVALID_UTF8",
            format!(
                "invalid UTF-8 in `{ctx}` at byte {}: {err}",
                err.valid_up_to()
            ),
        )
    })?;
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let trimmed = normalized.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        parse_slot_inputs_json(&normalized, &ctx)
    } else {
        parse_slot_inputs_ron(&normalized, &ctx)
    }
}

fn parse_slot_inputs_json(
    input: &str,
    context: &str,
) -> Result<Vec<ModQuarantineSlotInput>, QuarantineError> {
    let parsed = ParsedJson::parse(input).map_err(|err| {
        QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_INPUT_PARSE_ERROR",
            format!("failed to parse JSON input `{context}`: {err}"),
        )
    })?;

    match parsed {
        ParsedJson::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in &items {
                out.push(slot_input_from_json_object(item, context)?);
            }
            Ok(out)
        }
        ParsedJson::Object(ref map) => {
            if let Some(entries) = map.get("entries").or_else(|| map.get("evaluations")) {
                match entries {
                    ParsedJson::Array(items) => {
                        let mut out = Vec::with_capacity(items.len());
                        for item in items {
                            out.push(slot_input_from_json_object(item, context)?);
                        }
                        Ok(out)
                    }
                    ParsedJson::Object(obj) => {
                        let mut out = Vec::with_capacity(obj.len());
                        for item in obj.values() {
                            out.push(slot_input_from_json_object(item, context)?);
                        }
                        Ok(out)
                    }
                    _ => Err(QuarantineError::new(
                        QuarantineFailureKind::Corrupted,
                        "MOD_QUARANTINE_INPUT_PARSE_ERROR",
                        format!("`{context}`: `entries`/`evaluations` must be an array or object"),
                    )),
                }
            } else {
                Ok(vec![slot_input_from_json_object(&parsed, context)?])
            }
        }
        _ => Err(QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_INPUT_PARSE_ERROR",
            format!("`{context}`: expected JSON object or array"),
        )),
    }
}

fn slot_input_from_json_object(
    value: &ParsedJson,
    context: &str,
) -> Result<ModQuarantineSlotInput, QuarantineError> {
    let map = value.as_object().map_err(|err| {
        QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_INPUT_PARSE_ERROR",
            format!("`{context}`: {err}"),
        )
    })?;

    let slot_name = map
        .get("slot_name")
        .ok_or_else(|| {
            QuarantineError::new(
                QuarantineFailureKind::Corrupted,
                "MOD_QUARANTINE_INPUT_PARSE_ERROR",
                format!("`{context}`: missing `slot_name`"),
            )
        })?
        .as_str()
        .map_err(|err| {
            QuarantineError::new(
                QuarantineFailureKind::Corrupted,
                "MOD_QUARANTINE_INPUT_PARSE_ERROR",
                format!("`{context}`: `slot_name`: {err}"),
            )
        })?
        .to_owned();

    let decision_raw = map
        .get("decision")
        .ok_or_else(|| {
            QuarantineError::new(
                QuarantineFailureKind::Corrupted,
                "MOD_QUARANTINE_INPUT_PARSE_ERROR",
                format!("`{context}`: missing `decision` for slot `{slot_name}`"),
            )
        })?
        .as_str()
        .map_err(|err| {
            QuarantineError::new(
                QuarantineFailureKind::Corrupted,
                "MOD_QUARANTINE_INPUT_PARSE_ERROR",
                format!("`{context}`: `decision`: {err}"),
            )
        })?;
    let decision = ModQuarantineSaveDecision::parse(decision_raw).map_err(|msg| {
        QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_INPUT_PARSE_ERROR",
            format!("`{context}`: {msg}"),
        )
    })?;

    let saved_stack_digest_hex = match map.get("saved_stack_digest_hex") {
        None | Some(ParsedJson::Null) => None,
        Some(v) => Some(
            v.as_str()
                .map_err(|err| {
                    QuarantineError::new(
                        QuarantineFailureKind::Corrupted,
                        "MOD_QUARANTINE_INPUT_PARSE_ERROR",
                        format!("`{context}`: `saved_stack_digest_hex`: {err}"),
                    )
                })?
                .to_owned(),
        ),
    };

    let reason_codes = json_opt_string_set(
        map.get("reason_codes")
            .or_else(|| map.get("diagnostic_codes")),
        "reason_codes",
        context,
    )?;
    let missing_mods = json_opt_string_set(
        map.get("missing_mods")
            .or_else(|| map.get("degraded_missing_mods")),
        "missing_mods",
        context,
    )?;
    let downgraded_mods =
        json_opt_string_set(map.get("downgraded_mods"), "downgraded_mods", context)?;
    let hash_drifted_mods =
        json_opt_string_set(map.get("hash_drifted_mods"), "hash_drifted_mods", context)?;

    let vfs_hash_drifted = match map.get("vfs_hash_drifted") {
        None => false,
        Some(v) => v.as_bool().map_err(|err| {
            QuarantineError::new(
                QuarantineFailureKind::Corrupted,
                "MOD_QUARANTINE_INPUT_PARSE_ERROR",
                format!("`{context}`: `vfs_hash_drifted`: {err}"),
            )
        })?,
    };

    let summary = match map.get("summary") {
        None | Some(ParsedJson::Null) => {
            format!("quarantined slot `{slot_name}` ({})", decision.as_str())
        }
        Some(v) => v
            .as_str()
            .map_err(|err| {
                QuarantineError::new(
                    QuarantineFailureKind::Corrupted,
                    "MOD_QUARANTINE_INPUT_PARSE_ERROR",
                    format!("`{context}`: `summary`: {err}"),
                )
            })?
            .to_owned(),
    };

    Ok(ModQuarantineSlotInput {
        slot_name,
        decision,
        saved_stack_digest_hex,
        reason_codes,
        missing_mods,
        downgraded_mods,
        hash_drifted_mods,
        vfs_hash_drifted,
        summary,
    })
}

fn json_opt_string_set(
    val: Option<&ParsedJson>,
    field: &str,
    context: &str,
) -> Result<BTreeSet<String>, QuarantineError> {
    let Some(val) = val else {
        return Ok(BTreeSet::new());
    };
    let arr = val.as_array().map_err(|err| {
        QuarantineError::new(
            QuarantineFailureKind::Corrupted,
            "MOD_QUARANTINE_INPUT_PARSE_ERROR",
            format!("`{context}`: `{field}`: {err}"),
        )
    })?;
    let mut set = BTreeSet::new();
    for item in arr {
        let s = item.as_str().map_err(|err| {
            QuarantineError::new(
                QuarantineFailureKind::Corrupted,
                "MOD_QUARANTINE_INPUT_PARSE_ERROR",
                format!("`{context}`: `{field}` element: {err}"),
            )
        })?;
        set.insert(s.to_owned());
    }
    Ok(set)
}

fn parse_slot_inputs_ron(
    input: &str,
    context: &str,
) -> Result<Vec<ModQuarantineSlotInput>, QuarantineError> {
    let val = RonParser::parse_document(input, context)?;
    match val {
        RonValue::Seq(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(slot_input_from_ron_struct(item, context)?);
            }
            Ok(out)
        }
        RonValue::Struct(mut fields) => {
            if let Some(entries) = fields
                .remove("entries")
                .or_else(|| fields.remove("evaluations"))
            {
                match entries {
                    RonValue::Seq(items) => {
                        let mut out = Vec::with_capacity(items.len());
                        for item in items {
                            out.push(slot_input_from_ron_struct(item, context)?);
                        }
                        Ok(out)
                    }
                    RonValue::Map(map) => {
                        let mut out = Vec::with_capacity(map.len());
                        for (_, item) in map {
                            out.push(slot_input_from_ron_struct(item, context)?);
                        }
                        Ok(out)
                    }
                    _ => Err(ron_decode_err(
                        context,
                        "`entries`/`evaluations` must be a list or map",
                    )),
                }
            } else {
                Ok(vec![slot_input_from_ron_struct(
                    RonValue::Struct(fields),
                    context,
                )?])
            }
        }
        _ => Err(ron_decode_err(context, "expected RON struct or sequence")),
    }
}

fn slot_input_from_ron_struct(
    val: RonValue,
    context: &str,
) -> Result<ModQuarantineSlotInput, QuarantineError> {
    let RonValue::Struct(mut fields) = val else {
        return Err(ron_decode_err(context, "expected slot evaluation struct"));
    };
    let slot_name = ron_as_string(
        take_ron_field(&mut fields, "slot_name", context)?,
        "slot_name",
        context,
    )?;
    let decision_raw = ron_as_ident(
        take_ron_field(&mut fields, "decision", context)?,
        "decision",
        context,
    )?;
    let decision = ModQuarantineSaveDecision::parse(&decision_raw)
        .map_err(|msg| ron_decode_err(context, msg))?;
    let saved_stack_digest_hex = match fields.remove("saved_stack_digest_hex") {
        Some(v) => ron_as_opt_string(v, "saved_stack_digest_hex", context)?,
        None => None,
    };
    let reason_codes = match fields
        .remove("reason_codes")
        .or_else(|| fields.remove("diagnostic_codes"))
    {
        Some(v) => ron_as_string_set(v, "reason_codes", context)?,
        None => BTreeSet::new(),
    };
    let missing_mods = match fields
        .remove("missing_mods")
        .or_else(|| fields.remove("degraded_missing_mods"))
    {
        Some(v) => ron_as_string_set(v, "missing_mods", context)?,
        None => BTreeSet::new(),
    };
    let downgraded_mods = match fields.remove("downgraded_mods") {
        Some(v) => ron_as_string_set(v, "downgraded_mods", context)?,
        None => BTreeSet::new(),
    };
    let hash_drifted_mods = match fields.remove("hash_drifted_mods") {
        Some(v) => ron_as_string_set(v, "hash_drifted_mods", context)?,
        None => BTreeSet::new(),
    };
    let vfs_hash_drifted = match fields.remove("vfs_hash_drifted") {
        Some(v) => ron_as_bool(v, "vfs_hash_drifted", context)?,
        None => false,
    };
    let summary = match fields.remove("summary") {
        Some(v) => ron_as_string(v, "summary", context)?,
        None => format!("quarantined slot `{slot_name}` ({})", decision.as_str()),
    };

    Ok(ModQuarantineSlotInput {
        slot_name,
        decision,
        saved_stack_digest_hex,
        reason_codes,
        missing_mods,
        downgraded_mods,
        hash_drifted_mods,
        vfs_hash_drifted,
        summary,
    })
}
