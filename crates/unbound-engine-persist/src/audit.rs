use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::canonical_ron::{CanonicalRonDocument, to_canonical_ron, to_canonical_ron_string};
use crate::envelope::{
    compute_content_digest, compute_content_digest_hex, verify_envelope_integrity,
};
use crate::error::{PersistError, PersistResult};
use crate::index::{IndexLoadSource, is_index_in_sync_with_disk, read_index_with_backup};
use crate::save::{MigrationReport, SaveCodec, SchemaMigrator};
use crate::storage::{
    BACKUP_FILE_SUFFIX, PRIMARY_BACKUP_FILE_SUFFIX, ReadSource, SECONDARY_BACKUP_FILE_SUFFIX,
    validate_slot_name,
};

const PRIMARY_FILE_SUFFIX: &str = ".ubnd";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotAuditStatus {
    UpToDate,
    NeedsMigration {
        from_version: u32,
        target_version: u32,
        hop_count: usize,
        version_path: Vec<u32>,
    },
    IncompatibleVersion {
        found_version: u32,
        target_version: u32,
        reason: String,
    },
    Corrupted {
        primary_error: String,
        backup_error: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotDryRunSummary {
    pub from_version: u32,
    pub target_version: u32,
    pub version_path: Vec<u32>,
    pub step_count: usize,
    pub initial_digest_hex: String,
    pub final_digest_hex: String,
}

impl From<&MigrationReport> for SlotDryRunSummary {
    fn from(report: &MigrationReport) -> Self {
        Self {
            from_version: report.from_version,
            target_version: report.target_version,
            version_path: report.version_path.clone(),
            step_count: report.step_count(),
            initial_digest_hex: report.initial_digest_hex(),
            final_digest_hex: report.final_digest_hex(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotAuditEntry {
    pub slot_name: String,
    pub status: SlotAuditStatus,
    pub active_source: Option<ReadSource>,
    pub schema_version: Option<u32>,
    pub envelope_digest_hex: Option<String>,
    pub recovered_via_backup: bool,
    pub dry_run: Option<SlotDryRunSummary>,
    pub diagnostic: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchMigrationAuditReport {
    pub target_version: u32,
    pub entries: BTreeMap<String, SlotAuditEntry>,
    pub total_slots: usize,
    pub up_to_date_count: usize,
    pub needs_migration_count: usize,
    pub incompatible_version_count: usize,
    pub corrupted_count: usize,
    pub recovered_via_backup_count: usize,
    pub report_digest: [u8; 32],
    pub report_digest_hex: String,
}

#[derive(Serialize)]
struct AuditReportDigestPayload<'a> {
    target_version: u32,
    entries: &'a BTreeMap<String, SlotAuditEntry>,
    total_slots: usize,
    up_to_date_count: usize,
    needs_migration_count: usize,
    incompatible_version_count: usize,
    corrupted_count: usize,
    recovered_via_backup_count: usize,
}

impl BatchMigrationAuditReport {
    #[must_use]
    pub const fn is_all_migratable(&self) -> bool {
        self.corrupted_count == 0 && self.incompatible_version_count == 0
    }

    #[must_use]
    pub const fn has_pending_migrations(&self) -> bool {
        self.needs_migration_count > 0
    }

    pub fn canonical_ron(&self) -> PersistResult<CanonicalRonDocument> {
        to_canonical_ron(self)
    }

    pub fn content_digest(&self) -> PersistResult<[u8; 32]> {
        Ok(self.canonical_ron()?.digest)
    }

    #[must_use]
    pub fn diagnostic_summary(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "BatchMigrationAuditReport(target=v{}): total={} up_to_date={} needs_migration={} incompatible={} corrupted={} backup_recovered={}",
            self.target_version,
            self.total_slots,
            self.up_to_date_count,
            self.needs_migration_count,
            self.incompatible_version_count,
            self.corrupted_count,
            self.recovered_via_backup_count
        );
        let _ = writeln!(out, "  report_digest={}", self.report_digest_hex);
        for entry in self.entries.values() {
            let _ = writeln!(out, "  [{}] {}", entry.slot_name, entry.diagnostic);
        }
        out
    }
}

pub fn audit_slot_directory(
    root: &Path,
    migrator: &SchemaMigrator<'_>,
) -> PersistResult<BatchMigrationAuditReport> {
    audit_slot_directory_impl(root, migrator, |m, bytes| m.dry_run_envelope(bytes))
}

pub fn audit_slot_directory_as<T: DeserializeOwned>(
    root: &Path,
    migrator: &SchemaMigrator<'_>,
) -> PersistResult<BatchMigrationAuditReport> {
    audit_slot_directory_impl(root, migrator, |m, bytes| m.dry_run_envelope_as::<T>(bytes))
}

pub fn audit_slot_directory_with_codec<T>(
    root: &Path,
    codec: &SaveCodec<T>,
) -> PersistResult<BatchMigrationAuditReport>
where
    T: Serialize + DeserializeOwned,
{
    let migrator = codec.migrator();
    audit_slot_directory_as::<T>(root, &migrator)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IndexAuditStatus {
    HealthyInSync,
    RecoveredFromBackup,
    Drifted { reason: String },
    MissingOrCorrupted { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexAuditReport {
    pub status: IndexAuditStatus,
    pub indexed_slot_count: usize,
    pub index_digest_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexedMigrationAuditReport {
    pub migration_audit: BatchMigrationAuditReport,
    pub index_audit: IndexAuditReport,
}

pub fn audit_index_consistency(root: &Path) -> PersistResult<IndexAuditReport> {
    match read_index_with_backup(root) {
        Ok((doc, source)) => {
            let in_sync = is_index_in_sync_with_disk(root, &doc)?;
            let status = if !in_sync {
                IndexAuditStatus::Drifted {
                    reason: String::from("on-disk slots drifted from index.ron"),
                }
            } else if source == IndexLoadSource::BackupIndex {
                IndexAuditStatus::RecoveredFromBackup
            } else {
                IndexAuditStatus::HealthyInSync
            };
            Ok(IndexAuditReport {
                status,
                indexed_slot_count: doc.slots.len(),
                index_digest_hex: Some(doc.index_digest_hex),
            })
        }
        Err(err) => Ok(IndexAuditReport {
            status: IndexAuditStatus::MissingOrCorrupted {
                reason: err.to_string(),
            },
            indexed_slot_count: 0,
            index_digest_hex: None,
        }),
    }
}

pub fn audit_slot_directory_with_index<T>(
    root: &Path,
    codec: &SaveCodec<T>,
) -> PersistResult<IndexedMigrationAuditReport>
where
    T: Serialize + DeserializeOwned,
{
    let migration_audit = audit_slot_directory_with_codec(root, codec)?;
    let index_audit = audit_index_consistency(root)?;
    Ok(IndexedMigrationAuditReport {
        migration_audit,
        index_audit,
    })
}


pub fn audit_envelopes_dry_run(
    envelopes: &BTreeMap<String, Vec<u8>>,
    migrator: &SchemaMigrator<'_>,
) -> PersistResult<BatchMigrationAuditReport> {
    let mut entries = BTreeMap::new();
    for (slot_name, bytes) in envelopes {
        let entry = audit_bytes_single(
            slot_name,
            bytes,
            ReadSource::Primary,
            None,
            migrator,
            &|m, raw| m.dry_run_envelope(raw),
        );
        entries.insert(slot_name.clone(), entry);
    }
    finalize_audit_report(migrator.target_version(), entries)
}

fn audit_slot_directory_impl<F>(
    root: &Path,
    migrator: &SchemaMigrator<'_>,
    dry_run_fn: F,
) -> PersistResult<BatchMigrationAuditReport>
where
    F: Fn(&SchemaMigrator<'_>, &[u8]) -> PersistResult<MigrationReport>,
{
    let slot_names = collect_sorted_slot_names(root)?;
    let mut entries = BTreeMap::new();

    for slot_name in slot_names {
        let primary_path = root.join(format!("{slot_name}{PRIMARY_FILE_SUFFIX}"));
        let backup_path = root.join(format!("{slot_name}{BACKUP_FILE_SUFFIX}"));
        let primary_backup_alias = root.join(format!("{slot_name}{PRIMARY_BACKUP_FILE_SUFFIX}"));
        let secondary_backup_path = root.join(format!("{slot_name}{SECONDARY_BACKUP_FILE_SUFFIX}"));
        let backup_candidates = [
            backup_path.as_path(),
            primary_backup_alias.as_path(),
            secondary_backup_path.as_path(),
        ];

        let primary_bytes =
            fs::read(&primary_path).map_err(|err| PersistError::io("read", &primary_path, err));
        let entry = match primary_bytes {
            Ok(bytes) => match verify_envelope_integrity(&bytes) {
                Ok(_) => audit_bytes_single(
                    &slot_name,
                    &bytes,
                    ReadSource::Primary,
                    None,
                    migrator,
                    &dry_run_fn,
                ),
                Err(primary_err) => audit_with_backup_fallback(
                    &slot_name,
                    primary_err,
                    &backup_candidates,
                    migrator,
                    &dry_run_fn,
                ),
            },
            Err(primary_err) => audit_with_backup_fallback(
                &slot_name,
                primary_err,
                &backup_candidates,
                migrator,
                &dry_run_fn,
            ),
        };
        entries.insert(slot_name, entry);
    }

    finalize_audit_report(migrator.target_version(), entries)
}

fn audit_with_backup_fallback<F>(
    slot_name: &str,
    primary_err: PersistError,
    backup_candidates: &[&Path],
    migrator: &SchemaMigrator<'_>,
    dry_run_fn: &F,
) -> SlotAuditEntry
where
    F: Fn(&SchemaMigrator<'_>, &[u8]) -> PersistResult<MigrationReport>,
{
    let primary_error = primary_err.to_string();
    let mut last_backup_error = None;

    for &bak_path in backup_candidates {
        if !bak_path.exists() {
            continue;
        }
        let backup_bytes = match fs::read(bak_path) {
            Ok(bytes) => bytes,
            Err(io_err) => {
                last_backup_error = Some(PersistError::io("read", bak_path, io_err).to_string());
                continue;
            }
        };
        match verify_envelope_integrity(&backup_bytes) {
            Ok(_) => {
                return audit_bytes_single(
                    slot_name,
                    &backup_bytes,
                    ReadSource::BackupFallback,
                    Some(&primary_error),
                    migrator,
                    dry_run_fn,
                );
            }
            Err(bak_err) => {
                last_backup_error = Some(bak_err.to_string());
            }
        }
    }

    let diagnostic = match &last_backup_error {
        Some(backup_error) => {
            format!("corrupted primary ({primary_error}); backup ({backup_error})")
        }
        None => format!("corrupted primary ({primary_error}); no backup"),
    };
    SlotAuditEntry {
        slot_name: slot_name.to_owned(),
        status: SlotAuditStatus::Corrupted {
            primary_error,
            backup_error: last_backup_error,
        },
        active_source: None,
        schema_version: None,
        envelope_digest_hex: None,
        recovered_via_backup: false,
        dry_run: None,
        diagnostic,
    }
}

fn audit_bytes_single<F>(
    slot_name: &str,
    bytes: &[u8],
    source: ReadSource,
    primary_fallback_note: Option<&str>,
    migrator: &SchemaMigrator<'_>,
    dry_run_fn: &F,
) -> SlotAuditEntry
where
    F: Fn(&SchemaMigrator<'_>, &[u8]) -> PersistResult<MigrationReport>,
{
    let recovered_via_backup = matches!(source, ReadSource::BackupFallback);
    let integrity = match verify_envelope_integrity(bytes) {
        Ok(rep) => rep,
        Err(err) => {
            let err_text = err.to_string();
            let diagnostic = format!("corrupted envelope ({err_text})");
            return SlotAuditEntry {
                slot_name: slot_name.to_owned(),
                status: SlotAuditStatus::Corrupted {
                    primary_error: err_text,
                    backup_error: None,
                },
                active_source: None,
                schema_version: None,
                envelope_digest_hex: None,
                recovered_via_backup: false,
                dry_run: None,
                diagnostic,
            };
        }
    };

    let found_version = integrity.header.schema_version;
    let target_version = migrator.target_version();
    let digest_hex = compute_content_digest_hex(bytes);

    match dry_run_fn(migrator, bytes) {
        Ok(report) => {
            let summary = SlotDryRunSummary::from(&report);
            if report.is_noop() {
                let diagnostic = if let Some(note) = primary_fallback_note {
                    format!(
                        "up-to-date v{found_version} via backup fallback (primary error: {note})"
                    )
                } else {
                    format!("up-to-date v{found_version}")
                };
                SlotAuditEntry {
                    slot_name: slot_name.to_owned(),
                    status: SlotAuditStatus::UpToDate,
                    active_source: Some(source),
                    schema_version: Some(found_version),
                    envelope_digest_hex: Some(digest_hex),
                    recovered_via_backup,
                    dry_run: Some(summary),
                    diagnostic,
                }
            } else {
                let hop_count = report.step_count();
                let path_str = format_version_path(&report.version_path);
                let diagnostic = if let Some(note) = primary_fallback_note {
                    format!(
                        "needs migration {path_str} ({hop_count} hop(s)) via backup fallback (primary error: {note})"
                    )
                } else {
                    format!("needs migration {path_str} ({hop_count} hop(s))")
                };
                SlotAuditEntry {
                    slot_name: slot_name.to_owned(),
                    status: SlotAuditStatus::NeedsMigration {
                        from_version: report.from_version,
                        target_version: report.target_version,
                        hop_count,
                        version_path: report.version_path,
                    },
                    active_source: Some(source),
                    schema_version: Some(found_version),
                    envelope_digest_hex: Some(digest_hex),
                    recovered_via_backup,
                    dry_run: Some(summary),
                    diagnostic,
                }
            }
        }
        Err(err) => {
            let reason = err.to_string();
            let is_version_or_migration_err = matches!(
                err,
                PersistError::VersionTooNew { .. }
                    | PersistError::MissingMigration { .. }
                    | PersistError::DuplicateMigration { .. }
                    | PersistError::MigrationCycle { .. }
                    | PersistError::MigrationDowngrade { .. }
                    | PersistError::MigrationFailed { .. }
            );
            if is_version_or_migration_err || found_version != target_version {
                let diagnostic = if let Some(note) = primary_fallback_note {
                    format!(
                        "incompatible v{found_version} -> v{target_version} via backup fallback ({reason}; primary error: {note})"
                    )
                } else {
                    format!("incompatible v{found_version} -> v{target_version} ({reason})")
                };
                SlotAuditEntry {
                    slot_name: slot_name.to_owned(),
                    status: SlotAuditStatus::IncompatibleVersion {
                        found_version,
                        target_version,
                        reason,
                    },
                    active_source: Some(source),
                    schema_version: Some(found_version),
                    envelope_digest_hex: Some(digest_hex),
                    recovered_via_backup,
                    dry_run: None,
                    diagnostic,
                }
            } else {
                let diagnostic = format!("corrupted payload at v{found_version} ({reason})");
                SlotAuditEntry {
                    slot_name: slot_name.to_owned(),
                    status: SlotAuditStatus::Corrupted {
                        primary_error: reason,
                        backup_error: None,
                    },
                    active_source: None,
                    schema_version: Some(found_version),
                    envelope_digest_hex: Some(digest_hex),
                    recovered_via_backup: false,
                    dry_run: None,
                    diagnostic,
                }
            }
        }
    }
}

fn collect_sorted_slot_names(root: &Path) -> PersistResult<Vec<String>> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let dir_entries = fs::read_dir(root).map_err(|err| PersistError::io("read_dir", root, err))?;
    let mut names = BTreeSet::new();
    for entry in dir_entries {
        let entry = entry.map_err(|err| PersistError::io("read_dir_entry", root, err))?;
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if let Some(stem) = name_str.strip_suffix(SECONDARY_BACKUP_FILE_SUFFIX) {
            if validate_slot_name(stem).is_ok() {
                names.insert(stem.to_owned());
            }
        } else if let Some(stem) = name_str.strip_suffix(PRIMARY_BACKUP_FILE_SUFFIX) {
            if validate_slot_name(stem).is_ok() {
                names.insert(stem.to_owned());
            }
        } else if let Some(stem) = name_str.strip_suffix(BACKUP_FILE_SUFFIX) {
            if validate_slot_name(stem).is_ok() {
                names.insert(stem.to_owned());
            }
        } else if let Some(stem) = name_str.strip_suffix(PRIMARY_FILE_SUFFIX)
            && validate_slot_name(stem).is_ok()
        {
            names.insert(stem.to_owned());
        }
    }
    Ok(names.into_iter().collect())
}

fn finalize_audit_report(
    target_version: u32,
    entries: BTreeMap<String, SlotAuditEntry>,
) -> PersistResult<BatchMigrationAuditReport> {
    let total_slots = entries.len();
    let mut up_to_date_count = 0_usize;
    let mut needs_migration_count = 0_usize;
    let mut incompatible_version_count = 0_usize;
    let mut corrupted_count = 0_usize;
    let mut recovered_via_backup_count = 0_usize;

    for entry in entries.values() {
        if entry.recovered_via_backup {
            recovered_via_backup_count += 1;
        }
        match entry.status {
            SlotAuditStatus::UpToDate => up_to_date_count += 1,
            SlotAuditStatus::NeedsMigration { .. } => needs_migration_count += 1,
            SlotAuditStatus::IncompatibleVersion { .. } => incompatible_version_count += 1,
            SlotAuditStatus::Corrupted { .. } => corrupted_count += 1,
        }
    }

    let payload = AuditReportDigestPayload {
        target_version,
        entries: &entries,
        total_slots,
        up_to_date_count,
        needs_migration_count,
        incompatible_version_count,
        corrupted_count,
        recovered_via_backup_count,
    };
    let digest_text = to_canonical_ron_string(&payload)?;
    let report_digest = compute_content_digest(digest_text.as_bytes());
    let report_digest_hex = crate::envelope::encode_hex(&report_digest);

    Ok(BatchMigrationAuditReport {
        target_version,
        entries,
        total_slots,
        up_to_date_count,
        needs_migration_count,
        incompatible_version_count,
        corrupted_count,
        recovered_via_backup_count,
        report_digest,
        report_digest_hex,
    })
}

fn format_version_path(path: &[u32]) -> String {
    path.iter()
        .map(|v| format!("v{v}"))
        .collect::<Vec<_>>()
        .join(" -> ")
}
