use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::canonical_ron::{to_canonical_ron, verify_ron_roundtrip_stability};
use crate::envelope::{
    EnvelopeIntegrityReport, PayloadEncoding, SlotPreview, compute_content_digest,
    verify_envelope_integrity,
};
use crate::error::{PersistError, PersistResult};
use crate::index::{
    IndexLoadOutcome, IndexLoadSource, IndexSlotHealth, SaveIndexDocument, SaveSlotIndexEntry,
    index_backup_path_for, index_path_for, is_index_in_sync_with_disk, read_index_with_backup,
    write_index_atomic,
};
use crate::save::{LoadedSave, MigrationReport, SaveCodec};
use crate::storage::{
    AtomicWriteReport, BACKUP_FILE_SUFFIX, LoadRecoveryOutcome, PRIMARY_BACKUP_FILE_SUFFIX,
    ReadSource, SECONDARY_BACKUP_FILE_SUFFIX, SaveDirLock, atomic_write_with_backup,
    cleanup_stale_temp_files, load_with_backup_fallback, lock_path_for, temp_path_for,
    validate_slot_name, write_verified_bytes_atomic,
};

pub const SLOT_LOGICAL_VERSION_TAG: &str = "unbound.logical_version";

pub const SLOT_KIND_TAG: &str = "unbound.slot_kind";

pub const DEFAULT_AUTOSAVE_PREFIX: &str = "autosave";

pub const QUARANTINE_DIR_NAME: &str = "quarantine";

pub const MIGRATIONS_ARCHIVE_DIR_NAME: &str = "migrations";

pub const SLOT_MIGRATED_FROM_TAG: &str = "unbound.migrated_from";

pub const SLOT_MIGRATION_PATH_TAG: &str = "unbound.migration_path";

pub const MAX_QUARANTINE_FILES: usize = 16;

pub const MAX_MIGRATION_ARCHIVES_PER_SLOT: usize = 4;

const PRIMARY_FILE_SUFFIX: &str = ".ubnd";
const CORRUPT_FILE_SUFFIX: &str = ".corrupt";
const DIAG_FILE_SUFFIX: &str = ".diag.ron";
const PRE_MIGRATE_FILE_SUFFIX: &str = ".pre-migrate.ubnd";
const SLOT_KIND_MANUAL_VALUE: &str = "manual";
const SLOT_KIND_AUTOSAVE_VALUE: &str = "autosave";
const SLOT_KIND_QUICKSAVE_VALUE: &str = "quicksave";
const MAX_AUTOSAVE_PREFIX_LEN: usize = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SaveSlotKind {
    Manual,
    Autosave,
    Quicksave,
}

impl SaveSlotKind {
    const fn as_tag_value(self) -> &'static str {
        match self {
            Self::Manual => SLOT_KIND_MANUAL_VALUE,
            Self::Autosave => SLOT_KIND_AUTOSAVE_VALUE,
            Self::Quicksave => SLOT_KIND_QUICKSAVE_VALUE,
        }
    }

    fn from_tag_value(value: Option<&str>) -> Self {
        match value {
            Some(SLOT_KIND_AUTOSAVE_VALUE) => Self::Autosave,
            Some(SLOT_KIND_QUICKSAVE_VALUE) => Self::Quicksave,
            _ => Self::Manual,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveSlotMeta {
    pub slot_name: String,
    pub kind: SaveSlotKind,
    pub logical_version: u64,
    pub schema_version: u32,
    pub preview: SlotPreview,
    pub active_source: ReadSource,
    pub content_digest: [u8; 32],
    pub byte_len: usize,
    pub has_backup: bool,
}

impl SaveSlotMeta {
    #[must_use]
    pub fn cmp_newest_first(&self, other: &Self) -> Ordering {
        other
            .logical_version
            .cmp(&self.logical_version)
            .then_with(|| self.slot_name.cmp(&other.slot_name))
    }

    #[must_use]
    pub fn cmp_oldest_first(&self, other: &Self) -> Ordering {
        self.logical_version
            .cmp(&other.logical_version)
            .then_with(|| self.slot_name.cmp(&other.slot_name))
    }

    #[must_use]
    pub fn content_digest_hex(&self) -> String {
        encode_digest_hex(&self.content_digest)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotHealth {
    Healthy,
    RecoveredViaBackup {
        primary_error: String,
    },
    Corrupted {
        primary_error: String,
        backup_error: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotVerificationEntry {
    pub slot_name: String,
    pub health: SlotHealth,
    pub primary_digest: Option<[u8; 32]>,
    pub backup_digest: Option<[u8; 32]>,
    pub meta: Option<SaveSlotMeta>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotVerificationSummary {
    pub entries: Vec<SlotVerificationEntry>,
    pub total_slots: usize,
    pub healthy_count: usize,
    pub recovered_count: usize,
    pub corrupted_count: usize,
}

impl SlotVerificationSummary {
    #[must_use]
    pub const fn all_valid(&self) -> bool {
        self.corrupted_count == 0
    }

    #[must_use]
    pub const fn all_primary_healthy(&self) -> bool {
        self.recovered_count == 0 && self.corrupted_count == 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutosaveRotationReport {
    pub written_slot: String,
    pub logical_version: u64,
    pub sequence: u64,
    pub write_report: AtomicWriteReport,
    pub evicted_slots: Vec<String>,
    pub retained_slots: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotHealReport {
    pub slot_name: String,
    pub healed_from: PathBuf,
    pub quarantined_files: Vec<PathBuf>,
    pub promoted_digest: [u8; 32],
    pub bytes_written: usize,
}

impl SlotHealReport {
    #[must_use]
    pub fn promoted_digest_hex(&self) -> String {
        encode_digest_hex(&self.promoted_digest)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionalMigrationReport {
    pub slot_name: String,
    pub from_version: u32,
    pub target_version: u32,
    pub migration_report: MigrationReport,
    pub archive_path: Option<PathBuf>,
    pub write_report: Option<AtomicWriteReport>,
    pub source: ReadSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineDiagnosticRecord {
    pub slot_name: String,
    pub stage: String,
    pub error_summary: String,
    pub corrupt_digest_hex: String,
    pub byte_len: usize,
    pub corrupt_file_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotSelfHealAction {
    PrimaryHealthy,
    RecoveredReadOnly,
    AutoHealedPrimary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotSelfHealEvent {
    pub slot_name: String,
    pub action: SlotSelfHealAction,
    pub source: ReadSource,
    pub backup_generation: Option<u8>,
    pub loaded_path: String,
    pub primary_error: Option<String>,
    pub promoted_digest_hex: String,
    pub bytes_read: usize,
    pub quarantined_files: Vec<String>,
    pub diagnostic_files: Vec<String>,
}

#[derive(Debug)]
pub struct SlotLoadSelfHealOutcome<T> {
    pub loaded: LoadedSave<T>,
    pub event: SlotSelfHealEvent,
    pub loaded_path: PathBuf,
    pub content_digest: [u8; 32],
    pub heal_report: Option<SlotHealReport>,
}

impl<T> SlotLoadSelfHealOutcome<T> {
    #[must_use]
    pub const fn recovered_from_backup(&self) -> bool {
        !matches!(self.event.action, SlotSelfHealAction::PrimaryHealthy)
    }

    #[must_use]
    pub const fn healed_primary(&self) -> bool {
        matches!(self.event.action, SlotSelfHealAction::AutoHealedPrimary)
    }

    #[must_use]
    pub fn content_digest_hex(&self) -> String {
        encode_digest_hex(&self.content_digest)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotRecoveryAdvice {
    pub failed_slot: String,
    pub healthy_alternatives: Vec<SaveSlotMeta>,
    pub healthy_autosaves: Vec<SaveSlotMeta>,
}

impl SlotRecoveryAdvice {
    #[must_use]
    pub fn has_alternatives(&self) -> bool {
        !self.healthy_alternatives.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct SaveSlotManager {
    root: PathBuf,
    next_logical_version: u64,
}

impl SaveSlotManager {
    pub fn new(root: impl Into<PathBuf>) -> PersistResult<Self> {
        let root = root.into();
        let mut manager = Self {
            root,
            next_logical_version: 1,
        };
        let summary = manager.verify_all_slots()?;
        let max_version = summary
            .entries
            .iter()
            .filter_map(|entry| entry.meta.as_ref().map(|meta| meta.logical_version))
            .max()
            .unwrap_or(0);
        manager.next_logical_version = max_version.saturating_add(1).max(1);
        Ok(manager)
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub const fn next_logical_version(&self) -> u64 {
        self.next_logical_version
    }

    pub fn sync_logical_version(&mut self) -> PersistResult<u64> {
        let summary = self.verify_all_slots()?;
        let max_version = summary
            .entries
            .iter()
            .filter_map(|entry| entry.meta.as_ref().map(|meta| meta.logical_version))
            .max()
            .unwrap_or(0);
        let candidate = max_version.saturating_add(1).max(1);
        if candidate > self.next_logical_version {
            self.next_logical_version = candidate;
        }
        Ok(self.next_logical_version)
    }

    pub fn cleanup_stale_temp_files(&self) -> PersistResult<Vec<PathBuf>> {
        cleanup_stale_temp_files(&self.root)
    }

    pub fn primary_path(&self, slot: &str) -> PersistResult<PathBuf> {
        self.resolve_safe_file(slot, PRIMARY_FILE_SUFFIX)
    }

    pub fn backup_path(&self, slot: &str) -> PersistResult<PathBuf> {
        self.resolve_safe_file(slot, BACKUP_FILE_SUFFIX)
    }

    pub fn primary_backup_alias_path(&self, slot: &str) -> PersistResult<PathBuf> {
        self.resolve_safe_file(slot, PRIMARY_BACKUP_FILE_SUFFIX)
    }

    pub fn secondary_backup_path(&self, slot: &str) -> PersistResult<PathBuf> {
        self.resolve_safe_file(slot, SECONDARY_BACKUP_FILE_SUFFIX)
    }

    #[must_use]
    pub fn index_path(&self) -> PathBuf {
        index_path_for(&self.root)
    }

    #[must_use]
    pub fn index_backup_path(&self) -> PathBuf {
        index_backup_path_for(&self.root)
    }

    #[must_use]
    pub fn lock_path(&self) -> PathBuf {
        lock_path_for(&self.root)
    }

    pub fn acquire_write_lock(&self) -> PersistResult<SaveDirLock> {
        SaveDirLock::acquire(&self.root)
    }

    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root.join(QUARANTINE_DIR_NAME)
    }

    #[must_use]
    pub fn migrations_archive_dir(&self) -> PathBuf {
        self.root.join(MIGRATIONS_ARCHIVE_DIR_NAME)
    }

    pub fn save_quicksave<T>(
        &mut self,
        slot: &str,
        codec: &SaveCodec<T>,
        data: &T,
        preview: &SlotPreview,
    ) -> PersistResult<AtomicWriteReport>
    where
        T: Serialize + DeserializeOwned,
    {
        let version = self.next_logical_version;
        self.save_slot_with_kind(slot, SaveSlotKind::Quicksave, version, codec, data, preview)
    }

    pub fn rebuild_index_from_disk(&mut self) -> PersistResult<SaveIndexDocument> {
        let _lock = self.acquire_write_lock()?;
        let doc = self.build_index_from_disk_unlocked()?;
        if doc.next_logical_version > self.next_logical_version {
            self.next_logical_version = doc.next_logical_version;
        }
        let _ = write_index_atomic(&self.root, &doc)?;
        Ok(doc)
    }

    pub fn load_or_rebuild_index(&mut self) -> PersistResult<IndexLoadOutcome> {
        match read_index_with_backup(&self.root) {
            Ok((doc, source)) => {
                if is_index_in_sync_with_disk(&self.root, &doc)? {
                    if source == IndexLoadSource::BackupIndex {
                        let _lock = self.acquire_write_lock()?;
                        let _ = write_index_atomic(&self.root, &doc)?;
                    }
                    if doc.next_logical_version > self.next_logical_version {
                        self.next_logical_version = doc.next_logical_version;
                    }
                    return Ok(IndexLoadOutcome {
                        document: doc,
                        source,
                        drift_detected: false,
                        rebuild_reason: None,
                    });
                }
                let rebuilt = self.rebuild_index_from_disk()?;
                Ok(IndexLoadOutcome {
                    document: rebuilt,
                    source: IndexLoadSource::RebuiltFromDisk,
                    drift_detected: true,
                    rebuild_reason: Some(String::from("on-disk slots drifted from index.ron")),
                })
            }
            Err(err) => {
                let rebuilt = self.rebuild_index_from_disk()?;
                Ok(IndexLoadOutcome {
                    document: rebuilt,
                    source: IndexLoadSource::RebuiltFromDisk,
                    drift_detected: true,
                    rebuild_reason: Some(err.to_string()),
                })
            }
        }
    }

    pub fn list_slots_indexed(&mut self) -> PersistResult<Vec<SaveSlotIndexEntry>> {
        let outcome = self.load_or_rebuild_index()?;
        Ok(outcome
            .document
            .slots_newest_first()
            .into_iter()
            .cloned()
            .collect())
    }

    pub fn save_slot<T>(
        &mut self,
        slot: &str,
        codec: &SaveCodec<T>,
        data: &T,
        preview: &SlotPreview,
    ) -> PersistResult<AtomicWriteReport>
    where
        T: Serialize + DeserializeOwned,
    {
        let version = self.next_logical_version;
        self.save_slot_with_kind(slot, SaveSlotKind::Manual, version, codec, data, preview)
    }

    pub fn save_slot_at_version<T>(
        &mut self,
        slot: &str,
        logical_version: u64,
        codec: &SaveCodec<T>,
        data: &T,
        preview: &SlotPreview,
    ) -> PersistResult<AtomicWriteReport>
    where
        T: Serialize + DeserializeOwned,
    {
        self.save_slot_with_kind(
            slot,
            SaveSlotKind::Manual,
            logical_version,
            codec,
            data,
            preview,
        )
    }

    pub fn save_slot_with_kind<T>(
        &mut self,
        slot: &str,
        kind: SaveSlotKind,
        logical_version: u64,
        codec: &SaveCodec<T>,
        data: &T,
        preview: &SlotPreview,
    ) -> PersistResult<AtomicWriteReport>
    where
        T: Serialize + DeserializeOwned,
    {
        let primary = self.primary_path(slot)?;
        let mut stamped_preview = preview.clone();
        stamped_preview.tags.insert(
            String::from(SLOT_LOGICAL_VERSION_TAG),
            logical_version.to_string(),
        );
        stamped_preview.tags.insert(
            String::from(SLOT_KIND_TAG),
            String::from(kind.as_tag_value()),
        );

        let envelope_bytes = codec.encode(data, &stamped_preview)?;
        let _lock = self.acquire_write_lock()?;
        let report = atomic_write_with_backup(&primary, &envelope_bytes)?;
        let candidate_next = logical_version.saturating_add(1).max(1);
        if candidate_next > self.next_logical_version {
            self.next_logical_version = candidate_next;
        }
        self.refresh_index_unlocked()?;
        Ok(report)
    }

    pub fn load_slot<T>(
        &self,
        slot: &str,
        codec: &SaveCodec<T>,
    ) -> PersistResult<LoadRecoveryOutcome<T>>
    where
        T: Serialize + DeserializeOwned,
    {
        let primary = self.primary_path(slot)?;
        load_with_backup_fallback(&primary, codec)
    }

    pub fn delete_slot(&self, slot: &str) -> PersistResult<()> {
        let primary = self.primary_path(slot)?;
        let backup = self.backup_path(slot)?;
        let primary_backup_alias = self.primary_backup_alias_path(slot)?;
        let secondary_backup = self.secondary_backup_path(slot)?;
        if !self.root.exists() {
            return Ok(());
        }
        let _lock = self.acquire_write_lock()?;
        remove_if_exists(&primary)?;
        remove_if_exists(&backup)?;
        remove_if_exists(&primary_backup_alias)?;
        remove_if_exists(&secondary_backup)?;
        remove_if_exists(&temp_path_for(&primary))?;
        remove_if_exists(&temp_path_for(&backup))?;
        remove_if_exists(&temp_path_for(&primary_backup_alias))?;
        remove_if_exists(&temp_path_for(&secondary_backup))?;
        if self.index_path().exists() {
            self.refresh_index_unlocked()?;
        }
        Ok(())
    }

    pub fn load_slot_with_self_heal<T>(
        &self,
        slot: &str,
        codec: &SaveCodec<T>,
        auto_heal_primary: bool,
    ) -> PersistResult<SlotLoadSelfHealOutcome<T>>
    where
        T: Serialize + DeserializeOwned,
    {
        let primary = self.primary_path(slot)?;
        let backup = self.backup_path(slot)?;
        let primary_backup_alias = self.primary_backup_alias_path(slot)?;
        let secondary_backup = self.secondary_backup_path(slot)?;

        let primary_attempt = fs::read(&primary)
            .map_err(|err| PersistError::io("read", &primary, err))
            .and_then(|bytes| {
                let loaded = codec.decode(&bytes)?;
                Ok((bytes, loaded))
            });

        let primary_err = match primary_attempt {
            Ok((bytes, loaded)) => {
                let content_digest = compute_content_digest(&bytes);
                let event = SlotSelfHealEvent {
                    slot_name: slot.to_owned(),
                    action: SlotSelfHealAction::PrimaryHealthy,
                    source: ReadSource::Primary,
                    backup_generation: None,
                    loaded_path: primary.display().to_string(),
                    primary_error: None,
                    promoted_digest_hex: encode_digest_hex(&content_digest),
                    bytes_read: bytes.len(),
                    quarantined_files: Vec::new(),
                    diagnostic_files: Vec::new(),
                };
                return Ok(SlotLoadSelfHealOutcome {
                    loaded,
                    event,
                    loaded_path: primary,
                    content_digest,
                    heal_report: None,
                });
            }
            Err(err) if is_non_fallback_schema_error(&err) => return Err(err),
            Err(err) => err,
        };

        let candidates = [
            (1_u8, backup.clone()),
            (1_u8, primary_backup_alias),
            (2_u8, secondary_backup),
        ];
        let mut last_backup_err = None;
        let mut bak1_err_summary = None;
        let mut recovered = None;

        for (generation, candidate) in candidates {
            if !candidate.exists() {
                continue;
            }
            let attempt = fs::read(&candidate)
                .map_err(|err| PersistError::io("read", &candidate, err))
                .and_then(|bytes| {
                    let loaded = codec.decode(&bytes)?;
                    Ok((bytes, loaded))
                });
            match attempt {
                Ok((bytes, loaded)) => {
                    recovered = Some((generation, candidate, bytes, loaded));
                    break;
                }
                Err(err) if is_non_fallback_schema_error(&err) => return Err(err),
                Err(backup_err) => {
                    if generation == 1 {
                        bak1_err_summary = Some(backup_err.to_string());
                    }
                    last_backup_err = Some(backup_err);
                }
            }
        }

        let Some((chosen_gen, healed_from, healthy_bytes, loaded)) = recovered else {
            return match last_backup_err {
                Some(backup_err) => Err(PersistError::BackupFallbackFailed {
                    primary: Box::new(primary_err),
                    backup: Box::new(backup_err),
                }),
                None => Err(primary_err),
            };
        };

        let backup_digest = compute_content_digest(&healthy_bytes);
        let primary_err_summary = primary_err.to_string();

        if !auto_heal_primary {
            let event = SlotSelfHealEvent {
                slot_name: slot.to_owned(),
                action: SlotSelfHealAction::RecoveredReadOnly,
                source: ReadSource::BackupFallback,
                backup_generation: Some(chosen_gen),
                loaded_path: healed_from.display().to_string(),
                primary_error: Some(primary_err_summary),
                promoted_digest_hex: encode_digest_hex(&backup_digest),
                bytes_read: healthy_bytes.len(),
                quarantined_files: Vec::new(),
                diagnostic_files: Vec::new(),
            };
            return Ok(SlotLoadSelfHealOutcome {
                loaded,
                event,
                loaded_path: healed_from,
                content_digest: backup_digest,
                heal_report: None,
            });
        }

        let _lock = self.acquire_write_lock()?;
        let mut quarantined_files = Vec::new();
        let mut diagnostic_files = Vec::new();
        if primary.exists() {
            let (corrupt_dest, diag_dest) = self.quarantine_corrupt_file_with_diag(
                slot,
                "primary",
                &primary,
                &primary_err_summary,
            )?;
            quarantined_files.push(corrupt_dest);
            diagnostic_files.push(diag_dest);
        }
        if chosen_gen == 2 && backup.exists() {
            let bak1_reason = bak1_err_summary
                .as_deref()
                .unwrap_or("primary backup verification failed");
            let (corrupt_dest, diag_dest) =
                self.quarantine_corrupt_file_with_diag(slot, "bak1", &backup, bak1_reason)?;
            quarantined_files.push(corrupt_dest);
            diagnostic_files.push(diag_dest);
        }

        let promoted_digest = write_verified_bytes_atomic(&primary, &healthy_bytes)?;
        let verified_primary = inspect_envelope_file(&primary)?;
        if promoted_digest != backup_digest || verified_primary.content_digest != backup_digest {
            return Err(PersistError::NonCanonicalOutput {
                context: format!("self_heal_primary:{slot}"),
                first_digest: encode_digest_hex(&backup_digest),
                second_digest: encode_digest_hex(&verified_primary.content_digest),
            });
        }
        self.refresh_index_unlocked()?;

        let heal_report = SlotHealReport {
            slot_name: slot.to_owned(),
            healed_from,
            quarantined_files: quarantined_files.clone(),
            promoted_digest,
            bytes_written: healthy_bytes.len(),
        };
        let event = SlotSelfHealEvent {
            slot_name: slot.to_owned(),
            action: SlotSelfHealAction::AutoHealedPrimary,
            source: ReadSource::BackupFallback,
            backup_generation: Some(chosen_gen),
            loaded_path: primary.display().to_string(),
            primary_error: Some(primary_err_summary),
            promoted_digest_hex: encode_digest_hex(&promoted_digest),
            bytes_read: healthy_bytes.len(),
            quarantined_files: quarantined_files
                .iter()
                .map(|p| p.display().to_string())
                .collect(),
            diagnostic_files: diagnostic_files
                .iter()
                .map(|p| p.display().to_string())
                .collect(),
        };

        Ok(SlotLoadSelfHealOutcome {
            loaded,
            event,
            loaded_path: primary,
            content_digest: promoted_digest,
            heal_report: Some(heal_report),
        })
    }

    pub fn collect_recovery_advice(&self, failed_slot: &str) -> PersistResult<SlotRecoveryAdvice> {
        validate_slot_name(failed_slot)?;
        let healthy_alternatives: Vec<SaveSlotMeta> = self
            .list_slots()?
            .into_iter()
            .filter(|meta| meta.slot_name != failed_slot)
            .collect();
        let healthy_autosaves = healthy_alternatives
            .iter()
            .filter(|meta| meta.kind == SaveSlotKind::Autosave)
            .cloned()
            .collect();
        Ok(SlotRecoveryAdvice {
            failed_slot: failed_slot.to_owned(),
            healthy_alternatives,
            healthy_autosaves,
        })
    }

    pub fn heal_slot_from_backup(&self, slot: &str) -> PersistResult<SlotHealReport> {
        let primary = self.primary_path(slot)?;
        let backup = self.backup_path(slot)?;
        let primary_backup_alias = self.primary_backup_alias_path(slot)?;
        let secondary_backup = self.secondary_backup_path(slot)?;

        let primary_err = match inspect_envelope_file(&primary) {
            Ok(report) => {
                return Ok(SlotHealReport {
                    slot_name: slot.to_owned(),
                    healed_from: primary,
                    quarantined_files: Vec::new(),
                    promoted_digest: report.content_digest,
                    bytes_written: report.total_bytes,
                });
            }
            Err(err) => err,
        };

        let candidates = [
            (1_u8, backup.clone()),
            (1_u8, primary_backup_alias),
            (2_u8, secondary_backup),
        ];
        let mut last_backup_err = None;
        let mut bak1_err_summary = None;
        let mut chosen = None;

        for (generation, candidate) in candidates {
            if !candidate.exists() {
                continue;
            }
            match read_and_verify_envelope_file(&candidate) {
                Ok((bytes, report)) => {
                    chosen = Some((generation, candidate, bytes, report));
                    break;
                }
                Err(err) => {
                    if generation == 1 {
                        bak1_err_summary = Some(err.to_string());
                    }
                    last_backup_err = Some(err);
                }
            }
        }

        let Some((chosen_gen, healed_from, healthy_bytes, healthy_report)) = chosen else {
            return match last_backup_err {
                Some(backup_err) => Err(PersistError::BackupFallbackFailed {
                    primary: Box::new(primary_err),
                    backup: Box::new(backup_err),
                }),
                None => Err(primary_err),
            };
        };

        let _lock = self.acquire_write_lock()?;
        let mut quarantined_files = Vec::new();
        let primary_err_summary = primary_err.to_string();
        if primary.exists() {
            let (quarantined, _) = self.quarantine_corrupt_file_with_diag(
                slot,
                "primary",
                &primary,
                &primary_err_summary,
            )?;
            quarantined_files.push(quarantined);
        }
        if chosen_gen == 2 && backup.exists() {
            let bak1_reason = bak1_err_summary
                .as_deref()
                .unwrap_or("primary backup verification failed");
            let (quarantined, _) =
                self.quarantine_corrupt_file_with_diag(slot, "bak1", &backup, bak1_reason)?;
            quarantined_files.push(quarantined);
        }

        let promoted_digest = write_verified_bytes_atomic(&primary, &healthy_bytes)?;
        let verified_primary = inspect_envelope_file(&primary)?;
        if promoted_digest != healthy_report.content_digest
            || verified_primary.content_digest != healthy_report.content_digest
        {
            return Err(PersistError::NonCanonicalOutput {
                context: format!("heal_slot_from_backup:{slot}"),
                first_digest: encode_digest_hex(&healthy_report.content_digest),
                second_digest: encode_digest_hex(&verified_primary.content_digest),
            });
        }
        self.refresh_index_unlocked()?;
        Ok(SlotHealReport {
            slot_name: slot.to_owned(),
            healed_from,
            quarantined_files,
            promoted_digest,
            bytes_written: healthy_report.total_bytes,
        })
    }

    pub fn migrate_slot_transactional<T>(
        &mut self,
        slot: &str,
        codec: &SaveCodec<T>,
    ) -> PersistResult<TransactionalMigrationReport>
    where
        T: Serialize + DeserializeOwned + PartialEq,
    {
        let primary = self.primary_path(slot)?;
        let backup = self.backup_path(slot)?;
        let primary_backup_alias = self.primary_backup_alias_path(slot)?;
        let secondary_backup = self.secondary_backup_path(slot)?;

        let primary_attempt = fs::read(&primary)
            .map_err(|err| PersistError::io("read", &primary, err))
            .and_then(|bytes| {
                let (loaded, report) = codec.decode_with_report(&bytes)?;
                Ok((bytes, loaded, report))
            });

        let (source, raw_bytes, loaded, migration_report) = match primary_attempt {
            Ok((bytes, loaded, report)) => (ReadSource::Primary, bytes, loaded, report),
            Err(err) if is_non_fallback_schema_error(&err) => return Err(err),
            Err(primary_err) => {
                let mut last_backup_err = None;
                let mut recovered = None;
                for candidate in [backup, primary_backup_alias, secondary_backup] {
                    if !candidate.exists() {
                        continue;
                    }
                    let attempt = fs::read(&candidate)
                        .map_err(|err| PersistError::io("read", &candidate, err))
                        .and_then(|bytes| {
                            let (loaded, report) = codec.decode_with_report(&bytes)?;
                            Ok((bytes, loaded, report))
                        });
                    match attempt {
                        Ok((bytes, loaded, report)) => {
                            recovered = Some((ReadSource::BackupFallback, bytes, loaded, report));
                            break;
                        }
                        Err(err) if is_non_fallback_schema_error(&err) => return Err(err),
                        Err(backup_err) => {
                            last_backup_err = Some(backup_err);
                        }
                    }
                }
                match recovered {
                    Some(found) => found,
                    None => match last_backup_err {
                        Some(backup_err) => {
                            return Err(PersistError::BackupFallbackFailed {
                                primary: Box::new(primary_err),
                                backup: Box::new(backup_err),
                            });
                        }
                        None => return Err(primary_err),
                    },
                }
            }
        };

        let from_version = loaded.header.schema_version;
        let target_version = codec.current_version();
        if loaded.migrated_from.is_none() {
            return Ok(TransactionalMigrationReport {
                slot_name: slot.to_owned(),
                from_version,
                target_version,
                migration_report,
                archive_path: None,
                write_report: None,
                source,
            });
        }

        if loaded.header.encoding == PayloadEncoding::Ron {
            let _ = verify_ron_roundtrip_stability(&loaded.data, "transactional_migrated_save")?;
        }
        let mut upgraded_preview = loaded.header.preview.clone();
        upgraded_preview.tags.insert(
            String::from(SLOT_MIGRATED_FROM_TAG),
            from_version.to_string(),
        );
        let rendered_path = migration_report
            .version_path
            .iter()
            .map(|version| format!("v{version}"))
            .collect::<Vec<_>>()
            .join("->");
        upgraded_preview
            .tags
            .insert(String::from(SLOT_MIGRATION_PATH_TAG), rendered_path);

        let upgraded_bytes = codec.encode_with(
            &loaded.data,
            &upgraded_preview,
            loaded.header.encoding,
            loaded.header.checksum_kind,
        )?;
        let expected_upgraded = verify_envelope_integrity(&upgraded_bytes)?;

        let _lock = self.acquire_write_lock()?;
        let raw_digest = compute_content_digest(&raw_bytes);
        let digest_prefix = &encode_digest_hex(&raw_digest)[..8];
        let archive_file_name =
            format!("{slot}.v{from_version}.{digest_prefix}{PRE_MIGRATE_FILE_SUFFIX}");
        let archive_path = self.migrations_archive_dir().join(&archive_file_name);
        let _ = write_verified_bytes_atomic(&archive_path, &raw_bytes)?;
        self.prune_migration_archives(slot, &archive_file_name)?;

        let write_report = atomic_write_with_backup(&primary, &upgraded_bytes)?;
        if write_report.content_digest != expected_upgraded.content_digest {
            return Err(PersistError::NonCanonicalOutput {
                context: format!("transactional_migrate:{slot}"),
                first_digest: encode_digest_hex(&expected_upgraded.content_digest),
                second_digest: encode_digest_hex(&write_report.content_digest),
            });
        }
        let _ = self.sync_logical_version()?;
        self.refresh_index_unlocked()?;

        Ok(TransactionalMigrationReport {
            slot_name: slot.to_owned(),
            from_version,
            target_version,
            migration_report,
            archive_path: Some(archive_path),
            write_report: Some(write_report),
            source,
        })
    }

    fn quarantine_corrupt_file_with_diag(
        &self,
        slot: &str,
        stage: &str,
        corrupt_path: &Path,
        error_summary: &str,
    ) -> PersistResult<(PathBuf, PathBuf)> {
        let bytes =
            fs::read(corrupt_path).map_err(|err| PersistError::io("read", corrupt_path, err))?;
        let digest = compute_content_digest(&bytes);
        let digest_hex = encode_digest_hex(&digest);
        let digest_prefix = &digest_hex[..8];
        let stem = format!("{slot}.{stage}.{digest_prefix}");
        let corrupt_file_name = format!("{stem}{CORRUPT_FILE_SUFFIX}");
        let diag_file_name = format!("{stem}{DIAG_FILE_SUFFIX}");
        let quarantine_dir = self.quarantine_dir();
        let corrupt_dest = quarantine_dir.join(&corrupt_file_name);
        let diag_dest = quarantine_dir.join(&diag_file_name);

        let _ = write_verified_bytes_atomic(&corrupt_dest, &bytes)?;

        let diag_record = QuarantineDiagnosticRecord {
            slot_name: slot.to_owned(),
            stage: stage.to_owned(),
            error_summary: error_summary.to_owned(),
            corrupt_digest_hex: digest_hex,
            byte_len: bytes.len(),
            corrupt_file_name: corrupt_file_name.clone(),
        };
        let diag_doc = to_canonical_ron(&diag_record)?;
        let _ = write_verified_bytes_atomic(&diag_dest, diag_doc.as_bytes())?;

        self.prune_quarantine_dir(&corrupt_file_name)?;
        Ok((corrupt_dest, diag_dest))
    }

    fn prune_quarantine_dir(&self, protected_corrupt_name: &str) -> PersistResult<()> {
        let dir = self.quarantine_dir();
        if !dir.exists() {
            return Ok(());
        }
        let entries = fs::read_dir(&dir).map_err(|err| PersistError::io("read_dir", &dir, err))?;
        let mut corrupt_files = BTreeSet::new();
        for entry in entries {
            let entry = entry.map_err(|err| PersistError::io("read_dir_entry", &dir, err))?;
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if name_str.ends_with(CORRUPT_FILE_SUFFIX) {
                corrupt_files.insert(name_str.to_owned());
            }
        }
        if corrupt_files.len() <= MAX_QUARANTINE_FILES {
            return Ok(());
        }
        let excess = corrupt_files.len() - MAX_QUARANTINE_FILES;
        let mut removed = 0_usize;
        for name in corrupt_files {
            if removed >= excess {
                break;
            }
            if name == protected_corrupt_name {
                continue;
            }
            remove_if_exists(&dir.join(&name))?;
            if let Some(stem) = name.strip_suffix(CORRUPT_FILE_SUFFIX) {
                remove_if_exists(&dir.join(format!("{stem}{DIAG_FILE_SUFFIX}")))?;
            }
            removed += 1;
        }
        Ok(())
    }

    fn prune_migration_archives(
        &self,
        slot: &str,
        protected_archive_name: &str,
    ) -> PersistResult<()> {
        let dir = self.migrations_archive_dir();
        if !dir.exists() {
            return Ok(());
        }
        let prefix = format!("{slot}.v");
        let entries = fs::read_dir(&dir).map_err(|err| PersistError::io("read_dir", &dir, err))?;
        let mut archives = BTreeSet::new();
        for entry in entries {
            let entry = entry.map_err(|err| PersistError::io("read_dir_entry", &dir, err))?;
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if name_str.starts_with(&prefix) && name_str.ends_with(PRE_MIGRATE_FILE_SUFFIX) {
                archives.insert(name_str.to_owned());
            }
        }
        if archives.len() <= MAX_MIGRATION_ARCHIVES_PER_SLOT {
            return Ok(());
        }
        let excess = archives.len() - MAX_MIGRATION_ARCHIVES_PER_SLOT;
        let mut removed = 0_usize;
        for name in archives {
            if removed >= excess {
                break;
            }
            if name == protected_archive_name {
                continue;
            }
            remove_if_exists(&dir.join(&name))?;
            removed += 1;
        }
        Ok(())
    }

    pub fn slot_meta(&self, slot: &str) -> PersistResult<SaveSlotMeta> {
        let primary = self.primary_path(slot)?;
        let backup = self.backup_path(slot)?;
        let primary_backup_alias = self.primary_backup_alias_path(slot)?;
        let secondary_backup = self.secondary_backup_path(slot)?;
        let has_backup =
            backup.exists() || primary_backup_alias.exists() || secondary_backup.exists();

        let primary_err = match inspect_envelope_file(&primary) {
            Ok(report) => {
                return Ok(meta_from_report(
                    slot,
                    report,
                    ReadSource::Primary,
                    has_backup,
                ));
            }
            Err(err) => err,
        };

        let mut last_backup_err = None;
        for candidate in [backup, primary_backup_alias, secondary_backup] {
            if !candidate.exists() {
                continue;
            }
            match inspect_envelope_file(&candidate) {
                Ok(report) => {
                    return Ok(meta_from_report(
                        slot,
                        report,
                        ReadSource::BackupFallback,
                        true,
                    ));
                }
                Err(backup_err) => {
                    last_backup_err = Some(backup_err);
                }
            }
        }

        match last_backup_err {
            Some(backup_err) => Err(PersistError::BackupFallbackFailed {
                primary: Box::new(primary_err),
                backup: Box::new(backup_err),
            }),
            None => Err(primary_err),
        }
    }

    pub fn list_slot_names(&self) -> PersistResult<Vec<String>> {
        if !self.root.exists() {
            return Ok(Vec::new());
        }
        let entries = fs::read_dir(&self.root)
            .map_err(|err| PersistError::io("read_dir", &self.root, err))?;

        let mut names = BTreeSet::new();
        for entry in entries {
            let entry = entry.map_err(|err| PersistError::io("read_dir_entry", &self.root, err))?;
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

    pub fn list_slots(&self) -> PersistResult<Vec<SaveSlotMeta>> {
        let mut metas = self.collect_valid_slot_metas()?;
        metas.sort_by(SaveSlotMeta::cmp_newest_first);
        Ok(metas)
    }

    pub fn list_slots_oldest_first(&self) -> PersistResult<Vec<SaveSlotMeta>> {
        let mut metas = self.collect_valid_slot_metas()?;
        metas.sort_by(SaveSlotMeta::cmp_oldest_first);
        Ok(metas)
    }

    pub fn verify_all_slots(&self) -> PersistResult<SlotVerificationSummary> {
        let names = self.list_slot_names()?;
        let mut entries = Vec::with_capacity(names.len());
        let mut healthy_count = 0_usize;
        let mut recovered_count = 0_usize;
        let mut corrupted_count = 0_usize;

        for slot_name in names {
            let primary = self.primary_path(&slot_name)?;
            let backup = self.backup_path(&slot_name)?;
            let primary_backup_alias = self.primary_backup_alias_path(&slot_name)?;
            let secondary_backup = self.secondary_backup_path(&slot_name)?;
            let has_backup =
                backup.exists() || primary_backup_alias.exists() || secondary_backup.exists();

            let primary_res = inspect_envelope_file(&primary);
            let backup_res =
                inspect_first_backup(&backup, &primary_backup_alias, &secondary_backup);

            let primary_digest = primary_res.as_ref().ok().map(|rep| rep.content_digest);
            let backup_digest = backup_res
                .as_ref()
                .and_then(|res| res.as_ref().ok().map(|rep| rep.content_digest));

            let (health, meta) = match (primary_res, backup_res) {
                (Ok(primary_report), _) => {
                    healthy_count += 1;
                    let meta = meta_from_report(
                        &slot_name,
                        primary_report,
                        ReadSource::Primary,
                        has_backup,
                    );
                    (SlotHealth::Healthy, Some(meta))
                }
                (Err(primary_err), Some(Ok(backup_report))) => {
                    recovered_count += 1;
                    let meta = meta_from_report(
                        &slot_name,
                        backup_report,
                        ReadSource::BackupFallback,
                        true,
                    );
                    (
                        SlotHealth::RecoveredViaBackup {
                            primary_error: primary_err.to_string(),
                        },
                        Some(meta),
                    )
                }
                (Err(primary_err), Some(Err(backup_err))) => {
                    corrupted_count += 1;
                    (
                        SlotHealth::Corrupted {
                            primary_error: primary_err.to_string(),
                            backup_error: Some(backup_err.to_string()),
                        },
                        None,
                    )
                }
                (Err(primary_err), None) => {
                    corrupted_count += 1;
                    (
                        SlotHealth::Corrupted {
                            primary_error: primary_err.to_string(),
                            backup_error: None,
                        },
                        None,
                    )
                }
            };

            entries.push(SlotVerificationEntry {
                slot_name,
                health,
                primary_digest,
                backup_digest,
                meta,
            });
        }

        let total_slots = entries.len();
        Ok(SlotVerificationSummary {
            entries,
            total_slots,
            healthy_count,
            recovered_count,
            corrupted_count,
        })
    }

    fn collect_valid_slot_metas(&self) -> PersistResult<Vec<SaveSlotMeta>> {
        let summary = self.verify_all_slots()?;
        Ok(summary
            .entries
            .into_iter()
            .filter_map(|entry| entry.meta)
            .collect())
    }

    fn resolve_safe_file(&self, slot: &str, suffix: &str) -> PersistResult<PathBuf> {
        validate_slot_name(slot)?;
        let file_name = format!("{slot}{suffix}");
        let file_path = Path::new(&file_name);
        let mut components = file_path.components();
        match (components.next(), components.next()) {
            (Some(Component::Normal(_)), None) => {}
            _ => return Err(PersistError::InvalidSlotName(slot.to_owned())),
        }

        let resolved = self.root.join(&file_name);
        if resolved.parent() != Some(self.root.as_path()) {
            return Err(PersistError::InvalidSlotName(slot.to_owned()));
        }
        Ok(resolved)
    }

    fn build_index_from_disk_unlocked(&self) -> PersistResult<SaveIndexDocument> {
        let mut doc = SaveIndexDocument::with_default_device()?;
        let summary = self.verify_all_slots()?;
        let mut max_version = 0_u64;

        for entry in summary.entries {
            let Some(meta) = entry.meta else {
                continue;
            };
            max_version = max_version.max(meta.logical_version);
            let backup = self.backup_path(&entry.slot_name)?;
            let primary_backup_alias = self.primary_backup_alias_path(&entry.slot_name)?;
            let secondary_backup = self.secondary_backup_path(&entry.slot_name)?;

            let primary_backup_healthy =
                (backup.exists() && inspect_envelope_file(&backup).is_ok())
                    || (primary_backup_alias.exists()
                        && inspect_envelope_file(&primary_backup_alias).is_ok());
            let secondary_backup_healthy =
                secondary_backup.exists() && inspect_envelope_file(&secondary_backup).is_ok();
            let backup_generations =
                u8::from(primary_backup_healthy) + u8::from(secondary_backup_healthy);

            let health = match entry.health {
                SlotHealth::Healthy => IndexSlotHealth::Healthy,
                SlotHealth::RecoveredViaBackup { .. } => IndexSlotHealth::RecoveredViaBackup,
                SlotHealth::Corrupted { .. } => IndexSlotHealth::Corrupted,
            };

            let index_entry = SaveSlotIndexEntry {
                slot_name: meta.slot_name.clone(),
                kind: meta.kind,
                logical_version: meta.logical_version,
                schema_version: meta.schema_version,
                envelope_digest_hex: meta.content_digest_hex(),
                byte_len: meta.byte_len,
                backup_generations,
                active_source: meta.active_source,
                health,
                active_mods_digest: None,
                preview: meta.preview,
            };
            doc.slots.insert(entry.slot_name, index_entry);
        }

        doc.next_logical_version = max_version
            .saturating_add(1)
            .max(self.next_logical_version)
            .max(1);
        doc.seal()?;
        Ok(doc)
    }

    fn refresh_index_unlocked(&self) -> PersistResult<()> {
        let doc = self.build_index_from_disk_unlocked()?;
        let _ = write_index_atomic(&self.root, &doc)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutosaveRing {
    prefix: String,
    max_slots: usize,
    next_sequence: u64,
}

impl AutosaveRing {
    pub fn new(prefix: impl Into<String>, max_slots: usize) -> PersistResult<Self> {
        let prefix = prefix.into();
        validate_slot_name(&prefix)?;
        if prefix.len() > MAX_AUTOSAVE_PREFIX_LEN {
            return Err(PersistError::InvalidSlotName(prefix));
        }
        if max_slots == 0 {
            return Err(PersistError::InvalidAutosaveQuota { max_slots });
        }
        Ok(Self {
            prefix,
            max_slots,
            next_sequence: 1,
        })
    }

    pub fn with_default_prefix(max_slots: usize) -> PersistResult<Self> {
        Self::new(DEFAULT_AUTOSAVE_PREFIX, max_slots)
    }

    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    #[must_use]
    pub const fn max_slots(&self) -> usize {
        self.max_slots
    }

    #[must_use]
    pub const fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    pub fn set_max_slots(&mut self, max_slots: usize) -> PersistResult<()> {
        if max_slots == 0 {
            return Err(PersistError::InvalidAutosaveQuota { max_slots });
        }
        self.max_slots = max_slots;
        Ok(())
    }

    #[must_use]
    pub fn slot_name_for_sequence(&self, sequence: u64) -> String {
        format!("{}_{sequence:06}", self.prefix)
    }

    #[must_use]
    pub fn parse_sequence(&self, slot_name: &str) -> Option<u64> {
        let rest = slot_name.strip_prefix(&self.prefix)?;
        let digits = rest.strip_prefix('_')?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<u64>().ok()
    }

    pub fn sync_from_manager(&mut self, manager: &SaveSlotManager) -> PersistResult<()> {
        let names = manager.list_slot_names()?;
        let max_seq = names
            .iter()
            .filter_map(|name| self.parse_sequence(name))
            .max()
            .unwrap_or(0);
        let candidate = max_seq.saturating_add(1).max(1);
        if candidate > self.next_sequence {
            self.next_sequence = candidate;
        }
        Ok(())
    }

    pub fn record_autosave<T>(
        &mut self,
        manager: &mut SaveSlotManager,
        codec: &SaveCodec<T>,
        data: &T,
        preview: &SlotPreview,
    ) -> PersistResult<AutosaveRotationReport>
    where
        T: Serialize + DeserializeOwned,
    {
        self.sync_from_manager(manager)?;
        let logical_version = manager.sync_logical_version()?;
        let sequence = self.next_sequence;
        let written_slot = self.slot_name_for_sequence(sequence);
        let write_report = manager.save_slot_with_kind(
            &written_slot,
            SaveSlotKind::Autosave,
            logical_version,
            codec,
            data,
            preview,
        )?;
        self.next_sequence = sequence.saturating_add(1).max(1);

        let evicted_slots = self.prune_preserving(manager, Some(&written_slot))?;
        let retained_slots = self
            .list_ring_slots(manager)?
            .into_iter()
            .map(|meta| meta.slot_name)
            .collect();

        Ok(AutosaveRotationReport {
            written_slot,
            logical_version,
            sequence,
            write_report,
            evicted_slots,
            retained_slots,
        })
    }

    pub fn prune(&self, manager: &SaveSlotManager) -> PersistResult<Vec<String>> {
        self.prune_preserving(manager, None)
    }

    fn prune_preserving(
        &self,
        manager: &SaveSlotManager,
        protected_slot: Option<&str>,
    ) -> PersistResult<Vec<String>> {
        let summary = manager.verify_all_slots()?;
        let mut ring_candidates: Vec<(bool, bool, u64, u64, String)> = summary
            .entries
            .into_iter()
            .filter_map(|entry| {
                let seq = self.parse_sequence(&entry.slot_name)?;
                let is_protected = protected_slot == Some(entry.slot_name.as_str());
                let is_valid = entry.meta.is_some();
                let version = entry.meta.map_or(0, |meta| meta.logical_version);
                Some((is_protected, is_valid, version, seq, entry.slot_name))
            })
            .collect();

        if ring_candidates.len() <= self.max_slots {
            return Ok(Vec::new());
        }

        ring_candidates.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.3.cmp(&b.3))
                .then_with(|| a.4.cmp(&b.4))
        });
        let excess = ring_candidates.len() - self.max_slots;
        let mut evicted = Vec::with_capacity(excess);
        for (_, _, _, _, slot_name) in ring_candidates.into_iter().take(excess) {
            manager.delete_slot(&slot_name)?;
            evicted.push(slot_name);
        }
        Ok(evicted)
    }

    pub fn list_ring_slots(&self, manager: &SaveSlotManager) -> PersistResult<Vec<SaveSlotMeta>> {
        let mut metas: Vec<SaveSlotMeta> = manager
            .list_slots()?
            .into_iter()
            .filter(|meta| self.parse_sequence(&meta.slot_name).is_some())
            .collect();
        metas.sort_by(|a, b| {
            let seq_a = self.parse_sequence(&a.slot_name).unwrap_or(0);
            let seq_b = self.parse_sequence(&b.slot_name).unwrap_or(0);
            b.logical_version
                .cmp(&a.logical_version)
                .then_with(|| seq_b.cmp(&seq_a))
                .then_with(|| a.slot_name.cmp(&b.slot_name))
        });
        Ok(metas)
    }
}

const fn is_non_fallback_schema_error(err: &PersistError) -> bool {
    matches!(
        err,
        PersistError::VersionTooNew { .. }
            | PersistError::MissingMigration { .. }
            | PersistError::DuplicateMigration { .. }
            | PersistError::MigrationCycle { .. }
            | PersistError::MigrationDowngrade { .. }
            | PersistError::MigrationFailed { .. }
    )
}

fn inspect_envelope_file(path: &Path) -> PersistResult<EnvelopeIntegrityReport> {
    let bytes = fs::read(path).map_err(|err| PersistError::io("read", path, err))?;
    verify_envelope_integrity(&bytes)
}

fn read_and_verify_envelope_file(path: &Path) -> PersistResult<(Vec<u8>, EnvelopeIntegrityReport)> {
    let bytes = fs::read(path).map_err(|err| PersistError::io("read", path, err))?;
    let report = verify_envelope_integrity(&bytes)?;
    Ok((bytes, report))
}

fn inspect_first_backup(
    primary_backup: &Path,
    primary_backup_alias: &Path,
    secondary_backup: &Path,
) -> Option<PersistResult<EnvelopeIntegrityReport>> {
    let mut last_err = None;
    for candidate in [primary_backup, primary_backup_alias, secondary_backup] {
        if !candidate.exists() {
            continue;
        }
        match inspect_envelope_file(candidate) {
            Ok(report) => return Some(Ok(report)),
            Err(err) => {
                last_err = Some(err);
            }
        }
    }
    last_err.map(Err)
}

fn meta_from_report(
    slot_name: &str,
    report: EnvelopeIntegrityReport,
    active_source: ReadSource,
    has_backup: bool,
) -> SaveSlotMeta {
    let logical_version = report
        .header
        .preview
        .tags
        .get(SLOT_LOGICAL_VERSION_TAG)
        .and_then(|raw| raw.parse::<u64>().ok())
        .unwrap_or(0);
    let kind = SaveSlotKind::from_tag_value(
        report
            .header
            .preview
            .tags
            .get(SLOT_KIND_TAG)
            .map(String::as_str),
    );
    SaveSlotMeta {
        slot_name: slot_name.to_owned(),
        kind,
        logical_version,
        schema_version: report.header.schema_version,
        preview: report.header.preview,
        active_source,
        content_digest: report.content_digest,
        byte_len: report.total_bytes,
        has_backup,
    }
}

fn remove_if_exists(path: &Path) -> PersistResult<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(PersistError::io("remove_file", path, err)),
    }
}

fn encode_digest_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::{AutosaveRing, SaveSlotManager};
    use crate::error::PersistError;

    #[test]
    fn autosave_ring_rejects_zero_quota_and_invalid_prefix() {
        assert!(matches!(
            AutosaveRing::new("autosave", 0),
            Err(PersistError::InvalidAutosaveQuota { max_slots: 0 })
        ));
        assert!(matches!(
            AutosaveRing::new("../escape", 3),
            Err(PersistError::InvalidSlotName(_))
        ));
        assert!(matches!(
            AutosaveRing::new("", 3),
            Err(PersistError::InvalidSlotName(_))
        ));
    }

    #[test]
    fn manager_blocks_path_traversal_on_paths() {
        let Ok(temp_dir) = TempDir::new() else {
            panic!("failed to create TempDir");
        };
        let Ok(manager) = SaveSlotManager::new(temp_dir.path()) else {
            panic!("failed to create SaveSlotManager");
        };
        for bad in ["", ".", "..", "../etc", "a/b", "a\\b", "CON"] {
            assert!(matches!(
                manager.primary_path(bad),
                Err(PersistError::InvalidSlotName(_))
            ));
            assert!(matches!(
                manager.backup_path(bad),
                Err(PersistError::InvalidSlotName(_))
            ));
        }
    }
}
