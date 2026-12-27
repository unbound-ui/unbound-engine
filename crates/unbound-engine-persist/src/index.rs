use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::canonical_ron::{parse_ron_strict_bytes, to_canonical_ron, to_canonical_ron_string};
use crate::cloud_sync::{SaveLineage, has_pending_conflicts};
use crate::envelope::{
    EnvelopeIntegrityReport, SlotPreview, compute_content_digest, compute_content_digest_hex,
    digest_to_hex_stack, encode_hex, verify_envelope_integrity,
};
use crate::error::{PersistError, PersistResult};
use crate::mod_fingerprint::ModStackFingerprint;
use crate::slot_manager::{
    SLOT_ACTIVE_MODS_DIGEST_TAG, SLOT_KIND_TAG, SLOT_LOGICAL_VERSION_TAG, SaveSlotKind,
};
use crate::storage::{
    BACKUP_FILE_SUFFIX, PRIMARY_BACKUP_FILE_SUFFIX, ReadSource, SECONDARY_BACKUP_FILE_SUFFIX,
    SaveDirLock, validate_slot_name, write_verified_bytes_atomic,
};

pub const SAVE_INDEX_SCHEMA_VERSION: u32 = 1;

pub const SAVE_INDEX_FILE_NAME: &str = "index.ron";

pub const SAVE_INDEX_BACKUP_FILE_NAME: &str = "index.ron.bak1";

pub const DEFAULT_DEVICE_ID: &str = "0000000000000000";

const PRIMARY_FILE_SUFFIX: &str = ".ubnd";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum IndexSlotHealth {
    Healthy,
    RecoveredViaBackup,
    Corrupted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveSlotIndexEntry {
    pub slot_name: String,
    pub kind: SaveSlotKind,
    pub logical_version: u64,
    pub schema_version: u32,
    pub envelope_digest_hex: String,
    pub byte_len: usize,
    pub backup_generations: u8,
    pub active_source: ReadSource,
    pub health: IndexSlotHealth,
    pub conflict_pending: bool,
    pub lineage: SaveLineage,
    pub active_mods_digest: Option<String>,
    pub preview: SlotPreview,
}

impl SaveSlotIndexEntry {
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveIndexDocument {
    pub schema_version: u32,
    pub next_logical_version: u64,
    pub device_id: String,
    pub slots: BTreeMap<String, SaveSlotIndexEntry>,
    pub index_digest_hex: String,
}

#[derive(Serialize)]
struct SaveIndexDigestPayload<'a> {
    schema_version: u32,
    next_logical_version: u64,
    device_id: &'a str,
    slots: &'a BTreeMap<String, SaveSlotIndexEntry>,
}

impl SaveIndexDocument {
    pub fn new(device_id: impl Into<String>) -> PersistResult<Self> {
        let mut doc = Self {
            schema_version: SAVE_INDEX_SCHEMA_VERSION,
            next_logical_version: 1,
            device_id: device_id.into(),
            slots: BTreeMap::new(),
            index_digest_hex: String::new(),
        };
        doc.seal()?;
        Ok(doc)
    }

    pub fn with_default_device() -> PersistResult<Self> {
        Self::new(DEFAULT_DEVICE_ID)
    }

    pub fn compute_body_digest_hex(&self) -> PersistResult<String> {
        let payload = SaveIndexDigestPayload {
            schema_version: self.schema_version,
            next_logical_version: self.next_logical_version,
            device_id: &self.device_id,
            slots: &self.slots,
        };
        let canonical = to_canonical_ron_string(&payload)?;
        Ok(compute_content_digest_hex(canonical.as_bytes()))
    }

    pub fn seal(&mut self) -> PersistResult<()> {
        self.index_digest_hex = self.compute_body_digest_hex()?;
        Ok(())
    }

    pub fn verify_integrity(&self) -> PersistResult<()> {
        if self.schema_version != SAVE_INDEX_SCHEMA_VERSION {
            return Err(PersistError::UnsupportedIndexVersion {
                found: self.schema_version,
                expected: SAVE_INDEX_SCHEMA_VERSION,
            });
        }
        for (key, entry) in &self.slots {
            validate_slot_name(key)?;
            if key != &entry.slot_name {
                return Err(PersistError::IndexCorrupted {
                    path: PathBuf::from(SAVE_INDEX_FILE_NAME),
                    reason: format!(
                        "index key {key:?} does not match entry slot_name {:?}",
                        entry.slot_name
                    ),
                });
            }
            if entry.backup_generations > 2 {
                return Err(PersistError::IndexCorrupted {
                    path: PathBuf::from(SAVE_INDEX_FILE_NAME),
                    reason: format!(
                        "slot {key:?} has invalid backup_generations {}",
                        entry.backup_generations
                    ),
                });
            }
        }
        let payload = SaveIndexDigestPayload {
            schema_version: self.schema_version,
            next_logical_version: self.next_logical_version,
            device_id: &self.device_id,
            slots: &self.slots,
        };
        let canonical = to_canonical_ron_string(&payload)?;
        let computed_digest = compute_content_digest(canonical.as_bytes());
        let computed_hex_bytes = digest_to_hex_stack(&computed_digest);
        if self.index_digest_hex.as_bytes() != computed_hex_bytes.as_slice() {
            return Err(PersistError::IndexDigestMismatch {
                expected: self.index_digest_hex.clone(),
                actual: encode_hex(&computed_digest),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_bytes(&self) -> PersistResult<Vec<u8>> {
        self.verify_integrity()?;
        Ok(to_canonical_ron(self)?.text.into_bytes())
    }

    pub fn from_ron_bytes(bytes: &[u8], context: &str) -> PersistResult<Self> {
        let doc: Self = parse_ron_strict_bytes(bytes, context)?;
        doc.verify_integrity()?;
        Ok(doc)
    }

    pub fn upsert_entry(&mut self, entry: SaveSlotIndexEntry) -> PersistResult<()> {
        validate_slot_name(&entry.slot_name)?;
        let candidate_next = entry.logical_version.saturating_add(1).max(1);
        if candidate_next > self.next_logical_version {
            self.next_logical_version = candidate_next;
        }
        self.slots.insert(entry.slot_name.clone(), entry);
        self.seal()
    }

    pub fn remove_entry(&mut self, slot_name: &str) -> PersistResult<Option<SaveSlotIndexEntry>> {
        let removed = self.slots.remove(slot_name);
        self.seal()?;
        Ok(removed)
    }

    #[must_use]
    pub fn slots_newest_first(&self) -> Vec<&SaveSlotIndexEntry> {
        let mut entries: Vec<&SaveSlotIndexEntry> = self.slots.values().collect();
        entries.sort_by(|a, b| a.cmp_newest_first(b));
        entries
    }

    #[must_use]
    pub fn slots_oldest_first(&self) -> Vec<&SaveSlotIndexEntry> {
        let mut entries: Vec<&SaveSlotIndexEntry> = self.slots.values().collect();
        entries.sort_by(|a, b| a.cmp_oldest_first(b));
        entries
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexLoadSource {
    PrimaryIndex,
    BackupIndex,
    RebuiltFromDisk,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexLoadOutcome {
    pub document: SaveIndexDocument,
    pub source: IndexLoadSource,
    pub drift_detected: bool,
    pub rebuild_reason: Option<String>,
}

#[must_use]
pub fn index_path_for(root: &Path) -> PathBuf {
    root.join(SAVE_INDEX_FILE_NAME)
}

#[must_use]
pub fn index_backup_path_for(root: &Path) -> PathBuf {
    root.join(SAVE_INDEX_BACKUP_FILE_NAME)
}

pub fn write_index_atomic(root: &Path, doc: &SaveIndexDocument) -> PersistResult<[u8; 32]> {
    let encoded = doc.to_canonical_ron_bytes()?;
    let primary = index_path_for(root);
    let backup = index_backup_path_for(root);

    if primary.exists()
        && let Ok(existing_bytes) = fs::read(&primary)
        && SaveIndexDocument::from_ron_bytes(&existing_bytes, SAVE_INDEX_FILE_NAME).is_ok()
    {
        let _ = write_verified_bytes_atomic(&backup, &existing_bytes)?;
    }

    write_verified_bytes_atomic(&primary, &encoded)
}

pub fn read_index_with_backup(root: &Path) -> PersistResult<(SaveIndexDocument, IndexLoadSource)> {
    let primary = index_path_for(root);
    let backup = index_backup_path_for(root);

    let primary_err = match read_verified_index_file(&primary, SAVE_INDEX_FILE_NAME) {
        Ok(doc) => return Ok((doc, IndexLoadSource::PrimaryIndex)),
        Err(err) => err,
    };

    if backup.exists()
        && let Ok(doc) = read_verified_index_file(&backup, SAVE_INDEX_BACKUP_FILE_NAME)
    {
        return Ok((doc, IndexLoadSource::BackupIndex));
    }

    Err(primary_err)
}

pub fn rebuild_index_from_disk(root: &Path) -> PersistResult<SaveIndexDocument> {
    rebuild_index_from_disk_with_device(root, DEFAULT_DEVICE_ID)
}

pub fn rebuild_index_from_disk_with_device(
    root: &Path,
    device_id: &str,
) -> PersistResult<SaveIndexDocument> {
    let _lock = SaveDirLock::acquire(root)?;
    let doc = build_index_document_from_disk(root, device_id, 1)?;
    let _ = write_index_atomic(root, &doc)?;
    Ok(doc)
}

pub(crate) fn build_index_document_from_disk(
    root: &Path,
    device_id: &str,
    min_next_logical_version: u64,
) -> PersistResult<SaveIndexDocument> {
    let mut doc = SaveIndexDocument::new(device_id)?;
    let slot_names = collect_disk_slot_names(root)?;
    let mut max_version = 0_u64;

    for slot_name in slot_names {
        if let Some(entry) = inspect_slot_index_entry_from_disk(root, &slot_name)? {
            max_version = max_version.max(entry.logical_version);
            doc.slots.insert(slot_name, entry);
        }
    }

    doc.next_logical_version = max_version
        .saturating_add(1)
        .max(min_next_logical_version)
        .max(1);
    doc.seal()?;
    Ok(doc)
}

pub(crate) fn inspect_slot_index_entry_from_disk(
    root: &Path,
    slot_name: &str,
) -> PersistResult<Option<SaveSlotIndexEntry>> {
    validate_slot_name(slot_name)?;
    let primary = root.join(format!("{slot_name}{PRIMARY_FILE_SUFFIX}"));
    let bak = root.join(format!("{slot_name}{BACKUP_FILE_SUFFIX}"));
    let bak1 = root.join(format!("{slot_name}{PRIMARY_BACKUP_FILE_SUFFIX}"));
    let bak2 = root.join(format!("{slot_name}{SECONDARY_BACKUP_FILE_SUFFIX}"));

    let primary_backup_healthy = (bak.exists() && inspect_envelope_file(&bak).is_ok())
        || (bak1.exists() && inspect_envelope_file(&bak1).is_ok());
    let secondary_backup_healthy = bak2.exists() && inspect_envelope_file(&bak2).is_ok();
    let backup_generations = u8::from(primary_backup_healthy) + u8::from(secondary_backup_healthy);
    let conflict_pending = has_pending_conflicts(root, slot_name)?;

    if let Ok(report) = inspect_envelope_file(&primary) {
        return Ok(Some(index_entry_from_report(
            slot_name,
            report,
            ReadSource::Primary,
            IndexSlotHealth::Healthy,
            backup_generations,
            conflict_pending,
        )));
    }

    for candidate in [&bak, &bak1, &bak2] {
        if !candidate.exists() {
            continue;
        }
        if let Ok(report) = inspect_envelope_file(candidate) {
            return Ok(Some(index_entry_from_report(
                slot_name,
                report,
                ReadSource::BackupFallback,
                IndexSlotHealth::RecoveredViaBackup,
                backup_generations,
                conflict_pending,
            )));
        }
    }

    Ok(None)
}

pub(crate) fn apply_incremental_upsert_unlocked(
    root: &Path,
    slot_name: &str,
    device_id: &str,
    min_next_logical_version: u64,
) -> PersistResult<SaveIndexDocument> {
    let Some(entry) = inspect_slot_index_entry_from_disk(root, slot_name)? else {
        let doc = build_index_document_from_disk(root, device_id, min_next_logical_version)?;
        let _ = write_index_atomic(root, &doc)?;
        return Ok(doc);
    };

    if let Ok((mut doc, _)) = read_index_with_backup(root) {
        doc.upsert_entry(entry)?;
        if min_next_logical_version > doc.next_logical_version {
            doc.next_logical_version = min_next_logical_version;
            doc.seal()?;
        }
        let _ = write_index_atomic(root, &doc)?;
        return Ok(doc);
    }

    let doc = build_index_document_from_disk(root, device_id, min_next_logical_version)?;
    let _ = write_index_atomic(root, &doc)?;
    Ok(doc)
}

pub(crate) fn apply_incremental_remove_unlocked(
    root: &Path,
    slot_name: &str,
    device_id: &str,
    min_next_logical_version: u64,
) -> PersistResult<SaveIndexDocument> {
    if let Ok((mut doc, _)) = read_index_with_backup(root) {
        let _ = doc.remove_entry(slot_name)?;
        if min_next_logical_version > doc.next_logical_version {
            doc.next_logical_version = min_next_logical_version;
            doc.seal()?;
        }
        let _ = write_index_atomic(root, &doc)?;
        return Ok(doc);
    }

    let doc = build_index_document_from_disk(root, device_id, min_next_logical_version)?;
    let _ = write_index_atomic(root, &doc)?;
    Ok(doc)
}

pub fn is_index_in_sync_with_disk(root: &Path, doc: &SaveIndexDocument) -> PersistResult<bool> {
    let disk_slots = collect_disk_slot_names(root)?;
    let indexed_slots: BTreeSet<String> = doc.slots.keys().cloned().collect();
    if disk_slots != indexed_slots {
        return Ok(false);
    }

    for (slot_name, entry) in &doc.slots {
        let primary = root.join(format!("{slot_name}{PRIMARY_FILE_SUFFIX}"));
        let bak = root.join(format!("{slot_name}{BACKUP_FILE_SUFFIX}"));
        let bak1 = root.join(format!("{slot_name}{PRIMARY_BACKUP_FILE_SUFFIX}"));
        let bak2 = root.join(format!("{slot_name}{SECONDARY_BACKUP_FILE_SUFFIX}"));

        let present_backups = u8::from(bak.exists() || bak1.exists()) + u8::from(bak2.exists());
        if present_backups < entry.backup_generations {
            return Ok(false);
        }
        if has_pending_conflicts(root, slot_name)? != entry.conflict_pending {
            return Ok(false);
        }

        match entry.active_source {
            ReadSource::Primary => {
                let Ok(meta) = fs::metadata(&primary) else {
                    return Ok(false);
                };
                if usize::try_from(meta.len()).ok() != Some(entry.byte_len) {
                    return Ok(false);
                }
            }
            ReadSource::BackupFallback => {
                let matched_backup = [&bak, &bak1, &bak2].into_iter().any(|candidate| {
                    fs::metadata(candidate)
                        .ok()
                        .and_then(|meta| usize::try_from(meta.len()).ok())
                        == Some(entry.byte_len)
                });
                if !matched_backup {
                    return Ok(false);
                }
            }
        }
    }

    Ok(true)
}

fn read_verified_index_file(path: &Path, context: &str) -> PersistResult<SaveIndexDocument> {
    let bytes = fs::read(path).map_err(|err| PersistError::io("read", path, err))?;
    SaveIndexDocument::from_ron_bytes(&bytes, context)
}

fn inspect_envelope_file(path: &Path) -> PersistResult<EnvelopeIntegrityReport> {
    let bytes = fs::read(path).map_err(|err| PersistError::io("read", path, err))?;
    verify_envelope_integrity(&bytes)
}

fn index_entry_from_report(
    slot_name: &str,
    report: EnvelopeIntegrityReport,
    active_source: ReadSource,
    health: IndexSlotHealth,
    backup_generations: u8,
    conflict_pending: bool,
) -> SaveSlotIndexEntry {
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
    let active_mods_digest = report
        .header
        .preview
        .tags
        .get(SLOT_ACTIVE_MODS_DIGEST_TAG)
        .cloned()
        .or_else(|| {
            ModStackFingerprint::from_preview(&report.header.preview)
                .ok()
                .flatten()
                .and_then(|fp| fp.compute_stack_digest_hex().ok())
        });
    let lineage = SaveLineage::from_preview(&report.header.preview)
        .ok()
        .flatten()
        .unwrap_or_default();
    SaveSlotIndexEntry {
        slot_name: slot_name.to_owned(),
        kind,
        logical_version,
        schema_version: report.header.schema_version,
        envelope_digest_hex: crate::envelope::encode_hex(&report.content_digest),
        byte_len: report.total_bytes,
        backup_generations,
        active_source,
        health,
        conflict_pending,
        lineage,
        active_mods_digest,
        preview: report.header.preview,
    }
}

fn collect_disk_slot_names(root: &Path) -> PersistResult<BTreeSet<String>> {
    if !root.exists() {
        return Ok(BTreeSet::new());
    }
    let entries = fs::read_dir(root).map_err(|err| PersistError::io("read_dir", root, err))?;
    let mut names = BTreeSet::new();
    for entry in entries {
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
    Ok(names)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;

    use tempfile::TempDir;

    use super::{
        IndexLoadSource, IndexSlotHealth, SAVE_INDEX_SCHEMA_VERSION, SaveIndexDocument,
        SaveSlotIndexEntry, index_backup_path_for, index_path_for, read_index_with_backup,
        write_index_atomic,
    };
    use crate::cloud_sync::SaveLineage;
    use crate::envelope::SlotPreview;
    use crate::error::PersistError;
    use crate::slot_manager::SaveSlotKind;
    use crate::storage::ReadSource;

    fn sample_entry(name: &str, logical_version: u64) -> SaveSlotIndexEntry {
        SaveSlotIndexEntry {
            slot_name: name.to_owned(),
            kind: SaveSlotKind::Manual,
            logical_version,
            schema_version: 2,
            envelope_digest_hex: "a".repeat(64),
            byte_len: 128,
            backup_generations: 1,
            active_source: ReadSource::Primary,
            health: IndexSlotHealth::Healthy,
            conflict_pending: false,
            lineage: SaveLineage::default(),
            active_mods_digest: None,
            preview: SlotPreview {
                label: format!("slot_{name}"),
                playtime_ticks: logical_version * 100,
                saved_epoch_secs: 0,
                tags: BTreeMap::new(),
            },
        }
    }

    #[test]
    fn index_document_roundtrip_is_deterministic_and_detects_tampering() {
        let Ok(mut doc_a) = SaveIndexDocument::with_default_device() else {
            panic!("create doc_a failed");
        };
        let Ok(mut doc_b) = SaveIndexDocument::with_default_device() else {
            panic!("create doc_b failed");
        };
        assert!(doc_a.upsert_entry(sample_entry("slot_b", 2)).is_ok());
        assert!(doc_a.upsert_entry(sample_entry("slot_a", 5)).is_ok());
        assert!(doc_b.upsert_entry(sample_entry("slot_a", 5)).is_ok());
        assert!(doc_b.upsert_entry(sample_entry("slot_b", 2)).is_ok());

        let Ok(bytes_a) = doc_a.to_canonical_ron_bytes() else {
            panic!("encode doc_a failed");
        };
        let Ok(bytes_b) = doc_b.to_canonical_ron_bytes() else {
            panic!("encode doc_b failed");
        };
        assert_eq!(bytes_a, bytes_b);
        assert_eq!(doc_a.index_digest_hex, doc_b.index_digest_hex);

        let Ok(decoded) = SaveIndexDocument::from_ron_bytes(&bytes_a, "index.ron") else {
            panic!("decode failed");
        };
        assert_eq!(decoded, doc_a);

        let mut tampered = doc_a.clone();
        tampered.next_logical_version = 999;
        assert!(matches!(
            tampered.verify_integrity(),
            Err(PersistError::IndexDigestMismatch { .. })
        ));

        let mut bad_version = doc_a;
        bad_version.schema_version = SAVE_INDEX_SCHEMA_VERSION + 1;
        assert!(matches!(
            bad_version.verify_integrity(),
            Err(PersistError::UnsupportedIndexVersion { .. })
        ));
    }

    #[test]
    fn write_index_atomic_rotates_backup_and_recovers_on_primary_corruption() {
        let Ok(temp_dir) = TempDir::new() else {
            panic!("TempDir failed");
        };
        let Ok(mut doc_v1) = SaveIndexDocument::with_default_device() else {
            panic!("doc_v1 failed");
        };
        assert!(doc_v1.upsert_entry(sample_entry("slot_1", 1)).is_ok());
        assert!(write_index_atomic(temp_dir.path(), &doc_v1).is_ok());
        assert!(index_path_for(temp_dir.path()).exists());
        assert!(!index_backup_path_for(temp_dir.path()).exists());

        let mut doc_v2 = doc_v1.clone();
        assert!(doc_v2.upsert_entry(sample_entry("slot_2", 2)).is_ok());
        assert!(write_index_atomic(temp_dir.path(), &doc_v2).is_ok());
        assert!(index_backup_path_for(temp_dir.path()).exists());

        assert!(fs::write(index_path_for(temp_dir.path()), b"corrupted ron {{{").is_ok());
        let Ok((recovered, source)) = read_index_with_backup(temp_dir.path()) else {
            panic!("backup index recovery failed");
        };
        assert_eq!(source, IndexLoadSource::BackupIndex);
        assert_eq!(recovered, doc_v1);
    }
}
