use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::canonical_ron::{
    CanonicalRonDocument, parse_ron_strict_with_depth, to_canonical_ron, to_canonical_ron_string,
};
use crate::cloud_sync::{
    CloudSlotSnapshot, CloudSyncAdapter, CloudSyncDecision, evaluate_cloud_sync,
};
use crate::diagnostics::{RonDiagnostic, RonDiagnosticReport};
use crate::envelope::{
    DEFAULT_MAX_NESTING_DEPTH, compute_content_digest_hex, encode_hex, verify_envelope_integrity,
};
use crate::error::{PersistError, PersistResult};
use crate::mod_fingerprint::{
    ModCompatibilityReport, ModFingerprintEntry, ModMismatchKind, ModMismatchPolicy,
    ModStackFingerprint, compare_mod_fingerprints,
};
use crate::slot_manager::SaveSlotManager;
use crate::storage::{
    BACKUP_FILE_SUFFIX, PRIMARY_BACKUP_FILE_SUFFIX, ReadSource, SECONDARY_BACKUP_FILE_SUFFIX,
    validate_slot_name,
};

pub const MOD_MIGRATION_AUDIT_SCHEMA_VERSION: u32 = 1;

pub const DIAG_MOD_MISSING: &str = "MOD_AUDIT_MISSING_MOD";
pub const DIAG_MOD_EXTRA: &str = "MOD_AUDIT_EXTRA_MOD";
pub const DIAG_MOD_VERSION_MISMATCH: &str = "MOD_AUDIT_VERSION_MISMATCH";
pub const DIAG_MOD_MANIFEST_DIGEST_MISMATCH: &str = "MOD_AUDIT_MANIFEST_DIGEST_MISMATCH";
pub const DIAG_MOD_VFS_SNAPSHOT_MISMATCH: &str = "MOD_AUDIT_VFS_SNAPSHOT_MISMATCH";
pub const DIAG_MOD_LOAD_ORDER_CHANGED: &str = "MOD_AUDIT_LOAD_ORDER_CHANGED";
pub const DIAG_MOD_CORRUPTED_ENVELOPE: &str = "MOD_AUDIT_CORRUPTED_ENVELOPE";
pub const DIAG_MOD_CORRUPTED_METADATA: &str = "MOD_AUDIT_CORRUPTED_METADATA";
pub const DIAG_MOD_BACKUP_RECOVERED: &str = "MOD_AUDIT_BACKUP_RECOVERED";
pub const DIAG_MOD_LEGACY_BASELINE: &str = "MOD_AUDIT_LEGACY_BASELINE";

pub const DIAG_CLOUD_MOD_STACK_INCOMPATIBLE: &str = "CLOUD_SYNC_MOD_STACK_INCOMPATIBLE";
pub const DIAG_CLOUD_LINEAGE_AND_MOD_CONFLICT: &str = "CLOUD_SYNC_LINEAGE_AND_MOD_CONFLICT";
pub const DIAG_CLOUD_LINEAGE_CONFLICT: &str = "CLOUD_SYNC_LINEAGE_CONFLICT";
pub const DIAG_CLOUD_RUNTIME_MOD_MISMATCH: &str = "CLOUD_SYNC_RUNTIME_MOD_MISMATCH";
pub const DIAG_CLOUD_METADATA_CORRUPTED: &str = "CLOUD_SYNC_METADATA_CORRUPTED";

const PRIMARY_FILE_SUFFIX: &str = ".ubnd";
const BATCH_AUDIT_DIGEST_DOMAIN: &[u8] = b"unbound-engine-persist:mod-migration-audit:v1\0";
const CLOUD_AUDIT_DIGEST_DOMAIN: &[u8] = b"unbound-engine-persist:cloud-mod-sync-audit:v1\0";
const CLOUD_BATCH_DIGEST_DOMAIN: &[u8] = b"unbound-engine-persist:cloud-mod-sync-batch:v1\0";

#[must_use]
pub const fn map_mod_mismatch_diagnostic_code(kind: &ModMismatchKind) -> &'static str {
    match kind {
        ModMismatchKind::MissingMod { .. } => DIAG_MOD_MISSING,
        ModMismatchKind::ExtraMod { .. } => DIAG_MOD_EXTRA,
        ModMismatchKind::VersionMismatch { .. } => DIAG_MOD_VERSION_MISMATCH,
        ModMismatchKind::ManifestDigestMismatch { .. } => DIAG_MOD_MANIFEST_DIGEST_MISMATCH,
        ModMismatchKind::VfsSnapshotHashMismatch { .. } => DIAG_MOD_VFS_SNAPSHOT_MISMATCH,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModEntryChangeKind {
    Added,
    Removed,
    VersionChanged,
    ManifestDigestChanged,
    VersionAndDigestChanged,
    OrderChanged,
    Unchanged,
}

impl ModEntryChangeKind {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModEntryDiff {
    pub mod_id: String,
    pub change_kind: ModEntryChangeKind,
    pub saved_version: Option<String>,
    pub target_version: Option<String>,
    pub saved_manifest_sha256_hex: Option<String>,
    pub target_manifest_sha256_hex: Option<String>,
    pub saved_order_index: Option<usize>,
    pub target_order_index: Option<usize>,
    pub order_changed: bool,
    pub diagnostic_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModStackEvolutionDiff {
    pub saved_stack_digest_hex: Option<String>,
    pub target_stack_digest_hex: Option<String>,
    pub saved_vfs_snapshot_blake3_hex: Option<String>,
    pub target_vfs_snapshot_blake3_hex: Option<String>,
    pub vfs_snapshot_changed: bool,
    pub load_order_changed: bool,
    pub entries: Vec<ModEntryDiff>,
    pub added_count: usize,
    pub removed_count: usize,
    pub version_changed_count: usize,
    pub manifest_digest_changed_count: usize,
    pub order_changed_count: usize,
    pub unchanged_count: usize,
}

impl ModStackEvolutionDiff {
    #[must_use]
    pub const fn has_changes(&self) -> bool {
        self.added_count > 0
            || self.removed_count > 0
            || self.version_changed_count > 0
            || self.manifest_digest_changed_count > 0
            || self.order_changed_count > 0
            || self.vfs_snapshot_changed
    }
}

pub fn diff_mod_stacks(
    saved: Option<&ModStackFingerprint>,
    target: Option<&ModStackFingerprint>,
) -> PersistResult<ModStackEvolutionDiff> {
    let saved_stack_digest_hex = match saved {
        Some(fp) => Some(fp.compute_stack_digest_hex()?),
        None => None,
    };
    let target_stack_digest_hex = match target {
        Some(fp) => Some(fp.compute_stack_digest_hex()?),
        None => None,
    };
    let saved_entries = saved.map_or(&[][..], |fp| fp.active_mods.as_slice());
    let target_entries = target.map_or(&[][..], |fp| fp.active_mods.as_slice());
    let saved_vfs = saved.map(|fp| fp.vfs_snapshot_blake3);
    let target_vfs = target.map(|fp| fp.vfs_snapshot_blake3);

    let mut diff = diff_mod_load_order(saved_entries, target_entries, saved_vfs, target_vfs)?;
    diff.saved_stack_digest_hex = saved_stack_digest_hex;
    diff.target_stack_digest_hex = target_stack_digest_hex;
    Ok(diff)
}

pub fn diff_mod_load_order(
    saved_order: &[ModFingerprintEntry],
    target_order: &[ModFingerprintEntry],
    saved_vfs_blake3: Option<[u8; 32]>,
    target_vfs_blake3: Option<[u8; 32]>,
) -> PersistResult<ModStackEvolutionDiff> {
    let mut saved_map: BTreeMap<&str, (usize, &ModFingerprintEntry)> = BTreeMap::new();
    for (idx, entry) in saved_order.iter().enumerate() {
        entry.validate()?;
        if saved_map.insert(entry.id.as_str(), (idx, entry)).is_some() {
            return Err(PersistError::MalformedPayload(format!(
                "duplicate mod id {:?} in saved load order",
                entry.id
            )));
        }
    }

    let mut target_map: BTreeMap<&str, (usize, &ModFingerprintEntry)> = BTreeMap::new();
    for (idx, entry) in target_order.iter().enumerate() {
        entry.validate()?;
        if target_map.insert(entry.id.as_str(), (idx, entry)).is_some() {
            return Err(PersistError::MalformedPayload(format!(
                "duplicate mod id {:?} in target load order",
                entry.id
            )));
        }
    }

    let mut all_ids: BTreeSet<&str> = BTreeSet::new();
    all_ids.extend(saved_map.keys().copied());
    all_ids.extend(target_map.keys().copied());

    let mut entries = Vec::with_capacity(all_ids.len());
    let mut added_count = 0_usize;
    let mut removed_count = 0_usize;
    let mut version_changed_count = 0_usize;
    let mut manifest_digest_changed_count = 0_usize;
    let mut order_changed_count = 0_usize;
    let mut unchanged_count = 0_usize;
    let mut load_order_changed = false;

    for mod_id in all_ids {
        match (saved_map.get(mod_id), target_map.get(mod_id)) {
            (Some(&(s_idx, s_entry)), None) => {
                removed_count += 1;
                entries.push(ModEntryDiff {
                    mod_id: mod_id.to_owned(),
                    change_kind: ModEntryChangeKind::Removed,
                    saved_version: Some(s_entry.version.clone()),
                    target_version: None,
                    saved_manifest_sha256_hex: Some(s_entry.manifest_sha256_hex()),
                    target_manifest_sha256_hex: None,
                    saved_order_index: Some(s_idx),
                    target_order_index: None,
                    order_changed: false,
                    diagnostic_code: Some(String::from(DIAG_MOD_MISSING)),
                });
            }
            (None, Some(&(t_idx, t_entry))) => {
                added_count += 1;
                entries.push(ModEntryDiff {
                    mod_id: mod_id.to_owned(),
                    change_kind: ModEntryChangeKind::Added,
                    saved_version: None,
                    target_version: Some(t_entry.version.clone()),
                    saved_manifest_sha256_hex: None,
                    target_manifest_sha256_hex: Some(t_entry.manifest_sha256_hex()),
                    saved_order_index: None,
                    target_order_index: Some(t_idx),
                    order_changed: false,
                    diagnostic_code: Some(String::from(DIAG_MOD_EXTRA)),
                });
            }
            (Some(&(s_idx, s_entry)), Some(&(t_idx, t_entry))) => {
                let version_diff = s_entry.version != t_entry.version;
                let digest_diff = s_entry.manifest_sha256 != t_entry.manifest_sha256;
                let order_changed = s_idx != t_idx;
                if order_changed {
                    load_order_changed = true;
                }

                let (change_kind, diagnostic_code) =
                    match (version_diff, digest_diff, order_changed) {
                        (true, true, _) => {
                            version_changed_count += 1;
                            manifest_digest_changed_count += 1;
                            if order_changed {
                                order_changed_count += 1;
                            }
                            (
                                ModEntryChangeKind::VersionAndDigestChanged,
                                Some(String::from(DIAG_MOD_VERSION_MISMATCH)),
                            )
                        }
                        (true, false, _) => {
                            version_changed_count += 1;
                            if order_changed {
                                order_changed_count += 1;
                            }
                            (
                                ModEntryChangeKind::VersionChanged,
                                Some(String::from(DIAG_MOD_VERSION_MISMATCH)),
                            )
                        }
                        (false, true, _) => {
                            manifest_digest_changed_count += 1;
                            if order_changed {
                                order_changed_count += 1;
                            }
                            (
                                ModEntryChangeKind::ManifestDigestChanged,
                                Some(String::from(DIAG_MOD_MANIFEST_DIGEST_MISMATCH)),
                            )
                        }
                        (false, false, true) => {
                            order_changed_count += 1;
                            (
                                ModEntryChangeKind::OrderChanged,
                                Some(String::from(DIAG_MOD_LOAD_ORDER_CHANGED)),
                            )
                        }
                        (false, false, false) => {
                            unchanged_count += 1;
                            (ModEntryChangeKind::Unchanged, None)
                        }
                    };

                entries.push(ModEntryDiff {
                    mod_id: mod_id.to_owned(),
                    change_kind,
                    saved_version: Some(s_entry.version.clone()),
                    target_version: Some(t_entry.version.clone()),
                    saved_manifest_sha256_hex: Some(s_entry.manifest_sha256_hex()),
                    target_manifest_sha256_hex: Some(t_entry.manifest_sha256_hex()),
                    saved_order_index: Some(s_idx),
                    target_order_index: Some(t_idx),
                    order_changed,
                    diagnostic_code,
                });
            }
            (None, None) => {}
        }
    }

    let vfs_snapshot_changed = match (saved_vfs_blake3, target_vfs_blake3) {
        (Some(saved_hash), Some(target_hash)) => saved_hash != target_hash,
        _ => false,
    };

    Ok(ModStackEvolutionDiff {
        saved_stack_digest_hex: None,
        target_stack_digest_hex: None,
        saved_vfs_snapshot_blake3_hex: saved_vfs_blake3.map(|h| encode_hex(&h)),
        target_vfs_snapshot_blake3_hex: target_vfs_blake3.map(|h| encode_hex(&h)),
        vfs_snapshot_changed,
        load_order_changed,
        entries,
        added_count,
        removed_count,
        version_changed_count,
        manifest_digest_changed_count,
        order_changed_count,
        unchanged_count,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModAuditClassification {
    Compatible,
    Warning,
    Blocked,
}

impl ModAuditClassification {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compatible => "compatible",
            Self::Warning => "warning",
            Self::Blocked => "blocked",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModMigrationStrategy {
    NoActionNeeded,
    StampFingerprintOnNextSave,
    PromoteBackupAndVerify,
    RestoreMissingMods,
    AlignModVersionsAndManifests,
    ReconcileExtraModsOrResave,
    RebuildVfsSnapshot,
    ManualModStackReconciliation,
    QuarantineOrRestoreBackup,
}

impl ModMigrationStrategy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoActionNeeded => "no_action_needed",
            Self::StampFingerprintOnNextSave => "stamp_fingerprint_on_next_save",
            Self::PromoteBackupAndVerify => "promote_backup_and_verify",
            Self::RestoreMissingMods => "restore_missing_mods",
            Self::AlignModVersionsAndManifests => "align_mod_versions_and_manifests",
            Self::ReconcileExtraModsOrResave => "reconcile_extra_mods_or_resave",
            Self::RebuildVfsSnapshot => "rebuild_vfs_snapshot",
            Self::ManualModStackReconciliation => "manual_mod_stack_reconciliation",
            Self::QuarantineOrRestoreBackup => "quarantine_or_restore_backup",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModMigrationPlanStep {
    pub slot_name: String,
    pub step_code: String,
    pub strategy: ModMigrationStrategy,
    pub blocking: bool,
    pub affected_mods: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotModAuditEntry {
    pub slot_name: String,
    pub classification: ModAuditClassification,
    pub strategy: ModMigrationStrategy,
    pub active_source: Option<ReadSource>,
    pub recovered_via_backup: bool,
    pub schema_version: Option<u32>,
    pub envelope_digest_hex: Option<String>,
    pub legacy_baseline: bool,
    pub saved_stack_digest_hex: Option<String>,
    pub compatibility: Option<ModCompatibilityReport>,
    pub evolution_diff: Option<ModStackEvolutionDiff>,
    pub diagnostic_codes: Vec<String>,
    pub corruption_reason: Option<String>,
    pub backup_error: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchModMigrationAuditReport {
    pub schema_version: u32,
    pub policy: ModMismatchPolicy,
    pub target_mods: Option<ModStackFingerprint>,
    pub target_stack_digest_hex: Option<String>,
    pub entries: BTreeMap<String, SlotModAuditEntry>,
    pub migration_plan: Vec<ModMigrationPlanStep>,
    pub total_slots: usize,
    pub compatible_count: usize,
    pub warning_count: usize,
    pub blocked_count: usize,
    pub legacy_baseline_count: usize,
    pub corrupted_count: usize,
    pub recovered_via_backup_count: usize,
    pub report_digest: [u8; 32],
    pub report_digest_hex: String,
}

#[derive(Serialize)]
struct BatchModAuditDigestPayload<'a> {
    schema_version: u32,
    policy: ModMismatchPolicy,
    target_mods: Option<&'a ModStackFingerprint>,
    target_stack_digest_hex: Option<&'a str>,
    entries: &'a BTreeMap<String, SlotModAuditEntry>,
    migration_plan: &'a [ModMigrationPlanStep],
    total_slots: usize,
    compatible_count: usize,
    warning_count: usize,
    blocked_count: usize,
    legacy_baseline_count: usize,
    corrupted_count: usize,
    recovered_via_backup_count: usize,
}

impl BatchModMigrationAuditReport {
    #[must_use]
    pub const fn has_blocked_slots(&self) -> bool {
        self.blocked_count > 0
    }

    #[must_use]
    pub const fn is_all_compatible(&self) -> bool {
        self.blocked_count == 0 && self.warning_count == 0
    }

    pub fn to_canonical_ron(&self) -> PersistResult<CanonicalRonDocument> {
        to_canonical_ron(self)
    }

    pub fn to_canonical_ron_string(&self) -> PersistResult<String> {
        to_canonical_ron_string(self)
    }

    pub fn from_ron_str(input: &str, context: &str) -> PersistResult<Self> {
        let report: Self = parse_ron_strict_with_depth(input, context, DEFAULT_MAX_NESTING_DEPTH)?;
        if report.schema_version != MOD_MIGRATION_AUDIT_SCHEMA_VERSION {
            return Err(PersistError::MalformedPayload(format!(
                "unsupported BatchModMigrationAuditReport schema_version {} (expected {MOD_MIGRATION_AUDIT_SCHEMA_VERSION})",
                report.schema_version
            )));
        }
        Ok(report)
    }

    #[must_use]
    pub fn to_canonical_json_string(&self) -> String {
        let mut out = String::new();
        write_batch_audit_json(self, &mut out);
        out
    }

    #[must_use]
    pub fn to_diagnostic_report(&self) -> RonDiagnosticReport {
        let mut report = RonDiagnosticReport::new();
        for entry in self.entries.values() {
            match entry.classification {
                ModAuditClassification::Compatible => {}
                ModAuditClassification::Warning => {
                    let code = entry
                        .diagnostic_codes
                        .first()
                        .map_or(DIAG_MOD_LEGACY_BASELINE, String::as_str);
                    report.push(RonDiagnostic::warning(
                        code,
                        &entry.slot_name,
                        &entry.summary,
                        strategy_hint(entry.strategy),
                    ));
                }
                ModAuditClassification::Blocked => {
                    let code = entry
                        .diagnostic_codes
                        .first()
                        .map_or(DIAG_MOD_CORRUPTED_ENVELOPE, String::as_str);
                    report.push(RonDiagnostic::error(
                        code,
                        &entry.slot_name,
                        &entry.summary,
                        strategy_hint(entry.strategy),
                    ));
                }
            }
        }
        report
    }

    #[must_use]
    pub fn diagnostic_summary(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "BatchModMigrationAuditReport(v{}, policy={:?}): total={} compatible={} warning={} blocked={} legacy={} corrupted={} backup_recovered={}",
            self.schema_version,
            self.policy,
            self.total_slots,
            self.compatible_count,
            self.warning_count,
            self.blocked_count,
            self.legacy_baseline_count,
            self.corrupted_count,
            self.recovered_via_backup_count,
        );
        let _ = writeln!(out, "  report_digest={}", self.report_digest_hex);
        for entry in self.entries.values() {
            let _ = writeln!(
                out,
                "  [{}] ({}/{}) {}",
                entry.slot_name,
                entry.classification.as_str(),
                entry.strategy.as_str(),
                entry.summary
            );
        }
        out
    }
}

pub fn audit_slot_directory_mod_compatibility(
    root: &Path,
    target_mods: Option<&ModStackFingerprint>,
    policy: ModMismatchPolicy,
) -> PersistResult<BatchModMigrationAuditReport> {
    if let Some(fp) = target_mods {
        fp.validate()?;
    }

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
                Ok(_) => audit_single_envelope_bytes(
                    &slot_name,
                    &bytes,
                    ReadSource::Primary,
                    None,
                    target_mods,
                    policy,
                ),
                Err(primary_err) => audit_single_slot_with_backup(
                    &slot_name,
                    primary_err,
                    &backup_candidates,
                    target_mods,
                    policy,
                ),
            },
            Err(primary_err) => audit_single_slot_with_backup(
                &slot_name,
                primary_err,
                &backup_candidates,
                target_mods,
                policy,
            ),
        };
        entries.insert(slot_name, entry);
    }

    finalize_batch_mod_audit(target_mods, policy, entries)
}

pub fn audit_envelopes_mod_compatibility(
    envelopes: &BTreeMap<String, Vec<u8>>,
    target_mods: Option<&ModStackFingerprint>,
    policy: ModMismatchPolicy,
) -> PersistResult<BatchModMigrationAuditReport> {
    if let Some(fp) = target_mods {
        fp.validate()?;
    }

    let mut entries = BTreeMap::new();
    for (slot_name, bytes) in envelopes {
        validate_slot_name(slot_name)?;
        let entry = audit_single_envelope_bytes(
            slot_name,
            bytes,
            ReadSource::Primary,
            None,
            target_mods,
            policy,
        );
        entries.insert(slot_name.clone(), entry);
    }

    finalize_batch_mod_audit(target_mods, policy, entries)
}

fn audit_single_slot_with_backup(
    slot_name: &str,
    primary_err: PersistError,
    backup_candidates: &[&Path],
    target_mods: Option<&ModStackFingerprint>,
    policy: ModMismatchPolicy,
) -> SlotModAuditEntry {
    let primary_error = sanitize_error_for_determinism(&primary_err);
    let mut last_backup_error = None;

    for &bak_path in backup_candidates {
        if !bak_path.exists() {
            continue;
        }
        let backup_bytes = match fs::read(bak_path) {
            Ok(bytes) => bytes,
            Err(io_err) => {
                last_backup_error = Some(format!("io read failed: {}", io_err.kind()));
                continue;
            }
        };
        match verify_envelope_integrity(&backup_bytes) {
            Ok(_) => {
                return audit_single_envelope_bytes(
                    slot_name,
                    &backup_bytes,
                    ReadSource::BackupFallback,
                    Some(&primary_error),
                    target_mods,
                    policy,
                );
            }
            Err(bak_err) => {
                last_backup_error = Some(sanitize_error_for_determinism(&bak_err));
            }
        }
    }

    let summary = match &last_backup_error {
        Some(bak_err) => {
            format!(
                "corrupted envelope: primary failed ({primary_error}); backup failed ({bak_err})"
            )
        }
        None => format!("corrupted envelope: primary failed ({primary_error}); no healthy backup"),
    };

    SlotModAuditEntry {
        slot_name: slot_name.to_owned(),
        classification: ModAuditClassification::Blocked,
        strategy: ModMigrationStrategy::QuarantineOrRestoreBackup,
        active_source: None,
        recovered_via_backup: false,
        schema_version: None,
        envelope_digest_hex: None,
        legacy_baseline: false,
        saved_stack_digest_hex: None,
        compatibility: None,
        evolution_diff: None,
        diagnostic_codes: vec![String::from(DIAG_MOD_CORRUPTED_ENVELOPE)],
        corruption_reason: Some(primary_error),
        backup_error: last_backup_error,
        summary,
    }
}

fn audit_single_envelope_bytes(
    slot_name: &str,
    bytes: &[u8],
    source: ReadSource,
    primary_fallback_note: Option<&str>,
    target_mods: Option<&ModStackFingerprint>,
    policy: ModMismatchPolicy,
) -> SlotModAuditEntry {
    let recovered_via_backup = matches!(source, ReadSource::BackupFallback);
    let integrity = match verify_envelope_integrity(bytes) {
        Ok(report) => report,
        Err(err) => {
            let reason = sanitize_error_for_determinism(&err);
            return SlotModAuditEntry {
                slot_name: slot_name.to_owned(),
                classification: ModAuditClassification::Blocked,
                strategy: ModMigrationStrategy::QuarantineOrRestoreBackup,
                active_source: None,
                recovered_via_backup: false,
                schema_version: None,
                envelope_digest_hex: None,
                legacy_baseline: false,
                saved_stack_digest_hex: None,
                compatibility: None,
                evolution_diff: None,
                diagnostic_codes: vec![String::from(DIAG_MOD_CORRUPTED_ENVELOPE)],
                corruption_reason: Some(reason.clone()),
                backup_error: None,
                summary: format!("corrupted envelope ({reason})"),
            };
        }
    };

    let schema_version = integrity.header.schema_version;
    let envelope_digest_hex = compute_content_digest_hex(bytes);

    let saved_fp = match ModStackFingerprint::from_preview(&integrity.header.preview) {
        Ok(fp) => fp,
        Err(err) => {
            let reason = sanitize_error_for_determinism(&err);
            return SlotModAuditEntry {
                slot_name: slot_name.to_owned(),
                classification: ModAuditClassification::Blocked,
                strategy: ModMigrationStrategy::QuarantineOrRestoreBackup,
                active_source: Some(source),
                recovered_via_backup,
                schema_version: Some(schema_version),
                envelope_digest_hex: Some(envelope_digest_hex),
                legacy_baseline: false,
                saved_stack_digest_hex: None,
                compatibility: None,
                evolution_diff: None,
                diagnostic_codes: vec![String::from(DIAG_MOD_CORRUPTED_METADATA)],
                corruption_reason: Some(reason.clone()),
                backup_error: None,
                summary: format!("corrupted mod fingerprint metadata ({reason})"),
            };
        }
    };

    let saved_stack_digest_hex = match &saved_fp {
        Some(fp) => match fp.compute_stack_digest_hex() {
            Ok(hex) => Some(hex),
            Err(err) => {
                let reason = sanitize_error_for_determinism(&err);
                return SlotModAuditEntry {
                    slot_name: slot_name.to_owned(),
                    classification: ModAuditClassification::Blocked,
                    strategy: ModMigrationStrategy::QuarantineOrRestoreBackup,
                    active_source: Some(source),
                    recovered_via_backup,
                    schema_version: Some(schema_version),
                    envelope_digest_hex: Some(envelope_digest_hex),
                    legacy_baseline: false,
                    saved_stack_digest_hex: None,
                    compatibility: None,
                    evolution_diff: None,
                    diagnostic_codes: vec![String::from(DIAG_MOD_CORRUPTED_METADATA)],
                    corruption_reason: Some(reason.clone()),
                    backup_error: None,
                    summary: format!("invalid mod stack fingerprint ({reason})"),
                };
            }
        },
        None => None,
    };

    let compatibility = match compare_mod_fingerprints(saved_fp.as_ref(), target_mods) {
        Ok(rep) => rep,
        Err(err) => {
            let reason = sanitize_error_for_determinism(&err);
            return SlotModAuditEntry {
                slot_name: slot_name.to_owned(),
                classification: ModAuditClassification::Blocked,
                strategy: ModMigrationStrategy::QuarantineOrRestoreBackup,
                active_source: Some(source),
                recovered_via_backup,
                schema_version: Some(schema_version),
                envelope_digest_hex: Some(envelope_digest_hex),
                legacy_baseline: saved_fp.is_none(),
                saved_stack_digest_hex,
                compatibility: None,
                evolution_diff: None,
                diagnostic_codes: vec![String::from(DIAG_MOD_CORRUPTED_METADATA)],
                corruption_reason: Some(reason.clone()),
                backup_error: None,
                summary: format!("mod compatibility evaluation failed ({reason})"),
            };
        }
    };

    let evolution_diff = diff_mod_stacks(saved_fp.as_ref(), target_mods).ok();
    let legacy_baseline = compatibility.legacy_baseline;

    let mut diagnostic_code_set = BTreeSet::new();
    for mismatch in &compatibility.mismatches {
        diagnostic_code_set.insert(map_mod_mismatch_diagnostic_code(mismatch).to_owned());
    }
    if recovered_via_backup {
        diagnostic_code_set.insert(String::from(DIAG_MOD_BACKUP_RECOVERED));
    }
    if legacy_baseline {
        diagnostic_code_set.insert(String::from(DIAG_MOD_LEGACY_BASELINE));
    }
    let diagnostic_codes: Vec<String> = diagnostic_code_set.into_iter().collect();

    let (classification, strategy) =
        classify_compatibility_and_strategy(&compatibility, recovered_via_backup, policy);

    let summary = build_slot_summary(
        &compatibility,
        recovered_via_backup,
        primary_fallback_note,
        strategy,
    );

    SlotModAuditEntry {
        slot_name: slot_name.to_owned(),
        classification,
        strategy,
        active_source: Some(source),
        recovered_via_backup,
        schema_version: Some(schema_version),
        envelope_digest_hex: Some(envelope_digest_hex),
        legacy_baseline,
        saved_stack_digest_hex,
        compatibility: Some(compatibility),
        evolution_diff,
        diagnostic_codes,
        corruption_reason: None,
        backup_error: None,
        summary,
    }
}

fn classify_compatibility_and_strategy(
    report: &ModCompatibilityReport,
    recovered_via_backup: bool,
    policy: ModMismatchPolicy,
) -> (ModAuditClassification, ModMigrationStrategy) {
    if report.is_compatible() {
        if recovered_via_backup {
            return (
                ModAuditClassification::Warning,
                ModMigrationStrategy::PromoteBackupAndVerify,
            );
        }
        if report.legacy_baseline {
            return (
                ModAuditClassification::Compatible,
                ModMigrationStrategy::StampFingerprintOnNextSave,
            );
        }
        return (
            ModAuditClassification::Compatible,
            ModMigrationStrategy::NoActionNeeded,
        );
    }

    let strategy = recommend_strategy_for_mismatches(&report.mismatches);
    let classification = match policy {
        ModMismatchPolicy::Strict => ModAuditClassification::Blocked,
        ModMismatchPolicy::Warn => ModAuditClassification::Warning,
    };
    (classification, strategy)
}

fn recommend_strategy_for_mismatches(mismatches: &[ModMismatchKind]) -> ModMigrationStrategy {
    let mut has_missing = false;
    let mut has_extra = false;
    let mut has_version_or_digest = false;
    let mut has_vfs = false;

    for mismatch in mismatches {
        match mismatch {
            ModMismatchKind::MissingMod { .. } => has_missing = true,
            ModMismatchKind::ExtraMod { .. } => has_extra = true,
            ModMismatchKind::VersionMismatch { .. }
            | ModMismatchKind::ManifestDigestMismatch { .. } => has_version_or_digest = true,
            ModMismatchKind::VfsSnapshotHashMismatch { .. } => has_vfs = true,
        }
    }

    let category_count =
        usize::from(has_missing) + usize::from(has_extra) + usize::from(has_version_or_digest);

    if category_count > 1 {
        ModMigrationStrategy::ManualModStackReconciliation
    } else if has_missing {
        ModMigrationStrategy::RestoreMissingMods
    } else if has_version_or_digest {
        ModMigrationStrategy::AlignModVersionsAndManifests
    } else if has_extra {
        ModMigrationStrategy::ReconcileExtraModsOrResave
    } else if has_vfs {
        ModMigrationStrategy::RebuildVfsSnapshot
    } else {
        ModMigrationStrategy::NoActionNeeded
    }
}

fn build_slot_summary(
    report: &ModCompatibilityReport,
    recovered_via_backup: bool,
    primary_fallback_note: Option<&str>,
    strategy: ModMigrationStrategy,
) -> String {
    let base = if report.is_compatible() {
        if report.legacy_baseline {
            String::from("compatible legacy save (no mod fingerprint tag)")
        } else {
            String::from("mod stack compatible (0 mismatches)")
        }
    } else {
        report.to_string()
    };

    if recovered_via_backup {
        match primary_fallback_note {
            Some(note) => format!(
                "{base}; recovered via backup (primary error: {note}); strategy={}",
                strategy.as_str()
            ),
            None => format!(
                "{base}; recovered via backup; strategy={}",
                strategy.as_str()
            ),
        }
    } else {
        base
    }
}

fn finalize_batch_mod_audit(
    target_mods: Option<&ModStackFingerprint>,
    policy: ModMismatchPolicy,
    entries: BTreeMap<String, SlotModAuditEntry>,
) -> PersistResult<BatchModMigrationAuditReport> {
    let target_stack_digest_hex = match target_mods {
        Some(fp) => Some(fp.compute_stack_digest_hex()?),
        None => None,
    };

    let total_slots = entries.len();
    let mut compatible_count = 0_usize;
    let mut warning_count = 0_usize;
    let mut blocked_count = 0_usize;
    let mut legacy_baseline_count = 0_usize;
    let mut corrupted_count = 0_usize;
    let mut recovered_via_backup_count = 0_usize;
    let mut migration_plan = Vec::new();

    for entry in entries.values() {
        match entry.classification {
            ModAuditClassification::Compatible => compatible_count += 1,
            ModAuditClassification::Warning => warning_count += 1,
            ModAuditClassification::Blocked => blocked_count += 1,
        }
        if entry.legacy_baseline {
            legacy_baseline_count += 1;
        }
        if entry.corruption_reason.is_some() {
            corrupted_count += 1;
        }
        if entry.recovered_via_backup {
            recovered_via_backup_count += 1;
        }

        if entry.strategy != ModMigrationStrategy::NoActionNeeded {
            let affected_mods = collect_affected_mods(entry.compatibility.as_ref());
            let step_code = entry
                .diagnostic_codes
                .first()
                .cloned()
                .unwrap_or_else(|| String::from(DIAG_MOD_LEGACY_BASELINE));
            migration_plan.push(ModMigrationPlanStep {
                slot_name: entry.slot_name.clone(),
                step_code,
                strategy: entry.strategy,
                blocking: entry.classification == ModAuditClassification::Blocked,
                affected_mods,
                summary: entry.summary.clone(),
            });
        }
    }

    let digest_payload = BatchModAuditDigestPayload {
        schema_version: MOD_MIGRATION_AUDIT_SCHEMA_VERSION,
        policy,
        target_mods,
        target_stack_digest_hex: target_stack_digest_hex.as_deref(),
        entries: &entries,
        migration_plan: &migration_plan,
        total_slots,
        compatible_count,
        warning_count,
        blocked_count,
        legacy_baseline_count,
        corrupted_count,
        recovered_via_backup_count,
    };
    let canonical_text = to_canonical_ron_string(&digest_payload)?;
    let report_digest = compute_domain_digest(BATCH_AUDIT_DIGEST_DOMAIN, canonical_text.as_bytes());
    let report_digest_hex = encode_hex(&report_digest);

    Ok(BatchModMigrationAuditReport {
        schema_version: MOD_MIGRATION_AUDIT_SCHEMA_VERSION,
        policy,
        target_mods: target_mods.cloned(),
        target_stack_digest_hex,
        entries,
        migration_plan,
        total_slots,
        compatible_count,
        warning_count,
        blocked_count,
        legacy_baseline_count,
        corrupted_count,
        recovered_via_backup_count,
        report_digest,
        report_digest_hex,
    })
}

fn collect_affected_mods(report: Option<&ModCompatibilityReport>) -> Vec<String> {
    let mut mods = BTreeSet::new();
    if let Some(rep) = report {
        for mismatch in &rep.mismatches {
            match mismatch {
                ModMismatchKind::MissingMod { mod_id, .. }
                | ModMismatchKind::ExtraMod { mod_id, .. }
                | ModMismatchKind::VersionMismatch { mod_id, .. }
                | ModMismatchKind::ManifestDigestMismatch { mod_id, .. } => {
                    mods.insert(mod_id.clone());
                }
                ModMismatchKind::VfsSnapshotHashMismatch { .. } => {}
            }
        }
    }
    mods.into_iter().collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CloudModSyncVerdict {
    AlreadySynced,
    SafeFastForwardRemote,
    SafeFastForwardLocal,
    SafeUploadLocalOnly,
    SafeDownloadRemoteOnly,
    BlockedModStackDivergence,
    BlockedLineageConflict,
    BlockedLineageAndModConflict,
    BlockedRuntimeModMismatch,
    BlockedMetadataCorrupted,
}

impl CloudModSyncVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AlreadySynced => "already_synced",
            Self::SafeFastForwardRemote => "safe_fast_forward_remote",
            Self::SafeFastForwardLocal => "safe_fast_forward_local",
            Self::SafeUploadLocalOnly => "safe_upload_local_only",
            Self::SafeDownloadRemoteOnly => "safe_download_remote_only",
            Self::BlockedModStackDivergence => "blocked_mod_stack_divergence",
            Self::BlockedLineageConflict => "blocked_lineage_conflict",
            Self::BlockedLineageAndModConflict => "blocked_lineage_and_mod_conflict",
            Self::BlockedRuntimeModMismatch => "blocked_runtime_mod_mismatch",
            Self::BlockedMetadataCorrupted => "blocked_metadata_corrupted",
        }
    }

    #[must_use]
    pub const fn is_blocked(self) -> bool {
        matches!(
            self,
            Self::BlockedModStackDivergence
                | Self::BlockedLineageConflict
                | Self::BlockedLineageAndModConflict
                | Self::BlockedRuntimeModMismatch
                | Self::BlockedMetadataCorrupted
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudModConflictAttribution {
    pub lineage_decision: Option<CloudSyncDecision>,
    pub local_vs_remote_incompatible: bool,
    pub local_vs_runtime_incompatible: bool,
    pub remote_vs_runtime_incompatible: bool,
    pub local_metadata_error: Option<String>,
    pub remote_metadata_error: Option<String>,
    pub diverging_mod_ids: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudModSyncAuditReport {
    pub schema_version: u32,
    pub slot_name: String,
    pub policy: ModMismatchPolicy,
    pub verdict: CloudModSyncVerdict,
    pub allow_silent_overwrite: bool,
    pub lineage_decision: Option<CloudSyncDecision>,
    pub local_digest_hex: Option<String>,
    pub remote_digest_hex: Option<String>,
    pub local_vs_remote_report: Option<ModCompatibilityReport>,
    pub local_vs_remote_diff: Option<ModStackEvolutionDiff>,
    pub local_vs_runtime_report: Option<ModCompatibilityReport>,
    pub remote_vs_runtime_report: Option<ModCompatibilityReport>,
    pub conflict_attribution: CloudModConflictAttribution,
    pub recommended_strategy: ModMigrationStrategy,
    pub diagnostic_codes: Vec<String>,
    pub report_digest: [u8; 32],
    pub report_digest_hex: String,
}

#[derive(Serialize)]
struct CloudModSyncAuditDigestPayload<'a> {
    schema_version: u32,
    slot_name: &'a str,
    policy: ModMismatchPolicy,
    verdict: CloudModSyncVerdict,
    allow_silent_overwrite: bool,
    lineage_decision: Option<CloudSyncDecision>,
    local_digest_hex: Option<&'a str>,
    remote_digest_hex: Option<&'a str>,
    local_vs_remote_report: Option<&'a ModCompatibilityReport>,
    local_vs_remote_diff: Option<&'a ModStackEvolutionDiff>,
    local_vs_runtime_report: Option<&'a ModCompatibilityReport>,
    remote_vs_runtime_report: Option<&'a ModCompatibilityReport>,
    conflict_attribution: &'a CloudModConflictAttribution,
    recommended_strategy: ModMigrationStrategy,
    diagnostic_codes: &'a [String],
}

impl CloudModSyncAuditReport {
    #[must_use]
    pub const fn is_blocked(&self) -> bool {
        self.verdict.is_blocked()
    }

    pub fn enforce_silent_overwrite_guard(&self) -> PersistResult<()> {
        if !self.is_blocked() {
            return Ok(());
        }
        if let Some(report) = &self.local_vs_remote_report
            && !report.is_compatible()
        {
            return Err(PersistError::ModStackIncompatible {
                report: Box::new(report.clone()),
            });
        }
        if let Some(report) = &self.remote_vs_runtime_report
            && !report.is_compatible()
        {
            return Err(PersistError::ModStackIncompatible {
                report: Box::new(report.clone()),
            });
        }
        if let Some(report) = &self.local_vs_runtime_report
            && !report.is_compatible()
        {
            return Err(PersistError::ModStackIncompatible {
                report: Box::new(report.clone()),
            });
        }
        Err(PersistError::MalformedPayload(format!(
            "cloud sync blocked for slot '{}': {}",
            self.slot_name, self.conflict_attribution.reason
        )))
    }

    pub fn to_canonical_ron(&self) -> PersistResult<CanonicalRonDocument> {
        to_canonical_ron(self)
    }

    pub fn to_canonical_ron_string(&self) -> PersistResult<String> {
        to_canonical_ron_string(self)
    }

    pub fn from_ron_str(input: &str, context: &str) -> PersistResult<Self> {
        let report: Self = parse_ron_strict_with_depth(input, context, DEFAULT_MAX_NESTING_DEPTH)?;
        if report.schema_version != MOD_MIGRATION_AUDIT_SCHEMA_VERSION {
            return Err(PersistError::MalformedPayload(format!(
                "unsupported CloudModSyncAuditReport schema_version {} (expected {MOD_MIGRATION_AUDIT_SCHEMA_VERSION})",
                report.schema_version
            )));
        }
        Ok(report)
    }

    #[must_use]
    pub fn to_canonical_json_string(&self) -> String {
        let mut out = String::new();
        write_cloud_audit_json(self, &mut out);
        out
    }

    #[must_use]
    pub fn to_diagnostic_report(&self) -> RonDiagnosticReport {
        let mut report = RonDiagnosticReport::new();
        if self.is_blocked() {
            let code = self
                .diagnostic_codes
                .first()
                .map_or(DIAG_CLOUD_MOD_STACK_INCOMPATIBLE, String::as_str);
            report.push(RonDiagnostic::error(
                code,
                &self.slot_name,
                &self.conflict_attribution.reason,
                strategy_hint(self.recommended_strategy),
            ));
        }
        report
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchCloudModSyncAuditReport {
    pub schema_version: u32,
    pub policy: ModMismatchPolicy,
    pub runtime_mods: Option<ModStackFingerprint>,
    pub slots: BTreeMap<String, CloudModSyncAuditReport>,
    pub total_slots: usize,
    pub safe_count: usize,
    pub blocked_count: usize,
    pub report_digest: [u8; 32],
    pub report_digest_hex: String,
}

#[derive(Serialize)]
struct BatchCloudModSyncDigestPayload<'a> {
    schema_version: u32,
    policy: ModMismatchPolicy,
    runtime_mods: Option<&'a ModStackFingerprint>,
    slots: &'a BTreeMap<String, CloudModSyncAuditReport>,
    total_slots: usize,
    safe_count: usize,
    blocked_count: usize,
}

impl BatchCloudModSyncAuditReport {
    #[must_use]
    pub const fn has_blocked_slots(&self) -> bool {
        self.blocked_count > 0
    }

    pub fn to_canonical_ron(&self) -> PersistResult<CanonicalRonDocument> {
        to_canonical_ron(self)
    }

    pub fn to_canonical_ron_string(&self) -> PersistResult<String> {
        to_canonical_ron_string(self)
    }

    pub fn from_ron_str(input: &str, context: &str) -> PersistResult<Self> {
        let report: Self = parse_ron_strict_with_depth(input, context, DEFAULT_MAX_NESTING_DEPTH)?;
        if report.schema_version != MOD_MIGRATION_AUDIT_SCHEMA_VERSION {
            return Err(PersistError::MalformedPayload(format!(
                "unsupported BatchCloudModSyncAuditReport schema_version {} (expected {MOD_MIGRATION_AUDIT_SCHEMA_VERSION})",
                report.schema_version
            )));
        }
        Ok(report)
    }

    #[must_use]
    pub fn to_canonical_json_string(&self) -> String {
        let mut out = String::new();
        write_batch_cloud_audit_json(self, &mut out);
        out
    }

    #[must_use]
    pub fn to_diagnostic_report(&self) -> RonDiagnosticReport {
        let mut report = RonDiagnosticReport::new();
        for slot_report in self.slots.values() {
            report.extend(slot_report.to_diagnostic_report());
        }
        report
    }
}

pub fn audit_cloud_sync_mod_compatibility(
    slot_name: &str,
    local: Option<&CloudSlotSnapshot>,
    remote: Option<&CloudSlotSnapshot>,
    runtime_mods: Option<&ModStackFingerprint>,
    policy: ModMismatchPolicy,
) -> PersistResult<CloudModSyncAuditReport> {
    validate_slot_name(slot_name)?;
    if let Some(fp) = runtime_mods {
        fp.validate()?;
    }

    let local_digest_hex = local.map(|snap| snap.content_digest_hex.clone());
    let remote_digest_hex = remote.map(|snap| snap.content_digest_hex.clone());

    let local_fp_res = match local {
        Some(snap) => ModStackFingerprint::from_preview(&snap.preview),
        None => Ok(None),
    };
    let remote_fp_res = match remote {
        Some(snap) => ModStackFingerprint::from_preview(&snap.preview),
        None => Ok(None),
    };

    let local_metadata_error = local_fp_res
        .as_ref()
        .err()
        .map(sanitize_error_for_determinism);
    let remote_metadata_error = remote_fp_res
        .as_ref()
        .err()
        .map(sanitize_error_for_determinism);

    let lineage_decision = match (local, remote) {
        (Some(l), Some(r)) => Some(evaluate_cloud_sync(l, r)),
        _ => None,
    };

    if local_metadata_error.is_some() || remote_metadata_error.is_some() {
        let reason = match (&local_metadata_error, &remote_metadata_error) {
            (Some(l_err), Some(r_err)) => format!(
                "corrupted mod fingerprint metadata on both local ({l_err}) and remote ({r_err}); refusing silent overwrite"
            ),
            (Some(l_err), None) => format!(
                "corrupted mod fingerprint metadata on local slot ({l_err}); refusing silent overwrite"
            ),
            (None, Some(r_err)) => format!(
                "corrupted mod fingerprint metadata on remote snapshot ({r_err}); refusing silent overwrite"
            ),
            (None, None) => String::new(),
        };
        let attribution = CloudModConflictAttribution {
            lineage_decision,
            local_vs_remote_incompatible: false,
            local_vs_runtime_incompatible: false,
            remote_vs_runtime_incompatible: false,
            local_metadata_error,
            remote_metadata_error,
            diverging_mod_ids: Vec::new(),
            reason,
        };
        return finalize_cloud_mod_audit(
            slot_name,
            policy,
            CloudModSyncVerdict::BlockedMetadataCorrupted,
            false,
            lineage_decision,
            local_digest_hex,
            remote_digest_hex,
            None,
            None,
            None,
            None,
            attribution,
            ModMigrationStrategy::QuarantineOrRestoreBackup,
            vec![String::from(DIAG_CLOUD_METADATA_CORRUPTED)],
        );
    }

    let local_fp = local_fp_res.ok().flatten();
    let remote_fp = remote_fp_res.ok().flatten();

    let (local_vs_remote_report, local_vs_remote_diff) = match (local, remote) {
        (Some(_), Some(_)) => {
            let rep = compare_mod_fingerprints(local_fp.as_ref(), remote_fp.as_ref())?;
            let diff = diff_mod_stacks(local_fp.as_ref(), remote_fp.as_ref())?;
            (Some(rep), Some(diff))
        }
        _ => (None, None),
    };

    let local_vs_runtime_report = match (local, runtime_mods) {
        (Some(_), Some(rt)) => Some(compare_mod_fingerprints(local_fp.as_ref(), Some(rt))?),
        _ => None,
    };
    let remote_vs_runtime_report = match (remote, runtime_mods) {
        (Some(_), Some(rt)) => Some(compare_mod_fingerprints(remote_fp.as_ref(), Some(rt))?),
        _ => None,
    };

    let local_vs_remote_incompatible = local_vs_remote_report
        .as_ref()
        .is_some_and(|rep| !rep.is_compatible());
    let local_vs_runtime_incompatible = local_vs_runtime_report
        .as_ref()
        .is_some_and(|rep| !rep.is_compatible());
    let remote_vs_runtime_incompatible = remote_vs_runtime_report
        .as_ref()
        .is_some_and(|rep| !rep.is_compatible());

    let mut diverging_mods = BTreeSet::new();
    for report_opt in [
        &local_vs_remote_report,
        &local_vs_runtime_report,
        &remote_vs_runtime_report,
    ] {
        for mod_id in collect_affected_mods(report_opt.as_ref()) {
            diverging_mods.insert(mod_id);
        }
    }
    let diverging_mod_ids: Vec<String> = diverging_mods.into_iter().collect();

    let mut code_set = BTreeSet::new();
    if let Some(rep) = &local_vs_remote_report {
        for mismatch in &rep.mismatches {
            code_set.insert(map_mod_mismatch_diagnostic_code(mismatch).to_owned());
        }
    }

    let (verdict, allow_silent_overwrite, recommended_strategy, reason) = match (local, remote) {
        (Some(_), Some(_)) => {
            let decision = lineage_decision.unwrap_or(CloudSyncDecision::TrueConflict);
            match decision {
                CloudSyncDecision::AlreadySynced => {
                    if local_vs_remote_incompatible {
                        code_set.insert(String::from(DIAG_CLOUD_MOD_STACK_INCOMPATIBLE));
                        let strategy = local_vs_remote_report
                            .as_ref()
                            .map_or(ModMigrationStrategy::ManualModStackReconciliation, |rep| {
                                recommend_strategy_for_mismatches(&rep.mismatches)
                            });
                        (
                            CloudModSyncVerdict::BlockedModStackDivergence,
                            false,
                            strategy,
                            String::from(
                                "local and remote mod stacks diverge despite matching digest; refusing silent overwrite",
                            ),
                        )
                    } else if policy == ModMismatchPolicy::Strict
                        && (local_vs_runtime_incompatible || remote_vs_runtime_incompatible)
                    {
                        code_set.insert(String::from(DIAG_CLOUD_RUNTIME_MOD_MISMATCH));
                        let strategy = local_vs_runtime_report
                            .as_ref()
                            .map_or(ModMigrationStrategy::ManualModStackReconciliation, |rep| {
                                recommend_strategy_for_mismatches(&rep.mismatches)
                            });
                        (
                            CloudModSyncVerdict::BlockedRuntimeModMismatch,
                            false,
                            strategy,
                            String::from(
                                "synced slot mod stack is incompatible with active runtime mods under Strict policy",
                            ),
                        )
                    } else {
                        (
                            CloudModSyncVerdict::AlreadySynced,
                            false,
                            ModMigrationStrategy::NoActionNeeded,
                            String::from(
                                "local and remote snapshots are already synced with compatible mod stacks",
                            ),
                        )
                    }
                }
                CloudSyncDecision::FastForwardRemote => {
                    if local_vs_remote_incompatible {
                        code_set.insert(String::from(DIAG_CLOUD_MOD_STACK_INCOMPATIBLE));
                        let strategy = local_vs_remote_report
                            .as_ref()
                            .map_or(ModMigrationStrategy::ManualModStackReconciliation, |rep| {
                                recommend_strategy_for_mismatches(&rep.mismatches)
                            });
                        (
                            CloudModSyncVerdict::BlockedModStackDivergence,
                            false,
                            strategy,
                            String::from(
                                "remote snapshot descends from local lineage but has an incompatible mod stack; refusing silent overwrite",
                            ),
                        )
                    } else if policy == ModMismatchPolicy::Strict && remote_vs_runtime_incompatible
                    {
                        code_set.insert(String::from(DIAG_CLOUD_RUNTIME_MOD_MISMATCH));
                        let strategy = remote_vs_runtime_report
                            .as_ref()
                            .map_or(ModMigrationStrategy::ManualModStackReconciliation, |rep| {
                                recommend_strategy_for_mismatches(&rep.mismatches)
                            });
                        (
                            CloudModSyncVerdict::BlockedRuntimeModMismatch,
                            false,
                            strategy,
                            String::from(
                                "remote fast-forward snapshot is incompatible with active runtime mods; refusing silent overwrite",
                            ),
                        )
                    } else {
                        (
                            CloudModSyncVerdict::SafeFastForwardRemote,
                            true,
                            ModMigrationStrategy::NoActionNeeded,
                            String::from(
                                "remote snapshot is a lineage fast-forward with a compatible mod stack",
                            ),
                        )
                    }
                }
                CloudSyncDecision::FastForwardLocal => {
                    if local_vs_remote_incompatible {
                        code_set.insert(String::from(DIAG_CLOUD_MOD_STACK_INCOMPATIBLE));
                        let strategy = local_vs_remote_report
                            .as_ref()
                            .map_or(ModMigrationStrategy::ManualModStackReconciliation, |rep| {
                                recommend_strategy_for_mismatches(&rep.mismatches)
                            });
                        (
                            CloudModSyncVerdict::BlockedModStackDivergence,
                            false,
                            strategy,
                            String::from(
                                "local slot descends from remote lineage but has an incompatible mod stack; refusing silent overwrite",
                            ),
                        )
                    } else if policy == ModMismatchPolicy::Strict && local_vs_runtime_incompatible {
                        code_set.insert(String::from(DIAG_CLOUD_RUNTIME_MOD_MISMATCH));
                        let strategy = local_vs_runtime_report
                            .as_ref()
                            .map_or(ModMigrationStrategy::ManualModStackReconciliation, |rep| {
                                recommend_strategy_for_mismatches(&rep.mismatches)
                            });
                        (
                            CloudModSyncVerdict::BlockedRuntimeModMismatch,
                            false,
                            strategy,
                            String::from(
                                "local fast-forward slot is incompatible with active runtime mods; refusing silent overwrite",
                            ),
                        )
                    } else {
                        (
                            CloudModSyncVerdict::SafeFastForwardLocal,
                            true,
                            ModMigrationStrategy::NoActionNeeded,
                            String::from(
                                "local slot is a lineage fast-forward with a compatible mod stack",
                            ),
                        )
                    }
                }
                CloudSyncDecision::TrueConflict => {
                    if local_vs_remote_incompatible {
                        code_set.insert(String::from(DIAG_CLOUD_LINEAGE_AND_MOD_CONFLICT));
                        code_set.insert(String::from(DIAG_CLOUD_MOD_STACK_INCOMPATIBLE));
                        (
                            CloudModSyncVerdict::BlockedLineageAndModConflict,
                            false,
                            ModMigrationStrategy::ManualModStackReconciliation,
                            String::from(
                                "both save lineage and mod stack diverged between local and remote; manual conflict resolution required",
                            ),
                        )
                    } else {
                        code_set.insert(String::from(DIAG_CLOUD_LINEAGE_CONFLICT));
                        (
                            CloudModSyncVerdict::BlockedLineageConflict,
                            false,
                            ModMigrationStrategy::ManualModStackReconciliation,
                            String::from(
                                "save lineage diverged between local and remote (mod stacks match); manual conflict resolution required",
                            ),
                        )
                    }
                }
            }
        }
        (Some(_), None) => {
            if policy == ModMismatchPolicy::Strict && local_vs_runtime_incompatible {
                code_set.insert(String::from(DIAG_CLOUD_RUNTIME_MOD_MISMATCH));
                let strategy = local_vs_runtime_report
                    .as_ref()
                    .map_or(ModMigrationStrategy::ManualModStackReconciliation, |rep| {
                        recommend_strategy_for_mismatches(&rep.mismatches)
                    });
                (
                    CloudModSyncVerdict::BlockedRuntimeModMismatch,
                    false,
                    strategy,
                    String::from(
                        "local-only slot mod stack is incompatible with active runtime mods under Strict policy",
                    ),
                )
            } else {
                (
                    CloudModSyncVerdict::SafeUploadLocalOnly,
                    true,
                    ModMigrationStrategy::NoActionNeeded,
                    String::from("local-only slot is safe to upload to cloud"),
                )
            }
        }
        (None, Some(_)) => {
            if policy == ModMismatchPolicy::Strict && remote_vs_runtime_incompatible {
                code_set.insert(String::from(DIAG_CLOUD_RUNTIME_MOD_MISMATCH));
                let strategy = remote_vs_runtime_report
                    .as_ref()
                    .map_or(ModMigrationStrategy::ManualModStackReconciliation, |rep| {
                        recommend_strategy_for_mismatches(&rep.mismatches)
                    });
                (
                    CloudModSyncVerdict::BlockedRuntimeModMismatch,
                    false,
                    strategy,
                    String::from(
                        "remote-only snapshot mod stack is incompatible with active runtime mods; refusing silent download",
                    ),
                )
            } else {
                (
                    CloudModSyncVerdict::SafeDownloadRemoteOnly,
                    true,
                    ModMigrationStrategy::NoActionNeeded,
                    String::from("remote-only snapshot is safe to download locally"),
                )
            }
        }
        (None, None) => (
            CloudModSyncVerdict::AlreadySynced,
            false,
            ModMigrationStrategy::NoActionNeeded,
            String::from("neither local nor remote snapshot exists for slot"),
        ),
    };

    let attribution = CloudModConflictAttribution {
        lineage_decision,
        local_vs_remote_incompatible,
        local_vs_runtime_incompatible,
        remote_vs_runtime_incompatible,
        local_metadata_error: None,
        remote_metadata_error: None,
        diverging_mod_ids,
        reason,
    };

    finalize_cloud_mod_audit(
        slot_name,
        policy,
        verdict,
        allow_silent_overwrite,
        lineage_decision,
        local_digest_hex,
        remote_digest_hex,
        local_vs_remote_report,
        local_vs_remote_diff,
        local_vs_runtime_report,
        remote_vs_runtime_report,
        attribution,
        recommended_strategy,
        code_set.into_iter().collect(),
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_cloud_mod_audit(
    slot_name: &str,
    policy: ModMismatchPolicy,
    verdict: CloudModSyncVerdict,
    allow_silent_overwrite: bool,
    lineage_decision: Option<CloudSyncDecision>,
    local_digest_hex: Option<String>,
    remote_digest_hex: Option<String>,
    local_vs_remote_report: Option<ModCompatibilityReport>,
    local_vs_remote_diff: Option<ModStackEvolutionDiff>,
    local_vs_runtime_report: Option<ModCompatibilityReport>,
    remote_vs_runtime_report: Option<ModCompatibilityReport>,
    conflict_attribution: CloudModConflictAttribution,
    recommended_strategy: ModMigrationStrategy,
    diagnostic_codes: Vec<String>,
) -> PersistResult<CloudModSyncAuditReport> {
    let payload = CloudModSyncAuditDigestPayload {
        schema_version: MOD_MIGRATION_AUDIT_SCHEMA_VERSION,
        slot_name,
        policy,
        verdict,
        allow_silent_overwrite,
        lineage_decision,
        local_digest_hex: local_digest_hex.as_deref(),
        remote_digest_hex: remote_digest_hex.as_deref(),
        local_vs_remote_report: local_vs_remote_report.as_ref(),
        local_vs_remote_diff: local_vs_remote_diff.as_ref(),
        local_vs_runtime_report: local_vs_runtime_report.as_ref(),
        remote_vs_runtime_report: remote_vs_runtime_report.as_ref(),
        conflict_attribution: &conflict_attribution,
        recommended_strategy,
        diagnostic_codes: &diagnostic_codes,
    };
    let canonical_text = to_canonical_ron_string(&payload)?;
    let report_digest = compute_domain_digest(CLOUD_AUDIT_DIGEST_DOMAIN, canonical_text.as_bytes());
    let report_digest_hex = encode_hex(&report_digest);

    Ok(CloudModSyncAuditReport {
        schema_version: MOD_MIGRATION_AUDIT_SCHEMA_VERSION,
        slot_name: slot_name.to_owned(),
        policy,
        verdict,
        allow_silent_overwrite,
        lineage_decision,
        local_digest_hex,
        remote_digest_hex,
        local_vs_remote_report,
        local_vs_remote_diff,
        local_vs_runtime_report,
        remote_vs_runtime_report,
        conflict_attribution,
        recommended_strategy,
        diagnostic_codes,
        report_digest,
        report_digest_hex,
    })
}

pub fn audit_cloud_sync_snapshots_batch(
    local_slots: &BTreeMap<String, CloudSlotSnapshot>,
    remote_slots: &BTreeMap<String, CloudSlotSnapshot>,
    runtime_mods: Option<&ModStackFingerprint>,
    policy: ModMismatchPolicy,
) -> PersistResult<BatchCloudModSyncAuditReport> {
    if let Some(fp) = runtime_mods {
        fp.validate()?;
    }

    let mut all_names = BTreeSet::new();
    all_names.extend(local_slots.keys().cloned());
    all_names.extend(remote_slots.keys().cloned());

    let mut slots = BTreeMap::new();
    for slot_name in all_names {
        let report = audit_cloud_sync_mod_compatibility(
            &slot_name,
            local_slots.get(&slot_name),
            remote_slots.get(&slot_name),
            runtime_mods,
            policy,
        )?;
        slots.insert(slot_name, report);
    }

    finalize_batch_cloud_mod_audit(runtime_mods, policy, slots)
}

pub fn audit_slot_manager_cloud_mod_compatibility(
    manager: &SaveSlotManager,
    adapter: &dyn CloudSyncAdapter,
    runtime_mods: Option<&ModStackFingerprint>,
    policy: ModMismatchPolicy,
) -> PersistResult<BatchCloudModSyncAuditReport> {
    if let Some(fp) = runtime_mods {
        fp.validate()?;
    }

    let local_names = collect_sorted_slot_names(manager.root())?;
    let remote_names = adapter.list_remote_slots()?;

    let mut all_names = BTreeSet::new();
    all_names.extend(local_names);
    for name in remote_names {
        if validate_slot_name(&name).is_ok() {
            all_names.insert(name);
        }
    }

    let mut slots = BTreeMap::new();
    for slot_name in all_names {
        let local_res = load_local_cloud_snapshot_read_only(manager, &slot_name);
        let remote_res = match adapter.fetch_remote_envelope(&slot_name)? {
            Some(bytes) => Some(CloudSlotSnapshot::from_envelope_bytes(&slot_name, &bytes)),
            None => None,
        };

        let report = match (local_res, remote_res) {
            (Some(Err(l_err)), Some(Err(r_err))) => build_corrupted_cloud_slot_report(
                &slot_name,
                policy,
                Some(sanitize_error_for_determinism(&l_err)),
                Some(sanitize_error_for_determinism(&r_err)),
            )?,
            (Some(Err(l_err)), _) => build_corrupted_cloud_slot_report(
                &slot_name,
                policy,
                Some(sanitize_error_for_determinism(&l_err)),
                None,
            )?,
            (_, Some(Err(r_err))) => build_corrupted_cloud_slot_report(
                &slot_name,
                policy,
                None,
                Some(sanitize_error_for_determinism(&r_err)),
            )?,
            (local_opt, remote_opt) => {
                let local_snap = local_opt.and_then(Result::ok);
                let remote_snap = remote_opt.and_then(Result::ok);
                audit_cloud_sync_mod_compatibility(
                    &slot_name,
                    local_snap.as_ref(),
                    remote_snap.as_ref(),
                    runtime_mods,
                    policy,
                )?
            }
        };
        slots.insert(slot_name, report);
    }

    finalize_batch_cloud_mod_audit(runtime_mods, policy, slots)
}

fn load_local_cloud_snapshot_read_only(
    manager: &SaveSlotManager,
    slot_name: &str,
) -> Option<PersistResult<CloudSlotSnapshot>> {
    let primary = manager.primary_path(slot_name).ok()?;
    let backup = manager.backup_path(slot_name).ok()?;
    let primary_backup_alias = manager.primary_backup_alias_path(slot_name).ok()?;
    let secondary_backup = manager.secondary_backup_path(slot_name).ok()?;

    let candidates = [primary, backup, primary_backup_alias, secondary_backup];
    let mut saw_any = false;
    let mut last_err = None;

    for path in candidates {
        if !path.exists() {
            continue;
        }
        saw_any = true;
        match fs::read(&path) {
            Ok(bytes) => match CloudSlotSnapshot::from_envelope_bytes(slot_name, &bytes) {
                Ok(snap) => return Some(Ok(snap)),
                Err(err) => last_err = Some(err),
            },
            Err(io_err) => {
                last_err = Some(PersistError::io("read", path, io_err));
            }
        }
    }

    if saw_any { last_err.map(Err) } else { None }
}

fn build_corrupted_cloud_slot_report(
    slot_name: &str,
    policy: ModMismatchPolicy,
    local_metadata_error: Option<String>,
    remote_metadata_error: Option<String>,
) -> PersistResult<CloudModSyncAuditReport> {
    let reason = match (&local_metadata_error, &remote_metadata_error) {
        (Some(l_err), Some(r_err)) => format!(
            "corrupted envelope on both local ({l_err}) and remote ({r_err}); refusing silent overwrite"
        ),
        (Some(l_err), None) => {
            format!("corrupted local slot envelope ({l_err}); refusing silent overwrite")
        }
        (None, Some(r_err)) => {
            format!("corrupted remote snapshot envelope ({r_err}); refusing silent overwrite")
        }
        (None, None) => String::from("corrupted cloud sync metadata"),
    };
    let attribution = CloudModConflictAttribution {
        lineage_decision: None,
        local_vs_remote_incompatible: false,
        local_vs_runtime_incompatible: false,
        remote_vs_runtime_incompatible: false,
        local_metadata_error,
        remote_metadata_error,
        diverging_mod_ids: Vec::new(),
        reason,
    };
    finalize_cloud_mod_audit(
        slot_name,
        policy,
        CloudModSyncVerdict::BlockedMetadataCorrupted,
        false,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        attribution,
        ModMigrationStrategy::QuarantineOrRestoreBackup,
        vec![String::from(DIAG_CLOUD_METADATA_CORRUPTED)],
    )
}

fn finalize_batch_cloud_mod_audit(
    runtime_mods: Option<&ModStackFingerprint>,
    policy: ModMismatchPolicy,
    slots: BTreeMap<String, CloudModSyncAuditReport>,
) -> PersistResult<BatchCloudModSyncAuditReport> {
    let total_slots = slots.len();
    let blocked_count = slots.values().filter(|rep| rep.is_blocked()).count();
    let safe_count = total_slots.saturating_sub(blocked_count);

    let payload = BatchCloudModSyncDigestPayload {
        schema_version: MOD_MIGRATION_AUDIT_SCHEMA_VERSION,
        policy,
        runtime_mods,
        slots: &slots,
        total_slots,
        safe_count,
        blocked_count,
    };
    let canonical_text = to_canonical_ron_string(&payload)?;
    let report_digest = compute_domain_digest(CLOUD_BATCH_DIGEST_DOMAIN, canonical_text.as_bytes());
    let report_digest_hex = encode_hex(&report_digest);

    Ok(BatchCloudModSyncAuditReport {
        schema_version: MOD_MIGRATION_AUDIT_SCHEMA_VERSION,
        policy,
        runtime_mods: runtime_mods.cloned(),
        slots,
        total_slots,
        safe_count,
        blocked_count,
        report_digest,
        report_digest_hex,
    })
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

fn compute_domain_digest(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&(payload.len() as u64).to_le_bytes());
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// Strip OS-dependent absolute file paths from IO errors so cross-platform audit reports
/// remain bit-for-bit identical across Linux, macOS, and Windows temp directories.
fn sanitize_error_for_determinism(err: &PersistError) -> String {
    match err {
        PersistError::Io {
            operation, source, ..
        } => format!("io {operation} failed: {}", source.kind()),
        PersistError::IndexCorrupted { reason, .. } => format!("index corrupted: {reason}"),
        PersistError::DirectoryLockBusy { attempts, .. } => {
            format!("save directory lock busy after {attempts} attempt(s)")
        }
        other => other.to_string(),
    }
}

const fn strategy_hint(strategy: ModMigrationStrategy) -> &'static str {
    match strategy {
        ModMigrationStrategy::NoActionNeeded => "No action needed; slot is compatible.",
        ModMigrationStrategy::StampFingerprintOnNextSave => {
            "Save a fresh checkpoint under the current runtime to stamp a canonical ModStackFingerprint."
        }
        ModMigrationStrategy::PromoteBackupAndVerify => {
            "Promote the healthy backup to primary via `heal_slot_from_backup` after verifying progress."
        }
        ModMigrationStrategy::RestoreMissingMods => {
            "Install and enable the missing mods listed in the audit diff before loading in Strict mode."
        }
        ModMigrationStrategy::AlignModVersionsAndManifests => {
            "Align active mod versions and manifest SHA-256 digests with the save slot fingerprint."
        }
        ModMigrationStrategy::ReconcileExtraModsOrResave => {
            "Disable extra active mods or explicitly migrate/re-save under ModMismatchPolicy::Warn."
        }
        ModMigrationStrategy::RebuildVfsSnapshot => {
            "Rebuild or reconcile the VFS asset snapshot so its BLAKE3 hash matches the save baseline."
        }
        ModMigrationStrategy::ManualModStackReconciliation => {
            "Review per-mod diffs and resolve lineage/mod stack conflicts explicitly without overwriting."
        }
        ModMigrationStrategy::QuarantineOrRestoreBackup => {
            "Preserve the corrupted file for forensics and restore from a verified backup or cloud snapshot."
        }
    }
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

fn write_json_opt_str(out: &mut String, val: Option<&str>) {
    match val {
        Some(s) => write_json_str(out, s),
        None => out.push_str("null"),
    }
}

fn write_json_opt_u32(out: &mut String, val: Option<u32>) {
    match val {
        Some(n) => {
            let _ = write!(out, "{n}");
        }
        None => out.push_str("null"),
    }
}

fn write_json_opt_usize(out: &mut String, val: Option<usize>) {
    match val {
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

fn policy_str(policy: ModMismatchPolicy) -> &'static str {
    match policy {
        ModMismatchPolicy::Strict => "strict",
        ModMismatchPolicy::Warn => "warn",
    }
}

fn read_source_str(source: ReadSource) -> &'static str {
    match source {
        ReadSource::Primary => "primary",
        ReadSource::BackupFallback => "backup_fallback",
    }
}

fn cloud_decision_str(decision: CloudSyncDecision) -> &'static str {
    match decision {
        CloudSyncDecision::AlreadySynced => "already_synced",
        CloudSyncDecision::FastForwardRemote => "fast_forward_remote",
        CloudSyncDecision::FastForwardLocal => "fast_forward_local",
        CloudSyncDecision::TrueConflict => "true_conflict",
    }
}

fn write_evolution_diff_json(diff: &ModStackEvolutionDiff, out: &mut String) {
    out.push('{');
    out.push_str("\"added_count\":");
    let _ = write!(out, "{}", diff.added_count);
    out.push_str(",\"entries\":[");
    for (idx, entry) in diff.entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"change_kind\":");
        write_json_str(out, entry.change_kind.as_str());
        out.push_str(",\"diagnostic_code\":");
        write_json_opt_str(out, entry.diagnostic_code.as_deref());
        out.push_str(",\"mod_id\":");
        write_json_str(out, &entry.mod_id);
        out.push_str(",\"order_changed\":");
        out.push_str(if entry.order_changed { "true" } else { "false" });
        out.push_str(",\"saved_manifest_sha256_hex\":");
        write_json_opt_str(out, entry.saved_manifest_sha256_hex.as_deref());
        out.push_str(",\"saved_order_index\":");
        write_json_opt_usize(out, entry.saved_order_index);
        out.push_str(",\"saved_version\":");
        write_json_opt_str(out, entry.saved_version.as_deref());
        out.push_str(",\"target_manifest_sha256_hex\":");
        write_json_opt_str(out, entry.target_manifest_sha256_hex.as_deref());
        out.push_str(",\"target_order_index\":");
        write_json_opt_usize(out, entry.target_order_index);
        out.push_str(",\"target_version\":");
        write_json_opt_str(out, entry.target_version.as_deref());
        out.push('}');
    }
    out.push_str("],\"load_order_changed\":");
    out.push_str(if diff.load_order_changed {
        "true"
    } else {
        "false"
    });
    out.push_str(",\"manifest_digest_changed_count\":");
    let _ = write!(out, "{}", diff.manifest_digest_changed_count);
    out.push_str(",\"order_changed_count\":");
    let _ = write!(out, "{}", diff.order_changed_count);
    out.push_str(",\"removed_count\":");
    let _ = write!(out, "{}", diff.removed_count);
    out.push_str(",\"saved_stack_digest_hex\":");
    write_json_opt_str(out, diff.saved_stack_digest_hex.as_deref());
    out.push_str(",\"saved_vfs_snapshot_blake3_hex\":");
    write_json_opt_str(out, diff.saved_vfs_snapshot_blake3_hex.as_deref());
    out.push_str(",\"target_stack_digest_hex\":");
    write_json_opt_str(out, diff.target_stack_digest_hex.as_deref());
    out.push_str(",\"target_vfs_snapshot_blake3_hex\":");
    write_json_opt_str(out, diff.target_vfs_snapshot_blake3_hex.as_deref());
    out.push_str(",\"unchanged_count\":");
    let _ = write!(out, "{}", diff.unchanged_count);
    out.push_str(",\"version_changed_count\":");
    let _ = write!(out, "{}", diff.version_changed_count);
    out.push_str(",\"vfs_snapshot_changed\":");
    out.push_str(if diff.vfs_snapshot_changed {
        "true"
    } else {
        "false"
    });
    out.push('}');
}

fn write_batch_audit_json(report: &BatchModMigrationAuditReport, out: &mut String) {
    out.push('{');
    out.push_str("\"blocked_count\":");
    let _ = write!(out, "{}", report.blocked_count);
    out.push_str(",\"compatible_count\":");
    let _ = write!(out, "{}", report.compatible_count);
    out.push_str(",\"corrupted_count\":");
    let _ = write!(out, "{}", report.corrupted_count);
    out.push_str(",\"entries\":{");
    for (idx, (slot_name, entry)) in report.entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, slot_name);
        out.push(':');
        out.push_str("{\"active_source\":");
        write_json_opt_str(out, entry.active_source.map(read_source_str));
        out.push_str(",\"backup_error\":");
        write_json_opt_str(out, entry.backup_error.as_deref());
        out.push_str(",\"classification\":");
        write_json_str(out, entry.classification.as_str());
        out.push_str(",\"corruption_reason\":");
        write_json_opt_str(out, entry.corruption_reason.as_deref());
        out.push_str(",\"diagnostic_codes\":");
        write_json_str_slice(out, &entry.diagnostic_codes);
        out.push_str(",\"envelope_digest_hex\":");
        write_json_opt_str(out, entry.envelope_digest_hex.as_deref());
        out.push_str(",\"evolution_diff\":");
        match &entry.evolution_diff {
            Some(diff) => write_evolution_diff_json(diff, out),
            None => out.push_str("null"),
        }
        out.push_str(",\"legacy_baseline\":");
        out.push_str(if entry.legacy_baseline {
            "true"
        } else {
            "false"
        });
        out.push_str(",\"mismatch_count\":");
        let _ = write!(
            out,
            "{}",
            entry
                .compatibility
                .as_ref()
                .map_or(0, ModCompatibilityReport::mismatch_count)
        );
        out.push_str(",\"recovered_via_backup\":");
        out.push_str(if entry.recovered_via_backup {
            "true"
        } else {
            "false"
        });
        out.push_str(",\"saved_stack_digest_hex\":");
        write_json_opt_str(out, entry.saved_stack_digest_hex.as_deref());
        out.push_str(",\"schema_version\":");
        write_json_opt_u32(out, entry.schema_version);
        out.push_str(",\"slot_name\":");
        write_json_str(out, &entry.slot_name);
        out.push_str(",\"strategy\":");
        write_json_str(out, entry.strategy.as_str());
        out.push_str(",\"summary\":");
        write_json_str(out, &entry.summary);
        out.push('}');
    }
    out.push_str("},\"legacy_baseline_count\":");
    let _ = write!(out, "{}", report.legacy_baseline_count);
    out.push_str(",\"migration_plan\":[");
    for (idx, step) in report.migration_plan.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"affected_mods\":");
        write_json_str_slice(out, &step.affected_mods);
        out.push_str(",\"blocking\":");
        out.push_str(if step.blocking { "true" } else { "false" });
        out.push_str(",\"slot_name\":");
        write_json_str(out, &step.slot_name);
        out.push_str(",\"step_code\":");
        write_json_str(out, &step.step_code);
        out.push_str(",\"strategy\":");
        write_json_str(out, step.strategy.as_str());
        out.push_str(",\"summary\":");
        write_json_str(out, &step.summary);
        out.push('}');
    }
    out.push_str("],\"policy\":");
    write_json_str(out, policy_str(report.policy));
    out.push_str(",\"recovered_via_backup_count\":");
    let _ = write!(out, "{}", report.recovered_via_backup_count);
    out.push_str(",\"report_digest_hex\":");
    write_json_str(out, &report.report_digest_hex);
    out.push_str(",\"schema_version\":");
    let _ = write!(out, "{}", report.schema_version);
    out.push_str(",\"target_stack_digest_hex\":");
    write_json_opt_str(out, report.target_stack_digest_hex.as_deref());
    out.push_str(",\"total_slots\":");
    let _ = write!(out, "{}", report.total_slots);
    out.push_str(",\"warning_count\":");
    let _ = write!(out, "{}", report.warning_count);
    out.push_str("}\n");
}

fn write_cloud_audit_json_body(report: &CloudModSyncAuditReport, out: &mut String) {
    out.push('{');
    out.push_str("\"allow_silent_overwrite\":");
    out.push_str(if report.allow_silent_overwrite {
        "true"
    } else {
        "false"
    });
    out.push_str(",\"conflict_attribution\":{\"diverging_mod_ids\":");
    write_json_str_slice(out, &report.conflict_attribution.diverging_mod_ids);
    out.push_str(",\"lineage_decision\":");
    write_json_opt_str(
        out,
        report
            .conflict_attribution
            .lineage_decision
            .map(cloud_decision_str),
    );
    out.push_str(",\"local_metadata_error\":");
    write_json_opt_str(
        out,
        report.conflict_attribution.local_metadata_error.as_deref(),
    );
    out.push_str(",\"local_vs_remote_incompatible\":");
    out.push_str(
        if report.conflict_attribution.local_vs_remote_incompatible {
            "true"
        } else {
            "false"
        },
    );
    out.push_str(",\"local_vs_runtime_incompatible\":");
    out.push_str(
        if report.conflict_attribution.local_vs_runtime_incompatible {
            "true"
        } else {
            "false"
        },
    );
    out.push_str(",\"reason\":");
    write_json_str(out, &report.conflict_attribution.reason);
    out.push_str(",\"remote_metadata_error\":");
    write_json_opt_str(
        out,
        report.conflict_attribution.remote_metadata_error.as_deref(),
    );
    out.push_str(",\"remote_vs_runtime_incompatible\":");
    out.push_str(
        if report.conflict_attribution.remote_vs_runtime_incompatible {
            "true"
        } else {
            "false"
        },
    );
    out.push_str("},\"diagnostic_codes\":");
    write_json_str_slice(out, &report.diagnostic_codes);
    out.push_str(",\"lineage_decision\":");
    write_json_opt_str(out, report.lineage_decision.map(cloud_decision_str));
    out.push_str(",\"local_digest_hex\":");
    write_json_opt_str(out, report.local_digest_hex.as_deref());
    out.push_str(",\"local_vs_remote_diff\":");
    match &report.local_vs_remote_diff {
        Some(diff) => write_evolution_diff_json(diff, out),
        None => out.push_str("null"),
    }
    out.push_str(",\"policy\":");
    write_json_str(out, policy_str(report.policy));
    out.push_str(",\"recommended_strategy\":");
    write_json_str(out, report.recommended_strategy.as_str());
    out.push_str(",\"remote_digest_hex\":");
    write_json_opt_str(out, report.remote_digest_hex.as_deref());
    out.push_str(",\"report_digest_hex\":");
    write_json_str(out, &report.report_digest_hex);
    out.push_str(",\"schema_version\":");
    let _ = write!(out, "{}", report.schema_version);
    out.push_str(",\"slot_name\":");
    write_json_str(out, &report.slot_name);
    out.push_str(",\"verdict\":");
    write_json_str(out, report.verdict.as_str());
    out.push('}');
}

fn write_cloud_audit_json(report: &CloudModSyncAuditReport, out: &mut String) {
    write_cloud_audit_json_body(report, out);
    out.push('\n');
}

fn write_batch_cloud_audit_json(report: &BatchCloudModSyncAuditReport, out: &mut String) {
    out.push('{');
    out.push_str("\"blocked_count\":");
    let _ = write!(out, "{}", report.blocked_count);
    out.push_str(",\"policy\":");
    write_json_str(out, policy_str(report.policy));
    out.push_str(",\"report_digest_hex\":");
    write_json_str(out, &report.report_digest_hex);
    out.push_str(",\"safe_count\":");
    let _ = write!(out, "{}", report.safe_count);
    out.push_str(",\"schema_version\":");
    let _ = write!(out, "{}", report.schema_version);
    out.push_str(",\"slots\":{");
    for (idx, (slot_name, slot_report)) in report.slots.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, slot_name);
        out.push(':');
        write_cloud_audit_json_body(slot_report, out);
    }
    out.push_str("},\"total_slots\":");
    let _ = write!(out, "{}", report.total_slots);
    out.push_str("}\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud_sync::SaveLineage;
    use crate::envelope::SlotPreview;

    fn sample_hash(seed: u8) -> [u8; 32] {
        *blake3::hash(&[seed, seed.wrapping_mul(17), 0x5A]).as_bytes()
    }

    fn entry(id: &str, ver: &str, seed: u8) -> ModFingerprintEntry {
        let Ok(e) = ModFingerprintEntry::new(id, ver, sample_hash(seed)) else {
            panic!("valid test mod entry");
        };
        e
    }

    #[test]
    fn diff_mod_load_order_tracks_add_remove_version_digest_and_order() {
        let saved = vec![
            entry("alpha.core", "1.0.0", 1),
            entry("beta.combat", "1.0.0", 2),
            entry("gamma.ui", "1.0.0", 3),
            entry("delta.audio", "1.0.0", 4),
        ];
        let target = vec![
            entry("gamma.ui", "1.0.0", 3),
            entry("beta.combat", "1.2.0", 2),
            entry("delta.audio", "1.0.0", 44),
            entry("epsilon.fx", "0.9.0", 5),
        ];

        let Ok(diff) = diff_mod_load_order(
            &saved,
            &target,
            Some(sample_hash(90)),
            Some(sample_hash(91)),
        ) else {
            panic!("diff_mod_load_order failed");
        };
        assert!(diff.has_changes());
        assert!(diff.vfs_snapshot_changed);
        assert!(diff.load_order_changed);
        assert_eq!(diff.removed_count, 1);
        assert_eq!(diff.added_count, 1);
        assert_eq!(diff.version_changed_count, 1);
        assert_eq!(diff.manifest_digest_changed_count, 1);
        assert!(diff.order_changed_count >= 1);

        let by_id: BTreeMap<&str, &ModEntryDiff> = diff
            .entries
            .iter()
            .map(|item| (item.mod_id.as_str(), item))
            .collect();
        assert_eq!(by_id["alpha.core"].change_kind, ModEntryChangeKind::Removed);
        assert_eq!(
            by_id["beta.combat"].change_kind,
            ModEntryChangeKind::VersionChanged
        );
        assert_eq!(
            by_id["delta.audio"].change_kind,
            ModEntryChangeKind::ManifestDigestChanged
        );
        assert_eq!(by_id["epsilon.fx"].change_kind, ModEntryChangeKind::Added);
        assert_eq!(
            by_id["gamma.ui"].change_kind,
            ModEntryChangeKind::OrderChanged
        );
        assert_eq!(by_id["gamma.ui"].saved_order_index, Some(2));
        assert_eq!(by_id["gamma.ui"].target_order_index, Some(0));
    }

    #[test]
    fn cloud_sync_refuses_silent_overwrite_on_fast_forward_with_mod_divergence() {
        let Ok(base_lineage) = SaveLineage::genesis("pc_alpha") else {
            panic!("genesis lineage");
        };
        let d1 = encode_hex(&sample_hash(10));
        let d2 = encode_hex(&sample_hash(20));
        let Ok(remote_lineage) = base_lineage.advance("pc_beta", &d1) else {
            panic!("advance lineage");
        };

        let Ok(local_fp) =
            ModStackFingerprint::new(vec![entry("alpha.core", "1.0.0", 1)], sample_hash(50))
        else {
            panic!("local fp");
        };
        let Ok(remote_fp) =
            ModStackFingerprint::new(vec![entry("alpha.core", "2.0.0", 1)], sample_hash(51))
        else {
            panic!("remote fp");
        };

        let mut local_preview = SlotPreview {
            label: String::from("local"),
            playtime_ticks: 100,
            saved_epoch_secs: 10,
            tags: BTreeMap::new(),
        };
        assert!(local_fp.stamp_into_preview(&mut local_preview).is_ok());

        let mut remote_preview = SlotPreview {
            label: String::from("remote"),
            playtime_ticks: 200,
            saved_epoch_secs: 20,
            tags: BTreeMap::new(),
        };
        assert!(remote_fp.stamp_into_preview(&mut remote_preview).is_ok());

        let local_snap = CloudSlotSnapshot {
            slot_name: String::from("slot_1"),
            content_digest_hex: d1,
            schema_version: 1,
            logical_version: 1,
            byte_len: 128,
            lineage: base_lineage,
            preview: local_preview,
        };
        let remote_snap = CloudSlotSnapshot {
            slot_name: String::from("slot_1"),
            content_digest_hex: d2,
            schema_version: 1,
            logical_version: 2,
            byte_len: 128,
            lineage: remote_lineage,
            preview: remote_preview,
        };

        let Ok(report) = audit_cloud_sync_mod_compatibility(
            "slot_1",
            Some(&local_snap),
            Some(&remote_snap),
            Some(&local_fp),
            ModMismatchPolicy::Strict,
        ) else {
            panic!("cloud audit failed");
        };

        assert_eq!(
            report.lineage_decision,
            Some(CloudSyncDecision::FastForwardRemote)
        );
        assert_eq!(
            report.verdict,
            CloudModSyncVerdict::BlockedModStackDivergence
        );
        assert!(!report.allow_silent_overwrite);
        assert!(report.is_blocked());
        assert!(report.conflict_attribution.local_vs_remote_incompatible);
        assert!(matches!(
            report.enforce_silent_overwrite_guard(),
            Err(PersistError::ModStackIncompatible { .. })
        ));
        assert!(
            report
                .diagnostic_codes
                .contains(&String::from(DIAG_CLOUD_MOD_STACK_INCOMPATIBLE))
        );

        let Ok(ron_text) = report.to_canonical_ron_string() else {
            panic!("ron export failed");
        };
        let Ok(decoded) = CloudModSyncAuditReport::from_ron_str(&ron_text, "test") else {
            panic!("ron roundtrip failed");
        };
        assert_eq!(decoded, report);

        let json_text = report.to_canonical_json_string();
        assert!(json_text.contains("\"allow_silent_overwrite\":false"));
        assert!(json_text.contains("\"verdict\":\"blocked_mod_stack_divergence\""));
        assert!(json_text.ends_with('\n'));
    }
}
