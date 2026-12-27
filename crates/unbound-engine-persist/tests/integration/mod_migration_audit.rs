use std::collections::BTreeMap;
use std::fs;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use unbound_engine_persist::{
    BatchCloudModSyncAuditReport, BatchModMigrationAuditReport, ChecksumKind, CloudModSyncVerdict,
    CloudSyncDecision, DIAG_CLOUD_LINEAGE_AND_MOD_CONFLICT, DIAG_CLOUD_LINEAGE_CONFLICT,
    DIAG_CLOUD_METADATA_CORRUPTED, DIAG_CLOUD_MOD_STACK_INCOMPATIBLE,
    DIAG_CLOUD_RUNTIME_MOD_MISMATCH, DIAG_MOD_BACKUP_RECOVERED, DIAG_MOD_CORRUPTED_ENVELOPE,
    DIAG_MOD_CORRUPTED_METADATA, DIAG_MOD_EXTRA, DIAG_MOD_LEGACY_BASELINE,
    DIAG_MOD_LOAD_ORDER_CHANGED, DIAG_MOD_MANIFEST_DIGEST_MISMATCH, DIAG_MOD_MISSING,
    DIAG_MOD_VERSION_MISMATCH, DIAG_MOD_VFS_SNAPSHOT_MISMATCH, InMemoryCloudSyncAdapter,
    MOD_MIGRATION_AUDIT_SCHEMA_VERSION, ModAuditClassification, ModEntryChangeKind,
    ModFingerprintEntry, ModMigrationStrategy, ModMismatchKind, ModMismatchPolicy,
    ModStackFingerprint, PayloadEncoding, PersistError, SLOT_MOD_FINGERPRINT_TAG, SaveCodec,
    SaveSlotManager, SlotPreview, audit_slot_directory_mod_compatibility, diff_mod_load_order,
    map_mod_mismatch_diagnostic_code,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditTestSave {
    chapter: String,
    turn: u64,
    score: u32,
}

fn sample_hash(seed: u8) -> [u8; 32] {
    *blake3::hash(&[seed, seed.wrapping_mul(37), 0xC3]).as_bytes()
}

fn mod_entry(id: &str, version: &str, seed: u8) -> ModFingerprintEntry {
    ModFingerprintEntry::new(id, version, sample_hash(seed)).expect("valid mod entry")
}

fn sample_preview(label: &str, ticks: u64) -> SlotPreview {
    let mut tags = BTreeMap::new();
    tags.insert(String::from("region"), String::from("frontier"));
    SlotPreview {
        label: label.to_owned(),
        playtime_ticks: ticks,
        saved_epoch_secs: 1_735_000_000,
        tags,
    }
}

fn sample_save(chapter: &str, turn: u64, score: u32) -> AuditTestSave {
    AuditTestSave {
        chapter: chapter.to_owned(),
        turn,
        score,
    }
}

#[test]
fn empty_and_nonexistent_directory_produces_deterministic_empty_audit_report() {
    let dir = TempDir::new().expect("tempdir");
    let nonexistent = dir.path().join("does_not_exist_yet");
    let runtime = ModStackFingerprint::vanilla(sample_hash(1));

    let report_missing = audit_slot_directory_mod_compatibility(
        &nonexistent,
        Some(&runtime),
        ModMismatchPolicy::Strict,
    )
    .expect("nonexistent dir should succeed");
    let report_empty = audit_slot_directory_mod_compatibility(
        dir.path(),
        Some(&runtime),
        ModMismatchPolicy::Strict,
    )
    .expect("empty dir should succeed");

    assert_eq!(
        report_missing.schema_version,
        MOD_MIGRATION_AUDIT_SCHEMA_VERSION
    );
    assert_eq!(report_missing.total_slots, 0);
    assert!(report_missing.is_all_compatible());
    assert!(!report_missing.has_blocked_slots());
    assert!(report_missing.migration_plan.is_empty());
    assert_eq!(report_missing, report_empty);
    assert_eq!(report_missing.report_digest, report_empty.report_digest);
    assert_eq!(
        report_missing.to_canonical_ron_string().expect("ron"),
        report_empty.to_canonical_ron_string().expect("ron")
    );
    assert_eq!(
        report_missing.to_canonical_json_string(),
        report_empty.to_canonical_json_string()
    );
}

#[test]
fn batch_audit_classifies_legacy_modern_and_all_five_mismatch_classes_read_only() {
    let dir = TempDir::new().expect("tempdir");
    let mut mgr = SaveSlotManager::new(dir.path()).expect("manager");
    let codec = SaveCodec::<AuditTestSave>::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);

    let runtime_fp = ModStackFingerprint::new(
        vec![
            mod_entry("alpha.core", "1.0.0", 1),
            mod_entry("beta.combat", "2.0.0", 2),
            mod_entry("gamma.audio", "1.0.0", 30),
        ],
        sample_hash(100),
    )
    .expect("runtime fp");

    // 1. Exact compatible slot
    mgr.save_slot_with_mod_fingerprint(
        "s01_exact",
        &codec,
        &sample_save("act1", 10, 100),
        &sample_preview("Exact", 100),
        &runtime_fp,
    )
    .expect("save exact");

    // 2. Legacy slot without mod fingerprint (has ExtraMod mismatches against modded runtime)
    mgr.save_slot(
        "s02_legacy",
        &codec,
        &sample_save("act1", 20, 200),
        &sample_preview("Legacy", 200),
    )
    .expect("save legacy");

    // 3. MissingMod (slot requires delta.required which is absent from runtime)
    let fp_missing = ModStackFingerprint::new(
        vec![
            mod_entry("alpha.core", "1.0.0", 1),
            mod_entry("beta.combat", "2.0.0", 2),
            mod_entry("delta.required", "1.0.0", 4),
            mod_entry("gamma.audio", "1.0.0", 30),
        ],
        sample_hash(100),
    )
    .expect("fp_missing");
    mgr.save_slot_with_mod_fingerprint(
        "s03_missing_mod",
        &codec,
        &sample_save("act2", 30, 300),
        &sample_preview("Missing", 300),
        &fp_missing,
    )
    .expect("save missing");

    // 4. VersionMismatch (beta.combat saved at 1.0.0, runtime at 2.0.0)
    let fp_version = ModStackFingerprint::new(
        vec![
            mod_entry("alpha.core", "1.0.0", 1),
            mod_entry("beta.combat", "1.0.0", 2),
            mod_entry("gamma.audio", "1.0.0", 30),
        ],
        sample_hash(100),
    )
    .expect("fp_version");
    mgr.save_slot_with_mod_fingerprint(
        "s04_version_drift",
        &codec,
        &sample_save("act2", 40, 400),
        &sample_preview("Version", 400),
        &fp_version,
    )
    .expect("save version");

    // 5. ManifestDigestMismatch (gamma.audio saved with seed 3, runtime has seed 30)
    let fp_manifest = ModStackFingerprint::new(
        vec![
            mod_entry("alpha.core", "1.0.0", 1),
            mod_entry("beta.combat", "2.0.0", 2),
            mod_entry("gamma.audio", "1.0.0", 3),
        ],
        sample_hash(100),
    )
    .expect("fp_manifest");
    mgr.save_slot_with_mod_fingerprint(
        "s05_manifest_drift",
        &codec,
        &sample_save("act3", 50, 500),
        &sample_preview("Manifest", 500),
        &fp_manifest,
    )
    .expect("save manifest");

    // 6. VfsSnapshotHashMismatch only
    let fp_vfs =
        ModStackFingerprint::new(runtime_fp.active_mods.clone(), sample_hash(99)).expect("fp_vfs");
    mgr.save_slot_with_mod_fingerprint(
        "s06_vfs_only",
        &codec,
        &sample_save("act3", 60, 600),
        &sample_preview("VFS", 600),
        &fp_vfs,
    )
    .expect("save vfs");

    // 7. ExtraMod only (saved has alpha.core + beta.combat, runtime also has gamma.audio)
    let fp_extra = ModStackFingerprint::new(
        vec![
            mod_entry("alpha.core", "1.0.0", 1),
            mod_entry("beta.combat", "2.0.0", 2),
        ],
        sample_hash(100),
    )
    .expect("fp_extra");
    mgr.save_slot_with_mod_fingerprint(
        "s07_extra_mod",
        &codec,
        &sample_save("act3", 70, 700),
        &sample_preview("Extra", 700),
        &fp_extra,
    )
    .expect("save extra");

    // Snapshot raw bytes before audit to assert strict read-only behavior.
    let before_bytes: BTreeMap<String, Vec<u8>> = mgr
        .list_slot_names()
        .expect("list names")
        .into_iter()
        .map(|name| {
            let path = mgr.primary_path(&name).expect("primary path");
            let bytes = fs::read(path).expect("read before");
            (name, bytes)
        })
        .collect();

    let strict_report = mgr
        .audit_mod_compatibility(Some(&runtime_fp), ModMismatchPolicy::Strict)
        .expect("strict batch audit");

    // Verify lexicographical order of slot IDs.
    let keys: Vec<&String> = strict_report.entries.keys().collect();
    assert_eq!(
        keys,
        vec![
            "s01_exact",
            "s02_legacy",
            "s03_missing_mod",
            "s04_version_drift",
            "s05_manifest_drift",
            "s06_vfs_only",
            "s07_extra_mod",
        ]
    );
    assert_eq!(strict_report.total_slots, 7);
    assert_eq!(strict_report.compatible_count, 1);
    assert_eq!(strict_report.warning_count, 0);
    assert_eq!(strict_report.blocked_count, 6);
    assert_eq!(strict_report.legacy_baseline_count, 1);
    assert_eq!(strict_report.corrupted_count, 0);
    assert_eq!(strict_report.migration_plan.len(), 6);

    assert_eq!(
        strict_report.entries["s01_exact"].classification,
        ModAuditClassification::Compatible
    );
    assert_eq!(
        strict_report.entries["s01_exact"].strategy,
        ModMigrationStrategy::NoActionNeeded
    );

    assert!(strict_report.entries["s02_legacy"].legacy_baseline);
    assert_eq!(
        strict_report.entries["s02_legacy"].strategy,
        ModMigrationStrategy::ReconcileExtraModsOrResave
    );
    assert!(
        strict_report.entries["s02_legacy"]
            .diagnostic_codes
            .contains(&String::from(DIAG_MOD_LEGACY_BASELINE))
    );
    assert!(
        strict_report.entries["s02_legacy"]
            .diagnostic_codes
            .contains(&String::from(DIAG_MOD_EXTRA))
    );

    assert_eq!(
        strict_report.entries["s03_missing_mod"].strategy,
        ModMigrationStrategy::RestoreMissingMods
    );
    assert!(
        strict_report.entries["s03_missing_mod"]
            .diagnostic_codes
            .contains(&String::from(DIAG_MOD_MISSING))
    );

    assert_eq!(
        strict_report.entries["s04_version_drift"].strategy,
        ModMigrationStrategy::AlignModVersionsAndManifests
    );
    assert!(
        strict_report.entries["s04_version_drift"]
            .diagnostic_codes
            .contains(&String::from(DIAG_MOD_VERSION_MISMATCH))
    );

    assert_eq!(
        strict_report.entries["s05_manifest_drift"].strategy,
        ModMigrationStrategy::AlignModVersionsAndManifests
    );
    assert!(
        strict_report.entries["s05_manifest_drift"]
            .diagnostic_codes
            .contains(&String::from(DIAG_MOD_MANIFEST_DIGEST_MISMATCH))
    );

    assert_eq!(
        strict_report.entries["s06_vfs_only"].strategy,
        ModMigrationStrategy::RebuildVfsSnapshot
    );
    assert!(
        strict_report.entries["s06_vfs_only"]
            .diagnostic_codes
            .contains(&String::from(DIAG_MOD_VFS_SNAPSHOT_MISMATCH))
    );

    assert_eq!(
        strict_report.entries["s07_extra_mod"].strategy,
        ModMigrationStrategy::ReconcileExtraModsOrResave
    );

    // Under Warn policy, the 6 non-corrupted mismatched slots downgrade from Blocked -> Warning.
    let warn_report = mgr
        .audit_mod_compatibility(Some(&runtime_fp), ModMismatchPolicy::Warn)
        .expect("warn batch audit");
    assert_eq!(warn_report.compatible_count, 1);
    assert_eq!(warn_report.warning_count, 6);
    assert_eq!(warn_report.blocked_count, 0);

    // Diagnostic report mapping check.
    let diag = strict_report.to_diagnostic_report();
    assert_eq!(diag.error_count(), 6);
    assert_eq!(diag.warning_count(), 0);

    // Verify diagnostic code mapping helper covers all 5 mismatch kinds.
    assert_eq!(
        map_mod_mismatch_diagnostic_code(&ModMismatchKind::MissingMod {
            mod_id: String::from("a"),
            expected_version: String::from("1.0.0"),
            expected_manifest_sha256: [0; 32],
        }),
        DIAG_MOD_MISSING
    );
    assert_eq!(
        map_mod_mismatch_diagnostic_code(&ModMismatchKind::ExtraMod {
            mod_id: String::from("a"),
            actual_version: String::from("1.0.0"),
            actual_manifest_sha256: [0; 32],
        }),
        DIAG_MOD_EXTRA
    );
    assert_eq!(
        map_mod_mismatch_diagnostic_code(&ModMismatchKind::VersionMismatch {
            mod_id: String::from("a"),
            expected_version: String::from("1.0.0"),
            actual_version: String::from("2.0.0"),
        }),
        DIAG_MOD_VERSION_MISMATCH
    );
    assert_eq!(
        map_mod_mismatch_diagnostic_code(&ModMismatchKind::ManifestDigestMismatch {
            mod_id: String::from("a"),
            expected_manifest_sha256: [0; 32],
            actual_manifest_sha256: [1; 32],
        }),
        DIAG_MOD_MANIFEST_DIGEST_MISMATCH
    );
    assert_eq!(
        map_mod_mismatch_diagnostic_code(&ModMismatchKind::VfsSnapshotHashMismatch {
            expected_vfs_snapshot_blake3: [0; 32],
            actual_vfs_snapshot_blake3: [1; 32],
        }),
        DIAG_MOD_VFS_SNAPSHOT_MISMATCH
    );

    // Verify legacy save against vanilla runtime is Compatible with StampFingerprintOnNextSave.
    let vanilla = ModStackFingerprint::vanilla(sample_hash(1));
    let vanilla_report = mgr
        .audit_mod_compatibility(Some(&vanilla), ModMismatchPolicy::Strict)
        .expect("vanilla audit");
    assert_eq!(
        vanilla_report.entries["s02_legacy"].classification,
        ModAuditClassification::Compatible
    );
    assert_eq!(
        vanilla_report.entries["s02_legacy"].strategy,
        ModMigrationStrategy::StampFingerprintOnNextSave
    );

    // Confirm zero mutation on disk after all read-only audits.
    for (name, expected_bytes) in before_bytes {
        let path = mgr.primary_path(&name).expect("primary path");
        let after = fs::read(path).expect("read after");
        assert_eq!(after, expected_bytes, "audit must be strictly read-only");
    }
}

#[test]
fn fault_injection_handles_backup_recovery_corrupted_envelope_and_corrupted_metadata() {
    let dir = TempDir::new().expect("tempdir");
    let mut mgr = SaveSlotManager::new(dir.path()).expect("manager");
    let codec = SaveCodec::<AuditTestSave>::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);
    let runtime_fp =
        ModStackFingerprint::new(vec![mod_entry("alpha.core", "1.0.0", 1)], sample_hash(10))
            .expect("runtime fp");

    // Slot 1: save twice so .bak exists, then corrupt primary -> should recover via backup as Warning
    mgr.save_slot_with_mod_fingerprint(
        "slot_bak_ok",
        &codec,
        &sample_save("v1", 1, 10),
        &sample_preview("Backup V1", 10),
        &runtime_fp,
    )
    .expect("save v1");
    mgr.save_slot_with_mod_fingerprint(
        "slot_bak_ok",
        &codec,
        &sample_save("v2", 2, 20),
        &sample_preview("Backup V2", 20),
        &runtime_fp,
    )
    .expect("save v2");
    fs::write(
        mgr.primary_path("slot_bak_ok").expect("p"),
        b"BROKEN_PRIMARY",
    )
    .expect("corrupt primary");

    // Slot 2: corrupt primary with no backup -> Blocked + DIAG_MOD_CORRUPTED_ENVELOPE
    mgr.save_slot_with_mod_fingerprint(
        "slot_corrupt_env",
        &codec,
        &sample_save("v1", 1, 10),
        &sample_preview("Corrupt", 10),
        &runtime_fp,
    )
    .expect("save corrupt env");
    fs::write(
        mgr.primary_path("slot_corrupt_env").expect("p"),
        b"TRUNCATED",
    )
    .expect("corrupt env");

    // Slot 3: valid envelope with malformed mod fingerprint RON tag -> Blocked + DIAG_MOD_CORRUPTED_METADATA
    let mut bad_meta_preview = sample_preview("Bad Mod Meta", 50);
    bad_meta_preview.tags.insert(
        String::from(SLOT_MOD_FINGERPRINT_TAG),
        String::from("(schema_version: 1, rogue_field: 999)"),
    );
    mgr.save_slot(
        "slot_corrupt_meta",
        &codec,
        &sample_save("v1", 5, 50),
        &bad_meta_preview,
    )
    .expect("save bad meta");

    // Even under Warn policy, corrupted envelope & corrupted metadata remain Blocked!
    let report = mgr
        .audit_mod_compatibility(Some(&runtime_fp), ModMismatchPolicy::Warn)
        .expect("fault injection audit");

    assert_eq!(report.total_slots, 3);
    assert_eq!(report.warning_count, 1);
    assert_eq!(report.blocked_count, 2);
    assert_eq!(report.corrupted_count, 2);
    assert_eq!(report.recovered_via_backup_count, 1);

    let bak_entry = &report.entries["slot_bak_ok"];
    assert_eq!(bak_entry.classification, ModAuditClassification::Warning);
    assert_eq!(
        bak_entry.strategy,
        ModMigrationStrategy::PromoteBackupAndVerify
    );
    assert!(bak_entry.recovered_via_backup);
    assert!(
        bak_entry
            .diagnostic_codes
            .contains(&String::from(DIAG_MOD_BACKUP_RECOVERED))
    );

    let env_entry = &report.entries["slot_corrupt_env"];
    assert_eq!(env_entry.classification, ModAuditClassification::Blocked);
    assert_eq!(
        env_entry.strategy,
        ModMigrationStrategy::QuarantineOrRestoreBackup
    );
    assert!(
        env_entry
            .diagnostic_codes
            .contains(&String::from(DIAG_MOD_CORRUPTED_ENVELOPE))
    );

    let meta_entry = &report.entries["slot_corrupt_meta"];
    assert_eq!(meta_entry.classification, ModAuditClassification::Blocked);
    assert_eq!(
        meta_entry.strategy,
        ModMigrationStrategy::QuarantineOrRestoreBackup
    );
    assert!(
        meta_entry
            .diagnostic_codes
            .contains(&String::from(DIAG_MOD_CORRUPTED_METADATA))
    );
}

#[test]
fn cloud_sync_batch_audit_blocks_silent_overwrite_and_attributes_conflicts() {
    let dir_local = TempDir::new().expect("local dir");
    let dir_remote = TempDir::new().expect("remote dir");
    let mut local_mgr =
        SaveSlotManager::with_device_id(dir_local.path(), "pc_local").expect("local");
    let mut remote_mgr =
        SaveSlotManager::with_device_id(dir_remote.path(), "pc_remote").expect("remote");
    let codec = SaveCodec::<AuditTestSave>::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);

    let fp_v1 =
        ModStackFingerprint::new(vec![mod_entry("alpha.core", "1.0.0", 1)], sample_hash(10))
            .expect("fp_v1");
    let fp_v2 = ModStackFingerprint::new(
        vec![
            mod_entry("alpha.core", "1.0.0", 1),
            mod_entry("beta.dlc", "1.0.0", 2),
        ],
        sample_hash(20),
    )
    .expect("fp_v2");

    let mut adapter = InMemoryCloudSyncAdapter::new();

    // 1. slot_synced: identical bytes on local and remote with fp_v1
    local_mgr
        .save_slot_with_mod_fingerprint(
            "slot_a_synced",
            &codec,
            &sample_save("c1", 1, 10),
            &sample_preview("Synced", 10),
            &fp_v1,
        )
        .expect("save synced");
    let synced_bytes = fs::read(local_mgr.primary_path("slot_a_synced").expect("p")).expect("read");
    adapter
        .seed_remote_envelope("slot_a_synced", synced_bytes)
        .expect("seed synced");

    // 2. slot_ff_blocked: remote descends from local (FastForwardRemote), BUT remote upgraded to fp_v2 -> MUST block silent overwrite!
    local_mgr
        .save_slot_with_mod_fingerprint(
            "slot_b_ff_mod_diverge",
            &codec,
            &sample_save("c1", 1, 10),
            &sample_preview("Base", 10),
            &fp_v1,
        )
        .expect("save base local");
    let base_bytes =
        fs::read(local_mgr.primary_path("slot_b_ff_mod_diverge").expect("p")).expect("read base");
    fs::write(
        remote_mgr
            .primary_path("slot_b_ff_mod_diverge")
            .expect("rp"),
        &base_bytes,
    )
    .expect("copy base to remote");
    remote_mgr
        .save_slot_with_mod_fingerprint(
            "slot_b_ff_mod_diverge",
            &codec,
            &sample_save("c2", 2, 20),
            &sample_preview("Remote Modded FF", 20),
            &fp_v2,
        )
        .expect("advance remote with fp_v2");
    let remote_ff_bytes = fs::read(
        remote_mgr
            .primary_path("slot_b_ff_mod_diverge")
            .expect("rp"),
    )
    .expect("read rff");
    adapter
        .seed_remote_envelope("slot_b_ff_mod_diverge", remote_ff_bytes)
        .expect("seed ff diverged");

    // 3. slot_true_conflict_same_mods: independent genesis on local & remote, same fp_v1 -> BlockedLineageConflict
    local_mgr
        .save_slot_with_mod_fingerprint(
            "slot_c_lineage_only",
            &codec,
            &sample_save("local_branch", 5, 50),
            &sample_preview("Local Fork", 50),
            &fp_v1,
        )
        .expect("save local fork");
    remote_mgr
        .save_slot_with_mod_fingerprint(
            "slot_c_lineage_only",
            &codec,
            &sample_save("remote_branch", 6, 60),
            &sample_preview("Remote Fork", 60),
            &fp_v1,
        )
        .expect("save remote fork");
    adapter
        .seed_remote_envelope(
            "slot_c_lineage_only",
            fs::read(remote_mgr.primary_path("slot_c_lineage_only").expect("rp")).expect("read"),
        )
        .expect("seed lineage conflict");

    // 4. slot_true_conflict_diff_mods: independent genesis + different mod stacks -> BlockedLineageAndModConflict
    local_mgr
        .save_slot_with_mod_fingerprint(
            "slot_d_both_conflict",
            &codec,
            &sample_save("local_b", 7, 70),
            &sample_preview("Local Both", 70),
            &fp_v1,
        )
        .expect("save local both");
    remote_mgr
        .save_slot_with_mod_fingerprint(
            "slot_d_both_conflict",
            &codec,
            &sample_save("remote_b", 8, 80),
            &sample_preview("Remote Both", 80),
            &fp_v2,
        )
        .expect("save remote both");
    adapter
        .seed_remote_envelope(
            "slot_d_both_conflict",
            fs::read(remote_mgr.primary_path("slot_d_both_conflict").expect("rp")).expect("read"),
        )
        .expect("seed both conflict");

    // 5. slot_remote_only_mismatch: only on remote with fp_v2, runtime is fp_v1 -> BlockedRuntimeModMismatch
    remote_mgr
        .save_slot_with_mod_fingerprint(
            "slot_e_remote_mismatch",
            &codec,
            &sample_save("remote_only", 9, 90),
            &sample_preview("Remote Only", 90),
            &fp_v2,
        )
        .expect("save remote only");
    adapter
        .seed_remote_envelope(
            "slot_e_remote_mismatch",
            fs::read(
                remote_mgr
                    .primary_path("slot_e_remote_mismatch")
                    .expect("rp"),
            )
            .expect("read"),
        )
        .expect("seed remote only");

    // 6. slot_corrupted_local: local file corrupted -> BlockedMetadataCorrupted
    local_mgr
        .save_slot_with_mod_fingerprint(
            "slot_f_corrupted",
            &codec,
            &sample_save("corrupt", 1, 1),
            &sample_preview("Corrupt", 1),
            &fp_v1,
        )
        .expect("save corrupt");
    fs::write(
        local_mgr.primary_path("slot_f_corrupted").expect("lp"),
        b"CORRUPTED_BYTES",
    )
    .expect("corrupt local");

    let batch = local_mgr
        .audit_cloud_sync_mod_compatibility(&adapter, Some(&fp_v1), ModMismatchPolicy::Strict)
        .expect("cloud batch audit");

    assert_eq!(batch.total_slots, 6);
    assert_eq!(batch.safe_count, 1);
    assert_eq!(batch.blocked_count, 5);
    assert!(batch.has_blocked_slots());

    assert_eq!(
        batch.slots["slot_a_synced"].verdict,
        CloudModSyncVerdict::AlreadySynced
    );

    let ff_rep = &batch.slots["slot_b_ff_mod_diverge"];
    assert_eq!(
        ff_rep.lineage_decision,
        Some(CloudSyncDecision::FastForwardRemote)
    );
    assert_eq!(
        ff_rep.verdict,
        CloudModSyncVerdict::BlockedModStackDivergence
    );
    assert!(!ff_rep.allow_silent_overwrite);
    assert!(
        ff_rep
            .diagnostic_codes
            .contains(&String::from(DIAG_CLOUD_MOD_STACK_INCOMPATIBLE))
    );
    assert!(matches!(
        ff_rep.enforce_silent_overwrite_guard(),
        Err(PersistError::ModStackIncompatible { .. })
    ));

    let lin_rep = &batch.slots["slot_c_lineage_only"];
    assert_eq!(lin_rep.verdict, CloudModSyncVerdict::BlockedLineageConflict);
    assert!(!lin_rep.allow_silent_overwrite);
    assert!(
        lin_rep
            .diagnostic_codes
            .contains(&String::from(DIAG_CLOUD_LINEAGE_CONFLICT))
    );

    let both_rep = &batch.slots["slot_d_both_conflict"];
    assert_eq!(
        both_rep.verdict,
        CloudModSyncVerdict::BlockedLineageAndModConflict
    );
    assert!(!both_rep.allow_silent_overwrite);
    assert!(
        both_rep
            .diagnostic_codes
            .contains(&String::from(DIAG_CLOUD_LINEAGE_AND_MOD_CONFLICT))
    );

    let rem_rep = &batch.slots["slot_e_remote_mismatch"];
    assert_eq!(
        rem_rep.verdict,
        CloudModSyncVerdict::BlockedRuntimeModMismatch
    );
    assert!(!rem_rep.allow_silent_overwrite);
    assert!(
        rem_rep
            .diagnostic_codes
            .contains(&String::from(DIAG_CLOUD_RUNTIME_MOD_MISMATCH))
    );

    let corrupt_rep = &batch.slots["slot_f_corrupted"];
    assert_eq!(
        corrupt_rep.verdict,
        CloudModSyncVerdict::BlockedMetadataCorrupted
    );
    assert!(!corrupt_rep.allow_silent_overwrite);
    assert!(
        corrupt_rep
            .diagnostic_codes
            .contains(&String::from(DIAG_CLOUD_METADATA_CORRUPTED))
    );

    // Canonical RON round-trip & JSON export check on batch cloud report.
    let ron_str = batch.to_canonical_ron_string().expect("cloud batch ron");
    let decoded = BatchCloudModSyncAuditReport::from_ron_str(&ron_str, "cloud_batch")
        .expect("decode cloud batch");
    assert_eq!(decoded, batch);

    let json_str = batch.to_canonical_json_string();
    assert!(json_str.contains("\"blocked_count\":5"));
    assert!(json_str.contains("\"slot_b_ff_mod_diverge\""));
    assert!(!json_str.contains("\r\n"));
}

#[test]
fn cross_directory_insertion_order_and_export_are_bit_for_bit_deterministic() {
    let dir_a = TempDir::new().expect("dir_a");
    let dir_b = TempDir::new().expect("dir_b");
    let codec = SaveCodec::<AuditTestSave>::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);

    let fp_target = ModStackFingerprint::new(
        vec![
            mod_entry("alpha.core", "1.0.0", 1),
            mod_entry("beta.world", "2.0.0", 2),
        ],
        sample_hash(50),
    )
    .expect("target fp");
    let fp_old =
        ModStackFingerprint::new(vec![mod_entry("alpha.core", "1.0.0", 1)], sample_hash(49))
            .expect("old fp");

    // Populate dir_a in reverse lexicographical order with identical logical versions.
    let mut mgr_a = SaveSlotManager::with_device_id(dir_a.path(), "dev_fixed").expect("mgr_a");
    mgr_a
        .save_slot_at_version(
            "z_legacy",
            1,
            &codec,
            &sample_save("z", 1, 1),
            &sample_preview("Z", 1),
        )
        .expect("a z");
    let mut preview_m = sample_preview("M", 2);
    fp_old.stamp_into_preview(&mut preview_m).expect("stamp");
    mgr_a
        .save_slot_at_version("m_mismatch", 2, &codec, &sample_save("m", 2, 2), &preview_m)
        .expect("a m");
    let mut preview_a = sample_preview("A", 3);
    fp_target.stamp_into_preview(&mut preview_a).expect("stamp");
    mgr_a
        .save_slot_at_version("a_exact", 3, &codec, &sample_save("a", 3, 3), &preview_a)
        .expect("a a");
    fs::write(mgr_a.primary_path("x_corrupt").expect("p"), b"BAD").expect("a corrupt");

    // Populate dir_b in forward lexicographical order with identical logical versions.
    let mut mgr_b = SaveSlotManager::with_device_id(dir_b.path(), "dev_fixed").expect("mgr_b");
    fs::write(mgr_b.primary_path("x_corrupt").expect("p"), b"BAD").expect("b corrupt");
    mgr_b
        .save_slot_at_version("a_exact", 3, &codec, &sample_save("a", 3, 3), &preview_a)
        .expect("b a");
    mgr_b
        .save_slot_at_version("m_mismatch", 2, &codec, &sample_save("m", 2, 2), &preview_m)
        .expect("b m");
    mgr_b
        .save_slot_at_version(
            "z_legacy",
            1,
            &codec,
            &sample_save("z", 1, 1),
            &sample_preview("Z", 1),
        )
        .expect("b z");

    let rep_a = mgr_a
        .audit_mod_compatibility(Some(&fp_target), ModMismatchPolicy::Strict)
        .expect("audit a");
    let rep_b = mgr_b
        .audit_mod_compatibility(Some(&fp_target), ModMismatchPolicy::Strict)
        .expect("audit b");

    assert_eq!(rep_a, rep_b);
    assert_eq!(rep_a.report_digest, rep_b.report_digest);
    assert_eq!(rep_a.report_digest_hex, rep_b.report_digest_hex);

    let ron_a = rep_a.to_canonical_ron_string().expect("ron a");
    let ron_b = rep_b.to_canonical_ron_string().expect("ron b");
    assert_eq!(ron_a, ron_b);
    assert!(!ron_a.contains("\r\n"));

    let decoded =
        BatchModMigrationAuditReport::from_ron_str(&ron_a, "batch_report").expect("roundtrip ron");
    assert_eq!(decoded, rep_a);

    let json_a = rep_a.to_canonical_json_string();
    let json_b = rep_b.to_canonical_json_string();
    assert_eq!(json_a, json_b);
    assert!(!json_a.contains("\r\n"));
    assert!(json_a.contains(&rep_a.report_digest_hex));

    // Reject unknown fields on strict RON decode.
    let rogue_ron = ron_a.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    rogue_unknown_field: 123,",
        1,
    );
    assert!(matches!(
        BatchModMigrationAuditReport::from_ron_str(&rogue_ron, "rogue"),
        Err(PersistError::RonDecode { .. })
    ));

    // Verify load-order diff detects pure reordering deterministically.
    let order_a = vec![
        mod_entry("alpha.core", "1.0.0", 1),
        mod_entry("beta.world", "2.0.0", 2),
    ];
    let order_b = vec![
        mod_entry("beta.world", "2.0.0", 2),
        mod_entry("alpha.core", "1.0.0", 1),
    ];
    let order_diff = diff_mod_load_order(&order_a, &order_b, None, None).expect("order diff");
    assert!(order_diff.load_order_changed);
    assert_eq!(order_diff.order_changed_count, 2);
    assert_eq!(
        order_diff.entries[0].change_kind,
        ModEntryChangeKind::OrderChanged
    );
    assert_eq!(
        order_diff.entries[0].diagnostic_code.as_deref(),
        Some(DIAG_MOD_LOAD_ORDER_CHANGED)
    );
}
