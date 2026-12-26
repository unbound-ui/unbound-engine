use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use unbound_engine_persist::{
    ChecksumKind, MigrationDiagnosticKind, MigrationRegistry, PayloadEncoding, PersistError,
    PersistentId, PersistentIdGenerator, ReadSource, RecoveryStatus, SaveCodec, SaveData,
    SaveSlotManager, SaveSlotStore, SchemaMigrator, SlotHealth, SlotPreview,
    atomic_write_with_backup, backup_path_for, compute_content_digest, load_with_backup_fallback,
    secondary_backup_path_for,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileV1 {
    pid: PersistentId,
    callsign: String,
    level: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileV2 {
    pid: PersistentId,
    callsign: String,
    level: u32,
    hardcore: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileV3 {
    pid: PersistentId,
    callsign: String,
    level: u32,
    hardcore: bool,
    badges: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileV4 {
    pid: PersistentId,
    callsign: String,
    level: u32,
    hardcore: bool,
    badges: BTreeSet<String>,
    metrics: BTreeMap<String, u64>,
}

fn sample_v1_profile(level: u16, callsign: &str) -> SaveData<ProfileV1> {
    let mut id_gen = PersistentIdGenerator::new();
    let pid = id_gen.next_id().expect("allocate persistent id");
    SaveData::new(
        1,
        &id_gen,
        ProfileV1 {
            pid,
            callsign: callsign.to_owned(),
            level,
        },
    )
}

fn sample_v4_profile(level: u32, callsign: &str) -> SaveData<ProfileV4> {
    let mut id_gen = PersistentIdGenerator::new();
    let pid = id_gen.next_id().expect("allocate persistent id");
    let mut badges = BTreeSet::new();
    badges.insert(String::from("founder"));
    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("clears"), u64::from(level));
    SaveData::new(
        4,
        &id_gen,
        ProfileV4 {
            pid,
            callsign: callsign.to_owned(),
            level,
            hardcore: true,
            badges,
            metrics,
        },
    )
}

fn sample_preview(label: &str, ticks: u64) -> SlotPreview {
    let mut tags = BTreeMap::new();
    tags.insert(String::from("suite"), String::from("migration_recovery"));
    SlotPreview {
        label: label.to_owned(),
        playtime_ticks: ticks,
        saved_epoch_secs: 0,
        tags,
    }
}

fn register_v1_to_v4_chain(reg: &mut MigrationRegistry) {
    reg.register_typed_named::<SaveData<ProfileV1>, SaveData<ProfileV2>, _>(
        1,
        "v1_to_v2_widen_level",
        |old| {
            Ok(SaveData {
                schema_version: 2,
                next_persistent_id: old.next_persistent_id,
                payload: ProfileV2 {
                    pid: old.payload.pid,
                    callsign: old.payload.callsign,
                    level: u32::from(old.payload.level),
                    hardcore: false,
                },
            })
        },
    )
    .register_typed_named::<SaveData<ProfileV2>, SaveData<ProfileV3>, _>(
        2,
        "v2_to_v3_seed_badges",
        |old| {
            let mut badges = BTreeSet::new();
            badges.insert(String::from("migrated_v3"));
            Ok(SaveData {
                schema_version: 3,
                next_persistent_id: old.next_persistent_id,
                payload: ProfileV3 {
                    pid: old.payload.pid,
                    callsign: old.payload.callsign,
                    level: old.payload.level,
                    hardcore: old.payload.hardcore,
                    badges,
                },
            })
        },
    )
    .register_typed_named::<SaveData<ProfileV3>, SaveData<ProfileV4>, _>(
        3,
        "v3_to_v4_seed_metrics",
        |old| {
            let mut metrics = BTreeMap::new();
            metrics.insert(String::from("origin_level"), u64::from(old.payload.level));
            Ok(SaveData {
                schema_version: 4,
                next_persistent_id: old.next_persistent_id,
                payload: ProfileV4 {
                    pid: old.payload.pid,
                    callsign: old.payload.callsign,
                    level: old.payload.level,
                    hardcore: old.payload.hardcore,
                    badges: old.payload.badges,
                    metrics,
                },
            })
        },
    );
}

#[test]
fn schema_migrator_structured_diagnostics_cover_gaps_downgrades_cycles_overshoot_and_duplicates() {
    let mut strict_reg = MigrationRegistry::new();
    assert!(matches!(
        strict_reg.try_register_raw(3, 3, |_, b| Ok(b.to_vec())),
        Err(PersistError::MigrationCycle { version: 3 })
    ));
    assert!(matches!(
        strict_reg.try_register_raw(4, 2, |_, b| Ok(b.to_vec())),
        Err(PersistError::MigrationDowngrade { from: 4, to: 2 })
    ));
    assert!(matches!(
        strict_reg.try_register_typed::<ProfileV1, ProfileV1, _>(2, 2, Ok),
        Err(PersistError::MigrationCycle { version: 2 })
    ));
    assert!(matches!(
        strict_reg.try_register_typed::<ProfileV1, ProfileV1, _>(3, 1, Ok),
        Err(PersistError::MigrationDowngrade { from: 3, to: 1 })
    ));

    let mut broken_reg = MigrationRegistry::new();
    broken_reg
        .register_jump_raw(1, 2, |_, b| Ok(b.to_vec()))
        .register_jump_raw(1, 2, |_, b| Ok(b.to_vec()))
        .register_jump_raw(2, 1, |_, b| Ok(b.to_vec()));
    let broken_migrator = SchemaMigrator::new(&broken_reg, 4);
    let report = broken_migrator.diagnose_chain(1);
    assert!(!report.is_ok());
    assert!(report.resolved_path.is_none());
    assert!(report.contains_code("MIGRATION_DUPLICATE_STEP"));
    assert!(report.contains_code("MIGRATION_CYCLE"));
    assert!(report.contains_code("MIGRATION_DOWNGRADE"));
    let cycle_diag = report
        .diagnostics
        .iter()
        .find(|d| d.code == "MIGRATION_CYCLE")
        .expect("cycle diagnostic present");
    assert!(matches!(
        &cycle_diag.kind,
        MigrationDiagnosticKind::CycleDetected { cycle_path, .. } if cycle_path.as_slice() == [1, 2, 1]
    ));
    assert!(cycle_diag.to_string().contains("MIGRATION_CYCLE"));

    let mut gap_reg = MigrationRegistry::new();
    gap_reg
        .register_raw(1, |_, b| Ok(b.to_vec()))
        .register_jump_raw(3, 6, |_, b| Ok(b.to_vec()));
    let gap_migrator = SchemaMigrator::new(&gap_reg, 4);

    let gap_report = gap_migrator.diagnose_chain(1);
    assert!(gap_report.contains_code("MIGRATION_MISSING_STEP"));
    assert_eq!(gap_report.error_count(), 1);

    let overshoot_report = gap_migrator.diagnose_chain(3);
    assert!(overshoot_report.contains_code("MIGRATION_OVERSHOOTS_TARGET"));

    let future_report = gap_migrator.diagnose_chain(7);
    assert!(future_report.contains_code("MIGRATION_VERSION_TOO_NEW"));

    let range_reports = gap_migrator.diagnose_range(1);
    assert_eq!(range_reports.len(), 4);
    assert!(!range_reports[0].is_ok());
    assert!(!range_reports[1].is_ok());
    assert!(!range_reports[2].is_ok());
    assert!(range_reports[3].is_ok());
    assert_eq!(range_reports[3].resolved_path, Some(vec![4]));
}

#[test]
fn schema_migrator_multi_hop_typed_envelope_and_deterministic_roundtrip() {
    let mut reg = MigrationRegistry::new();
    register_v1_to_v4_chain(&mut reg);
    let migrator = SchemaMigrator::new(&reg, 4);

    let range_reports = migrator.diagnose_range(1);
    assert!(range_reports.iter().all(|rep| rep.is_ok()));
    assert_eq!(range_reports[0].resolved_path, Some(vec![1, 2, 3, 4]));

    let v1_save = sample_v1_profile(42, "vanguard");
    let preview = sample_preview("multi_hop_v1", 900);

    for encoding in [PayloadEncoding::Ron, PayloadEncoding::MsgPackNamed] {
        for checksum in [ChecksumKind::Crc32, ChecksumKind::Blake3] {
            let v1_codec = SaveCodec::<SaveData<ProfileV1>>::new(1, encoding, checksum);
            let digest_v1 = v1_codec
                .verify_deterministic_roundtrip(&v1_save, &preview)
                .expect("v1 deterministic roundtrip");

            let v1_bytes = v1_codec.encode(&v1_save, &preview).expect("encode v1");
            assert_eq!(compute_content_digest(&v1_bytes), digest_v1);

            let (upgraded_a, data_a, report_a) = migrator
                .migrate_envelope_as::<SaveData<ProfileV4>>(&v1_bytes, checksum)
                .expect("migrate envelope A");
            let (upgraded_b, data_b, report_b) = migrator
                .migrate_envelope_as::<SaveData<ProfileV4>>(&v1_bytes, checksum)
                .expect("migrate envelope B");

            assert_eq!(upgraded_a, upgraded_b);
            assert_eq!(data_a, data_b);
            assert_eq!(report_a, report_b);
            assert_eq!(report_a.version_path, vec![1, 2, 3, 4]);
            assert_eq!(data_a.payload.level, 42);
            assert!(data_a.payload.badges.contains("migrated_v3"));
            assert_eq!(data_a.payload.metrics.get("origin_level"), Some(&42));

            let v4_codec = SaveCodec::<SaveData<ProfileV4>>::new(4, encoding, checksum);
            let digest_v4 = v4_codec
                .verify_deterministic_roundtrip(&data_a, &preview)
                .expect("v4 deterministic roundtrip");
            assert_eq!(compute_content_digest(&upgraded_a), digest_v4);
        }
    }
}

#[test]
fn dual_backup_rotation_falls_back_through_primary_bak_and_bak2_and_blocks_version_too_new() {
    let temp_dir = TempDir::new().expect("create TempDir");
    let store = SaveSlotStore::new(temp_dir.path());
    let codec = SaveCodec::<SaveData<ProfileV4>>::new(
        4,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
    );

    let s1 = sample_v4_profile(10, "gen1");
    let s2 = sample_v4_profile(20, "gen2");
    let s3 = sample_v4_profile(30, "gen3");

    store
        .write_save("campaign", &codec, &s1, &sample_preview("gen1", 100))
        .expect("write gen1");
    store
        .write_save("campaign", &codec, &s2, &sample_preview("gen2", 200))
        .expect("write gen2");
    store
        .write_save("campaign", &codec, &s3, &sample_preview("gen3", 300))
        .expect("write gen3");

    let primary = store.primary_path("campaign").expect("primary path");
    let bak1 = store.backup_path("campaign").expect("bak1 path");
    let bak2 = store.secondary_backup_path("campaign").expect("bak2 path");
    assert_eq!(bak1, backup_path_for(&primary));
    assert_eq!(bak2, secondary_backup_path_for(&primary));
    assert!(primary.exists());
    assert!(bak1.exists());
    assert!(bak2.exists());

    let primary_bytes = fs::read(&primary).expect("read primary");
    fs::write(&primary, &primary_bytes[..primary_bytes.len() / 2]).expect("truncate primary");

    let rec_bak1 = load_with_backup_fallback(&primary, &codec).expect("fallback to bak1");
    assert_eq!(rec_bak1.source, ReadSource::BackupFallback);
    assert_eq!(rec_bak1.status, RecoveryStatus::RecoveredFromBackup);
    assert_eq!(rec_bak1.loaded_path, bak1);
    assert_eq!(rec_bak1.loaded.data, s2);

    let mut corrupted_bak1 = fs::read(&bak1).expect("read bak1");
    if let Some(last) = corrupted_bak1.last_mut() {
        *last ^= 0xff;
    }
    fs::write(&bak1, &corrupted_bak1).expect("corrupt bak1");

    let rec_bak2 = load_with_backup_fallback(&primary, &codec).expect("fallback to bak2");
    assert_eq!(rec_bak2.source, ReadSource::BackupFallback);
    assert_eq!(rec_bak2.status, RecoveryStatus::RecoveredFromBackup);
    assert_eq!(rec_bak2.loaded_path, bak2);
    assert_eq!(rec_bak2.loaded.data, s1);

    let store_rec_bak2 = store
        .read_with_fallback("campaign", &codec)
        .expect("store fallback to bak2");
    assert_eq!(store_rec_bak2.source, ReadSource::BackupFallback);
    assert_eq!(store_rec_bak2.loaded.data, s1);

    let s4 = sample_v4_profile(40, "gen4");
    let s4_bytes = codec
        .encode(&s4, &sample_preview("gen4", 400))
        .expect("encode gen4");
    let _ = atomic_write_with_backup(&primary, &s4_bytes).expect("write gen4 over bad primary");
    let bak2_still_s1 = codec
        .decode(&fs::read(&bak2).expect("read bak2"))
        .expect("bak2 must stay intact");
    assert_eq!(bak2_still_s1.data, s1);

    let future_codec = SaveCodec::<SaveData<ProfileV4>>::new(
        9,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
    );
    let future_bytes = future_codec
        .encode(&s4, &sample_preview("future_v9", 900))
        .expect("encode v9");
    let _ = atomic_write_with_backup(&primary, &future_bytes).expect("write v9 primary");

    assert!(matches!(
        load_with_backup_fallback(&primary, &codec),
        Err(PersistError::VersionTooNew {
            found: 9,
            current: 4
        })
    ));
    assert!(matches!(
        store.read_with_fallback("campaign", &codec),
        Err(PersistError::VersionTooNew {
            found: 9,
            current: 4
        })
    ));
}

#[test]
fn slot_manager_quarantines_corrupt_files_and_heals_from_bak2_then_migrates_transactionally() {
    let temp_dir = TempDir::new().expect("create TempDir");
    let mut manager = SaveSlotManager::new(temp_dir.path()).expect("create SaveSlotManager");

    let v1_codec =
        SaveCodec::<SaveData<ProfileV1>>::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);
    let s1 = sample_v1_profile(15, "alpha");
    let s2 = sample_v1_profile(25, "beta");
    let s3 = sample_v1_profile(35, "gamma");

    let _ = manager
        .save_slot("hero", &v1_codec, &s1, &sample_preview("v1_s1", 150))
        .expect("save s1");
    let _ = manager
        .save_slot("hero", &v1_codec, &s2, &sample_preview("v1_s2", 250))
        .expect("save s2");
    let _ = manager
        .save_slot("hero", &v1_codec, &s3, &sample_preview("v1_s3", 350))
        .expect("save s3");

    let primary = manager.primary_path("hero").expect("primary");
    let bak1 = manager.backup_path("hero").expect("bak1");
    let bak2 = manager.secondary_backup_path("hero").expect("bak2");
    let expected_s1_bytes = fs::read(&bak2).expect("read bak2 bytes");

    fs::write(&primary, b"TRUNCATED_PRIMARY").expect("corrupt primary");
    fs::write(&bak1, b"TRUNCATED_BAK1").expect("corrupt bak1");

    let summary = manager.verify_all_slots().expect("verify_all_slots");
    assert_eq!(summary.recovered_count, 1);
    assert_eq!(summary.corrupted_count, 0);
    assert!(matches!(
        summary.entries[0].health,
        SlotHealth::RecoveredViaBackup { .. }
    ));

    let heal = manager
        .heal_slot_from_backup("hero")
        .expect("heal from bak2");
    assert_eq!(heal.healed_from, bak2);
    assert_eq!(heal.quarantined_files.len(), 2);
    for q_path in &heal.quarantined_files {
        assert!(q_path.exists());
    }
    assert_eq!(
        fs::read(&primary).expect("healed primary"),
        expected_s1_bytes
    );

    let after_heal = manager.load_slot("hero", &v1_codec).expect("load healed");
    assert_eq!(after_heal.status, RecoveryStatus::PrimaryHealthy);
    assert_eq!(after_heal.loaded.data, s1);

    let mut failing_v4 =
        SaveCodec::<SaveData<ProfileV4>>::new(4, PayloadEncoding::Ron, ChecksumKind::Blake3);
    failing_v4
        .migrations_mut()
        .register_raw(1, |_, b| Ok(b.to_vec()))
        .register_raw(2, |_, _| {
            Err(PersistError::MigrationFailed {
                from: 2,
                to: 3,
                message: String::from("injected failure"),
            })
        })
        .register_raw(3, |_, b| Ok(b.to_vec()));
    assert!(matches!(
        manager.migrate_slot_transactional("hero", &failing_v4),
        Err(PersistError::MigrationFailed { from: 2, to: 3, .. })
    ));
    assert_eq!(
        fs::read(&primary).expect("primary untouched on failed migration"),
        expected_s1_bytes
    );

    let mut v4_codec =
        SaveCodec::<SaveData<ProfileV4>>::new(4, PayloadEncoding::Ron, ChecksumKind::Blake3);
    register_v1_to_v4_chain(v4_codec.migrations_mut());
    assert!(v4_codec.validate_migrations(1).is_ok());

    let tx_report = manager
        .migrate_slot_transactional("hero", &v4_codec)
        .expect("transactional migrate v1 -> v4");
    assert_eq!(tx_report.from_version, 1);
    assert_eq!(tx_report.target_version, 4);
    assert_eq!(tx_report.migration_report.version_path, vec![1, 2, 3, 4]);
    let archive_path = tx_report
        .archive_path
        .as_ref()
        .expect("pre-migrate archive created");
    assert!(archive_path.exists());
    assert_eq!(
        fs::read(archive_path).expect("read archive"),
        expected_s1_bytes
    );
    assert!(tx_report.write_report.is_some());

    let loaded_v4 = manager
        .load_slot("hero", &v4_codec)
        .expect("load migrated v4");
    assert_eq!(loaded_v4.status, RecoveryStatus::PrimaryHealthy);
    assert_eq!(loaded_v4.loaded.migrated_from, None);
    assert_eq!(loaded_v4.loaded.data.payload.level, 15);
    assert_eq!(loaded_v4.loaded.data.payload.callsign, "alpha");

    let noop_tx = manager
        .migrate_slot_transactional("hero", &v4_codec)
        .expect("second transactional migrate is noop");
    assert!(noop_tx.archive_path.is_none());
    assert!(noop_tx.write_report.is_none());
    assert!(noop_tx.migration_report.is_noop());
}
