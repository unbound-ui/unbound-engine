use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use unbound_engine_persist::save::{SubSchemaBundle, SubSchemaPolicy, VersionedSubPayload};
use unbound_engine_persist::slot_manager::{
    MAX_MIGRATION_ARCHIVES_PER_SLOT, MAX_QUARANTINE_FILES, QuarantineDiagnosticRecord,
    SLOT_MIGRATED_FROM_TAG, SLOT_MIGRATION_PATH_TAG, SlotSelfHealAction,
};
use unbound_engine_persist::{
    AutosaveRing, ChecksumKind, MigrationDiagnosticKind, MigrationRegistry, PayloadEncoding,
    PersistError, PersistentId, PersistentIdGenerator, ReadSource, RecoveryStatus, SaveCodec,
    SaveData, SaveSlotManager, SaveSlotStore, SchemaMigrator, SlotHealth, SlotPreview,
    atomic_write_with_backup, backup_path_for, compute_content_digest, load_with_backup_fallback,
    parse_ron_strict_bytes, secondary_backup_path_for,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WeatherModStateV1 {
    biome: String,
    rain_intensity: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EconomyModStateV2 {
    gold_reserve: u64,
    tax_bps: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileWithModsV4 {
    core: ProfileV4,
    sub_schemas: SubSchemaBundle,
}

#[test]
fn load_slot_with_self_heal_emits_structured_events_and_diag_ron_for_bak1_and_bak2() {
    let temp_dir = TempDir::new().expect("create TempDir");
    let mut manager = SaveSlotManager::new(temp_dir.path()).expect("create SaveSlotManager");
    let codec = SaveCodec::<SaveData<ProfileV4>>::new(
        4,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
    );

    let s1 = sample_v4_profile(11, "alpha");
    let s2 = sample_v4_profile(22, "beta");
    let s3 = sample_v4_profile(33, "gamma");

    let _ = manager
        .save_slot("slot_a", &codec, &s1, &sample_preview("gen1", 100))
        .expect("save s1");
    let _ = manager
        .save_slot("slot_a", &codec, &s2, &sample_preview("gen2", 200))
        .expect("save s2");
    let _ = manager
        .save_slot("slot_a", &codec, &s3, &sample_preview("gen3", 300))
        .expect("save s3");

    let primary = manager.primary_path("slot_a").expect("primary");
    let bak1 = manager.backup_path("slot_a").expect("bak1");
    let bak2 = manager.secondary_backup_path("slot_a").expect("bak2");
    let expected_s2_bytes = fs::read(&bak1).expect("read bak1");
    let expected_s1_bytes = fs::read(&bak2).expect("read bak2");

    fs::write(&primary, b"CORRUPT_PRIMARY_PAYLOAD_1").expect("corrupt primary");

    let ro_outcome = manager
        .load_slot_with_self_heal("slot_a", &codec, false)
        .expect("read-only fallback to bak1");
    assert!(ro_outcome.recovered_from_backup());
    assert!(!ro_outcome.healed_primary());
    assert_eq!(
        ro_outcome.event.action,
        SlotSelfHealAction::RecoveredReadOnly
    );
    assert_eq!(ro_outcome.event.source, ReadSource::BackupFallback);
    assert_eq!(ro_outcome.event.backup_generation, Some(1));
    assert!(ro_outcome.event.primary_error.is_some());
    assert!(ro_outcome.event.quarantined_files.is_empty());
    assert!(ro_outcome.event.diagnostic_files.is_empty());
    assert!(ro_outcome.heal_report.is_none());
    assert_eq!(ro_outcome.loaded.data, s2);
    assert_eq!(
        fs::read(&primary).expect("primary still corrupt"),
        b"CORRUPT_PRIMARY_PAYLOAD_1"
    );

    let healed_bak1 = manager
        .load_slot_with_self_heal("slot_a", &codec, true)
        .expect("auto-heal from bak1");
    assert!(healed_bak1.recovered_from_backup());
    assert!(healed_bak1.healed_primary());
    assert_eq!(
        healed_bak1.event.action,
        SlotSelfHealAction::AutoHealedPrimary
    );
    assert_eq!(healed_bak1.event.backup_generation, Some(1));
    assert_eq!(healed_bak1.event.quarantined_files.len(), 1);
    assert_eq!(healed_bak1.event.diagnostic_files.len(), 1);
    assert_eq!(healed_bak1.loaded.data, s2);
    assert_eq!(
        fs::read(&primary).expect("healed primary"),
        expected_s2_bytes
    );

    let diag_bytes = fs::read(&healed_bak1.event.diagnostic_files[0]).expect("read diag.ron");
    let diag_record: QuarantineDiagnosticRecord =
        parse_ron_strict_bytes(&diag_bytes, "quarantine_diag").expect("parse diag.ron");
    assert_eq!(diag_record.slot_name, "slot_a");
    assert_eq!(diag_record.stage, "primary");
    assert_eq!(diag_record.byte_len, b"CORRUPT_PRIMARY_PAYLOAD_1".len());
    assert!(!diag_record.error_summary.is_empty());

    let healthy_again = manager
        .load_slot_with_self_heal("slot_a", &codec, true)
        .expect("primary now healthy");
    assert!(!healthy_again.recovered_from_backup());
    assert!(!healthy_again.healed_primary());
    assert_eq!(
        healthy_again.event.action,
        SlotSelfHealAction::PrimaryHealthy
    );
    assert_eq!(healthy_again.event.backup_generation, None);
    assert_eq!(healthy_again.loaded.data, s2);

    fs::write(&primary, b"CORRUPT_PRIMARY_PAYLOAD_2").expect("corrupt primary 2");
    fs::write(&bak1, b"CORRUPT_BAK1_PAYLOAD_2").expect("corrupt bak1 2");

    let healed_bak2 = manager
        .load_slot_with_self_heal("slot_a", &codec, true)
        .expect("auto-heal from bak2");
    assert!(healed_bak2.healed_primary());
    assert_eq!(healed_bak2.event.backup_generation, Some(2));
    assert_eq!(healed_bak2.event.quarantined_files.len(), 2);
    assert_eq!(healed_bak2.event.diagnostic_files.len(), 2);
    assert_eq!(healed_bak2.loaded.data, s1);
    assert_eq!(
        fs::read(&primary).expect("healed primary from bak2"),
        expected_s1_bytes
    );
}

#[test]
fn load_slot_with_self_heal_blocks_version_too_new_and_collects_l3_recovery_advice() {
    let temp_dir = TempDir::new().expect("create TempDir");
    let mut manager = SaveSlotManager::new(temp_dir.path()).expect("create SaveSlotManager");
    let v4_codec = SaveCodec::<SaveData<ProfileV4>>::new(
        4,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
    );
    let v9_codec = SaveCodec::<SaveData<ProfileV4>>::new(
        9,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
    );

    let s_old = sample_v4_profile(10, "old");
    let s_new = sample_v4_profile(99, "future");

    let _ = manager
        .save_slot("future_slot", &v4_codec, &s_old, &sample_preview("v4", 100))
        .expect("save v4");
    let _ = manager
        .save_slot("future_slot", &v9_codec, &s_new, &sample_preview("v9", 900))
        .expect("save v9");

    assert!(matches!(
        manager.load_slot_with_self_heal("future_slot", &v4_codec, true),
        Err(PersistError::VersionTooNew {
            found: 9,
            current: 4
        })
    ));
    assert!(!manager.quarantine_dir().exists());

    let _ = manager
        .save_slot(
            "manual_ok",
            &v4_codec,
            &sample_v4_profile(50, "manual"),
            &sample_preview("manual_ok", 500),
        )
        .expect("save manual_ok");
    let mut ring = AutosaveRing::with_default_prefix(3).expect("autosave ring");
    let auto_report = ring
        .record_autosave(
            &mut manager,
            &v4_codec,
            &sample_v4_profile(60, "auto"),
            &sample_preview("auto_latest", 600),
        )
        .expect("record autosave");

    let _ = manager
        .save_slot(
            "broken_slot",
            &v4_codec,
            &sample_v4_profile(1, "broken_1"),
            &sample_preview("b1", 10),
        )
        .expect("save broken 1");
    let _ = manager
        .save_slot(
            "broken_slot",
            &v4_codec,
            &sample_v4_profile(2, "broken_2"),
            &sample_preview("b2", 20),
        )
        .expect("save broken 2");
    let _ = manager
        .save_slot(
            "broken_slot",
            &v4_codec,
            &sample_v4_profile(3, "broken_3"),
            &sample_preview("b3", 30),
        )
        .expect("save broken 3");

    fs::write(
        manager.primary_path("broken_slot").expect("primary"),
        b"BAD_P",
    )
    .expect("corrupt primary");
    fs::write(manager.backup_path("broken_slot").expect("bak1"), b"BAD_B1").expect("corrupt bak1");
    fs::write(
        manager.secondary_backup_path("broken_slot").expect("bak2"),
        b"BAD_B2",
    )
    .expect("corrupt bak2");

    assert!(matches!(
        manager.load_slot_with_self_heal("broken_slot", &v4_codec, true),
        Err(PersistError::BackupFallbackFailed { .. })
    ));

    let advice = manager
        .collect_recovery_advice("broken_slot")
        .expect("collect recovery advice");
    assert!(advice.has_alternatives());
    assert!(
        advice
            .healthy_alternatives
            .iter()
            .all(|meta| meta.slot_name != "broken_slot")
    );
    assert_eq!(advice.healthy_autosaves.len(), 1);
    assert_eq!(
        advice.healthy_autosaves[0].slot_name,
        auto_report.written_slot
    );
}

#[test]
fn quarantine_and_migration_archive_quotas_and_migration_tags_are_enforced() {
    let temp_dir = TempDir::new().expect("create TempDir");
    let mut manager = SaveSlotManager::new(temp_dir.path()).expect("create SaveSlotManager");

    let v1_codec =
        SaveCodec::<SaveData<ProfileV1>>::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);
    let _ = manager
        .save_slot(
            "quota_slot",
            &v1_codec,
            &sample_v1_profile(1, "s1"),
            &sample_preview("q1", 10),
        )
        .expect("save q1");
    let _ = manager
        .save_slot(
            "quota_slot",
            &v1_codec,
            &sample_v1_profile(2, "s2"),
            &sample_preview("q2", 20),
        )
        .expect("save q2");

    let primary = manager.primary_path("quota_slot").expect("primary");
    for round in 0..(MAX_QUARANTINE_FILES + 5) {
        let payload = format!("CORRUPT_ROUND_{round:04}");
        fs::write(&primary, payload.as_bytes()).expect("corrupt primary");
        let _ = manager
            .load_slot_with_self_heal("quota_slot", &v1_codec, true)
            .expect("auto heal quota_slot");
    }

    let mut corrupt_count = 0_usize;
    let mut diag_count = 0_usize;
    for entry in fs::read_dir(manager.quarantine_dir()).expect("read quarantine dir") {
        let entry = entry.expect("dir entry");
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".corrupt") {
            corrupt_count += 1;
        } else if name.ends_with(".diag.ron") {
            diag_count += 1;
        }
    }
    assert_eq!(corrupt_count, MAX_QUARANTINE_FILES);
    assert_eq!(diag_count, MAX_QUARANTINE_FILES);

    let mut v4_codec =
        SaveCodec::<SaveData<ProfileV4>>::new(4, PayloadEncoding::Ron, ChecksumKind::Blake3);
    register_v1_to_v4_chain(v4_codec.migrations_mut());

    for round in 0..(MAX_MIGRATION_ARCHIVES_PER_SLOT + 3) {
        let level = u16::try_from(round + 10).expect("level fits u16");
        let callsign = format!("mig_{round}");
        let _ = manager
            .save_slot(
                "mig_quota",
                &v1_codec,
                &sample_v1_profile(level, &callsign),
                &sample_preview(&callsign, 100),
            )
            .expect("save v1 mig_quota");
        let tx = manager
            .migrate_slot_transactional("mig_quota", &v4_codec)
            .expect("migrate mig_quota");
        assert!(tx.archive_path.is_some());
    }

    let meta = manager.slot_meta("mig_quota").expect("mig_quota meta");
    assert_eq!(
        meta.preview.tags.get(SLOT_MIGRATED_FROM_TAG),
        Some(&String::from("1"))
    );
    assert_eq!(
        meta.preview.tags.get(SLOT_MIGRATION_PATH_TAG),
        Some(&String::from("v1->v2->v3->v4"))
    );

    let archive_count = fs::read_dir(manager.migrations_archive_dir())
        .expect("read migrations dir")
        .filter_map(Result::ok)
        .filter(|entry| {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            s.starts_with("mig_quota.v") && s.ends_with(".pre-migrate.ubnd")
        })
        .count();
    assert_eq!(archive_count, MAX_MIGRATION_ARCHIVES_PER_SLOT);
}

#[test]
fn deterministic_migration_chain_and_sub_schema_opaque_preservation() {
    let mut v4_codec = SaveCodec::<SaveData<ProfileV4>>::new(
        4,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
    );
    register_v1_to_v4_chain(v4_codec.migrations_mut());

    let v1_save = sample_v1_profile(77, "determinism");
    let preview = sample_preview("det_v1", 770);

    for encoding in [PayloadEncoding::Ron, PayloadEncoding::MsgPackNamed] {
        let v1_codec = SaveCodec::<SaveData<ProfileV1>>::new(1, encoding, ChecksumKind::Blake3);
        let v1_bytes = v1_codec.encode(&v1_save, &preview).expect("encode v1");
        let report = v4_codec
            .verify_deterministic_migration(&v1_bytes, 4)
            .expect("verify deterministic migration");
        assert_eq!(report.version_path, vec![1, 2, 3, 4]);
        assert_eq!(report.step_count(), 3);
    }

    let mut bundle = SubSchemaBundle::new();
    bundle
        .insert_typed(
            "mod:weather",
            1,
            PayloadEncoding::Ron,
            &WeatherModStateV1 {
                biome: String::from("highlands"),
                rain_intensity: 3,
            },
        )
        .expect("insert weather mod");
    bundle
        .insert_typed(
            "mod:economy",
            2,
            PayloadEncoding::MsgPackNamed,
            &EconomyModStateV2 {
                gold_reserve: 42_000,
                tax_bps: 350,
            },
        )
        .expect("insert economy mod");
    assert!(bundle.verify_all().is_ok());

    let weather: Option<WeatherModStateV1> = bundle
        .decode_namespace("mod:weather", 1, SubSchemaPolicy::FailFast)
        .expect("decode weather");
    assert_eq!(
        weather,
        Some(WeatherModStateV1 {
            biome: String::from("highlands"),
            rain_intensity: 3,
        })
    );

    assert!(matches!(
        bundle.decode_namespace::<EconomyModStateV2>("mod:economy", 1, SubSchemaPolicy::FailFast),
        Err(PersistError::VersionTooNew {
            found: 2,
            current: 1
        })
    ));
    let preserved: Option<EconomyModStateV2> = bundle
        .decode_namespace("mod:economy", 1, SubSchemaPolicy::PreserveOpaque)
        .expect("preserve opaque on version mismatch");
    assert!(preserved.is_none());

    let mut active = BTreeSet::new();
    active.insert(String::from("mod:weather"));
    assert_eq!(
        bundle.opaque_namespaces(&active),
        vec![String::from("mod:economy")]
    );

    let mut id_gen = PersistentIdGenerator::new();
    let pid = id_gen.next_id().expect("pid");
    let mut badges = BTreeSet::new();
    badges.insert(String::from("modded"));
    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("mods"), 2);
    let composite = SaveData::new(
        4,
        &id_gen,
        ProfileWithModsV4 {
            core: ProfileV4 {
                pid,
                callsign: String::from("mod_host"),
                level: 12,
                hardcore: false,
                badges,
                metrics,
            },
            sub_schemas: bundle.clone(),
        },
    );
    let mod_codec = SaveCodec::<SaveData<ProfileWithModsV4>>::new(
        4,
        PayloadEncoding::Ron,
        ChecksumKind::Blake3,
    );
    let encoded = mod_codec
        .encode(&composite, &sample_preview("modded_slot", 120))
        .expect("encode composite");
    let decoded = mod_codec.decode(&encoded).expect("decode composite");
    assert_eq!(decoded.data, composite);
    assert!(decoded.data.payload.sub_schemas.verify_all().is_ok());

    let mut tampered = VersionedSubPayload::encode_typed(
        "mod:weather",
        1,
        PayloadEncoding::Ron,
        &WeatherModStateV1 {
            biome: String::from("desert"),
            rain_intensity: 0,
        },
    )
    .expect("encode tampered base");
    tampered.payload_bytes.push(b' ');
    assert!(matches!(
        tampered.verify_integrity(),
        Err(PersistError::ChecksumMismatch {
            kind: ChecksumKind::Blake3,
            ..
        })
    ));
}
