use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use unbound_engine_persist::{
    AutosaveRing, ChecksumKind, IndexAuditStatus, IndexLoadSource, MigrationRegistry,
    PayloadEncoding, PersistError, ReadSource, SLOT_ACTIVE_MODS_DIGEST_TAG, SLOT_MIGRATED_FROM_TAG,
    SLOT_MIGRATION_PATH_TAG, SaveCodec, SaveData, SaveSlotKind, SaveSlotManager, SchemaMigrator,
    SlotPreview, SubSchemaBundle, SubSchemaPolicy, TransactionalSaveMigrator, VersionedSubPayload,
    atomic_write_with_backup, audit_slot_directory_with_index, compute_content_digest,
    list_pre_migrate_archives, rebuild_index_from_disk,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CampaignV1 {
    act: u32,
    gold: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CampaignV2 {
    act: u32,
    gold: u64,
    mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CampaignV3 {
    act: u32,
    gold: u64,
    mode: String,
    epilogue_unlocked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WeatherModV1 {
    rain_level: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WeatherModV2 {
    rain_level: u32,
    wind_knots: u32,
}

fn preview(label: &str, ticks: u64) -> SlotPreview {
    SlotPreview {
        label: label.to_owned(),
        playtime_ticks: ticks,
        saved_epoch_secs: 0,
        tags: BTreeMap::new(),
    }
}

fn v1_codec(encoding: PayloadEncoding) -> SaveCodec<SaveData<CampaignV1>> {
    SaveCodec::new(1, encoding, ChecksumKind::Blake3)
}

fn v3_codec(encoding: PayloadEncoding) -> SaveCodec<SaveData<CampaignV3>> {
    let mut codec = SaveCodec::new(3, encoding, ChecksumKind::Blake3);
    codec
        .migrations_mut()
        .register_typed_named::<SaveData<CampaignV1>, SaveData<CampaignV2>, _>(
            1,
            "v1_to_v2_widen_gold",
            |old| {
                Ok(SaveData {
                    schema_version: 2,
                    next_persistent_id: old.next_persistent_id,
                    payload: CampaignV2 {
                        act: old.payload.act,
                        gold: u64::from(old.payload.gold),
                        mode: String::from("standard"),
                    },
                })
            },
        )
        .register_typed_named::<SaveData<CampaignV2>, SaveData<CampaignV3>, _>(
            2,
            "v2_to_v3_epilogue",
            |old| {
                Ok(SaveData {
                    schema_version: 3,
                    next_persistent_id: old.next_persistent_id,
                    payload: CampaignV3 {
                        act: old.payload.act,
                        gold: old.payload.gold,
                        mode: old.payload.mode,
                        epilogue_unlocked: true,
                    },
                })
            },
        );
    codec
}

#[test]
fn index_corruption_and_deletion_auto_rebuild_matches_disk_byte_for_byte() {
    let temp_dir = TempDir::new().expect("temp dir");
    let mut manager = SaveSlotManager::new(temp_dir.path()).expect("create manager");
    let codec = v1_codec(PayloadEncoding::Ron);

    let mut p1 = preview("manual_slot", 120);
    p1.tags.insert(
        String::from(SLOT_ACTIVE_MODS_DIGEST_TAG),
        String::from("deadbeef"),
    );
    let s1 = SaveData {
        schema_version: 1,
        next_persistent_id: 2,
        payload: CampaignV1 { act: 1, gold: 100 },
    };
    let s2 = SaveData {
        schema_version: 1,
        next_persistent_id: 3,
        payload: CampaignV1 { act: 2, gold: 250 },
    };
    let s3 = SaveData {
        schema_version: 1,
        next_persistent_id: 4,
        payload: CampaignV1 { act: 3, gold: 500 },
    };

    manager
        .save_slot("slot_manual", &codec, &s1, &p1)
        .expect("save manual");
    manager
        .save_quicksave("slot_quick", &codec, &s2, &preview("quick", 220))
        .expect("save quick");
    let mut ring = AutosaveRing::with_default_prefix(3).expect("ring");
    ring.record_autosave(&mut manager, &codec, &s3, &preview("auto", 320))
        .expect("autosave");

    let initial = manager.load_or_rebuild_index().expect("load initial index");
    assert_eq!(initial.source, IndexLoadSource::PrimaryIndex);
    assert!(!initial.drift_detected);
    assert_eq!(
        initial.document.slots["slot_manual"]
            .active_mods_digest
            .as_deref(),
        Some("deadbeef")
    );
    let baseline_bytes = fs::read(manager.index_path()).expect("read baseline index.ron");
    let baseline_doc = initial.document;

    fs::write(manager.index_path(), b"corrupted_primary_ron {{{").expect("corrupt index.ron");
    fs::write(manager.index_backup_path(), b"corrupted_backup_ron {{{")
        .expect("corrupt index.ron.bak1");

    let rebuilt_via_manager = manager
        .load_or_rebuild_index()
        .expect("rebuild after total index corruption");
    assert_eq!(rebuilt_via_manager.source, IndexLoadSource::RebuiltFromDisk);
    assert!(rebuilt_via_manager.drift_detected);
    assert_eq!(rebuilt_via_manager.document, baseline_doc);
    assert_eq!(
        fs::read(manager.index_path()).expect("read rebuilt index"),
        baseline_bytes
    );

    fs::remove_file(manager.index_path()).expect("remove index.ron");
    fs::remove_file(manager.index_backup_path()).expect("remove index.ron.bak1");

    let rebuilt_standalone = rebuild_index_from_disk(temp_dir.path()).expect("standalone rebuild");
    assert_eq!(rebuilt_standalone, baseline_doc);
    assert_eq!(
        fs::read(manager.index_path()).expect("read standalone rebuilt index"),
        baseline_bytes
    );

    manager
        .delete_slot("slot_quick")
        .expect("incremental delete slot_quick");
    let after_delete = manager
        .load_or_rebuild_index()
        .expect("load index after delete");
    assert_eq!(after_delete.source, IndexLoadSource::PrimaryIndex);
    assert!(!after_delete.drift_detected);
    assert!(!after_delete.document.slots.contains_key("slot_quick"));
    assert_eq!(after_delete.document.slots.len(), 2);
}

#[test]
fn transactional_save_migrator_mid_chain_failure_mutates_zero_bytes_and_emits_diagnostic() {
    let temp_dir = TempDir::new().expect("temp dir");
    let mut manager = SaveSlotManager::new(temp_dir.path()).expect("create manager");
    let codec_v1 = v1_codec(PayloadEncoding::Ron);

    let v1_state = SaveData {
        schema_version: 1,
        next_persistent_id: 2,
        payload: CampaignV1 { act: 1, gold: 77 },
    };
    manager
        .save_slot("fail_slot", &codec_v1, &v1_state, &preview("v1_save", 50))
        .expect("save v1");

    let primary_path = manager.primary_path("fail_slot").expect("primary path");
    let primary_before = fs::read(&primary_path).expect("read primary before");
    let index_before = fs::read(manager.index_path()).expect("read index before");

    let mut failing_v3 =
        SaveCodec::<SaveData<CampaignV3>>::new(3, PayloadEncoding::Ron, ChecksumKind::Blake3);
    failing_v3
        .migrations_mut()
        .register_typed::<SaveData<CampaignV1>, SaveData<CampaignV2>, _>(1, |old| {
            Ok(SaveData {
                schema_version: 2,
                next_persistent_id: old.next_persistent_id,
                payload: CampaignV2 {
                    act: old.payload.act,
                    gold: u64::from(old.payload.gold),
                    mode: String::from("standard"),
                },
            })
        })
        .register_raw(2, |_, _| {
            Err(PersistError::MigrationFailed {
                from: 2,
                to: 3,
                message: String::from("injected v2->v3 step failure"),
            })
        });

    let migrator = TransactionalSaveMigrator::new(&failing_v3);
    let err = migrator
        .migrate_slot(&mut manager, "fail_slot")
        .expect_err("mid-chain failure must abort");
    assert!(matches!(
        err,
        PersistError::MigrationFailed { from: 2, to: 3, .. }
    ));

    let diag_err = migrator
        .migrate_slot_with_diagnostics(&mut manager, "fail_slot")
        .expect_err("diagnostic migration must fail");
    assert!(diag_err.has_errors());
    assert!(diag_err.contains_code("MIGRATION_STEP_FAILED"));

    assert_eq!(
        fs::read(&primary_path).expect("read primary after"),
        primary_before
    );
    assert_eq!(
        fs::read(manager.index_path()).expect("read index after"),
        index_before
    );
    assert!(
        list_pre_migrate_archives(temp_dir.path(), "fail_slot")
            .expect("list archives")
            .is_empty()
    );
}

#[test]
fn transactional_save_migrator_archives_pre_migrate_rotates_quota_and_syncs_index() {
    let temp_dir = TempDir::new().expect("temp dir");
    let mut manager = SaveSlotManager::new(temp_dir.path()).expect("create manager");
    let codec_v1 = v1_codec(PayloadEncoding::Ron);
    let codec_v3 = v3_codec(PayloadEncoding::Ron);
    let migrator = TransactionalSaveMigrator::new(&codec_v3)
        .with_determinism_check(true)
        .with_max_archives_per_slot(2);
    migrator
        .validate_range(1)
        .expect("contiguous v1..v3 migration range");

    let mut archived_digests = Vec::new();
    for gold in [10_u32, 20_u32, 30_u32] {
        let state = SaveData {
            schema_version: 1,
            next_persistent_id: u64::from(gold),
            payload: CampaignV1 { act: 1, gold },
        };
        manager
            .save_slot(
                "hero",
                &codec_v1,
                &state,
                &preview("hero_v1", u64::from(gold)),
            )
            .expect("save v1");
        let raw_v1 = fs::read(manager.primary_path("hero").expect("primary")).expect("read v1");
        let raw_digest = compute_content_digest(&raw_v1);
        archived_digests.push(raw_digest);

        let report = migrator
            .migrate_slot(&mut manager, "hero")
            .expect("transactional migrate v1->v3");
        assert_eq!(report.from_version, 1);
        assert_eq!(report.target_version, 3);
        assert_eq!(report.source, ReadSource::Primary);
        assert_eq!(report.migration_report.version_path, vec![1, 2, 3]);

        let archive_path = report
            .archive_path
            .as_ref()
            .expect("pre-migrate archive path");
        assert!(archive_path.exists());
        let archived_bytes = fs::read(archive_path).expect("read archive");
        assert_eq!(compute_content_digest(&archived_bytes), raw_digest);
        let decoded_archive = codec_v1
            .decode(&archived_bytes)
            .expect("archive must remain readable with v1 codec");
        assert_eq!(decoded_archive.data.payload.gold, gold);

        let loaded_v3 = manager
            .load_slot("hero", &codec_v3)
            .expect("load upgraded v3");
        assert_eq!(loaded_v3.loaded.header.schema_version, 3);
        assert_eq!(loaded_v3.loaded.data.payload.gold, u64::from(gold));
        assert!(loaded_v3.loaded.data.payload.epilogue_unlocked);
        assert_eq!(
            loaded_v3
                .loaded
                .header
                .preview
                .tags
                .get(SLOT_MIGRATED_FROM_TAG)
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(
            loaded_v3
                .loaded
                .header
                .preview
                .tags
                .get(SLOT_MIGRATION_PATH_TAG)
                .map(String::as_str),
            Some("v1->v2->v3")
        );
    }

    let retained_archives =
        list_pre_migrate_archives(temp_dir.path(), "hero").expect("list retained archives");
    assert_eq!(retained_archives.len(), 2);

    let indexed = manager
        .load_or_rebuild_index()
        .expect("index after migration");
    assert_eq!(indexed.source, IndexLoadSource::PrimaryIndex);
    assert!(!indexed.drift_detected);
    assert_eq!(indexed.document.slots["hero"].schema_version, 3);

    let noop = migrator
        .migrate_slot(&mut manager, "hero")
        .expect("noop migration on up-to-date slot");
    assert!(noop.archive_path.is_none());
    assert!(noop.write_report.is_none());
}

#[test]
fn transactional_save_migrator_dual_run_produces_bit_identical_final_digest_and_bytes() {
    for encoding in [PayloadEncoding::Ron, PayloadEncoding::MsgPackNamed] {
        let codec_v1 = v1_codec(encoding);
        let codec_v3 = v3_codec(encoding);
        let migrator = TransactionalSaveMigrator::new(&codec_v3).with_determinism_check(true);

        let v1_state = SaveData {
            schema_version: 1,
            next_persistent_id: 9,
            payload: CampaignV1 { act: 4, gold: 420 },
        };

        let run = |dir: &std::path::Path| {
            let mut manager = SaveSlotManager::new(dir).expect("create manager");
            manager
                .save_slot("det_slot", &codec_v1, &v1_state, &preview("det", 900))
                .expect("save v1");
            let tx = migrator
                .migrate_slot(&mut manager, "det_slot")
                .expect("migrate det_slot");
            let primary_bytes =
                fs::read(manager.primary_path("det_slot").expect("primary")).expect("read primary");
            let index_bytes = fs::read(manager.index_path()).expect("read index");
            (tx, primary_bytes, index_bytes)
        };

        let dir_a = TempDir::new().expect("temp dir a");
        let dir_b = TempDir::new().expect("temp dir b");
        let (tx_a, bytes_a, idx_a) = run(dir_a.path());
        let (tx_b, bytes_b, idx_b) = run(dir_b.path());

        assert_eq!(
            tx_a.migration_report.final_digest,
            tx_b.migration_report.final_digest
        );
        assert_eq!(tx_a.migration_report.steps, tx_b.migration_report.steps);
        assert_eq!(bytes_a, bytes_b);
        assert_eq!(idx_a, idx_b);
    }
}

#[test]
fn versioned_sub_payload_and_bundle_support_independent_migration_and_opaque_policy() {
    let mut bundle = SubSchemaBundle::new();
    bundle
        .insert_typed(
            "mod:weather",
            1,
            PayloadEncoding::Ron,
            &WeatherModV1 { rain_level: 7 },
        )
        .expect("insert weather v1");
    bundle
        .insert_typed("mod:future_dlc", 5, PayloadEncoding::MsgPackNamed, &99_u32)
        .expect("insert future dlc");

    let mut weather_reg = MigrationRegistry::new();
    weather_reg.register_typed::<WeatherModV1, WeatherModV2, _>(1, |old| {
        Ok(WeatherModV2 {
            rain_level: old.rain_level,
            wind_knots: 14,
        })
    });
    let weather_migrator = SchemaMigrator::new(&weather_reg, 2);

    let report = bundle
        .migrate_namespace("mod:weather", &weather_migrator, SubSchemaPolicy::FailFast)
        .expect("migrate weather sub-schema")
        .expect("weather report present");
    assert_eq!(report.version_path, vec![1, 2]);

    let decoded_weather: WeatherModV2 = bundle
        .decode_namespace("mod:weather", 2, SubSchemaPolicy::FailFast)
        .expect("decode weather v2")
        .expect("weather present");
    assert_eq!(
        decoded_weather,
        WeatherModV2 {
            rain_level: 7,
            wind_knots: 14,
        }
    );

    let future_before = bundle.entries["mod:future_dlc"].clone();
    let preserved = bundle
        .migrate_namespace(
            "mod:future_dlc",
            &weather_migrator,
            SubSchemaPolicy::PreserveOpaque,
        )
        .expect("preserve opaque on VersionTooNew");
    assert!(preserved.is_none());
    assert_eq!(bundle.entries["mod:future_dlc"], future_before);

    let fail_fast_err = bundle
        .decode_namespace::<u32>("mod:future_dlc", 1, SubSchemaPolicy::FailFast)
        .expect_err("fail fast must reject VersionTooNew");
    assert!(matches!(
        fail_fast_err,
        PersistError::VersionTooNew {
            found: 5,
            current: 1
        }
    ));

    let active = BTreeSet::from([String::from("mod:weather")]);
    assert_eq!(
        bundle.opaque_namespaces(&active),
        vec![String::from("mod:future_dlc")]
    );

    let digest_a = bundle.content_digest_hex().expect("digest a");
    let digest_b = bundle.content_digest_hex().expect("digest b");
    assert_eq!(digest_a, digest_b);

    let standalone_v1 = VersionedSubPayload::encode_typed(
        "mod:weather",
        1,
        PayloadEncoding::Ron,
        &WeatherModV1 { rain_level: 3 },
    )
    .expect("encode standalone v1");
    let (standalone_v2, _) = standalone_v1
        .migrate_with(&weather_migrator)
        .expect("migrate standalone");
    assert_eq!(standalone_v2.schema_version, 2);
    assert_eq!(
        standalone_v2
            .decode_typed::<WeatherModV2>(2)
            .expect("decode standalone v2"),
        WeatherModV2 {
            rain_level: 3,
            wind_knots: 14,
        }
    );
}

#[test]
fn slot_recovery_advice_and_indexed_audit_report_l3_total_loss_and_index_drift() {
    let temp_dir = TempDir::new().expect("temp dir");
    let mut manager = SaveSlotManager::new(temp_dir.path()).expect("create manager");
    let codec_v1 = v1_codec(PayloadEncoding::Ron);
    let codec_v3 = v3_codec(PayloadEncoding::Ron);

    let state = |act: u32| SaveData {
        schema_version: 1,
        next_persistent_id: u64::from(act) + 1,
        payload: CampaignV1 {
            act,
            gold: act * 100,
        },
    };

    manager
        .save_slot("broken_slot", &codec_v1, &state(1), &preview("broken", 10))
        .expect("save broken_slot");
    let mut ring = AutosaveRing::with_default_prefix(3).expect("ring");
    ring.record_autosave(&mut manager, &codec_v1, &state(2), &preview("auto_1", 20))
        .expect("autosave 1");
    ring.record_autosave(&mut manager, &codec_v1, &state(3), &preview("auto_2", 30))
        .expect("autosave 2");

    let synced_audit = audit_slot_directory_with_index(temp_dir.path(), &codec_v3)
        .expect("indexed audit in sync");
    assert_eq!(
        synced_audit.index_audit.status,
        IndexAuditStatus::HealthyInSync
    );
    assert_eq!(synced_audit.migration_audit.needs_migration_count, 3);

    fs::write(
        manager.primary_path("broken_slot").expect("broken primary"),
        b"totally corrupted",
    )
    .expect("corrupt broken_slot");

    let advice = manager
        .collect_recovery_advice("broken_slot")
        .expect("collect L3 recovery advice");
    assert!(advice.has_alternatives());
    assert_eq!(advice.healthy_autosaves.len(), 2);
    assert_eq!(
        advice.recommended_autosave().map(|m| m.slot_name.as_str()),
        Some("autosave_000002")
    );
    assert_eq!(
        advice.recommended_autosave().map(|m| m.kind),
        Some(SaveSlotKind::Autosave)
    );

    let external_bytes = codec_v1
        .encode(&state(4), &preview("ext", 40))
        .expect("encode ext");
    let external_path = manager.primary_path("external_slot").expect("ext path");
    atomic_write_with_backup(&external_path, &external_bytes).expect("write ext slot");

    let drifted_audit = audit_slot_directory_with_index(temp_dir.path(), &codec_v3)
        .expect("indexed audit drifted");
    assert!(matches!(
        drifted_audit.index_audit.status,
        IndexAuditStatus::Drifted { .. }
    ));

    fs::remove_file(manager.index_path()).expect("remove index.ron");
    fs::remove_file(manager.index_backup_path()).expect("remove index.ron.bak1");
    let missing_audit = audit_slot_directory_with_index(temp_dir.path(), &codec_v3)
        .expect("indexed audit missing");
    assert!(matches!(
        missing_audit.index_audit.status,
        IndexAuditStatus::MissingOrCorrupted { .. }
    ));
    assert!(!manager.index_path().exists());
}

#[test]
fn transactional_save_migrator_batch_migrates_healthy_slots_while_isolating_version_too_new() {
    let temp_dir = TempDir::new().expect("temp dir");
    let mut manager = SaveSlotManager::new(temp_dir.path()).expect("create manager");
    let codec_v1 = v1_codec(PayloadEncoding::Ron);
    let codec_v3 = v3_codec(PayloadEncoding::Ron);
    let codec_v5 =
        SaveCodec::<SaveData<CampaignV3>>::new(5, PayloadEncoding::Ron, ChecksumKind::Blake3);

    manager
        .save_slot(
            "old_v1",
            &codec_v1,
            &SaveData {
                schema_version: 1,
                next_persistent_id: 2,
                payload: CampaignV1 { act: 1, gold: 10 },
            },
            &preview("old", 10),
        )
        .expect("save v1");
    manager
        .save_slot(
            "current_v3",
            &codec_v3,
            &SaveData {
                schema_version: 3,
                next_persistent_id: 3,
                payload: CampaignV3 {
                    act: 2,
                    gold: 20,
                    mode: String::from("standard"),
                    epilogue_unlocked: true,
                },
            },
            &preview("cur", 20),
        )
        .expect("save v3");
    manager
        .save_slot(
            "future_v5",
            &codec_v5,
            &SaveData {
                schema_version: 5,
                next_persistent_id: 4,
                payload: CampaignV3 {
                    act: 9,
                    gold: 900,
                    mode: String::from("future"),
                    epilogue_unlocked: true,
                },
            },
            &preview("future", 90),
        )
        .expect("save v5");

    let future_before =
        fs::read(manager.primary_path("future_v5").expect("future path")).expect("read future");

    let migrator = TransactionalSaveMigrator::new(&codec_v3).with_determinism_check(true);
    let batch = migrator
        .migrate_all_slots(&mut manager)
        .expect("batch migrate");
    assert!(!batch.all_succeeded());
    assert_eq!(batch.migrated_count(), 1);
    assert_eq!(batch.skipped_count(), 1);
    assert_eq!(batch.failed_count(), 1);
    assert!(batch.migrated.contains_key("old_v1"));
    assert_eq!(batch.skipped_up_to_date, vec![String::from("current_v3")]);
    assert!(batch.failed.contains_key("future_v5"));
    assert_eq!(
        fs::read(manager.primary_path("future_v5").expect("future after"))
            .expect("read future after"),
        future_before
    );
}
