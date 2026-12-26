use std::collections::BTreeMap;
use std::fs;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use unbound_engine_persist::{
    AutosaveRing, ChecksumKind, IndexLoadSource, IndexSlotHealth, PayloadEncoding, PersistError,
    ReadSource, SaveCodec, SaveData, SaveDirLock, SaveIndexDocument, SaveSlotKind, SaveSlotManager,
    SlotPreview, atomic_write_with_backup, audit_slot_directory_with_codec, compute_content_digest,
    diagnose_persist_error, load_slot_with_diagnostics,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveStateV1 {
    chapter: u32,
    gold: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveStateV2 {
    chapter: u32,
    gold: u64,
    difficulty: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveStateV3 {
    chapter: u32,
    gold: u64,
    difficulty: String,
    cleared: bool,
}

fn make_preview(label: &str, ticks: u64) -> SlotPreview {
    SlotPreview {
        label: label.to_owned(),
        playtime_ticks: ticks,
        saved_epoch_secs: 0,
        tags: BTreeMap::new(),
    }
}

fn make_v1_codec() -> SaveCodec<SaveData<SaveStateV1>> {
    SaveCodec::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3)
}

fn make_v2_codec() -> SaveCodec<SaveData<SaveStateV2>> {
    let mut codec = SaveCodec::new(2, PayloadEncoding::Ron, ChecksumKind::Blake3);
    codec
        .migrations_mut()
        .register_typed::<SaveData<SaveStateV1>, SaveData<SaveStateV2>, _>(1, |old| {
            Ok(SaveData {
                schema_version: 2,
                next_persistent_id: old.next_persistent_id,
                payload: SaveStateV2 {
                    chapter: old.payload.chapter,
                    gold: u64::from(old.payload.gold),
                    difficulty: String::from("normal"),
                },
            })
        });
    codec
}

fn make_v3_codec() -> SaveCodec<SaveData<SaveStateV3>> {
    let mut codec = SaveCodec::new(3, PayloadEncoding::Ron, ChecksumKind::Blake3);
    codec
        .migrations_mut()
        .register_typed::<SaveData<SaveStateV1>, SaveData<SaveStateV2>, _>(1, |old| {
            Ok(SaveData {
                schema_version: 2,
                next_persistent_id: old.next_persistent_id,
                payload: SaveStateV2 {
                    chapter: old.payload.chapter,
                    gold: u64::from(old.payload.gold),
                    difficulty: String::from("normal"),
                },
            })
        })
        .register_typed::<SaveData<SaveStateV2>, SaveData<SaveStateV3>, _>(2, |old| {
            Ok(SaveData {
                schema_version: 3,
                next_persistent_id: old.next_persistent_id,
                payload: SaveStateV3 {
                    chapter: old.payload.chapter,
                    gold: old.payload.gold,
                    difficulty: old.payload.difficulty,
                    cleared: true,
                },
            })
        });
    codec
}

#[test]
fn multi_slot_index_is_deterministic_across_dual_runs_and_tracks_slot_kinds() {
    let run = |dir: &std::path::Path| {
        let mut manager = SaveSlotManager::new(dir).expect("create manager");
        let codec = make_v1_codec();
        let s1 = SaveData {
            schema_version: 1,
            next_persistent_id: 2,
            payload: SaveStateV1 {
                chapter: 1,
                gold: 100,
            },
        };
        let s2 = SaveData {
            schema_version: 1,
            next_persistent_id: 3,
            payload: SaveStateV1 {
                chapter: 2,
                gold: 250,
            },
        };
        let s3 = SaveData {
            schema_version: 1,
            next_persistent_id: 4,
            payload: SaveStateV1 {
                chapter: 3,
                gold: 400,
            },
        };

        manager
            .save_slot("campaign_a", &codec, &s1, &make_preview("ch1", 100))
            .expect("save campaign_a");
        manager
            .save_quicksave("quick_01", &codec, &s2, &make_preview("quick", 200))
            .expect("save quick_01");
        let mut ring = AutosaveRing::with_default_prefix(2).expect("create ring");
        ring.record_autosave(&mut manager, &codec, &s3, &make_preview("auto", 300))
            .expect("record autosave");

        let outcome = manager
            .load_or_rebuild_index()
            .expect("load_or_rebuild_index");
        assert_eq!(outcome.source, IndexLoadSource::PrimaryIndex);
        assert!(!outcome.drift_detected);

        let listed = manager.list_slots_indexed().expect("list_slots_indexed");
        assert_eq!(listed.len(), 3);
        assert_eq!(listed[0].slot_name, "autosave_000001");
        assert_eq!(listed[0].kind, SaveSlotKind::Autosave);
        assert_eq!(listed[1].slot_name, "quick_01");
        assert_eq!(listed[1].kind, SaveSlotKind::Quicksave);
        assert_eq!(listed[2].slot_name, "campaign_a");
        assert_eq!(listed[2].kind, SaveSlotKind::Manual);

        let index_bytes = fs::read(manager.index_path()).expect("read index.ron");
        let backup_bytes = fs::read(manager.index_backup_path()).expect("read index.ron.bak1");
        (index_bytes, backup_bytes, outcome.document)
    };

    let dir_a = TempDir::new().expect("temp dir a");
    let dir_b = TempDir::new().expect("temp dir b");
    let (idx_a, bak_a, doc_a) = run(dir_a.path());
    let (idx_b, bak_b, doc_b) = run(dir_b.path());

    assert_eq!(idx_a, idx_b);
    assert_eq!(bak_a, bak_b);
    assert_eq!(doc_a, doc_b);
    assert!(!dir_a.path().join(".save.lock").exists());
}

#[test]
fn index_fault_injection_recovers_from_bak1_and_rebuilds_on_total_loss_or_drift() {
    let temp_dir = TempDir::new().expect("temp dir");
    let mut manager = SaveSlotManager::new(temp_dir.path()).expect("create manager");
    let codec = make_v1_codec();

    let s1 = SaveData {
        schema_version: 1,
        next_persistent_id: 2,
        payload: SaveStateV1 {
            chapter: 1,
            gold: 50,
        },
    };
    let s2 = SaveData {
        schema_version: 1,
        next_persistent_id: 3,
        payload: SaveStateV1 {
            chapter: 2,
            gold: 150,
        },
    };

    manager
        .save_slot("slot_alpha", &codec, &s1, &make_preview("alpha_1", 10))
        .expect("save slot_alpha v1");
    manager
        .save_slot("slot_alpha", &codec, &s2, &make_preview("alpha_2", 20))
        .expect("save slot_alpha v2");

    let baseline = manager
        .load_or_rebuild_index()
        .expect("baseline index")
        .document;
    assert_eq!(baseline.slots.len(), 1);
    assert_eq!(baseline.slots["slot_alpha"].backup_generations, 1);

    fs::write(manager.index_path(), b"corrupted {{{ index").expect("corrupt index.ron");
    fs::write(
        manager.index_backup_path(),
        baseline.to_canonical_ron_bytes().expect("encode baseline"),
    )
    .expect("seed index.ron.bak1");

    let recovered = manager
        .load_or_rebuild_index()
        .expect("recover from index.ron.bak1");
    assert_eq!(recovered.source, IndexLoadSource::BackupIndex);
    assert!(!recovered.drift_detected);
    assert_eq!(recovered.document, baseline);
    let healed_primary = fs::read(manager.index_path()).expect("read healed index.ron");
    assert_eq!(
        SaveIndexDocument::from_ron_bytes(&healed_primary, "index.ron").expect("parse healed"),
        baseline
    );

    fs::remove_file(manager.index_path()).expect("remove index.ron");
    fs::remove_file(manager.index_backup_path()).expect("remove index.ron.bak1");
    let rebuilt = manager
        .load_or_rebuild_index()
        .expect("rebuild after deleting index files");
    assert_eq!(rebuilt.source, IndexLoadSource::RebuiltFromDisk);
    assert!(rebuilt.drift_detected);
    assert_eq!(rebuilt.document.slots, baseline.slots);

    let external_bytes = codec
        .encode(&s1, &make_preview("external", 5))
        .expect("encode external");
    let external_path = manager
        .primary_path("slot_external")
        .expect("external path");
    atomic_write_with_backup(&external_path, &external_bytes).expect("write external slot");

    let after_drift = manager
        .load_or_rebuild_index()
        .expect("detect external drift");
    assert_eq!(after_drift.source, IndexLoadSource::RebuiltFromDisk);
    assert!(after_drift.drift_detected);
    assert!(after_drift.document.slots.contains_key("slot_external"));
    assert!(after_drift.document.slots.contains_key("slot_alpha"));
}

#[test]
fn dir_lock_fault_injection_blocks_concurrent_mutations_without_corrupting_disk() {
    let temp_dir = TempDir::new().expect("temp dir");
    let mut manager = SaveSlotManager::new(temp_dir.path()).expect("create manager");
    let codec = make_v1_codec();
    let state = SaveData {
        schema_version: 1,
        next_persistent_id: 2,
        payload: SaveStateV1 {
            chapter: 1,
            gold: 99,
        },
    };
    manager
        .save_slot("locked_slot", &codec, &state, &make_preview("init", 10))
        .expect("initial save");

    let primary_path = manager.primary_path("locked_slot").expect("primary path");
    let before_primary = fs::read(&primary_path).expect("read primary before lock");
    let before_index = fs::read(manager.index_path()).expect("read index before lock");

    let held_lock = SaveDirLock::try_acquire(temp_dir.path()).expect("hold dir lock");
    assert!(manager.lock_path().exists());

    let save_err = manager
        .save_slot("locked_slot", &codec, &state, &make_preview("blocked", 20))
        .expect_err("save must fail when lock is held");
    assert!(matches!(save_err, PersistError::DirectoryLockBusy { .. }));
    let diag = diagnose_persist_error(None, "locked_slot", &save_err);
    assert_eq!(diag.code, "SAVE_DIR_LOCK_BUSY");

    let delete_err = manager
        .delete_slot("locked_slot")
        .expect_err("delete must fail when lock is held");
    assert!(matches!(delete_err, PersistError::DirectoryLockBusy { .. }));

    let rebuild_err = manager
        .rebuild_index_from_disk()
        .expect_err("rebuild must fail when lock is held");
    assert!(matches!(
        rebuild_err,
        PersistError::DirectoryLockBusy { .. }
    ));

    assert_eq!(
        fs::read(&primary_path).expect("read primary while locked"),
        before_primary
    );
    assert_eq!(
        fs::read(manager.index_path()).expect("read index while locked"),
        before_index
    );

    drop(held_lock);
    assert!(!manager.lock_path().exists());

    manager
        .save_slot("locked_slot", &codec, &state, &make_preview("after", 30))
        .expect("save succeeds after lock release");
}

#[test]
fn ab_double_backup_rotation_bad_primary_guard_double_fault_and_heal_syncs_index() {
    let temp_dir = TempDir::new().expect("temp dir");
    let mut manager = SaveSlotManager::new(temp_dir.path()).expect("create manager");
    let codec = make_v1_codec();

    let mk = |chapter: u32, gold: u32| SaveData {
        schema_version: 1,
        next_persistent_id: u64::from(chapter) + 1,
        payload: SaveStateV1 { chapter, gold },
    };

    manager
        .save_slot("hero", &codec, &mk(1, 10), &make_preview("v1", 10))
        .expect("save v1");
    manager
        .save_slot("hero", &codec, &mk(2, 20), &make_preview("v2", 20))
        .expect("save v2");
    manager
        .save_slot("hero", &codec, &mk(3, 30), &make_preview("v3", 30))
        .expect("save v3");

    let primary = manager.primary_path("hero").expect("primary path");
    let bak1 = manager.backup_path("hero").expect("bak path");
    let bak2 = manager.secondary_backup_path("hero").expect("bak2 path");

    assert_eq!(
        codec
            .decode(&fs::read(&primary).expect("read primary"))
            .expect("decode primary")
            .data
            .payload
            .chapter,
        3
    );
    assert_eq!(
        codec
            .decode(&fs::read(&bak1).expect("read bak1"))
            .expect("decode bak1")
            .data
            .payload
            .chapter,
        2
    );
    assert_eq!(
        codec
            .decode(&fs::read(&bak2).expect("read bak2"))
            .expect("decode bak2")
            .data
            .payload
            .chapter,
        1
    );

    let indexed = manager.list_slots_indexed().expect("list indexed");
    assert_eq!(indexed[0].backup_generations, 2);

    let bak1_before = fs::read(&bak1).expect("bak1 before corrupt primary");
    let bak2_before = fs::read(&bak2).expect("bak2 before corrupt primary");
    fs::write(&primary, b"corrupted primary payload").expect("corrupt primary");

    manager
        .save_slot("hero", &codec, &mk(4, 40), &make_preview("v4", 40))
        .expect("save v4 over corrupted primary");
    assert_eq!(
        fs::read(&bak1).expect("bak1 after save"),
        bak1_before,
        "corrupt primary must never pollute bak1"
    );
    assert_eq!(
        fs::read(&bak2).expect("bak2 after save"),
        bak2_before,
        "corrupt primary must never pollute bak2"
    );

    fs::write(&primary, b"corrupt primary 2").expect("corrupt primary 2");
    fs::write(&bak1, b"corrupt bak1").expect("corrupt bak1");

    let loaded = manager
        .load_slot("hero", &codec)
        .expect("double-fault must recover from bak2");
    assert_eq!(loaded.source, ReadSource::BackupFallback);
    assert_eq!(loaded.backup_generation(), Some(2));
    assert_eq!(loaded.loaded.data.payload.chapter, 1);

    let diag_report =
        load_slot_with_diagnostics(&manager, "hero", &codec).expect("diag load via bak2");
    assert!(
        diag_report
            .diagnostics
            .contains_code("SLOT_RECOVERED_FROM_BACKUP")
    );
    assert!(
        diag_report
            .diagnostics
            .render_human_readable()
            .contains(".bak2"),
        "diagnostic should identify secondary backup generation"
    );

    let audit = audit_slot_directory_with_codec(temp_dir.path(), &codec).expect("audit dir");
    assert!(audit.entries["hero"].recovered_via_backup);

    let heal = manager
        .heal_slot_from_backup("hero")
        .expect("heal from bak2");
    assert_eq!(heal.quarantined_files.len(), 2);
    for q in &heal.quarantined_files {
        assert!(q.exists());
    }

    let after_heal = manager.load_or_rebuild_index().expect("index after heal");
    assert_eq!(after_heal.source, IndexLoadSource::PrimaryIndex);
    assert_eq!(
        after_heal.document.slots["hero"].health,
        IndexSlotHealth::Healthy
    );
    assert_eq!(
        after_heal.document.slots["hero"].active_source,
        ReadSource::Primary
    );
}

#[test]
fn version_too_new_never_falls_back_and_transactional_migration_is_atomic() {
    let temp_dir = TempDir::new().expect("temp dir");
    let mut manager = SaveSlotManager::new(temp_dir.path()).expect("create manager");
    let v1_codec = make_v1_codec();
    let v2_codec = make_v2_codec();
    let v3_codec = make_v3_codec();

    let v1_state = SaveData {
        schema_version: 1,
        next_persistent_id: 2,
        payload: SaveStateV1 {
            chapter: 1,
            gold: 10,
        },
    };
    let v3_state = SaveData {
        schema_version: 3,
        next_persistent_id: 5,
        payload: SaveStateV3 {
            chapter: 9,
            gold: 999,
            difficulty: String::from("hard"),
            cleared: true,
        },
    };

    manager
        .save_slot(
            "future_guard",
            &v1_codec,
            &v1_state,
            &make_preview("v1", 10),
        )
        .expect("save v1");
    manager
        .save_slot(
            "future_guard",
            &v3_codec,
            &v3_state,
            &make_preview("v3", 90),
        )
        .expect("save v3");

    let err = manager
        .load_slot("future_guard", &v2_codec)
        .expect_err("VersionTooNew must fail fast and never fall back to v1 backup");
    assert!(matches!(
        err,
        PersistError::VersionTooNew {
            found: 3,
            current: 2
        }
    ));

    manager
        .save_slot(
            "mig_slot",
            &v1_codec,
            &v1_state,
            &make_preview("mig_v1", 10),
        )
        .expect("save mig_slot v1");
    let mig_primary = manager.primary_path("mig_slot").expect("mig primary");
    let v1_bytes_before = fs::read(&mig_primary).expect("read v1 bytes");
    let index_before = fs::read(manager.index_path()).expect("read index before failed migration");

    let mut failing_v3 =
        SaveCodec::<SaveData<SaveStateV3>>::new(3, PayloadEncoding::Ron, ChecksumKind::Blake3);
    failing_v3
        .migrations_mut()
        .register_typed::<SaveData<SaveStateV1>, SaveData<SaveStateV2>, _>(1, |old| {
            Ok(SaveData {
                schema_version: 2,
                next_persistent_id: old.next_persistent_id,
                payload: SaveStateV2 {
                    chapter: old.payload.chapter,
                    gold: u64::from(old.payload.gold),
                    difficulty: String::from("normal"),
                },
            })
        })
        .register_raw(2, |_, _| {
            Err(PersistError::MigrationFailed {
                from: 2,
                to: 3,
                message: String::from("injected v2->v3 fault"),
            })
        });

    let mig_err = manager
        .migrate_slot_transactional("mig_slot", &failing_v3)
        .expect_err("injected migration failure must abort");
    assert!(matches!(
        mig_err,
        PersistError::MigrationFailed { from: 2, to: 3, .. }
    ));
    assert_eq!(
        fs::read(&mig_primary).expect("v1 bytes after failed migration"),
        v1_bytes_before
    );
    assert_eq!(
        fs::read(manager.index_path()).expect("index after failed migration"),
        index_before
    );

    v3_codec
        .validate_migrations(1)
        .expect("v1..v3 migration range must be contiguous");
    let tx_report = manager
        .migrate_slot_transactional("mig_slot", &v3_codec)
        .expect("transactional migration v1->v3");
    assert_eq!(tx_report.from_version, 1);
    assert_eq!(tx_report.target_version, 3);
    let archive_path = tx_report
        .archive_path
        .as_ref()
        .expect("pre-migrate archive must be created");
    assert!(archive_path.exists());
    assert_eq!(
        compute_content_digest(&fs::read(archive_path).expect("read archive")),
        compute_content_digest(&v1_bytes_before)
    );

    let after_mig = manager
        .load_or_rebuild_index()
        .expect("index after migration");
    assert_eq!(after_mig.source, IndexLoadSource::PrimaryIndex);
    assert_eq!(after_mig.document.slots["mig_slot"].schema_version, 3);
}
