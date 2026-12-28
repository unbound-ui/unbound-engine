mod adversarial_and_migration;
mod atomic_saves_and_slots;
mod autosave_rotation_policy_tests;
mod cloud_sync_t3;
mod diff_and_batch_audit;
mod e3_scene_scope;
mod e5_mod_profile_store;
mod e5_narrative_checkpoint_store;
mod e5_narrative_dialogue_delta_patch_store;
mod i18n_delta_patch;
mod i18n_font_fallback_delta_patch_store;
mod i18n_font_fallback_store;
mod i18n_glossary_term_store;
mod i18n_locale_catalog_delta_patch_store;
mod i18n_locale_pref_store;
mod i18n_plural_rule_delta_patch_store;
mod i18n_ron_bundle;
mod i18n_subtitle_timing_delta_patch_store;
mod i18n_variant_delta_patch_store;
mod i18n_variant_store;
mod i18n_voiceover_dubbing_delta_patch_store;
mod mod_capability_policy_patch_store;
mod mod_dependency_lock_patch_store;
mod mod_hot_reload_plan_delta_patch_store;
mod mod_i18n_overlay_delta_patch_store;
mod mod_load_order_delta_patch_store;
mod mod_lockfile_store;
mod mod_manifest_lockfile_delta_patch_store;
mod mod_migration_audit;
mod mod_overlay_diff_delta_patch_store;
mod mod_profile_delta_patch_store;
mod mod_quarantine_delta_patch_store;
mod mod_quarantine_store;
mod mod_sandbox_attestation_delta_patch_store;
mod mod_sandbox_attestation_store;
mod mod_sandbox_audit_store;
mod mod_sandbox_quota_delta_patch_store;
mod mod_save_policy;
mod mod_stack_fingerprint;
mod narrative_dialogue_state_store;
mod narrative_media_bundle_store;
mod narrative_media_delta_patch_store;
mod narrative_quest_delta_patch_store;
mod perf_07_zero_alloc_determinism;
mod perf_zero_alloc_and_fault_injection;
mod prefab_merge;
mod save_atomic_staging_ledger_tests;
mod save_branch_lineage_tracker_integration;
mod save_chunk_compression_budget_planner;
mod save_compression_ledger;
mod save_delta_checkpoint;
mod save_index_and_lock_t1;
mod save_index_and_migrate_t2;
mod save_integrity_repair;
mod save_migration_dryrun_validator_tests;
mod save_schema_migration;
mod save_slot_corruption_quarantine_vault;
mod save_slot_quarantine_ledger_tests;
mod save_snapshot_retention_tier_planner;
mod save_storage_quota_eviction_planner_tests;
mod save_telemetry_ring_journal_tests;
mod scene_diff_patch_hotreload;
mod scene_prefab_override_streaming;
mod scene_prefab_schema;
mod schema_migration_and_recovery;
mod settings_profile_override_stack;
mod value_bridge;
mod w5_autosave_recovery;
mod world_chunk_wal;

use std::collections::BTreeMap;
use std::fs;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use unbound_engine_core::World;
use unbound_engine_persist::{
    AppStoragePaths, ChecksumKind, DefId, DenseTable, ENVELOPE_FIXED_HEADER_LEN, ENVELOPE_MAGIC,
    ENVELOPE_VERSION, MigrationRegistry, PayloadEncoding, PersistError, PersistResult,
    PersistentId, PersistentIdGenerator, PersistentIdMap, ReadSource, SaveCodec, SaveData,
    SaveSlotStore, SlotPreview, SnapshotDiff, ValidatableDb, ValidationError, ValidationErrorKind,
    ValidationReport, compute_content_digest, decode_envelope, decode_envelope_with_limit,
    encode_envelope, load_config_db, verify_content_digest, verify_envelope_integrity,
};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawArchetype {
    category: String,
    weight: f32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCategory {
    max_weight: f32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSchemaDb {
    categories: BTreeMap<String, RawCategory>,
    archetypes: BTreeMap<String, RawArchetype>,
}

#[derive(Debug, Clone, PartialEq)]
struct CompiledCategory {
    max_weight: f32,
}

#[derive(Debug, Clone, PartialEq)]
struct CompiledArchetype {
    category_id: DefId<CompiledCategory>,
    weight: f32,
}

struct CompiledSchemaDb {
    categories: DenseTable<CompiledCategory>,
    archetypes: DenseTable<CompiledArchetype>,
}

impl ValidatableDb for RawSchemaDb {
    type Compiled = CompiledSchemaDb;

    fn validate_db(&self, report: &mut ValidationReport) {
        for (key, cat) in &self.categories {
            report.check_non_empty("categories", key, "key", key);
            report.check_range_f32("categories", key, "max_weight", cat.max_weight, 1.0, 1000.0);
        }
        for (key, arch) in &self.archetypes {
            report.check_non_empty("archetypes", key, "key", key);
            report.check_reference(
                "archetypes",
                key,
                "category",
                "categories",
                &arch.category,
                self.categories.contains_key(&arch.category),
            );
            let max_allowed = self
                .categories
                .get(&arch.category)
                .map_or(1000.0, |c| c.max_weight);
            report.check_range_f32("archetypes", key, "weight", arch.weight, 0.1, max_allowed);
        }
    }

    fn compile(self) -> PersistResult<Self::Compiled> {
        let categories = DenseTable::from_btree(
            self.categories
                .into_iter()
                .map(|(k, v)| {
                    (
                        k,
                        CompiledCategory {
                            max_weight: v.max_weight,
                        },
                    )
                })
                .collect(),
        )?;

        let mut compiled_archetypes = BTreeMap::new();
        for (key, arch) in self.archetypes {
            let category_id = categories.id_of(&arch.category).ok_or_else(|| {
                PersistError::ValidationFailed(vec![ValidationError {
                    table: String::from("archetypes"),
                    entry_key: key.clone(),
                    field: String::from("category"),
                    kind: ValidationErrorKind::DanglingReference {
                        target_table: String::from("categories"),
                        missing_key: arch.category.clone(),
                    },
                    message: format!("missing category {}", arch.category),
                }])
            })?;
            compiled_archetypes.insert(
                key,
                CompiledArchetype {
                    category_id,
                    weight: arch.weight,
                },
            );
        }

        let archetypes = DenseTable::from_btree(compiled_archetypes)?;
        Ok(CompiledSchemaDb {
            categories,
            archetypes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EntityRecordV1 {
    pid: PersistentId,
    archetype_key: String,
    counter: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorldSnapshotV1 {
    entities: Vec<EntityRecordV1>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EntityRecordV2 {
    pid: PersistentId,
    archetype_key: String,
    counter: u64,
    active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorldSnapshotV2 {
    entities: Vec<EntityRecordV2>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorldSnapshotV3 {
    entities: Vec<EntityRecordV2>,
    checksum_epoch: u32,
}

#[test]
fn end_to_end_config_and_atomic_save_with_migration_and_fallback() {
    let ron_cfg = r#"(
        categories: {
            "heavy": (max_weight: 500.0),
            "light": (max_weight: 50.0),
        },
        archetypes: {
            "crate_s": (category: "light", weight: 10.0),
            "anvil_l": (category: "heavy", weight: 250.0),
        },
    )"#;

    let Ok(db) = load_config_db::<RawSchemaDb>(ron_cfg, "schema.ron") else {
        panic!("valid RON config must load");
    };
    assert_eq!(db.categories.id_of("heavy").map(DefId::raw), Some(0));
    assert_eq!(db.categories.id_of("light").map(DefId::raw), Some(1));
    assert_eq!(db.archetypes.id_of("anvil_l").map(DefId::raw), Some(0));
    assert_eq!(db.archetypes.id_of("crate_s").map(DefId::raw), Some(1));
    if let Some(anvil_id) = db.archetypes.id_of("anvil_l")
        && let Some(anvil) = db.archetypes.get(anvil_id)
    {
        assert!((anvil.weight - 250.0).abs() < f32::EPSILON);
        if let Some(cat) = db.categories.get(anvil.category_id) {
            assert!((cat.max_weight - 500.0).abs() < f32::EPSILON);
        }
    }

    let mut world = World::new();
    let mut id_gen = PersistentIdGenerator::new();
    let mut id_map = PersistentIdMap::new();

    let e1 = world.spawn((10_u32,));
    let e2 = world.spawn((20_u32,));
    let Some(pid1) = id_gen.next_id() else {
        panic!("next_id failed");
    };
    let Some(pid2) = id_gen.next_id() else {
        panic!("next_id failed");
    };
    id_map.bind(pid1, e1);
    id_map.bind(pid2, e2);

    let mut records_v1 = Vec::new();
    for (pid, entity) in id_map.iter_sorted() {
        let counter = world.get::<u32>(entity).map(|r| *r).unwrap_or(0);
        records_v1.push(EntityRecordV1 {
            pid,
            archetype_key: if pid == pid1 {
                String::from("anvil_l")
            } else {
                String::from("crate_s")
            },
            counter,
        });
    }

    let save_v1 = SaveData::new(
        1,
        &id_gen,
        WorldSnapshotV1 {
            entities: records_v1,
        },
    );

    let Ok(temp_dir) = TempDir::new() else {
        panic!("failed to create TempDir");
    };
    let paths = AppStoragePaths::from_root(temp_dir.path());
    let store = SaveSlotStore::new(paths.saves_dir());

    let v1_codec =
        SaveCodec::<SaveData<WorldSnapshotV1>>::new(1, PayloadEncoding::Ron, ChecksumKind::Crc32);
    let preview_v1 = SlotPreview {
        label: String::from("dev_v1"),
        playtime_ticks: 300,
        saved_epoch_secs: 0,
        tags: BTreeMap::new(),
    };
    assert!(
        store
            .write_save("autosave", &v1_codec, &save_v1, &preview_v1)
            .is_ok()
    );

    let Ok(primary_path) = store.primary_path("autosave") else {
        return;
    };
    let Ok(on_disk_v1) = fs::read(&primary_path) else {
        panic!("read primary v1 failed");
    };
    assert_eq!(&on_disk_v1[0..4], &ENVELOPE_MAGIC);

    let mut v2_codec = SaveCodec::<SaveData<WorldSnapshotV2>>::new(
        2,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
    );
    v2_codec
        .migrations_mut()
        .register_typed::<SaveData<WorldSnapshotV1>, SaveData<WorldSnapshotV2>, _>(1, |old| {
            Ok(SaveData {
                schema_version: 2,
                next_persistent_id: old.next_persistent_id,
                payload: WorldSnapshotV2 {
                    entities: old
                        .payload
                        .entities
                        .into_iter()
                        .map(|rec| EntityRecordV2 {
                            pid: rec.pid,
                            archetype_key: rec.archetype_key,
                            counter: u64::from(rec.counter),
                            active: true,
                        })
                        .collect(),
                },
            })
        });

    let Ok(loaded_v1_migrated) = store.read_with_fallback("autosave", &v2_codec) else {
        panic!("v1 -> v2 migration load failed");
    };
    assert_eq!(loaded_v1_migrated.source, ReadSource::Primary);
    assert_eq!(loaded_v1_migrated.loaded.migrated_from, Some(1));
    assert_eq!(loaded_v1_migrated.loaded.data.payload.entities.len(), 2);
    assert_eq!(
        loaded_v1_migrated
            .loaded
            .data
            .restore_id_generator()
            .peek_next(),
        3
    );

    let mut upgraded_save = loaded_v1_migrated.loaded.data;
    upgraded_save.payload.entities[0].counter = 999;
    let preview_v2 = SlotPreview {
        label: String::from("ship_v2"),
        playtime_ticks: 900,
        saved_epoch_secs: 0,
        tags: BTreeMap::new(),
    };
    assert!(
        store
            .write_save("autosave", &v2_codec, &upgraded_save, &preview_v2)
            .is_ok()
    );

    let Ok(full_v2) = fs::read(&primary_path) else {
        panic!("read primary v2 failed");
    };
    assert!(fs::write(&primary_path, &full_v2[..full_v2.len() / 2]).is_ok());

    let Ok(fallback_outcome) = store.read_with_fallback("autosave", &v2_codec) else {
        panic!("fallback to .bak and migrate failed");
    };
    assert_eq!(fallback_outcome.source, ReadSource::BackupFallback);
    assert!(matches!(
        fallback_outcome.primary_error,
        Some(PersistError::TruncatedEnvelope { .. })
    ));
    assert_eq!(fallback_outcome.loaded.migrated_from, Some(1));
    assert_eq!(fallback_outcome.loaded.data.payload.entities[0].counter, 10);
}

fn sample_v1_save() -> SaveData<WorldSnapshotV1> {
    let mut id_gen = PersistentIdGenerator::new();
    let Some(pid1) = id_gen.next_id() else {
        panic!("failed to allocate pid1");
    };
    let Some(pid2) = id_gen.next_id() else {
        panic!("failed to allocate pid2");
    };
    SaveData::new(
        1,
        &id_gen,
        WorldSnapshotV1 {
            entities: vec![
                EntityRecordV1 {
                    pid: pid1,
                    archetype_key: String::from("anvil_l"),
                    counter: 42,
                },
                EntityRecordV1 {
                    pid: pid2,
                    archetype_key: String::from("crate_s"),
                    counter: 7,
                },
            ],
        },
    )
}

fn sample_preview(label: &str) -> SlotPreview {
    let mut tags = BTreeMap::new();
    tags.insert(String::from("region"), String::from("sector_01"));
    tags.insert(String::from("build"), String::from("deterministic"));
    SlotPreview {
        label: String::from(label),
        playtime_ticks: 1200,
        saved_epoch_secs: 0,
        tags,
    }
}

#[test]
fn deterministic_roundtrip_dual_run_is_bit_identical() {
    let save_a = sample_v1_save();
    let save_b = sample_v1_save();
    let preview = sample_preview("dual_run");

    for encoding in [PayloadEncoding::Ron, PayloadEncoding::MsgPackNamed] {
        for checksum in [ChecksumKind::Crc32, ChecksumKind::Blake3] {
            let codec_a = SaveCodec::<SaveData<WorldSnapshotV1>>::new(1, encoding, checksum);
            let codec_b = SaveCodec::<SaveData<WorldSnapshotV1>>::new(1, encoding, checksum);

            let Ok(bytes_a) = codec_a.encode(&save_a, &preview) else {
                panic!("encode run A failed");
            };
            let Ok(bytes_b) = codec_b.encode(&save_b, &preview) else {
                panic!("encode run B failed");
            };
            assert_eq!(bytes_a, bytes_b);

            let Ok(report_a) = verify_envelope_integrity(&bytes_a) else {
                panic!("verify_envelope_integrity run A failed");
            };
            let Ok(report_b) = verify_envelope_integrity(&bytes_b) else {
                panic!("verify_envelope_integrity run B failed");
            };
            assert_eq!(report_a, report_b);
            assert_eq!(report_a.content_digest, compute_content_digest(&bytes_a));
            assert!(verify_content_digest(&bytes_a, &report_a.content_digest).is_ok());

            let Ok(loaded_a) = codec_a.decode(&bytes_a) else {
                panic!("decode run A failed");
            };
            let Ok(loaded_b) = codec_b.decode(&bytes_b) else {
                panic!("decode run B failed");
            };
            assert_eq!(loaded_a.data, save_a);
            assert_eq!(loaded_b.data, save_b);
            assert_eq!(loaded_a.migrated_from, None);
        }
    }
}

#[test]
fn multi_hop_and_version_jump_migration_chain_and_idempotent_replay() {
    let save_v1 = sample_v1_save();
    let preview = sample_preview("migration_slot");

    let mut hop_codec = SaveCodec::<SaveData<WorldSnapshotV3>>::new(
        3,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
    );
    hop_codec
        .migrations_mut()
        .register_typed::<SaveData<WorldSnapshotV1>, SaveData<WorldSnapshotV2>, _>(1, |old| {
            Ok(SaveData {
                schema_version: 2,
                next_persistent_id: old.next_persistent_id,
                payload: WorldSnapshotV2 {
                    entities: old
                        .payload
                        .entities
                        .into_iter()
                        .map(|rec| EntityRecordV2 {
                            pid: rec.pid,
                            archetype_key: rec.archetype_key,
                            counter: u64::from(rec.counter),
                            active: true,
                        })
                        .collect(),
                },
            })
        })
        .register_typed::<SaveData<WorldSnapshotV2>, SaveData<WorldSnapshotV3>, _>(2, |old| {
            Ok(SaveData {
                schema_version: 3,
                next_persistent_id: old.next_persistent_id,
                payload: WorldSnapshotV3 {
                    entities: old.payload.entities,
                    checksum_epoch: 3,
                },
            })
        });

    assert!(hop_codec.validate_migrations(1).is_ok());
    let Ok(hop_path) = hop_codec.migrations().validate_chain(1, 3) else {
        panic!("expected valid multi-hop chain");
    };
    assert_eq!(hop_path, vec![1, 2, 3]);

    let mut jump_codec = SaveCodec::<SaveData<WorldSnapshotV3>>::new(
        3,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
    );
    assert!(
        jump_codec
            .migrations_mut()
            .try_register_typed::<SaveData<WorldSnapshotV1>, SaveData<WorldSnapshotV3>, _>(
                1,
                3,
                |old| {
                    Ok(SaveData {
                        schema_version: 3,
                        next_persistent_id: old.next_persistent_id,
                        payload: WorldSnapshotV3 {
                            entities: old
                                .payload
                                .entities
                                .into_iter()
                                .map(|rec| EntityRecordV2 {
                                    pid: rec.pid,
                                    archetype_key: rec.archetype_key,
                                    counter: u64::from(rec.counter),
                                    active: true,
                                })
                                .collect(),
                            checksum_epoch: 3,
                        },
                    })
                },
            )
            .is_ok()
    );
    let Ok(jump_path) = jump_codec.migrations().validate_chain(1, 3) else {
        panic!("expected valid jump chain");
    };
    assert_eq!(jump_path, vec![1, 3]);

    for encoding in [PayloadEncoding::Ron, PayloadEncoding::MsgPackNamed] {
        let v1_codec =
            SaveCodec::<SaveData<WorldSnapshotV1>>::new(1, encoding, ChecksumKind::Crc32);
        let Ok(v1_bytes) = v1_codec.encode(&save_v1, &preview) else {
            panic!("encode v1 failed");
        };

        let Ok(hop_loaded_1) = hop_codec.decode(&v1_bytes) else {
            panic!("multi-hop decode 1 failed");
        };
        let Ok(hop_loaded_2) = hop_codec.decode(&v1_bytes) else {
            panic!("multi-hop decode 2 failed");
        };
        let Ok(jump_loaded) = jump_codec.decode(&v1_bytes) else {
            panic!("version-jump decode failed");
        };

        assert_eq!(hop_loaded_1.migrated_from, Some(1));
        assert_eq!(hop_loaded_1.data, hop_loaded_2.data);
        assert_eq!(hop_loaded_1.data, jump_loaded.data);

        let Ok(v3_bytes_hop) = hop_codec.encode(&hop_loaded_1.data, &preview) else {
            panic!("re-encode hop v3 failed");
        };
        let Ok(v3_bytes_jump) = jump_codec.encode(&jump_loaded.data, &preview) else {
            panic!("re-encode jump v3 failed");
        };
        assert_eq!(v3_bytes_hop, v3_bytes_jump);

        let Ok(replayed_v3) = hop_codec.decode(&v3_bytes_hop) else {
            panic!("idempotent replay decode failed");
        };
        assert_eq!(replayed_v3.migrated_from, None);
        let Ok(v3_bytes_replayed) = hop_codec.encode(&replayed_v3.data, &preview) else {
            panic!("re-encode replayed v3 failed");
        };
        assert_eq!(v3_bytes_hop, v3_bytes_replayed);
    }

    let Ok(temp_dir) = TempDir::new() else {
        panic!("failed to create TempDir");
    };
    let store = SaveSlotStore::new(temp_dir.path());
    let v1_codec = SaveCodec::<SaveData<WorldSnapshotV1>>::new(
        1,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
    );
    assert!(
        store
            .write_save("rollback_slot", &v1_codec, &save_v1, &preview)
            .is_ok()
    );

    let mut failing_v3_codec = SaveCodec::<SaveData<WorldSnapshotV3>>::new(
        3,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
    );
    failing_v3_codec
        .migrations_mut()
        .register_raw(1, |_, bytes| Ok(bytes.to_vec()))
        .register_raw(2, |_, _| {
            Err(PersistError::MigrationFailed {
                from: 2,
                to: 3,
                message: String::from("simulated v2->v3 failure"),
            })
        });
    assert!(matches!(
        store.read_with_fallback("rollback_slot", &failing_v3_codec),
        Err(PersistError::MigrationFailed { from: 2, to: 3, .. })
    ));

    let Ok(intact) = store.read_with_fallback("rollback_slot", &v1_codec) else {
        panic!("on-disk v1 slot must remain intact after failed migration");
    };
    assert_eq!(intact.loaded.data, save_v1);
}

#[test]
fn migration_registry_rejects_gaps_cycles_and_duplicates() {
    let mut gap_registry = MigrationRegistry::new();
    gap_registry.register_raw(1, |_, bytes| Ok(bytes.to_vec()));
    assert!(matches!(
        gap_registry.validate_chain(1, 3),
        Err(PersistError::MissingMigration { from: 2, to: 3 })
    ));
    assert!(matches!(
        gap_registry.validate_contiguous_range(1, 3),
        Err(PersistError::MissingMigration { from: 2, to: 3 })
    ));

    let mut two_node_cycle = MigrationRegistry::new();
    two_node_cycle
        .register_jump_raw(1, 2, |_, bytes| Ok(bytes.to_vec()))
        .register_jump_raw(2, 1, |_, bytes| Ok(bytes.to_vec()));
    assert!(matches!(
        two_node_cycle.validate_chain(1, 3),
        Err(PersistError::MigrationCycle { .. })
    ));
    assert!(matches!(
        two_node_cycle.migrate_bytes(1, 3, PayloadEncoding::MsgPackNamed, Vec::new()),
        Err(PersistError::MigrationCycle { .. })
    ));

    let mut self_loop = MigrationRegistry::new();
    self_loop.register_jump_raw(1, 1, |_, bytes| Ok(bytes.to_vec()));
    assert!(matches!(
        self_loop.validate_chain(1, 2),
        Err(PersistError::MigrationCycle { version: 1 })
    ));

    let mut duplicate_checked = MigrationRegistry::new();
    assert!(
        duplicate_checked
            .try_register_raw(1, 2, |_, bytes| Ok(bytes.to_vec()))
            .is_ok()
    );
    assert!(matches!(
        duplicate_checked.try_register_raw(1, 3, |_, bytes| Ok(bytes.to_vec())),
        Err(PersistError::DuplicateMigration { from: 1 })
    ));

    let mut duplicate_legacy = MigrationRegistry::new();
    duplicate_legacy
        .register_raw(1, |_, bytes| Ok(bytes.to_vec()))
        .register_raw(1, |_, bytes| Ok(bytes.to_vec()));
    assert!(matches!(
        duplicate_legacy.validate_chain(1, 2),
        Err(PersistError::DuplicateMigration { from: 1 })
    ));
}

#[test]
fn corrupted_and_malformed_envelopes_fail_gracefully_without_panic() {
    let preview = sample_preview("corrupt_test");
    let save_v1 = sample_v1_save();
    let v1_codec = SaveCodec::<SaveData<WorldSnapshotV1>>::new(
        1,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
    );
    let Ok(valid_envelope) = v1_codec.encode(&save_v1, &preview) else {
        panic!("encode valid envelope failed");
    };

    for cut in [
        0_usize,
        3,
        ENVELOPE_FIXED_HEADER_LEN - 1,
        valid_envelope.len() - 1,
    ] {
        let err = decode_envelope(&valid_envelope[..cut]);
        assert!(matches!(err, Err(PersistError::TruncatedEnvelope { .. })));
    }

    let mut bad_magic = valid_envelope.clone();
    bad_magic[0..4].copy_from_slice(b"XXXX");
    assert!(matches!(
        decode_envelope(&bad_magic),
        Err(PersistError::InvalidMagic { .. })
    ));

    let mut bad_version = valid_envelope.clone();
    bad_version[4..6].copy_from_slice(&(ENVELOPE_VERSION + 9).to_le_bytes());
    assert!(matches!(
        decode_envelope(&bad_version),
        Err(PersistError::UnsupportedEnvelopeVersion { .. })
    ));

    let mut bad_encoding = valid_envelope.clone();
    bad_encoding[6] = 99;
    assert!(matches!(
        decode_envelope(&bad_encoding),
        Err(PersistError::InvalidEncodingFlag(99))
    ));

    let mut bad_compression = valid_envelope.clone();
    bad_compression[7] = 7;
    assert!(matches!(
        decode_envelope(&bad_compression),
        Err(PersistError::InvalidCompressionFlag(7))
    ));

    let mut bad_checksum_kind = valid_envelope.clone();
    bad_checksum_kind[8] = 5;
    assert!(matches!(
        decode_envelope(&bad_checksum_kind),
        Err(PersistError::InvalidChecksumKind(5))
    ));

    let mut bad_reserved = valid_envelope.clone();
    bad_reserved[9] = 1;
    assert!(matches!(
        decode_envelope(&bad_reserved),
        Err(PersistError::NonZeroReservedByte(1))
    ));

    let mut oom_header = valid_envelope.clone();
    oom_header[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        decode_envelope(&oom_header),
        Err(PersistError::PayloadTooLarge { .. })
    ));
    assert!(matches!(
        decode_envelope_with_limit(&valid_envelope, 8),
        Err(PersistError::PayloadTooLarge { .. })
    ));

    let mut tampered_payload = valid_envelope.clone();
    let mid = valid_envelope.len() / 2;
    tampered_payload[mid] ^= 0x55;
    assert!(matches!(
        v1_codec.decode(&tampered_payload),
        Err(PersistError::ChecksumMismatch { .. })
    ));

    let mut tampered_checksum = valid_envelope.clone();
    if let Some(last) = tampered_checksum.last_mut() {
        *last ^= 0xaa;
    }
    assert!(matches!(
        verify_envelope_integrity(&tampered_checksum),
        Err(PersistError::ChecksumMismatch { .. })
    ));

    let deep_ron = format!("{}{}", "(".repeat(200), ")".repeat(200));
    let Ok(deep_ron_env) = encode_envelope(
        1,
        PayloadEncoding::Ron,
        ChecksumKind::Blake3,
        &preview,
        deep_ron.as_bytes(),
    ) else {
        panic!("encode deep RON envelope failed");
    };
    assert!(matches!(
        verify_envelope_integrity(&deep_ron_env),
        Err(PersistError::NestingDepthExceeded { .. })
    ));
    assert!(matches!(
        v1_codec.decode(&deep_ron_env),
        Err(PersistError::NestingDepthExceeded { .. })
    ));

    let mut deep_mp = vec![0x91_u8; 128];
    deep_mp.push(0x01);
    let Ok(deep_mp_env) = encode_envelope(
        1,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
        &preview,
        &deep_mp,
    ) else {
        panic!("encode deep MessagePack envelope failed");
    };
    assert!(matches!(
        verify_envelope_integrity(&deep_mp_env),
        Err(PersistError::NestingDepthExceeded { .. })
    ));
    assert!(matches!(
        v1_codec.decode(&deep_mp_env),
        Err(PersistError::NestingDepthExceeded { .. })
    ));

    let oom_mp_payload = [0xdd_u8, 0xff, 0xff, 0xff, 0xff];
    let Ok(oom_mp_env) = encode_envelope(
        1,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
        &preview,
        &oom_mp_payload,
    ) else {
        panic!("encode OOM MessagePack envelope failed");
    };
    assert!(matches!(
        verify_envelope_integrity(&oom_mp_env),
        Err(PersistError::MalformedPayload(_))
    ));
    assert!(matches!(
        v1_codec.decode(&oom_mp_env),
        Err(PersistError::MalformedPayload(_))
    ));

    let invalid_marker_payload = [0xc1_u8];
    let Ok(invalid_marker_env) = encode_envelope(
        1,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Crc32,
        &preview,
        &invalid_marker_payload,
    ) else {
        panic!("encode invalid marker envelope failed");
    };
    assert!(matches!(
        verify_envelope_integrity(&invalid_marker_env),
        Err(PersistError::MalformedPayload(_))
    ));
}

#[test]
fn deterministic_incremental_snapshot_diff_roundtrip_and_conflict_detection() {
    let Some(pid1) = PersistentId::new(1) else {
        panic!("pid1 failed");
    };
    let Some(pid2) = PersistentId::new(2) else {
        panic!("pid2 failed");
    };
    let Some(pid3) = PersistentId::new(3) else {
        panic!("pid3 failed");
    };

    let mut base = BTreeMap::new();
    base.insert(
        pid1,
        EntityRecordV2 {
            pid: pid1,
            archetype_key: String::from("anvil_l"),
            counter: 10,
            active: true,
        },
    );
    base.insert(
        pid2,
        EntityRecordV2 {
            pid: pid2,
            archetype_key: String::from("crate_s"),
            counter: 20,
            active: true,
        },
    );

    let mut target = BTreeMap::new();
    target.insert(
        pid1,
        EntityRecordV2 {
            pid: pid1,
            archetype_key: String::from("anvil_l"),
            counter: 99,
            active: false,
        },
    );
    target.insert(
        pid3,
        EntityRecordV2 {
            pid: pid3,
            archetype_key: String::from("crate_s"),
            counter: 5,
            active: true,
        },
    );

    let diff_run_a = SnapshotDiff::compute(&base, &target);
    let diff_run_b = SnapshotDiff::compute(&base, &target);
    assert_eq!(diff_run_a, diff_run_b);
    assert_eq!(diff_run_a.len(), 3);

    let Ok(digest_a) = diff_run_a.content_digest() else {
        panic!("diff digest A failed");
    };
    let Ok(digest_b) = diff_run_b.content_digest() else {
        panic!("diff digest B failed");
    };
    assert_eq!(digest_a, digest_b);

    let Ok(rebuilt) = diff_run_a.apply(&base) else {
        panic!("diff apply failed");
    };
    assert_eq!(rebuilt, target);

    let mut diverged = base;
    if let Some(entry) = diverged.get_mut(&pid1) {
        entry.counter = 777;
    }
    assert!(matches!(
        diff_run_a.apply(&diverged),
        Err(PersistError::SnapshotDiffConflict { .. })
    ));
}
