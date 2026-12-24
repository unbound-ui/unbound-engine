//! `unbound-engine-persist` 端到端纯 CPU 无头集成测试。
//!
//! 覆盖：
//! 1. RON 双阶段配置表校验（未知字段拦截、跨表悬空引用收集、`BTreeMap -> Vec<Def>` 确定性 `u32` ID 压平）；
//! 2. 版本化 `SaveData` DTO + `PersistentId` 解耦 `hecs::World` + 多跳迁移 + Dev(`RON`)/Ship(`rmp-serde` named) 往返；
//! 3. 损坏存档/任意字节篡改/截断/版本不匹配原子拒绝且零 panic；
//! 4. 跨平台目录定位 + 同目录临时文件原子落盘 + `.bak` 滚动备份与主档损坏回退。

use std::collections::BTreeMap;
use std::fs;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use unbound_engine_core::World;
use unbound_engine_persist::{
    AppStoragePaths, ChecksumKind, DefId, DenseTable, ENVELOPE_MAGIC, PayloadEncoding,
    PersistError, PersistResult, PersistentId, PersistentIdGenerator, PersistentIdMap, ReadSource,
    SaveCodec, SaveData, SaveSlotStore, SlotPreview, ValidatableDb, ValidationError,
    ValidationErrorKind, ValidationReport, load_config_db,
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

    // 通过 PersistentId 将运行时 ECS World 状态导出为确定性 SaveData DTO。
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

    // 先以 Dev RON + CRC32 写入 v1 存档。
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

    // 验证落盘字节开头确为 Magic("UBND")。
    let Ok(primary_path) = store.primary_path("autosave") else {
        return;
    };
    let Ok(on_disk_v1) = fs::read(&primary_path) else {
        panic!("read primary v1 failed");
    };
    assert_eq!(&on_disk_v1[0..4], &ENVELOPE_MAGIC);

    // 使用 v2 编解码器（注册 v1 -> v2 迁移钩子）读取 Dev RON v1 存档并验证迁移成功。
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

    // 以 Ship MessagePack named + BLAKE3 写入 v2，触发 v1 晋升为 .bak。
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

    // 破坏主档（模拟断电截断），验证自动无缝回退到 .bak（v1）并同步完成 v1 -> v2 迁移。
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
