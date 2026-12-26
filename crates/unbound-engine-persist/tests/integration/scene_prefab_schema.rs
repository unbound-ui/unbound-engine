//! E2 版本化 Scene / Prefab RON Schema、人类可读错误诊断、链式迁移与安全槽位护栏集成测试。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use unbound_engine_persist::{
    ChecksumKind, ComponentData, ComponentOverride, DiagnosticSeverity, FieldOverride,
    MigrationRegistry, NodeOverride, PREFAB_SCHEMA_VERSION, PayloadEncoding, PersistentIdGenerator,
    PrefabInstance, PrefabLibrary, PrefabTemplate, PropertyValue, ReadSource, RonDocumentMigrator,
    SCENE_SCHEMA_VERSION, SaveCodec, SaveData, SaveSlotManager, SceneDocument, SceneNode,
    SceneTransform, SlotPreview, canonicalize_ron_typed, extract_ron_schema_version,
    load_slot_with_diagnostics,
};

fn build_weapon_prefab() -> PrefabTemplate {
    let mut nodes = BTreeMap::new();
    let mut root = SceneNode::new("weapon_root", "StandardBlaster");
    root.tags.insert(String::from("weapon"));
    root.components.insert(
        String::from("Damage"),
        ComponentData::new()
            .with_field("base", PropertyValue::Int(25))
            .with_field("crit_mult", PropertyValue::Float(1.5)),
    );
    nodes.insert(String::from("weapon_root"), root);

    let mut muzzle = SceneNode::new("muzzle", "MuzzleSocket");
    muzzle.parent = Some(String::from("weapon_root"));
    muzzle.transform = SceneTransform::from_translation([0.0, 0.2, 1.0]);
    muzzle.tags.insert(String::from("fx_socket"));
    nodes.insert(String::from("muzzle"), muzzle);

    PrefabTemplate {
        schema_version: PREFAB_SCHEMA_VERSION,
        id: String::from("prefabs/weapon_blaster"),
        name: String::from("WeaponBlaster"),
        root_node_id: String::from("weapon_root"),
        nodes,
        metadata: BTreeMap::from([(String::from("author"), String::from("e2_suite"))]),
    }
}

fn build_character_prefab() -> PrefabTemplate {
    let mut nodes = BTreeMap::new();
    let mut root = SceneNode::new("char_root", "Trooper");
    root.tags.insert(String::from("actor"));
    root.components.insert(
        String::from("Health"),
        ComponentData::new()
            .with_field("max_hp", PropertyValue::Int(100))
            .with_field("regen", PropertyValue::Float(1.0))
            .with_field("shield_tag", PropertyValue::String(String::from("light"))),
    );
    root.components.insert(
        String::from("AiBrain"),
        ComponentData::new().with_field("aggro_range", PropertyValue::Float(12.0)),
    );
    nodes.insert(String::from("char_root"), root);

    let mut hand = SceneNode::new("right_hand", "RightHandWeapon");
    hand.parent = Some(String::from("char_root"));
    hand.transform = SceneTransform::from_translation([0.4, 1.1, 0.2]);
    hand.tags.insert(String::from("equipment"));
    hand.prefab = Some(PrefabInstance::new("prefabs/weapon_blaster"));
    nodes.insert(String::from("right_hand"), hand);

    PrefabTemplate {
        schema_version: PREFAB_SCHEMA_VERSION,
        id: String::from("prefabs/trooper"),
        name: String::from("Trooper"),
        root_node_id: String::from("char_root"),
        nodes,
        metadata: BTreeMap::new(),
    }
}

#[test]
fn scene_and_prefab_canonical_roundtrip_is_bit_identical() {
    let weapon = build_weapon_prefab();
    let Ok(weapon_doc_a) = weapon.verify_roundtrip("weapon.prefab.ron") else {
        panic!("weapon prefab roundtrip must succeed");
    };
    let Ok(weapon_doc_b) = weapon.to_canonical_ron() else {
        panic!("weapon prefab canonical encode must succeed");
    };
    assert_eq!(weapon_doc_a.text, weapon_doc_b.text);
    assert_eq!(weapon_doc_a.digest, weapon_doc_b.digest);

    let mut scene = SceneDocument::new("levels/station_01", "Station01");
    scene
        .metadata
        .insert(String::from("biome"), String::from("orbital"));

    let mut id_gen = PersistentIdGenerator::new();
    let Some(root_pid) = id_gen.next_id() else {
        panic!("failed to allocate root pid");
    };
    let Some(hero_pid) = id_gen.next_id() else {
        panic!("failed to allocate hero pid");
    };

    let mut root = SceneNode::new("world_root", "WorldRoot");
    root.persistent_id = Some(root_pid);
    root.components.insert(
        String::from("WorldSettings"),
        ComponentData::new()
            .with_field("gravity", PropertyValue::Vec3([0.0, -9.81, 0.0]))
            .with_field(
                "flags",
                PropertyValue::List(vec![PropertyValue::Bool(true), PropertyValue::Uint(42)]),
            ),
    );
    scene.insert_node(root);

    let mut hero = SceneNode::new("hero", "Commander");
    hero.persistent_id = Some(hero_pid);
    hero.parent = Some(String::from("world_root"));
    hero.transform = SceneTransform::from_translation([3.0, 0.0, -2.5]);
    hero.tags.insert(String::from("player"));
    let mut inst = PrefabInstance::new("prefabs/trooper");
    inst.overrides.insert(
        String::from("Health"),
        ComponentOverride::Patch(BTreeMap::from([
            (
                String::from("max_hp"),
                FieldOverride::Set(PropertyValue::Int(220)),
            ),
            (String::from("shield_tag"), FieldOverride::Remove),
        ])),
    );
    inst.overrides
        .insert(String::from("AiBrain"), ComponentOverride::Remove);
    hero.prefab = Some(inst);
    scene.insert_node(hero);

    let Ok(doc_1) = scene.verify_roundtrip("station_01.scene.ron") else {
        panic!("scene roundtrip must succeed");
    };
    // 模拟 CRLF + 额外注释与空白，规范化后应与首次输出逐字节一致。
    let messy = format!("// editor export\r\n{}", doc_1.text.replace('\n', "\r\n"));
    let Ok(doc_2) = canonicalize_ron_typed::<SceneDocument>(&messy, "station_01_crlf.scene.ron")
    else {
        panic!("canonicalize_ron_typed on messy scene RON must succeed");
    };
    assert_eq!(doc_1.text, doc_2.text);
    assert_eq!(doc_1.digest, doc_2.digest);
    assert_eq!(
        extract_ron_schema_version(doc_1.as_str(), "station_01.scene.ron").ok(),
        Some(SCENE_SCHEMA_VERSION)
    );
}

#[test]
fn nested_prefab_instantiation_and_override_merging_preserve_precedence_and_order() {
    let mut library = PrefabLibrary::new();
    library.insert(build_weapon_prefab());
    library.insert(build_character_prefab());
    assert!(library.validate("test_lib").is_ok());

    let mut scene = SceneDocument::new("levels/hangar", "Hangar");
    let root = SceneNode::new("arena", "Arena");
    scene.insert_node(root);

    let mut captain = SceneNode::new("captain", "Captain");
    captain.parent = Some(String::from("arena"));
    captain.transform = SceneTransform::from_translation([5.0, 0.0, 1.0]);
    captain.tags.insert(String::from("elite"));

    let mut inst = PrefabInstance::new("prefabs/trooper");
    inst.overrides.insert(
        String::from("Health"),
        ComponentOverride::Patch(BTreeMap::from([
            (
                String::from("max_hp"),
                FieldOverride::Set(PropertyValue::Int(300)),
            ),
            (String::from("shield_tag"), FieldOverride::Remove),
        ])),
    );
    inst.overrides
        .insert(String::from("AiBrain"), ComponentOverride::Remove);

    let mut hand_override = NodeOverride {
        name: Some(String::from("CaptainBlaster")),
        enabled: Some(true),
        transform: Some(SceneTransform::from_translation([0.5, 1.2, 0.3])),
        add_tags: BTreeSet::from([String::from("upgraded")]),
        remove_tags: BTreeSet::from([String::from("equipment")]),
        components: BTreeMap::new(),
    };
    hand_override.components.insert(
        String::from("Damage"),
        ComponentOverride::Patch(BTreeMap::from([(
            String::from("base"),
            FieldOverride::Set(PropertyValue::Int(60)),
        )])),
    );
    inst.child_overrides
        .insert(String::from("right_hand"), hand_override);
    captain.prefab = Some(inst);

    // 本地组件优先级最高，应覆盖模板及 prefab.overrides 中的同名字段。
    captain.components.insert(
        String::from("Health"),
        ComponentData::new().with_field("regen", PropertyValue::Float(4.5)),
    );
    scene.insert_node(captain);

    let Ok(resolved) = scene.resolve_with_prefabs("hangar.scene.ron", &library) else {
        panic!("resolve_with_prefabs must succeed");
    };

    // 验证父先于子拓扑序。
    assert_eq!(
        resolved.node_order,
        vec![
            String::from("arena"),
            String::from("captain"),
            String::from("captain/right_hand"),
            String::from("captain/right_hand/muzzle"),
        ]
    );

    let Some(cap) = resolved.node("captain") else {
        panic!("captain node missing");
    };
    assert_eq!(cap.source_prefab.as_deref(), Some("prefabs/trooper"));
    assert!(cap.tags.contains("actor"));
    assert!(cap.tags.contains("elite"));
    assert!(!cap.components.contains_key("AiBrain"));
    let Some(health) = cap.components.get("Health") else {
        panic!("Health component missing");
    };
    assert_eq!(health.get("max_hp"), Some(&PropertyValue::Int(300)));
    assert_eq!(health.get("regen"), Some(&PropertyValue::Float(4.5)));
    assert_eq!(health.get("shield_tag"), None);

    let Some(hand) = resolved.node("captain/right_hand") else {
        panic!("captain/right_hand missing");
    };
    assert_eq!(hand.name, "CaptainBlaster");
    assert_eq!(hand.parent.as_deref(), Some("captain"));
    assert!(hand.tags.contains("upgraded"));
    assert!(!hand.tags.contains("equipment"));
    let Some(damage) = hand.components.get("Damage") else {
        panic!("Damage component from nested weapon prefab missing");
    };
    assert_eq!(damage.get("base"), Some(&PropertyValue::Int(60)));
    assert_eq!(damage.get("crit_mult"), Some(&PropertyValue::Float(1.5)));

    let Some(muzzle) = resolved.node("captain/right_hand/muzzle") else {
        panic!("nested prefab grandchild muzzle missing");
    };
    assert_eq!(muzzle.parent.as_deref(), Some("captain/right_hand"));
}

#[test]
fn ron_validation_produces_human_readable_diagnostics_for_parse_and_semantic_errors() {
    // 1. 解析阶段：未知字段给出精确行号、字段名与可执行修复建议。
    let bad_field_ron = r#"(
    schema_version: 1,
    scene_id: "levels/bad",
    name: "Bad",
    nodes: {},
    metadata: {},
    extra_typo: true,
)"#;
    let Err(parse_report) = SceneDocument::from_ron_str(bad_field_ron, "bad.scene.ron", None)
    else {
        panic!("expected unknown field error");
    };
    assert!(parse_report.contains_code("RON_UNKNOWN_FIELD"));
    let diag = &parse_report.diagnostics()[0];
    assert_eq!(diag.field_path.as_deref(), Some("extra_typo"));
    assert_eq!(diag.location.as_ref().map(|l| l.line), Some(7));
    let rendered = parse_report.render_human_readable();
    assert!(rendered.contains("bad.scene.ron:7:"));
    assert!(rendered.contains("hint:"));

    // 2. 语义阶段：悬空父节点、层级环路、退化四元数、缺失预制体一次性全量上报。
    let mut lib = PrefabLibrary::new();
    lib.insert(build_weapon_prefab());

    let mut broken = SceneDocument::new("levels/broken", "Broken");
    broken.schema_version = 99;

    let mut node_a = SceneNode::new("node_a", "A");
    node_a.parent = Some(String::from("node_b"));
    node_a.transform.rotation = [0.0, 0.0, 0.0, 0.0];
    broken.insert_node(node_a);

    let mut node_b = SceneNode::new("node_b", "B");
    node_b.parent = Some(String::from("node_a"));
    node_b.prefab = Some(PrefabInstance::new("prefabs/does_not_exist"));
    broken.insert_node(node_b);

    let mut orphan = SceneNode::new("orphan", "Orphan");
    orphan.parent = Some(String::from("ghost_parent"));
    broken.insert_node(orphan);

    let report = broken.validate("broken.scene.ron", None, Some(&lib));
    assert!(report.has_errors());
    assert!(report.contains_code("SCENE_SCHEMA_VERSION_TOO_NEW"));
    assert!(report.contains_code("SCENE_HIERARCHY_CYCLE"));
    assert!(report.contains_code("SCENE_DEGENERATE_ROTATION"));
    assert!(report.contains_code("PREFAB_MISSING_TEMPLATE"));
    assert!(report.contains_code("SCENE_DANGLING_PARENT"));
    assert!(report.error_count() >= 5);

    // 3. 嵌套预制体循环引用（P1 -> P2 -> P1）被拦截。
    let mut cycle_lib = PrefabLibrary::new();
    let mut p1_root = SceneNode::new("r1", "R1");
    p1_root.prefab = Some(PrefabInstance::new("prefabs/p2"));
    cycle_lib.insert(PrefabTemplate {
        schema_version: PREFAB_SCHEMA_VERSION,
        id: String::from("prefabs/p1"),
        name: String::from("P1"),
        root_node_id: String::from("r1"),
        nodes: BTreeMap::from([(String::from("r1"), p1_root)]),
        metadata: BTreeMap::new(),
    });
    let mut p2_root = SceneNode::new("r2", "R2");
    p2_root.prefab = Some(PrefabInstance::new("prefabs/p1"));
    cycle_lib.insert(PrefabTemplate {
        schema_version: PREFAB_SCHEMA_VERSION,
        id: String::from("prefabs/p2"),
        name: String::from("P2"),
        root_node_id: String::from("r2"),
        nodes: BTreeMap::from([(String::from("r2"), p2_root)]),
        metadata: BTreeMap::new(),
    });
    let cycle_report = cycle_lib.validate("cycle_lib");
    assert!(cycle_report.contains_code("PREFAB_CYCLE_DETECTED"));
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SceneDocV1 {
    schema_version: u32,
    scene_id: String,
    title: String,
    node_count: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SceneDocV2 {
    schema_version: u32,
    scene_id: String,
    name: String,
    node_count: u32,
    migrated_tag: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SceneDocV3 {
    schema_version: u32,
    scene_id: String,
    name: String,
    node_count: u32,
    migrated_tag: String,
    revision: u32,
}

#[test]
fn versioned_ron_document_migration_chain_and_dry_run_work_deterministically() {
    let mut registry = MigrationRegistry::new();
    registry
        .register_typed_named::<SceneDocV1, SceneDocV2, _>(1, "v1_to_v2_rename_title", |old| {
            Ok(SceneDocV2 {
                schema_version: 2,
                scene_id: old.scene_id,
                name: old.title,
                node_count: old.node_count,
                migrated_tag: String::from("from_v1"),
            })
        })
        .register_typed_named::<SceneDocV2, SceneDocV3, _>(2, "v2_to_v3_add_revision", |old| {
            Ok(SceneDocV3 {
                schema_version: 3,
                scene_id: old.scene_id,
                name: old.name,
                node_count: old.node_count,
                migrated_tag: old.migrated_tag,
                revision: 3,
            })
        });

    let migrator = RonDocumentMigrator::new(&registry, 3);
    let legacy_ron = r#"(
    schema_version: 1,
    scene_id: "levels/legacy_keep",
    title: "Legacy Keep",
    node_count: 14,
)"#;

    let Ok(dry_report) = migrator.dry_run_document(legacy_ron, "legacy_keep.scene.ron") else {
        panic!("dry_run_document must succeed");
    };
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.version_path, vec![1, 2, 3]);
    assert_eq!(dry_report.step_count(), 2);

    let Ok((upgraded, report)) =
        migrator.migrate_document::<SceneDocV3>(legacy_ron, "legacy_keep.scene.ron")
    else {
        panic!("migrate_document v1 -> v3 must succeed");
    };
    assert!(!report.dry_run);
    assert_eq!(report.final_digest, dry_report.final_digest);
    assert_eq!(
        upgraded,
        SceneDocV3 {
            schema_version: 3,
            scene_id: String::from("levels/legacy_keep"),
            name: String::from("Legacy Keep"),
            node_count: 14,
            migrated_tag: String::from("from_v1"),
            revision: 3,
        }
    );

    // 未来版本必须被拒绝并给出结构化诊断。
    let future_ron = r#"(
    schema_version: 7,
    scene_id: "levels/future",
)"#;
    let Err(future_report) = migrator.dry_run_document(future_ron, "future.scene.ron") else {
        panic!("future version must fail");
    };
    assert!(future_report.contains_code("SCHEMA_VERSION_TOO_NEW"));
}

#[test]
fn safe_slot_guardrails_migrate_recover_from_backup_and_never_wipe_corrupt_progress() {
    let Ok(temp_dir) = TempDir::new() else {
        panic!("failed to create TempDir");
    };
    let Ok(mut manager) = SaveSlotManager::new(temp_dir.path()) else {
        panic!("failed to initialize SaveSlotManager");
    };

    let mut id_gen = PersistentIdGenerator::new();
    let Some(pid) = id_gen.next_id() else {
        panic!("failed to allocate persistent id");
    };

    let v1_scene = SceneDocV1 {
        schema_version: 1,
        scene_id: String::from("levels/citadel"),
        title: String::from("Citadel"),
        node_count: 8,
    };
    let v1_save = SaveData::new(1, &id_gen, v1_scene);

    let v1_codec =
        SaveCodec::<SaveData<SceneDocV1>>::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);
    let preview_1 = SlotPreview {
        label: String::from("checkpoint_1"),
        playtime_ticks: 1200,
        saved_epoch_secs: 0,
        tags: BTreeMap::new(),
    };
    assert!(
        manager
            .save_slot("campaign_01", &v1_codec, &v1_save, &preview_1)
            .is_ok()
    );

    // 升级编解码器注册 v1 -> v2 迁移链，并以 v2 写入第二次存档，促成 v1 晋升为 .bak。
    let mut v2_codec = SaveCodec::<SaveData<SceneDocV2>>::new(
        2,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
    );
    v2_codec
        .migrations_mut()
        .register_typed_named::<SaveData<SceneDocV1>, SaveData<SceneDocV2>, _>(
            1,
            "scene_save_v1_to_v2",
            |old| {
                Ok(SaveData {
                    schema_version: 2,
                    next_persistent_id: old.next_persistent_id,
                    payload: SceneDocV2 {
                        schema_version: 2,
                        scene_id: old.payload.scene_id,
                        name: old.payload.title,
                        node_count: old.payload.node_count,
                        migrated_tag: String::from("slot_migrated"),
                    },
                })
            },
        );

    let v2_save = SaveData::new(
        2,
        &id_gen,
        SceneDocV2 {
            schema_version: 2,
            scene_id: String::from("levels/citadel"),
            name: String::from("Citadel Phase 2"),
            node_count: 16,
            migrated_tag: String::from("native_v2"),
        },
    );
    let preview_2 = SlotPreview {
        label: String::from("checkpoint_2"),
        playtime_ticks: 2400,
        saved_epoch_secs: 0,
        tags: BTreeMap::from([(String::from("pid"), pid.to_string())]),
    };
    assert!(
        manager
            .save_slot("campaign_01", &v2_codec, &v2_save, &preview_2)
            .is_ok()
    );

    // 破坏主档（模拟写入中断/磁盘位翻转），load_slot_with_diagnostics 应自动回退到 .bak 并完成 v1->v2 迁移，同时产出 Warning。
    let Ok(primary_path) = manager.primary_path("campaign_01") else {
        panic!("primary_path failed");
    };
    let Ok(backup_path) = manager.backup_path("campaign_01") else {
        panic!("backup_path failed");
    };
    let Ok(mut corrupted_primary) = fs::read(&primary_path) else {
        panic!("read primary failed");
    };
    if let Some(byte) = corrupted_primary.last_mut() {
        *byte ^= 0xff;
    }
    assert!(fs::write(&primary_path, &corrupted_primary).is_ok());

    let Ok(recovered) = load_slot_with_diagnostics(&manager, "campaign_01", &v2_codec) else {
        panic!("expected backup fallback recovery with migration");
    };
    assert!(recovered.recovered_from_backup());
    assert_eq!(recovered.outcome.source, ReadSource::BackupFallback);
    assert_eq!(recovered.outcome.loaded.migrated_from, Some(1));
    assert_eq!(recovered.outcome.loaded.data.payload.name, "Citadel");
    assert_eq!(
        recovered.outcome.loaded.data.payload.migrated_tag,
        "slot_migrated"
    );
    assert_eq!(recovered.diagnostics.warning_count(), 1);
    assert!(
        recovered
            .diagnostics
            .contains_code("SLOT_RECOVERED_FROM_BACKUP")
    );
    assert_eq!(
        recovered.diagnostics.diagnostics()[0].severity,
        DiagnosticSeverity::Warning
    );

    // 再破坏 .bak，验证双侧损坏返回结构化诊断且磁盘原文件保持原样不被静默清空。
    let corrupt_bak_bytes = b"corrupted_backup_payload";
    assert!(fs::write(&backup_path, corrupt_bak_bytes).is_ok());

    let Err(both_failed) = load_slot_with_diagnostics(&manager, "campaign_01", &v2_codec) else {
        panic!("expected diagnostic error when both primary and backup are corrupted");
    };
    assert!(both_failed.has_errors());
    assert!(both_failed.contains_code("SLOT_PRIMARY_AND_BACKUP_FAILED"));
    assert!(both_failed.render_human_readable().contains("hint:"));

    // 关键护栏：磁盘上原有坏档与备份均未被静默删除或覆盖。
    assert_eq!(fs::read(&primary_path).ok(), Some(corrupted_primary));
    assert_eq!(
        fs::read(&backup_path).ok(),
        Some(corrupt_bak_bytes.to_vec())
    );
}
