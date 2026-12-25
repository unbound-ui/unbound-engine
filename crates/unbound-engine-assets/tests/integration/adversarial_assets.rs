//! Adversarial integration test suite for `unbound-engine-assets`.
//!
//! Covers:
//! 1. 16-level deep nested prefab inheritance chain, sparse overrides, and Dev/Ship parity;
//! 2. Diamond dependency and cross-layer shortcut reverse invalidation topological ordering;
//! 3. Consecutive hot-reload half-write/corruption storms with atomic keep-old rollback;
//! 4. Incremental `ValidationMode::ShipCook` planning, BLAKE3 unchanged skipping, and byte-exact
//!    deterministic `CookReport` output;
//! 5. Duplicate `AssetUid` and dependency cycle interception (including isolated prefab cycles).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use unbound_engine_assets::{
    AssetDependencyGraph, AssetError, AssetIndex, AssetMeta, AssetRef, AssetReloadFailed,
    AssetReloaded, AssetServer, AssetUid, ComponentData, ComponentRegistry, CookEntryStatus,
    CookOptions, EntityBlueprint, FieldOverride, LoadState, LocalId, PrefabAsset, PrefabInstance,
    ScanOptions, SceneAsset, SerializedFieldValue, ValidationMode, cook_directory_incremental,
    cook_directory_incremental_to_bytes, cook_directory_to_bytes, meta_path_for,
    plan_incremental_ship_cook, validate_asset_directory,
};
use unbound_engine_core::{EventRegistry, Inspectable, Vec3, World};

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct UnitStats {
    #[inspect(min = 0.0, max = 1000.0, step = 0.5)]
    speed: f32,
    #[inspect(min = 1, max = 100000)]
    max_hp: i32,
    tag: String,
    spawn_offset: Vec3,
}

fn minimal_png_bytes(width: u32, height: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(24);
    bytes.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    bytes.extend_from_slice(&13_u32.to_be_bytes());
    bytes.extend_from_slice(b"IHDR");
    bytes.extend_from_slice(&width.to_be_bytes());
    bytes.extend_from_slice(&height.to_be_bytes());
    bytes
}

fn minimal_wav_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"RIFF");
    bytes.extend_from_slice(&4_u32.to_le_bytes());
    bytes.extend_from_slice(b"WAVE");
    bytes
}

fn write_meta_for(root: &Path, rel_path: &str) {
    let meta = AssetMeta::deterministic_for_path(rel_path);
    let text = meta.to_ron_pretty().expect("serialize meta");
    fs::write(meta_path_for(&root.join(rel_path)), text).expect("write meta");
}

#[test]
fn deep_16_level_nested_prefab_inheritance_and_reverse_invalidation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("prefabs")).expect("mkdir prefabs");
    fs::create_dir_all(src_dir.join("scenes")).expect("mkdir scenes");

    const DEPTH: usize = 16;
    let leaf_local_id = LocalId(9001);

    // Level 0 (leaf prefab): defines base UnitStats.
    let base_stats = UnitStats {
        speed: 12.5,
        max_hp: 100,
        tag: String::from("leaf_base"),
        spawn_offset: Vec3::new(0.0, 1.0, 0.0),
    };
    let mut leaf_components = BTreeMap::new();
    leaf_components.insert(
        String::from("UnitStats"),
        ComponentData::from_inspectable(&base_stats).expect("extract base stats"),
    );

    let mut level0 = PrefabAsset::new("level_00");
    level0.entities.push(EntityBlueprint {
        local_id: leaf_local_id,
        name: String::from("leaf_core"),
        parent: None,
        components: leaf_components,
    });
    let level0_rel = "prefabs/level_00.prefab.ron";
    fs::write(
        src_dir.join(level0_rel),
        level0.to_ron_pretty().expect("serialize level 0"),
    )
    .expect("write level 0");
    write_meta_for(&src_dir, level0_rel);

    let mut prefab_paths = vec![String::from(level0_rel)];

    // Levels 1..=15 nested sequentially to form a 16-level prefab inheritance chain.
    for level in 1..DEPTH {
        let prev_rel = format!("prefabs/level_{:02}.prefab.ron", level - 1);
        let curr_rel = format!("prefabs/level_{level:02}.prefab.ron");
        let mut prefab = PrefabAsset::new(format!("level_{level:02}"));
        let anchor_id = LocalId(100 + level as u64);
        prefab.entities.push(EntityBlueprint {
            local_id: anchor_id,
            name: format!("anchor_{level:02}"),
            parent: None,
            components: BTreeMap::new(),
        });

        let mut overrides = Vec::new();
        if level == 4 {
            overrides.push(FieldOverride {
                target: leaf_local_id,
                component: String::from("UnitStats"),
                field: String::from("tag"),
                value: SerializedFieldValue::String(String::from("tier_4_override")),
            });
        }
        if level == 10 {
            overrides.push(FieldOverride {
                target: leaf_local_id,
                component: String::from("UnitStats"),
                field: String::from("max_hp"),
                value: SerializedFieldValue::I32(420),
            });
        }

        prefab.nested_prefabs.push(PrefabInstance {
            instance_id: LocalId(200 + level as u64),
            name: format!("child_{:02}", level - 1),
            parent: Some(anchor_id),
            prefab: AssetRef::by_path(prev_rel),
            overrides,
        });

        fs::write(
            src_dir.join(&curr_rel),
            prefab.to_ron_pretty().expect("serialize nested prefab"),
        )
        .expect("write nested prefab");
        write_meta_for(&src_dir, &curr_rel);
        prefab_paths.push(curr_rel);
    }

    // Root scene instantiates level 15 and overrides spawn_offset while leaving speed inherited.
    let scene_rel = "scenes/deep_16.scene.ron";
    let mut scene = SceneAsset::new("deep_16_scene");
    scene.prefab_instances.push(PrefabInstance {
        instance_id: LocalId(1),
        name: String::from("root_chain"),
        parent: None,
        prefab: AssetRef::by_path(format!("prefabs/level_{:02}.prefab.ron", DEPTH - 1)),
        overrides: vec![FieldOverride {
            target: leaf_local_id,
            component: String::from("UnitStats"),
            field: String::from("spawn_offset"),
            value: SerializedFieldValue::Vec3([7.0, 8.0, 9.0]),
        }],
    });
    fs::write(
        src_dir.join(scene_rel),
        scene.to_ron_pretty().expect("serialize scene"),
    )
    .expect("write scene");
    write_meta_for(&src_dir, scene_rel);

    let mut server =
        AssetServer::from_dev_dir(&src_dir, ScanOptions::default()).expect("dev server");
    server
        .rebuild_dependency_graph()
        .expect("rebuild dependency graph");

    // Verify 16-level reverse invalidation order: level_01 -> ... -> level_15 -> scene.
    let leaf_uid = server
        .index()
        .get_by_path(level0_rel)
        .expect("leaf indexed")
        .uid;
    let scene_uid = server
        .index()
        .get_by_path(scene_rel)
        .expect("scene indexed")
        .uid;
    let affected = server
        .dependency_graph()
        .affected_dependents(leaf_uid)
        .expect("16-level chain must be acyclic");

    let mut expected_chain: Vec<AssetUid> = prefab_paths[1..]
        .iter()
        .map(|p| server.index().get_by_path(p).expect("prefab indexed").uid)
        .collect();
    expected_chain.push(scene_uid);
    assert_eq!(affected.len(), DEPTH);
    assert_eq!(affected, expected_chain);

    // Resolve and spawn into ECS World, checking sparse overrides and base inheritance.
    let mut registry = ComponentRegistry::new();
    registry.register_named::<UnitStats>("UnitStats");

    let resolved_v1 = server
        .load_and_resolve_scene(&AssetRef::by_path(scene_rel))
        .expect("resolve 16-level scene v1");
    assert_eq!(resolved_v1.entities.len(), DEPTH);
    let leaf_entity_desc = resolved_v1
        .entities
        .last()
        .expect("leaf entity must exist");
    assert_eq!(leaf_entity_desc.id_path.len(), DEPTH + 1);

    let mut world_v1 = World::new();
    let spawned_v1 = registry
        .spawn_scene(&mut world_v1, &resolved_v1)
        .expect("spawn v1");
    let leaf_stats_v1 = world_v1
        .get::<UnitStats>(*spawned_v1.last().expect("last entity"))
        .expect("leaf UnitStats v1");
    assert_eq!(leaf_stats_v1.speed, 12.5);
    assert_eq!(leaf_stats_v1.max_hp, 420);
    assert_eq!(leaf_stats_v1.tag, "tier_4_override");
    assert_eq!(leaf_stats_v1.spawn_offset, Vec3::new(7.0, 8.0, 9.0));

    // Mutate level_00: unoverridden speed propagates across all 16 levels; overrides stay intact.
    let updated_base = UnitStats {
        speed: 88.5,
        max_hp: 999,
        tag: String::from("leaf_base_v2"),
        spawn_offset: Vec3::new(-1.0, -2.0, -3.0),
    };
    level0.entities[0].components.insert(
        String::from("UnitStats"),
        ComponentData::from_inspectable(&updated_base).expect("extract v2"),
    );
    fs::write(
        src_dir.join(level0_rel),
        level0.to_ron_pretty().expect("serialize level 0 v2"),
    )
    .expect("write level 0 v2");

    server.set_reload_debounce_ms(0);
    server.poll_dev_changes(10).expect("poll v2");
    let reload = server.process_reloads(10, None);
    assert_eq!(reload.reloaded.len(), 1);
    assert_eq!(reload.reloaded[0].uid, leaf_uid);

    let resolved_v2 = server
        .load_and_resolve_scene(&AssetRef::by_path(scene_rel))
        .expect("resolve 16-level scene v2");
    let mut world_v2 = World::new();
    let spawned_v2 = registry
        .spawn_scene(&mut world_v2, &resolved_v2)
        .expect("spawn v2");
    let leaf_stats_v2 = world_v2
        .get::<UnitStats>(*spawned_v2.last().expect("last entity v2"))
        .expect("leaf UnitStats v2");
    assert_eq!(leaf_stats_v2.speed, 88.5);
    assert_eq!(leaf_stats_v2.max_hp, 420);
    assert_eq!(leaf_stats_v2.tag, "tier_4_override");
    assert_eq!(leaf_stats_v2.spawn_offset, Vec3::new(7.0, 8.0, 9.0));

    // ShipCook archive resolution must match Dev resolution identically.
    let pak_bytes = cook_directory_to_bytes(&src_dir, CookOptions::default()).expect("ship cook");
    let mut ship_server = AssetServer::from_ship_pack_bytes(pak_bytes).expect("ship server");
    let ship_resolved = ship_server
        .load_and_resolve_scene(&AssetRef::by_path(scene_rel))
        .expect("ship resolve 16-level scene");
    assert_eq!(ship_resolved, resolved_v2);
}

#[test]
fn diamond_dependency_reverse_invalidation_topological_order_and_dedup() {
    // 1. In-memory graph: insertion order independence, diamond dedup, and topological ordering.
    let leaf = AssetUid::from_path("prefabs/leaf.prefab.ron");
    let mid_left = AssetUid::from_path("prefabs/mid_left.prefab.ron");
    let mid_right = AssetUid::from_path("prefabs/mid_right.prefab.ron");
    let upper_merge = AssetUid::from_path("prefabs/upper_merge.prefab.ron");
    let top_scene = AssetUid::from_path("scenes/top.scene.ron");
    let unrelated = AssetUid::from_path("textures/unrelated.png");

    let edges_a = [
        (top_scene, upper_merge),
        (top_scene, leaf),
        (upper_merge, mid_left),
        (upper_merge, mid_right),
        (mid_left, leaf),
        (mid_right, leaf),
    ];
    let mut edges_b = edges_a;
    edges_b.reverse();

    let mut graph_a = AssetDependencyGraph::new();
    graph_a.register_node(unrelated);
    for (dep, target) in edges_a {
        graph_a.add_dependency(dep, target);
    }

    let mut graph_b = AssetDependencyGraph::new();
    graph_b.register_node(unrelated);
    for (dep, target) in edges_b {
        graph_b.add_dependency(dep, target);
    }

    let affected_a = graph_a
        .affected_dependents(leaf)
        .expect("diamond graph a should succeed");
    let affected_b = graph_b
        .affected_dependents(leaf)
        .expect("diamond graph b should succeed");
    assert_eq!(affected_a, affected_b);
    assert_eq!(affected_a.len(), 4);
    assert!(!affected_a.contains(&leaf));
    assert!(!affected_a.contains(&unrelated));

    let pos = |uid: AssetUid| -> usize {
        affected_a
            .iter()
            .position(|&x| x == uid)
            .expect("uid must appear in affected list")
    };
    assert!(pos(mid_left) < pos(upper_merge));
    assert!(pos(mid_right) < pos(upper_merge));
    assert!(pos(upper_merge) < pos(top_scene));

    let full_order = graph_a
        .invalidation_order(&[leaf])
        .expect("invalidation order");
    assert_eq!(full_order.len(), 5);
    assert_eq!(full_order[0], leaf);
    assert_eq!(&full_order[1..], affected_a.as_slice());

    // 2. Disk-extracted diamond graph from .prefab.ron and .scene.ron files.
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("prefabs")).expect("mkdir prefabs");
    fs::create_dir_all(src_dir.join("scenes")).expect("mkdir scenes");
    fs::create_dir_all(src_dir.join("textures")).expect("mkdir textures");

    let p_leaf = PrefabAsset::new("leaf");
    let mut p_left = PrefabAsset::new("mid_left");
    p_left.nested_prefabs.push(PrefabInstance {
        instance_id: LocalId(1),
        name: String::from("l_leaf"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/leaf.prefab.ron"),
        overrides: Vec::new(),
    });
    let mut p_right = PrefabAsset::new("mid_right");
    p_right.nested_prefabs.push(PrefabInstance {
        instance_id: LocalId(2),
        name: String::from("r_leaf"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/leaf.prefab.ron"),
        overrides: Vec::new(),
    });
    let mut p_merge = PrefabAsset::new("upper_merge");
    p_merge.nested_prefabs.push(PrefabInstance {
        instance_id: LocalId(3),
        name: String::from("use_left"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/mid_left.prefab.ron"),
        overrides: Vec::new(),
    });
    p_merge.nested_prefabs.push(PrefabInstance {
        instance_id: LocalId(4),
        name: String::from("use_right"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/mid_right.prefab.ron"),
        overrides: Vec::new(),
    });
    let mut s_top = SceneAsset::new("top");
    s_top.prefab_instances.push(PrefabInstance {
        instance_id: LocalId(5),
        name: String::from("merge_inst"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/upper_merge.prefab.ron"),
        overrides: Vec::new(),
    });
    s_top.prefab_instances.push(PrefabInstance {
        instance_id: LocalId(6),
        name: String::from("direct_leaf"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/leaf.prefab.ron"),
        overrides: Vec::new(),
    });

    fs::write(
        src_dir.join("prefabs/leaf.prefab.ron"),
        p_leaf.to_ron_pretty().expect("leaf"),
    )
    .expect("write leaf");
    fs::write(
        src_dir.join("prefabs/mid_left.prefab.ron"),
        p_left.to_ron_pretty().expect("left"),
    )
    .expect("write left");
    fs::write(
        src_dir.join("prefabs/mid_right.prefab.ron"),
        p_right.to_ron_pretty().expect("right"),
    )
    .expect("write right");
    fs::write(
        src_dir.join("prefabs/upper_merge.prefab.ron"),
        p_merge.to_ron_pretty().expect("merge"),
    )
    .expect("write merge");
    fs::write(
        src_dir.join("scenes/top.scene.ron"),
        s_top.to_ron_pretty().expect("top"),
    )
    .expect("write top");
    fs::write(
        src_dir.join("textures/unrelated.png"),
        minimal_png_bytes(8, 8),
    )
    .expect("write png");

    for rel in [
        "prefabs/leaf.prefab.ron",
        "prefabs/mid_left.prefab.ron",
        "prefabs/mid_right.prefab.ron",
        "prefabs/upper_merge.prefab.ron",
        "scenes/top.scene.ron",
        "textures/unrelated.png",
    ] {
        write_meta_for(&src_dir, rel);
    }

    let index = AssetIndex::scan_directory(
        &src_dir,
        ScanOptions {
            generate_missing_meta: false,
            validation_mode: ValidationMode::ShipCook,
        },
    )
    .expect("scan diamond dir");
    let disk_graph =
        AssetDependencyGraph::from_directory(&src_dir, &index).expect("build disk graph");
    let disk_affected = disk_graph
        .affected_dependents(leaf)
        .expect("disk diamond affected");
    assert_eq!(disk_affected, affected_a);
}

#[test]
fn hot_reload_consecutive_half_writes_and_corruptions_atomic_keep_old() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("scenes")).expect("mkdir scenes");
    let scene_rel = "scenes/stress.scene.ron";
    let scene_file = src_dir.join(scene_rel);

    let v1 = SceneAsset::new("stress_v1");
    fs::write(&scene_file, v1.to_ron_pretty().expect("v1")).expect("write v1");

    let mut server = AssetServer::from_dev_dir(
        &src_dir,
        ScanOptions {
            generate_missing_meta: true,
            validation_mode: ValidationMode::Dev,
        },
    )
    .expect("dev server");
    server.set_reload_debounce_ms(100);

    let mut events = EventRegistry::new();
    let handle = server
        .load_by_path::<SceneAsset>(scene_rel)
        .expect("load v1");
    assert_eq!(server.asset_version(handle), Some(1));
    assert_eq!(
        server.get(handle).map(|s| s.name.as_str()),
        Some("stress_v1")
    );

    // 5 consecutive rounds of distinct corrupt/half-written payloads exhausting 50/100/200ms.
    let corrupt_payloads: [&[u8]; 5] = [
        b"",
        b"SceneAsset(version: 1, name: \"half_cut\"",
        &[0xff, 0xfe, 0x00, 0x80],
        b"(version: 1, name: \"rogue\", entities: [], prefab_instances: [], unknown_field: 1)",
        b"(version: 99, name: \"future_ver\", entities: [], prefab_instances: [])",
    ];

    let mut now_ms: u64 = 1000;
    for (round, payload) in corrupt_payloads.iter().enumerate() {
        fs::write(&scene_file, payload).expect("write corrupt payload");
        server.notify_path_changed(scene_rel, now_ms);

        now_ms += 100;
        let r0 = server.process_reloads(now_ms, Some(&mut events));
        assert_eq!(r0.retries_scheduled, 1);
        assert!(r0.failed.is_empty());

        now_ms += 50;
        let r1 = server.process_reloads(now_ms, Some(&mut events));
        assert_eq!(r1.retries_scheduled, 1);
        assert!(r1.failed.is_empty());

        now_ms += 100;
        let r2 = server.process_reloads(now_ms, Some(&mut events));
        assert_eq!(r2.retries_scheduled, 1);
        assert!(r2.failed.is_empty());

        now_ms += 200;
        let r3 = server.process_reloads(now_ms, Some(&mut events));
        assert_eq!(r3.failed.len(), 1);
        assert_eq!(r3.failed[0].kept_version, 1);
        assert_eq!(r3.retries_scheduled, 0);
        assert_eq!(server.asset_version(handle), Some(1));
        assert_eq!(
            server.get(handle).map(|s| s.name.as_str()),
            Some("stress_v1")
        );
        assert!(matches!(
            server.load_state(handle),
            LoadState::Failed {
                kept_version: 1,
                ..
            }
        ));
        assert_eq!(events.read::<AssetReloadFailed>().len(), round + 1);
        now_ms += 500;
    }

    // Recovery right before the final 200ms retry expires commits v2 atomically.
    fs::write(&scene_file, "SceneAsset(version: 1, name: \"half_recover\"").expect("write half");
    server.notify_path_changed(scene_rel, now_ms);
    now_ms += 100;
    assert_eq!(
        server
            .process_reloads(now_ms, Some(&mut events))
            .retries_scheduled,
        1
    );
    now_ms += 50;
    assert_eq!(
        server
            .process_reloads(now_ms, Some(&mut events))
            .retries_scheduled,
        1
    );
    now_ms += 100;
    assert_eq!(
        server
            .process_reloads(now_ms, Some(&mut events))
            .retries_scheduled,
        1
    );

    let v2 = SceneAsset::new("stress_v2_recovered");
    fs::write(&scene_file, v2.to_ron_pretty().expect("v2")).expect("write v2");
    now_ms += 200;
    let recovered = server.process_reloads(now_ms, Some(&mut events));
    assert_eq!(recovered.reloaded.len(), 1);
    assert_eq!(recovered.reloaded[0].new_version, 2);
    assert!(recovered.failed.is_empty());
    assert_eq!(server.asset_version(handle), Some(2));
    assert_eq!(
        server.get(handle).map(|s| s.name.as_str()),
        Some("stress_v2_recovered")
    );
    assert_eq!(server.load_state(handle), LoadState::Loaded { version: 2 });
    assert_eq!(events.read::<AssetReloaded>().len(), 1);

    // Subsequent permanent corruption preserves v2 rather than reverting or clearing.
    fs::write(&scene_file, [0xff_u8, 0x00, 0xfe]).expect("corrupt after v2");
    now_ms += 100;
    server.notify_path_changed(scene_rel, now_ms);
    for step in [100_u64, 50, 100] {
        now_ms += step;
        assert_eq!(
            server
                .process_reloads(now_ms, Some(&mut events))
                .retries_scheduled,
            1
        );
    }
    now_ms += 200;
    let post_v2_fail = server.process_reloads(now_ms, Some(&mut events));
    assert_eq!(post_v2_fail.failed.len(), 1);
    assert_eq!(post_v2_fail.failed[0].kept_version, 2);
    assert_eq!(server.asset_version(handle), Some(2));
    assert_eq!(
        server.get(handle).map(|s| s.name.as_str()),
        Some("stress_v2_recovered")
    );
}

#[test]
fn incremental_ship_cook_skips_unchanged_and_is_byte_deterministic() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("prefabs")).expect("mkdir prefabs");
    fs::create_dir_all(src_dir.join("scenes")).expect("mkdir scenes");
    fs::create_dir_all(src_dir.join("textures")).expect("mkdir textures");
    fs::create_dir_all(src_dir.join("audio")).expect("mkdir audio");
    fs::create_dir_all(src_dir.join("config")).expect("mkdir config");

    let mut leaf = PrefabAsset::new("leaf_v1");
    leaf.entities.push(EntityBlueprint {
        local_id: LocalId(10),
        name: String::from("body"),
        parent: None,
        components: BTreeMap::new(),
    });
    let mut mid = PrefabAsset::new("mid_v1");
    mid.nested_prefabs.push(PrefabInstance {
        instance_id: LocalId(20),
        name: String::from("leaf_inst"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/leaf.prefab.ron"),
        overrides: Vec::new(),
    });
    let mut scene = SceneAsset::new("main_scene");
    scene.prefab_instances.push(PrefabInstance {
        instance_id: LocalId(30),
        name: String::from("mid_inst"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/mid.prefab.ron"),
        overrides: Vec::new(),
    });

    fs::write(
        src_dir.join("prefabs/leaf.prefab.ron"),
        leaf.to_ron_pretty().expect("leaf"),
    )
    .expect("write leaf");
    fs::write(
        src_dir.join("prefabs/mid.prefab.ron"),
        mid.to_ron_pretty().expect("mid"),
    )
    .expect("write mid");
    fs::write(
        src_dir.join("scenes/main.scene.ron"),
        scene.to_ron_pretty().expect("scene"),
    )
    .expect("write scene");
    fs::write(
        src_dir.join("textures/albedo.png"),
        minimal_png_bytes(32, 32),
    )
    .expect("write png");
    fs::write(src_dir.join("audio/hit.wav"), minimal_wav_bytes()).expect("write wav");
    fs::write(src_dir.join("config/rules.ron"), "(max_players: 4)").expect("write ron");

    for rel in [
        "prefabs/leaf.prefab.ron",
        "prefabs/mid.prefab.ron",
        "scenes/main.scene.ron",
        "textures/albedo.png",
        "audio/hit.wav",
        "config/rules.ron",
    ] {
        write_meta_for(&src_dir, rel);
    }

    // 1. Baseline cook (no previous_ubpk).
    let (v1_bytes, v1_report) =
        cook_directory_incremental_to_bytes(&src_dir, None, CookOptions::default())
            .expect("baseline incremental cook");
    let full_v1 = cook_directory_to_bytes(&src_dir, CookOptions::default()).expect("full v1");
    assert_eq!(v1_bytes, full_v1);
    assert_eq!(v1_report.asset_count, 6);
    assert_eq!(v1_report.cooked_count, 6);
    assert_eq!(v1_report.skipped_unchanged_count, 0);
    assert_eq!(v1_report.removed_count, 0);
    assert!(
        v1_report
            .entries
            .iter()
            .all(|e| e.status == CookEntryStatus::Added)
    );

    // 2. No-op incremental cook skips all 6 assets and produces byte-identical reports.
    let noop_plan = plan_incremental_ship_cook(&src_dir, Some(&v1_bytes), CookOptions::default())
        .expect("noop plan");
    assert!(noop_plan.is_noop());
    assert!(noop_plan.to_cook.is_empty());
    assert_eq!(noop_plan.skipped_unchanged.len(), 6);

    let (noop_bytes_a, noop_report_a) =
        cook_directory_incremental_to_bytes(&src_dir, Some(&v1_bytes), CookOptions::default())
            .expect("noop cook a");
    let (noop_bytes_b, noop_report_b) =
        cook_directory_incremental_to_bytes(&src_dir, Some(&v1_bytes), CookOptions::default())
            .expect("noop cook b");
    assert_eq!(noop_bytes_a, v1_bytes);
    assert_eq!(noop_bytes_a, noop_bytes_b);
    assert_eq!(noop_report_a, noop_report_b);
    assert_eq!(
        noop_report_a.to_deterministic_ron().expect("ron a"),
        noop_report_b.to_deterministic_ron().expect("ron b")
    );
    assert_eq!(noop_report_a.cooked_count, 0);
    assert_eq!(noop_report_a.skipped_unchanged_count, 6);

    // 3. Mutate leaf prefab: leaf rebuilt, mid + scene invalidated, 3 unrelated assets skipped.
    leaf.name = String::from("leaf_v2");
    fs::write(
        src_dir.join("prefabs/leaf.prefab.ron"),
        leaf.to_ron_pretty().expect("leaf v2"),
    )
    .expect("write leaf v2");

    let plan_v2 = plan_incremental_ship_cook(&src_dir, Some(&v1_bytes), CookOptions::default())
        .expect("plan v2");
    assert!(!plan_v2.is_noop());
    assert_eq!(plan_v2.to_cook.len(), 3);
    assert_eq!(plan_v2.skipped_unchanged.len(), 3);

    let (v2_bytes, v2_report) =
        cook_directory_incremental_to_bytes(&src_dir, Some(&v1_bytes), CookOptions::default())
            .expect("incremental cook v2");
    let full_v2 = cook_directory_to_bytes(&src_dir, CookOptions::default()).expect("full v2");
    assert_eq!(v2_bytes, full_v2);
    assert_eq!(v2_report.cooked_count, 3);
    assert_eq!(v2_report.skipped_unchanged_count, 3);
    assert_eq!(v2_report.removed_count, 0);

    let status_of = |path: &str| -> CookEntryStatus {
        v2_report
            .entries
            .iter()
            .find(|e| e.path == path)
            .expect("entry must exist")
            .status
    };
    assert_eq!(
        status_of("prefabs/leaf.prefab.ron"),
        CookEntryStatus::Rebuilt
    );
    assert_eq!(
        status_of("prefabs/mid.prefab.ron"),
        CookEntryStatus::DependencyInvalidated
    );
    assert_eq!(
        status_of("scenes/main.scene.ron"),
        CookEntryStatus::DependencyInvalidated
    );
    assert_eq!(
        status_of("textures/albedo.png"),
        CookEntryStatus::SkippedUnchanged
    );
    assert_eq!(
        status_of("audio/hit.wav"),
        CookEntryStatus::SkippedUnchanged
    );
    assert_eq!(
        status_of("config/rules.ron"),
        CookEntryStatus::SkippedUnchanged
    );

    // 4. Mixed addition + removal via disk-backed incremental cook API.
    let pak_v2 = dir.path().join("dist/v2.ubpk");
    fs::create_dir_all(dir.path().join("dist")).expect("mkdir dist");
    fs::write(&pak_v2, &v2_bytes).expect("write pak_v2");

    fs::remove_file(src_dir.join("audio/hit.wav")).expect("rm wav");
    fs::remove_file(meta_path_for(&src_dir.join("audio/hit.wav"))).expect("rm wav meta");
    fs::write(src_dir.join("config/extra.ron"), "(bonus: true)").expect("write extra");
    write_meta_for(&src_dir, "config/extra.ron");

    let pak_v3 = dir.path().join("dist/v3.ubpk");
    let v3_report =
        cook_directory_incremental(&src_dir, &pak_v3, Some(&pak_v2), CookOptions::default())
            .expect("disk incremental v3");
    assert_eq!(v3_report.asset_count, 6);
    assert_eq!(v3_report.cooked_count, 1);
    assert_eq!(v3_report.skipped_unchanged_count, 5);
    assert_eq!(v3_report.removed_count, 1);
    let disk_v3_bytes = fs::read(&pak_v3).expect("read pak_v3");
    let full_v3 = cook_directory_to_bytes(&src_dir, CookOptions::default()).expect("full v3");
    assert_eq!(disk_v3_bytes, full_v3);
}

#[test]
fn duplicate_uid_and_dependency_cycles_are_strictly_intercepted() {
    // 1. Graph-level lasso cycle detection: Entry -> A -> B -> C -> A.
    let entry = AssetUid::from_u128(1);
    let a = AssetUid::from_u128(2);
    let b = AssetUid::from_u128(3);
    let c = AssetUid::from_u128(4);

    let mut lasso = AssetDependencyGraph::new();
    lasso.add_dependency(entry, a);
    lasso.add_dependency(a, b);
    lasso.add_dependency(b, c);
    lasso.add_dependency(c, a);

    let cycle_err = lasso
        .validate_acyclic()
        .expect_err("lasso cycle must be rejected");
    let AssetError::DependencyCycle { chain } = cycle_err else {
        panic!("expected DependencyCycle, got {cycle_err:?}");
    };
    assert_eq!(chain.first(), chain.last());
    assert_eq!(chain.len(), 4);
    assert!(!chain.contains(&entry));
    assert!(matches!(
        lasso.affected_dependents(b),
        Err(AssetError::DependencyCycle { .. })
    ));

    // 2. Isolated 3-node prefab cycle with no referencing scene must be blocked in ShipCook.
    let dir = tempfile::tempdir().expect("tempdir");
    let cycle_dir = dir.path().join("isolated_cycle");
    fs::create_dir_all(cycle_dir.join("prefabs")).expect("mkdir prefabs");

    for (curr, next) in [
        ("prefabs/p1.prefab.ron", "prefabs/p2.prefab.ron"),
        ("prefabs/p2.prefab.ron", "prefabs/p3.prefab.ron"),
        ("prefabs/p3.prefab.ron", "prefabs/p1.prefab.ron"),
    ] {
        let mut prefab = PrefabAsset::new(curr);
        prefab.nested_prefabs.push(PrefabInstance {
            instance_id: LocalId(1),
            name: String::from("next"),
            parent: None,
            prefab: AssetRef::by_path(next),
            overrides: Vec::new(),
        });
        fs::write(
            cycle_dir.join(curr),
            prefab.to_ron_pretty().expect("serialize cycle prefab"),
        )
        .expect("write cycle prefab");
        write_meta_for(&cycle_dir, curr);
    }

    assert!(matches!(
        plan_incremental_ship_cook(&cycle_dir, None, CookOptions::default()),
        Err(AssetError::DependencyCycle { .. })
    ));
    assert!(matches!(
        cook_directory_incremental_to_bytes(&cycle_dir, None, CookOptions::default()),
        Err(AssetError::DependencyCycle { .. })
    ));
    assert!(matches!(
        cook_directory_to_bytes(&cycle_dir, CookOptions::default()),
        Err(AssetError::ValidationFailed { .. })
    ));
    assert!(matches!(
        validate_asset_directory(&cycle_dir, ValidationMode::ShipCook),
        Err(AssetError::ValidationFailed { .. })
    ));

    // 3. Duplicate AssetUid must be strictly rejected across full and incremental ShipCook.
    let dup_dir = dir.path().join("dup_uid");
    fs::create_dir_all(dup_dir.join("config")).expect("mkdir config");
    fs::write(dup_dir.join("config/a.ron"), "(v: 1)").expect("write a");
    fs::write(dup_dir.join("config/b.ron"), "(v: 2)").expect("write b");
    let shared_meta = AssetMeta::deterministic_for_path("config/a.ron")
        .to_ron_pretty()
        .expect("meta");
    fs::write(dup_dir.join("config/a.ron.meta"), &shared_meta).expect("meta a");
    fs::write(dup_dir.join("config/b.ron.meta"), &shared_meta).expect("meta b");

    assert!(matches!(
        plan_incremental_ship_cook(&dup_dir, None, CookOptions::default()),
        Err(AssetError::DuplicateUid { .. })
    ));
    assert!(matches!(
        cook_directory_incremental_to_bytes(&dup_dir, None, CookOptions::default()),
        Err(AssetError::DuplicateUid { .. })
    ));
    assert!(matches!(
        cook_directory_to_bytes(&dup_dir, CookOptions::default()),
        Err(AssetError::DuplicateUid { .. })
    ));
}
