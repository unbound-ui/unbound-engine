use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::SerializedFieldValue;
use unbound_engine_core::{EngineApp, Inspectable, Vec3, set_parent};
use unbound_engine_inspector::{
    ActiveStateFilter, ComponentChangeKind, ComponentFilterMode, EntityName, EntityQuery,
    HeadlessInspector, HierarchyDetachmentReason, InspectorComponentRegistry, PropertyChangeKind,
    SceneEntityQuery, SceneEntityRecord, SceneEntitySortKey, SceneHierarchyAnomaly,
    SceneHierarchyIndex, SceneHierarchyViewModel, SceneSnapshotDiffReport, SceneSortDirection,
    SceneSortSpec, TagFilterMode, VisibilityStateFilter, canonical_field_value_eq,
    diff_scene_snapshots, diff_scene_snapshots_with_ticks, diff_world_summary_scenes,
};

fn build_sample_records() -> Vec<SceneEntityRecord> {
    vec![
        SceneEntityRecord::new(100, "WorldRoot")
            .with_tags(["root", "scene"])
            .with_field(
                "Transform",
                "position",
                SerializedFieldValue::Vec3([0.0, 0.0, 0.0]),
            )
            .with_field("Transform", "scale", SerializedFieldValue::F32(1.0)),
        SceneEntityRecord::new(200, "PlayerRig")
            .with_parent(Some(100))
            .with_tags(["actor", "player"])
            .with_field(
                "Transform",
                "position",
                SerializedFieldValue::Vec3([1.0, 0.0, 2.0]),
            )
            .with_field("Health", "hp", SerializedFieldValue::I32(100))
            .with_field("Health", "max_hp", SerializedFieldValue::I32(100))
            .with_field("Motor", "speed", SerializedFieldValue::F32(6.5)),
        SceneEntityRecord::new(201, "PlayerCamera")
            .with_parent(Some(200))
            .with_tags(["camera", "player"])
            .with_field(
                "Transform",
                "position",
                SerializedFieldValue::Vec3([0.0, 2.0, -4.0]),
            )
            .with_field("Camera", "fov", SerializedFieldValue::F32(60.0)),
        SceneEntityRecord::new(202, "PlayerWeapon")
            .with_parent(Some(200))
            .with_hidden(true)
            .with_tags(["equipment", "player"])
            .with_field(
                "Transform",
                "position",
                SerializedFieldValue::Vec3([0.5, 1.0, 0.2]),
            )
            .with_field("Weapon", "damage", SerializedFieldValue::U32(25)),
        SceneEntityRecord::new(300, "EnemyGroup")
            .with_parent(Some(100))
            .with_active(false)
            .with_tags(["enemy", "group"])
            .with_field(
                "Transform",
                "position",
                SerializedFieldValue::Vec3([10.0, 0.0, 0.0]),
            ),
        SceneEntityRecord::new(301, "EnemyScout")
            .with_parent(Some(300))
            .with_tags(["actor", "enemy"])
            .with_field(
                "Transform",
                "position",
                SerializedFieldValue::Vec3([11.0, 0.0, 1.0]),
            )
            .with_field("Health", "hp", SerializedFieldValue::I32(40))
            .with_field("Motor", "speed", SerializedFieldValue::F32(4.0)),
        SceneEntityRecord::new(302, "EnemyBoss")
            .with_parent(Some(300))
            .with_tags(["actor", "enemy", "boss"])
            .with_field(
                "Transform",
                "position",
                SerializedFieldValue::Vec3([12.0, 0.0, -2.0]),
            )
            .with_field("Health", "hp", SerializedFieldValue::I32(500)),
        SceneEntityRecord::new(400, "AudioListener")
            .with_tags(["audio"])
            .with_field("Audio", "volume", SerializedFieldValue::F32(0.8)),
    ]
}

#[test]
fn scene_hierarchy_builds_tree_depths_subtree_stats_and_expanded_rows() {
    let index = SceneHierarchyIndex::from_records(build_sample_records());
    assert_eq!(index.len(), 8);
    assert!(index.detect_anomalies().is_empty());

    let roots = index.build_tree();
    assert_eq!(roots.len(), 2);
    // Roots sorted deterministically by name: AudioListener, WorldRoot.
    assert_eq!(roots[0].entity_bits, 400);
    assert_eq!(roots[0].hierarchy_path, "/AudioListener");
    assert_eq!(roots[0].depth, 0);
    assert_eq!(roots[0].subtree_entity_count, 1);

    let world = &roots[1];
    assert_eq!(world.entity_bits, 100);
    assert_eq!(world.hierarchy_path, "/WorldRoot");
    assert_eq!(world.direct_child_count, 2);
    assert_eq!(world.descendant_count, 6);
    assert_eq!(world.subtree_entity_count, 7);
    assert_eq!(world.max_subtree_depth, 2);

    let enemy_scout = world.find_entity(301).expect("EnemyScout in tree");
    assert_eq!(enemy_scout.depth, 2);
    assert_eq!(
        enemy_scout.hierarchy_path,
        "/WorldRoot/EnemyGroup/EnemyScout"
    );
    assert!(enemy_scout.active);
    assert!(!enemy_scout.effective_active);

    let stats = index.subtree_stats(200).expect("PlayerRig subtree stats");
    assert_eq!(stats.depth, 1);
    assert_eq!(stats.direct_child_count, 2);
    assert_eq!(stats.descendant_count, 2);
    assert_eq!(stats.subtree_entity_count, 3);
    assert_eq!(stats.max_subtree_depth, 2);
    assert_eq!(index.node_depth(201), Some(2));
    assert_eq!(
        index.hierarchy_path(202).as_deref(),
        Some("/WorldRoot/PlayerRig/PlayerWeapon")
    );

    // Collapsed by default: only roots visible.
    let collapsed = index.build_expanded_rows(&BTreeSet::new());
    let collapsed_ids: Vec<u64> = collapsed.iter().map(|row| row.entity_bits).collect();
    assert_eq!(collapsed_ids, vec![400, 100]);
    assert!(!collapsed[0].has_children);
    assert!(collapsed[1].has_children);
    assert!(!collapsed[1].expanded);

    // Expand WorldRoot and PlayerRig only: EnemyGroup stays collapsed.
    let expanded = index.build_expanded_rows(&BTreeSet::from([100, 200]));
    let expanded_ids: Vec<u64> = expanded.iter().map(|row| row.entity_bits).collect();
    assert_eq!(expanded_ids, vec![400, 100, 300, 200, 201, 202]);

    // Expand all: deterministic pre-order traversal.
    let all_rows = index.build_all_expanded_rows();
    let all_ids: Vec<u64> = all_rows.iter().map(|row| row.entity_bits).collect();
    assert_eq!(all_ids, vec![400, 100, 300, 302, 301, 200, 201, 202]);
}

#[test]
fn scene_hierarchy_detects_dangling_self_and_multi_node_parent_cycles_deterministically() {
    let records = vec![
        SceneEntityRecord::new(50, "DanglingLeaf").with_parent(Some(9999)),
        SceneEntityRecord::new(60, "SelfLoop").with_parent(Some(60)),
        SceneEntityRecord::new(30, "CycleC").with_parent(Some(10)),
        SceneEntityRecord::new(10, "CycleA").with_parent(Some(20)),
        SceneEntityRecord::new(20, "CycleB").with_parent(Some(30)),
        SceneEntityRecord::new(40, "AttachedToCycle").with_parent(Some(20)),
    ];

    let index = SceneHierarchyIndex::from_records(records.clone());
    let anomalies = index.detect_anomalies();
    assert_eq!(
        anomalies,
        vec![
            SceneHierarchyAnomaly::DanglingParent {
                entity_bits: 50,
                missing_parent_bits: 9999,
            },
            SceneHierarchyAnomaly::SelfParent { entity_bits: 60 },
            SceneHierarchyAnomaly::CyclicParent {
                anchor_entity_bits: 10,
                cycle_member_bits: vec![10, 20, 30],
            },
        ]
    );
    assert!(anomalies[0].is_dangling());
    assert!(anomalies[1].is_cycle());
    assert!(anomalies[2].is_cycle());

    // All 6 entities must appear exactly once in the built tree with zero infinite recursion.
    let all_rows = index.build_all_expanded_rows();
    assert_eq!(all_rows.len(), 6);
    let unique_ids: BTreeSet<u64> = all_rows.iter().map(|row| row.entity_bits).collect();
    assert_eq!(unique_ids, BTreeSet::from([10, 20, 30, 40, 50, 60]));

    let roots = index.build_tree();
    let cycle_root = roots
        .iter()
        .find(|n| n.entity_bits == 10)
        .expect("canonical cycle anchor 10 is detached root");
    assert_eq!(
        cycle_root.detached_reason,
        Some(HierarchyDetachmentReason::CyclicParent)
    );
    assert_eq!(cycle_root.subtree_entity_count, 4);
    assert!(cycle_root.find_entity(40).is_some());

    let dangling_root = roots
        .iter()
        .find(|n| n.entity_bits == 50)
        .expect("dangling node is detached root");
    assert_eq!(
        dangling_root.detached_reason,
        Some(HierarchyDetachmentReason::DanglingParent)
    );

    let self_root = roots
        .iter()
        .find(|n| n.entity_bits == 60)
        .expect("self-parent node is detached root");
    assert_eq!(
        self_root.detached_reason,
        Some(HierarchyDetachmentReason::SelfParent)
    );

    // Reversed input order must yield identical anomalies, tree, and digest.
    let reversed: Vec<SceneEntityRecord> = records.into_iter().rev().collect();
    let index_rev = SceneHierarchyIndex::from_records(reversed);
    assert_eq!(index_rev.detect_anomalies(), anomalies);
    assert_eq!(index_rev.build_tree(), roots);
    assert_eq!(index_rev.content_digest_hex(), index.content_digest_hex());
}

#[test]
fn scene_hierarchy_composite_filter_and_multi_key_sort_with_strict_tie_break() {
    let index = SceneHierarchyIndex::from_records(build_sample_records());

    // Component intersection (AllOf) + tag filter + active/effective_active.
    let q_all = SceneEntityQuery::new()
        .with_components(["Health", "Motor"])
        .with_component_mode(ComponentFilterMode::AllOf)
        .with_tag("actor")
        .with_active_filter(ActiveStateFilter::EffectiveActiveOnly);
    let view_all = index.query(&q_all);
    assert_eq!(view_all.matched_entity_count, 1);
    assert_eq!(view_all.matched_entities[0].entity_bits, 200);

    // Component union (AnyOf) + depth range + name prefix.
    let q_any = SceneEntityQuery::new()
        .with_components(["Camera", "Weapon"])
        .with_component_mode(ComponentFilterMode::AnyOf)
        .with_name_prefix("player")
        .with_depth_range(2, 2);
    let view_any = index.query(&q_any);
    let any_ids: Vec<u64> = view_any
        .matched_entities
        .iter()
        .map(|row| row.entity_bits)
        .collect();
    assert_eq!(any_ids, vec![201, 202]);

    // Visibility filter (HiddenOnly) + path prefix.
    let q_hidden = SceneEntityQuery::new()
        .with_visibility_filter(VisibilityStateFilter::HiddenOnly)
        .with_path_prefix("/WorldRoot/PlayerRig");
    let view_hidden = index.query(&q_hidden);
    assert_eq!(view_hidden.matched_entity_count, 1);
    assert_eq!(view_hidden.matched_entities[0].entity_bits, 202);

    // Tag union (AnyOf) + name keyword + multi-key sort (Depth asc, ComponentCount desc).
    let q_multi = SceneEntityQuery::new()
        .with_tags(["enemy", "player"])
        .with_tag_mode(TagFilterMode::AnyOf)
        .with_name_contains("e")
        .with_sort(SceneSortSpec::asc(SceneEntitySortKey::Depth))
        .then_sort(SceneSortSpec::desc(SceneEntitySortKey::ComponentCount))
        .then_sort(SceneSortSpec::asc(SceneEntitySortKey::Name));
    let view_multi = index.query(&q_multi);
    // Depth 1: PlayerRig (3 comps), EnemyGroup (1 comp)
    // Depth 2: EnemyScout (3 comps), EnemyBoss (2 comps), PlayerCamera (2 comps), PlayerWeapon (2 comps)
    let multi_ids: Vec<u64> = view_multi
        .matched_entities
        .iter()
        .map(|row| row.entity_bits)
        .collect();
    assert_eq!(multi_ids, vec![200, 300, 301, 302, 201, 202]);

    // Strict entity_bits tie-break when primary sort keys tie.
    let tie_index = SceneHierarchyIndex::from_records(vec![
        SceneEntityRecord::new(30, "SameName"),
        SceneEntityRecord::new(10, "SameName"),
        SceneEntityRecord::new(20, "SameName"),
    ]);
    let tie_view = tie_index.query(&SceneEntityQuery::new().with_sort(SceneSortSpec {
        key: SceneEntitySortKey::Name,
        direction: SceneSortDirection::Descending,
    }));
    let tie_ids: Vec<u64> = tie_view
        .matched_entities
        .iter()
        .map(|row| row.entity_bits)
        .collect();
    assert_eq!(tie_ids, vec![10, 20, 30]);

    // JSON / RON serialization round-trip and summary text.
    let json = view_multi.to_json().expect("view model json");
    let from_json = SceneHierarchyViewModel::from_json(&json).expect("view model from json");
    assert_eq!(from_json, view_multi);

    let ron = view_multi.to_ron().expect("view model ron");
    let from_ron = SceneHierarchyViewModel::from_ron(&ron).expect("view model from ron");
    assert_eq!(from_ron, view_multi);

    let summary = view_multi.to_summary_text();
    assert!(summary.contains("SceneHierarchyViewModel matched=6/8"));
    assert!(summary.contains(&view_multi.content_digest_hex));
}

#[test]
fn scene_snapshot_diff_tracks_entity_reparent_component_and_field_changes_deterministically() {
    let before = SceneHierarchyIndex::from_records(build_sample_records());

    // Identical snapshots produce empty diff.
    let empty_diff = diff_scene_snapshots(&before, &before);
    assert!(empty_diff.is_empty());
    assert_eq!(empty_diff.total_change_count(), 0);

    // Build mutated "after" snapshot:
    // - Remove entity 400 (AudioListener)
    // - Add entity 500 (NewLoot) under WorldRoot (100)
    // - Reparent entity 202 (PlayerWeapon) from 200 to 100
    // - Update entity 200 (PlayerRig):
    //   * metadata: add tag "buffed", remove tag "actor"
    //   * Health.hp: 100 -> 85 (Modified)
    //   * Health.shield: added 50 (Added)
    //   * Health.max_hp: removed (Removed)
    //   * Motor component removed
    //   * Buff component added
    // - Update entity 100 (WorldRoot): Transform.position [0.0, 0.0, 0.0] -> [-0.0, 0.0, 0.0]
    //   (must canonicalize to equal and NOT produce a false diff!)
    let mut after = before.clone();
    let _ = after.remove(400);
    let _ = after.upsert(
        SceneEntityRecord::new(500, "NewLoot")
            .with_parent(Some(100))
            .with_field("Loot", "gold", SerializedFieldValue::U32(42)),
    );

    let mut weapon = after.get(202).expect("PlayerWeapon").clone();
    weapon.parent_bits = Some(100);
    let _ = after.upsert(weapon);

    let mut player = after.get(200).expect("PlayerRig").clone();
    player.tags.remove("actor");
    player.tags.insert("buffed".to_owned());
    player.components.remove("Motor");
    if let Some(health) = player.components.get_mut("Health") {
        health.insert("hp".to_owned(), SerializedFieldValue::I32(85));
        health.remove("max_hp");
        health.insert("shield".to_owned(), SerializedFieldValue::I32(50));
    }
    let mut buff_fields = BTreeMap::new();
    buff_fields.insert(
        "kind".to_owned(),
        SerializedFieldValue::Enum {
            variant: "Haste".to_owned(),
            fields: BTreeMap::from([("multiplier".to_owned(), SerializedFieldValue::F32(1.5))]),
        },
    );
    player.components.insert("Buff".to_owned(), buff_fields);
    let _ = after.upsert(player);

    let mut root = after.get(100).expect("WorldRoot").clone();
    if let Some(tf) = root.components.get_mut("Transform") {
        tf.insert(
            "position".to_owned(),
            SerializedFieldValue::Vec3([-0.0, 0.0, -0.0]),
        );
    }
    let _ = after.upsert(root);

    assert!(canonical_field_value_eq(
        &SerializedFieldValue::F32(-0.0),
        &SerializedFieldValue::F32(0.0)
    ));

    let report = diff_scene_snapshots_with_ticks(&before, 10, &after, 11);
    assert!(!report.is_empty());
    assert_eq!(report.before_tick, Some(10));
    assert_eq!(report.after_tick, Some(11));
    assert_eq!(report.before_entity_count, 8);
    assert_eq!(report.after_entity_count, 8);
    assert_eq!(report.added_entity_count, 1);
    assert_eq!(report.removed_entity_count, 1);
    assert_eq!(report.reparented_entity_count, 1);
    assert_eq!(report.metadata_changed_entity_count, 1);
    assert_eq!(report.modified_entity_count, 1);
    assert_eq!(report.added_component_count, 1);
    assert_eq!(report.removed_component_count, 1);
    assert_eq!(report.modified_component_count, 1);
    assert_eq!(report.added_field_count, 2); // Buff.kind + Health.shield
    assert_eq!(report.removed_field_count, 2); // Motor.speed + Health.max_hp
    assert_eq!(report.modified_field_count, 1); // Health.hp

    assert_eq!(report.added_entities[0].entity_bits, 500);
    assert_eq!(
        report.added_entities[0].hierarchy_path,
        "/WorldRoot/NewLoot"
    );
    assert_eq!(report.removed_entities[0].entity_bits, 400);
    assert_eq!(report.removed_entities[0].hierarchy_path, "/AudioListener");

    let reparent = &report.reparented_entities[0];
    assert_eq!(reparent.entity_bits, 202);
    assert_eq!(reparent.before_parent_bits, Some(200));
    assert_eq!(reparent.after_parent_bits, Some(100));
    assert_eq!(reparent.before_path, "/WorldRoot/PlayerRig/PlayerWeapon");
    assert_eq!(reparent.after_path, "/WorldRoot/PlayerWeapon");

    let player_diff = &report.entity_component_diffs[0];
    assert_eq!(player_diff.entity_bits, 200);
    // Components sorted alphabetically: Buff (Added), Health (Modified), Motor (Removed).
    let comp_kinds: Vec<(&str, ComponentChangeKind)> = player_diff
        .component_diffs
        .iter()
        .map(|c| (c.component_name.as_str(), c.kind))
        .collect();
    assert_eq!(
        comp_kinds,
        vec![
            ("Buff", ComponentChangeKind::Added),
            ("Health", ComponentChangeKind::Modified),
            ("Motor", ComponentChangeKind::Removed),
        ]
    );
    let health_fields: Vec<(&str, PropertyChangeKind)> = player_diff.component_diffs[1]
        .field_diffs
        .iter()
        .map(|f| (f.field_name.as_str(), f.kind))
        .collect();
    assert_eq!(
        health_fields,
        vec![
            ("hp", PropertyChangeKind::Modified),
            ("max_hp", PropertyChangeKind::Removed),
            ("shield", PropertyChangeKind::Added),
        ]
    );

    // JSON / RON round-trip and summary text.
    let json_a = report.to_json().expect("diff report json a");
    let json_b = report.to_json().expect("diff report json b");
    assert_eq!(json_a, json_b);
    let parsed_json = SceneSnapshotDiffReport::from_json(&json_a).expect("diff report from json");
    assert_eq!(parsed_json, report);

    let ron_a = report.to_ron().expect("diff report ron a");
    let ron_b = report.to_ron().expect("diff report ron b");
    assert_eq!(ron_a, ron_b);
    let parsed_ron = SceneSnapshotDiffReport::from_ron(&ron_a).expect("diff report from ron");
    assert_eq!(parsed_ron, report);

    let summary = report.to_summary_text();
    assert!(summary.contains("ticks=10->11"));
    assert!(summary.contains(&report.content_digest_hex));

    // Shuffled insertion order in both before & after must yield bit-identical diff report,
    // JSON, RON, summary text, and content digest.
    let before_shuffled = SceneHierarchyIndex::from_records(
        build_sample_records().into_iter().rev().collect::<Vec<_>>(),
    );
    let after_records_rev: Vec<SceneEntityRecord> =
        after.records().into_iter().cloned().rev().collect();
    let after_shuffled = SceneHierarchyIndex::from_records(after_records_rev);
    let report_shuffled =
        diff_scene_snapshots_with_ticks(&before_shuffled, 10, &after_shuffled, 11);
    assert_eq!(report_shuffled, report);
    assert_eq!(
        report_shuffled.content_digest_hex,
        report.content_digest_hex
    );
    assert_eq!(
        report_shuffled.to_json().expect("shuffled diff json"),
        json_a
    );
    assert_eq!(report_shuffled.to_ron().expect("shuffled diff ron"), ron_a);
    assert_eq!(report_shuffled.to_summary_text(), summary);
}

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct DiffProbeTransform {
    position: Vec3,
    scale: f32,
}

#[test]
fn scene_hierarchy_and_diff_interop_with_headless_inspector_world_summary() {
    let mut reg = InspectorComponentRegistry::new();
    reg.register::<DiffProbeTransform>();
    let inspector = HeadlessInspector::with_registry(reg);

    let mut app = EngineApp::new();
    let root = app.world_mut().spawn((
        EntityName::new("SceneRoot"),
        DiffProbeTransform {
            position: Vec3::new(0.0, 0.0, 0.0),
            scale: 1.0,
        },
    ));
    let child = app.world_mut().spawn((
        EntityName::new("MovingChild"),
        DiffProbeTransform {
            position: Vec3::new(1.0, 2.0, 3.0),
            scale: 1.0,
        },
    ));
    set_parent(app.world_mut(), child, root, None).expect("set_parent");

    let snap_before = inspector.snapshot_world(&app, &EntityQuery::default());
    let index_before = SceneHierarchyIndex::from_world_summary(&snap_before);
    assert_eq!(index_before.len(), 2);
    assert_eq!(
        index_before
            .hierarchy_path(child.to_bits().get())
            .as_deref(),
        Some("/SceneRoot/MovingChild")
    );

    app.world_mut()
        .for_each_deterministic_mut::<DiffProbeTransform>(|entity, tf| {
            if entity == child {
                tf.position.x = 5.0;
            }
        });
    app.step_fixed_ticks(2);

    let snap_after = inspector.snapshot_world(&app, &EntityQuery::default());
    let diff = diff_world_summary_scenes(&snap_before, &snap_after);
    assert_eq!(diff.before_tick, Some(0));
    assert_eq!(diff.after_tick, Some(2));
    assert_eq!(diff.modified_entity_count, 1);
    assert_eq!(diff.modified_field_count, 1);
    assert_eq!(
        diff.entity_component_diffs[0].entity_bits,
        child.to_bits().get()
    );
    assert_eq!(
        diff.entity_component_diffs[0].component_diffs[0].field_diffs[0].field_name,
        "position"
    );
}
