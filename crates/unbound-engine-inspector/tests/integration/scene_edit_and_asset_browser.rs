use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    AssetIndex, AssetKind, AssetMeta, AssetRecord, AssetUid, ValidationMode,
};
use unbound_engine_inspector::{
    AssetBrowserDataSource, AssetBrowserEntry, AssetBrowserFilter, AssetBrowserPanel,
    InMemoryAssetBrowserDataSource, SceneEditCommand, SceneEditError, SceneEditSession,
    SceneReloadOutcome, compute_prefab_override_diff,
};
use unbound_engine_persist::{
    ComponentData, ComponentOverride, FieldOverride, PREFAB_SCHEMA_VERSION, PrefabInstance,
    PrefabLibrary, PrefabTemplate, PropertyValue, SceneDocument, SceneNode, SceneTransform,
};

fn build_record(path: &str, tags: Option<&str>, has_sidecar: bool) -> AssetRecord {
    let mut meta = AssetMeta::deterministic_for_path(path);
    if let Some(tag_csv) = tags {
        meta.import_settings
            .insert(String::from("tags"), tag_csv.to_owned());
    }
    AssetRecord {
        uid: meta.uid,
        kind: meta.kind,
        path: path.to_owned(),
        meta,
        has_sidecar,
        content_hash: *blake3::hash(path.as_bytes()).as_bytes(),
    }
}

fn build_enemy_prefab() -> PrefabTemplate {
    let mut root = SceneNode::new("root", "EnemyRoot");
    root.components.insert(
        String::from("Stats"),
        ComponentData::new()
            .with_field("hp", PropertyValue::Int(100))
            .with_field("speed", PropertyValue::Float(4.5))
            .with_field("faction", PropertyValue::String(String::from("raider"))),
    );
    root.components.insert(
        String::from("RenderMesh"),
        ComponentData::new().with_field(
            "mesh",
            PropertyValue::String(String::from("meshes/enemy.glb")),
        ),
    );
    let mut nodes = BTreeMap::new();
    nodes.insert(root.id.clone(), root);
    PrefabTemplate {
        schema_version: PREFAB_SCHEMA_VERSION,
        id: String::from("prefabs/enemy"),
        name: String::from("Enemy"),
        root_node_id: String::from("root"),
        nodes,
        metadata: BTreeMap::new(),
    }
}

fn build_sample_scene() -> (SceneDocument, PrefabLibrary) {
    let mut prefabs = PrefabLibrary::new();
    prefabs.insert(build_enemy_prefab());

    let mut doc = SceneDocument::new("levels/arena_01", "Arena 01");
    let mut root = SceneNode::new("root", "SceneRoot");
    root.components.insert(
        String::from("Lighting"),
        ComponentData::new().with_field("exposure", PropertyValue::Float(1.0)),
    );
    doc.insert_node(root);

    let mut enemy = SceneNode::new("enemy_01", "Guard Alpha");
    enemy.parent = Some(String::from("root"));
    enemy.transform = SceneTransform::from_translation([2.0, 0.0, -3.0]);
    enemy.prefab = Some(PrefabInstance::new("prefabs/enemy"));
    doc.insert_node(enemy);

    (doc, prefabs)
}

#[test]
fn asset_browser_filters_by_kind_path_and_tags_deterministically_from_asset_index() {
    let mut index = AssetIndex::new();
    for record in [
        build_record("textures/ui/cursor.png", Some("ui, hud"), true),
        build_record("scenes/arena_01.scene.ron", Some("level, combat"), true),
        build_record("prefabs/enemy_guard.prefab.ron", Some("combat, npc"), true),
        build_record("textures/env/sky_day.png", Some("env, sky"), false),
        build_record("audio/sfx/hit.wav", Some("combat, sfx"), true),
        build_record("meshes/characters/hero.glb", Some("hero, rigged"), true),
    ] {
        index
            .insert_record(record, ValidationMode::Dev)
            .expect("insert asset record");
    }

    assert!(index.get_by_path("scenes/arena_01.scene.ron").is_some());
    let scene_uid = AssetUid::from_path("scenes/arena_01.scene.ron");
    assert_eq!(
        AssetBrowserDataSource::get_by_uid(&index, scene_uid)
            .expect("lookup by uid")
            .path,
        "scenes/arena_01.scene.ron"
    );

    let mut panel = AssetBrowserPanel::new();
    panel.refresh(&index);
    assert_eq!(panel.total_asset_count(), 6);
    assert_eq!(panel.visible_count(), 6);

    let all_paths: Vec<&str> = panel
        .visible_entries()
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    assert_eq!(
        all_paths,
        vec![
            "audio/sfx/hit.wav",
            "meshes/characters/hero.glb",
            "prefabs/enemy_guard.prefab.ron",
            "scenes/arena_01.scene.ron",
            "textures/env/sky_day.png",
            "textures/ui/cursor.png",
        ]
    );

    panel.set_filter(AssetBrowserFilter::new().with_kind(AssetKind::Texture));
    let tex_paths: Vec<&str> = panel
        .visible_entries()
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    assert_eq!(
        tex_paths,
        vec!["textures/env/sky_day.png", "textures/ui/cursor.png"]
    );

    panel.set_filter(
        AssetBrowserFilter::new()
            .with_tag("combat")
            .with_path_query("ENEMY"),
    );
    assert_eq!(panel.visible_count(), 1);
    assert_eq!(
        panel.visible_entries()[0].path,
        "prefabs/enemy_guard.prefab.ron"
    );
    assert_eq!(
        panel.visible_entries()[0].display_name,
        "enemy_guard.prefab.ron"
    );
    assert_eq!(panel.visible_entries()[0].directory, "prefabs");

    panel.set_filter(
        AssetBrowserFilter::new()
            .with_kind(AssetKind::Texture)
            .with_sidecar_only(true),
    );
    assert_eq!(panel.visible_count(), 1);
    assert_eq!(panel.visible_entries()[0].path, "textures/ui/cursor.png");

    let target_uid = panel.visible_entries()[0].uid;
    assert!(panel.select_uid(Some(target_uid)));
    assert_eq!(
        panel.selected_entry().map(|e| e.path.as_str()),
        Some("textures/ui/cursor.png")
    );
    panel.clear_filter();
    assert_eq!(panel.visible_count(), 6);

    let mut mem_source = InMemoryAssetBrowserDataSource::new();
    mem_source.insert(
        AssetBrowserEntry::new(
            AssetUid::from_path("data/zeta.ron"),
            AssetKind::RonData,
            "data/zeta.ron",
        )
        .with_tags(["balance", "v2"]),
    );
    mem_source.insert(
        AssetBrowserEntry::new(
            AssetUid::from_path("data/alpha.ron"),
            AssetKind::RonData,
            "data/alpha.ron",
        )
        .with_tags(["balance", "v1"]),
    );
    panel.refresh(&mem_source);
    assert!(panel.selected_uid().is_none());
    panel.set_required_tags(BTreeSet::from([String::from("balance")]));
    let mem_paths: Vec<&str> = panel
        .visible_entries()
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    assert_eq!(mem_paths, vec!["data/alpha.ron", "data/zeta.ron"]);
}

#[test]
fn scene_edit_session_undo_redo_coalescing_and_canonical_ron_byte_determinism() {
    let (doc, prefabs) = build_sample_scene();
    let mut session = SceneEditSession::new("levels/arena_01.scene.ron", doc, prefabs)
        .expect("create scene edit session");
    let baseline_ron = session.export_canonical_ron().expect("export baseline");
    assert!(!session.is_dirty());
    assert!(!session.can_undo());
    assert!(!session.can_redo());

    for step in 1..=5_u8 {
        session
            .apply_command(SceneEditCommand::SetNodeTransform {
                node_id: String::from("enemy_01"),
                transform: SceneTransform::from_translation([f32::from(step) * 2.0, 0.0, -3.0]),
                merge_key: Some(String::from("gizmo:enemy_01:translate")),
            })
            .expect("coalesced transform edit");
    }
    assert_eq!(session.undo_len(), 1);
    assert!(session.is_dirty());

    session
        .apply_command(SceneEditCommand::SetComponentField {
            node_id: String::from("root"),
            component: String::from("Lighting"),
            field: String::from("exposure"),
            value: Some(PropertyValue::Float(1.75)),
            merge_key: None,
        })
        .expect("set component field");
    assert_eq!(session.undo_len(), 2);

    let mut hp_patch = BTreeMap::new();
    hp_patch.insert(
        String::from("hp"),
        FieldOverride::Set(PropertyValue::Int(250)),
    );
    session
        .apply_command(SceneEditCommand::SetPrefabOverride {
            node_id: String::from("enemy_01"),
            component: String::from("Stats"),
            override_entry: ComponentOverride::Patch(hp_patch),
            merge_key: None,
        })
        .expect("set prefab override");
    assert_eq!(session.undo_len(), 3);

    let mut extra_node = SceneNode::new("prop_crate", "Wooden Crate");
    extra_node.parent = Some(String::from("root"));
    session
        .apply_command(SceneEditCommand::InsertNode { node: extra_node })
        .expect("insert node");
    assert_eq!(session.undo_len(), 4);

    let edited_ron = session.export_canonical_ron().expect("export edited ron");
    assert_ne!(edited_ron.text, baseline_ron.text);
    assert_ne!(edited_ron.digest, baseline_ron.digest);

    let resolved = session.resolve_scene().expect("resolve edited scene");
    assert_eq!(
        resolved
            .node("enemy_01")
            .and_then(|n| n.components.get("Stats"))
            .and_then(|c| c.get("hp")),
        Some(&PropertyValue::Int(250))
    );

    for _ in 0..4 {
        assert!(session.undo().expect("undo step").is_some());
    }
    assert!(!session.can_undo());
    assert_eq!(session.redo_len(), 4);
    assert!(!session.is_dirty());

    let after_full_undo_ron = session.export_canonical_ron().expect("export after undo");
    assert_eq!(after_full_undo_ron.text, baseline_ron.text);
    assert_eq!(after_full_undo_ron.digest, baseline_ron.digest);

    for _ in 0..4 {
        assert!(session.redo().expect("redo step").is_some());
    }
    assert!(!session.can_redo());
    assert_eq!(session.undo_len(), 4);
    assert!(session.is_dirty());

    let after_full_redo_ron = session.export_canonical_ron().expect("export after redo");
    assert_eq!(after_full_redo_ron.text, edited_ron.text);
    assert_eq!(after_full_redo_ron.digest, edited_ron.digest);

    session
        .apply_command(SceneEditCommand::ResetPrefabOverride {
            node_id: String::from("enemy_01"),
            component: Some(String::from("Stats")),
        })
        .expect("reset prefab override");
    let resolved_after_reset = session.resolve_scene().expect("resolve after reset");
    assert_eq!(
        resolved_after_reset
            .node("enemy_01")
            .and_then(|n| n.components.get("Stats"))
            .and_then(|c| c.get("hp")),
        Some(&PropertyValue::Int(100))
    );

    let remove_parent_err = session
        .apply_command(SceneEditCommand::RemoveNode {
            node_id: String::from("root"),
        })
        .expect_err("cannot remove node with children");
    assert!(matches!(
        remove_parent_err,
        SceneEditError::NodeHasChildren { .. }
    ));

    session
        .apply_command(SceneEditCommand::RemoveNode {
            node_id: String::from("prop_crate"),
        })
        .expect("remove leaf node");
    assert!(!session.document().nodes.contains_key("prop_crate"));
}

#[test]
fn scene_edit_hot_reload_rejects_invalid_ron_and_preserves_last_valid_snapshot() {
    let (doc, prefabs) = build_sample_scene();
    let mut session =
        SceneEditSession::new("levels/arena_01.scene.ron", doc, prefabs).expect("create session");
    let valid_snapshot_before = session.document().clone();
    let valid_ron_before = session.export_canonical_ron().expect("valid ron before");

    let syntax_err = session
        .reload_from_ron("(( broken ron syntax !!!")
        .expect_err("invalid RON syntax must fail");
    assert!(syntax_err.has_errors());
    assert!(!syntax_err.diagnostics().is_empty());
    assert_eq!(session.document(), &valid_snapshot_before);
    assert!(session.last_diagnostics().has_errors());
    assert_eq!(
        session.last_diagnostics().error_count(),
        syntax_err.error_count()
    );

    let mut bad_semantic_doc = valid_snapshot_before.clone();
    bad_semantic_doc
        .nodes
        .get_mut("enemy_01")
        .expect("enemy_01 exists")
        .parent = Some(String::from("missing_parent_node"));
    let bad_semantic_ron = bad_semantic_doc
        .to_canonical_ron()
        .expect("encode semantically invalid scene");
    let semantic_err = session
        .reload_from_ron(bad_semantic_ron.as_str())
        .expect_err("dangling parent must fail semantic validation");
    assert!(semantic_err.has_errors());
    assert_eq!(session.document(), &valid_snapshot_before);
    assert!(session.last_diagnostics().has_errors());

    let unchanged = session
        .reload_from_ron(valid_ron_before.as_str())
        .expect("reloading identical valid RON succeeds");
    assert!(matches!(unchanged, SceneReloadOutcome::Unchanged { .. }));
    assert!(session.last_diagnostics().is_ok());

    let mut updated_doc = valid_snapshot_before;
    updated_doc.name = String::from("Arena 01 Remastered");
    let updated_ron = updated_doc.to_canonical_ron().expect("encode updated doc");
    let reloaded = session
        .reload_from_ron(updated_ron.as_str())
        .expect("reloading valid modified RON succeeds");
    assert!(matches!(reloaded, SceneReloadOutcome::Reloaded { .. }));
    assert_eq!(session.document().name, "Arena 01 Remastered");
    assert!(!session.is_dirty());
    assert!(session.last_diagnostics().is_ok());
}

#[test]
fn compute_prefab_override_diff_is_minimal_and_roundtrip_lossless() {
    let template = build_enemy_prefab();

    let identical_node = template
        .nodes
        .get(&template.root_node_id)
        .expect("template root exists")
        .clone();
    let empty_diff = compute_prefab_override_diff(&template, &identical_node);
    assert!(empty_diff.is_empty());

    let mut edited_node = SceneNode::new("boss_01", "Boss Guard");
    edited_node.components.insert(
        String::from("Stats"),
        ComponentData::new()
            .with_field("hp", PropertyValue::Int(500))
            .with_field("speed", PropertyValue::Float(4.5))
            .with_field("armor", PropertyValue::Int(25)),
    );
    edited_node.components.insert(
        String::from("BossAura"),
        ComponentData::new().with_field("radius", PropertyValue::Float(8.0)),
    );

    let diff = compute_prefab_override_diff(&template, &edited_node);
    assert_eq!(diff.len(), 3);
    assert_eq!(diff.get("RenderMesh"), Some(&ComponentOverride::Remove));
    assert_eq!(
        diff.get("BossAura"),
        Some(&ComponentOverride::Replace(
            ComponentData::new().with_field("radius", PropertyValue::Float(8.0))
        ))
    );
    let expected_stats_patch = BTreeMap::from([
        (
            String::from("armor"),
            FieldOverride::Set(PropertyValue::Int(25)),
        ),
        (String::from("faction"), FieldOverride::Remove),
        (
            String::from("hp"),
            FieldOverride::Set(PropertyValue::Int(500)),
        ),
    ]);
    assert_eq!(
        diff.get("Stats"),
        Some(&ComponentOverride::Patch(expected_stats_patch))
    );

    let mut library = PrefabLibrary::new();
    library.insert(template);
    let mut scene = SceneDocument::new("levels/diff_verify", "Diff Verify");
    let mut instance_node = SceneNode::new("boss_01", "Boss Guard");
    let mut prefab_instance = PrefabInstance::new("prefabs/enemy");
    prefab_instance.overrides = diff;
    instance_node.prefab = Some(prefab_instance);
    scene.insert_node(instance_node);

    let resolved = scene
        .resolve_with_prefabs("diff_verify.scene.ron", &library)
        .expect("resolve scene with computed overrides");
    let resolved_boss = resolved.node("boss_01").expect("boss_01 resolved");
    assert_eq!(resolved_boss.components, edited_node.components);
}
