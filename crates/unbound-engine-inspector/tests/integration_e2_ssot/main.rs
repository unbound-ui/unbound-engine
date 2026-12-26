#![cfg(feature = "editor")]

use std::path::Path;

use unbound_engine_assets::ComponentRegistry;
use unbound_engine_core::{
    EngineApp, FieldKind, FieldMeta, FieldValue, InspectError, Inspectable, Vec3,
};
use unbound_engine_inspector::{
    EditorShell, InspectorComponentRegistry, SceneEditCommand, SceneEditError, SceneEditSession,
    SceneMergeKey, SceneSyncMode,
};
use unbound_engine_persist::{
    ComponentData as PersistComponentData, PrefabLibrary, PropertyValue as PersistPropertyValue,
    SceneDocument, SceneNode,
};
use unbound_ui::math::Rect;
use unbound_ui::widgets::{PropertyAxis, PropertyValue};

#[derive(Debug, Clone, PartialEq)]
struct SsotTransform {
    position: Vec3,
    speed: f32,
    active: bool,
}

impl Default for SsotTransform {
    fn default() -> Self {
        Self {
            position: Vec3::ZERO,
            speed: 1.0,
            active: true,
        }
    }
}

impl Inspectable for SsotTransform {
    fn type_name() -> &'static str {
        "SsotTransform"
    }

    fn fields() -> &'static [FieldMeta] {
        static FIELDS: [FieldMeta; 3] = [
            FieldMeta {
                name: "position",
                type_name: "Vec3",
                kind: FieldKind::Vec3,
                range: None,
                read_only: false,
            },
            FieldMeta {
                name: "speed",
                type_name: "f32",
                kind: FieldKind::F32,
                range: None,
                read_only: false,
            },
            FieldMeta {
                name: "active",
                type_name: "bool",
                kind: FieldKind::Bool,
                range: None,
                read_only: false,
            },
        ];
        &FIELDS
    }

    fn field_metas(&self) -> &'static [FieldMeta] {
        Self::fields()
    }

    fn get_field(&self, name: &str) -> Result<FieldValue, InspectError> {
        match name {
            "position" => Ok(FieldValue::Vec3(self.position)),
            "speed" => Ok(FieldValue::F32(self.speed)),
            "active" => Ok(FieldValue::Bool(self.active)),
            _ => Err(InspectError::UnknownField(name.to_owned())),
        }
    }

    fn set_field(&mut self, name: &str, value: FieldValue) -> Result<(), InspectError> {
        match (name, value) {
            ("position", FieldValue::Vec3(v)) => {
                self.position = v;
                Ok(())
            }
            ("speed", FieldValue::F32(v)) => {
                self.speed = v;
                Ok(())
            }
            ("active", FieldValue::Bool(v)) => {
                self.active = v;
                Ok(())
            }
            (_, other) => Err(InspectError::TypeMismatch {
                field: name.to_owned(),
                expected: FieldKind::F32,
                actual: other.kind(),
            }),
        }
    }
}

fn build_ssot_registries() -> (InspectorComponentRegistry, ComponentRegistry) {
    let mut inspector = InspectorComponentRegistry::new();
    inspector.register::<SsotTransform>();
    let mut spawner = ComponentRegistry::new();
    spawner.register::<SsotTransform>();
    (inspector, spawner)
}

fn build_demo_document() -> SceneDocument {
    let mut doc = SceneDocument::new("ssot_demo", "SsotDemo");

    let mut hero_comp = PersistComponentData::new();
    hero_comp.fields.insert(
        String::from("position"),
        PersistPropertyValue::Vec3([1.0, 2.0, 3.0]),
    );
    hero_comp
        .fields
        .insert(String::from("speed"), PersistPropertyValue::Float(5.0));
    hero_comp
        .fields
        .insert(String::from("active"), PersistPropertyValue::Bool(true));
    let mut hero = SceneNode::new("hero", "Hero");
    hero.components
        .insert(String::from("SsotTransform"), hero_comp);
    doc.insert_node(hero);

    let mut camera_comp = PersistComponentData::new();
    camera_comp.fields.insert(
        String::from("position"),
        PersistPropertyValue::Vec3([0.0, 10.0, -10.0]),
    );
    camera_comp
        .fields
        .insert(String::from("speed"), PersistPropertyValue::Float(2.0));
    camera_comp
        .fields
        .insert(String::from("active"), PersistPropertyValue::Bool(true));
    let mut camera = SceneNode::new("camera", "Camera");
    camera.parent = Some(String::from("hero"));
    camera
        .components
        .insert(String::from("SsotTransform"), camera_comp);
    doc.insert_node(camera);

    doc
}

#[test]
fn e2_ssot_unidirectional_loop_syncs_document_ron_and_world_across_undo_redo() {
    let (inspector, spawner) = build_ssot_registries();
    let mut app = EngineApp::new();
    let mut session = SceneEditSession::new(
        "ssot_demo.scene.ron",
        build_demo_document(),
        PrefabLibrary::new(),
    )
    .expect("create session");
    let spawned = session
        .materialize_world(app.world_mut(), &inspector, &spawner)
        .expect("materialize");
    assert_eq!(spawned, 2);
    assert!(!session.is_dirty());
    let baseline_ron = session.export_canonical_ron().expect("baseline ron");

    let hero_entity = session
        .entity_map()
        .resolve_entity(app.world(), "hero")
        .expect("hero entity");
    assert_eq!(
        inspector
            .get_field(app.world(), hero_entity, "SsotTransform", "speed")
            .expect("initial speed"),
        FieldValue::F32(5.0)
    );

    let outcome = session
        .apply_component_field_and_sync(
            "hero",
            "SsotTransform",
            "speed",
            &FieldValue::F32(12.5),
            None,
            app.world_mut(),
            &inspector,
            &spawner,
        )
        .expect("apply field and sync");
    assert_eq!(outcome.mode, SceneSyncMode::Incremental);
    assert_eq!(outcome.synced_nodes, vec![String::from("hero")]);
    assert!(session.is_dirty());
    assert_eq!(session.undo_len(), 1);
    assert_ne!(outcome.canonical.digest, baseline_ron.digest);
    assert_eq!(
        session.document().nodes["hero"].components["SsotTransform"].fields["speed"],
        PersistPropertyValue::Float(12.5)
    );
    assert_eq!(
        inspector
            .get_field(app.world(), hero_entity, "SsotTransform", "speed")
            .expect("synced speed"),
        FieldValue::F32(12.5)
    );

    let undo_outcome = session
        .undo_and_sync(app.world_mut(), &inspector, &spawner)
        .expect("undo")
        .expect("undo outcome");
    assert_eq!(undo_outcome.mode, SceneSyncMode::Incremental);
    assert!(!session.is_dirty());
    assert_eq!(undo_outcome.canonical.digest, baseline_ron.digest);
    assert_eq!(
        session.document().nodes["hero"].components["SsotTransform"].fields["speed"],
        PersistPropertyValue::Float(5.0)
    );
    assert_eq!(
        inspector
            .get_field(app.world(), hero_entity, "SsotTransform", "speed")
            .expect("undone speed"),
        FieldValue::F32(5.0)
    );

    let redo_outcome = session
        .redo_and_sync(app.world_mut(), &inspector, &spawner)
        .expect("redo")
        .expect("redo outcome");
    assert_eq!(redo_outcome.mode, SceneSyncMode::Incremental);
    assert!(session.is_dirty());
    assert_eq!(redo_outcome.canonical.digest, outcome.canonical.digest);
    assert_eq!(
        inspector
            .get_field(app.world(), hero_entity, "SsotTransform", "speed")
            .expect("redone speed"),
        FieldValue::F32(12.5)
    );
}

#[test]
fn e2_ssot_rematerialization_handle_safety_preserves_undo_redo_across_changed_entity_bits() {
    let (inspector, spawner) = build_ssot_registries();
    let mut app = EngineApp::new();
    let mut session = SceneEditSession::new(
        "ssot_handle_safety.scene.ron",
        build_demo_document(),
        PrefabLibrary::new(),
    )
    .expect("create session");
    let _ = session
        .materialize_world(app.world_mut(), &inspector, &spawner)
        .expect("initial materialize");
    let old_hero_bits = session
        .entity_map()
        .entity_bits("hero")
        .expect("old hero bits");

    let _ = session
        .apply_component_field_and_sync(
            "hero",
            "SsotTransform",
            "speed",
            &FieldValue::F32(42.0),
            None,
            app.world_mut(),
            &inspector,
            &spawner,
        )
        .expect("edit hero speed");

    let _ = session
        .materialize_world(app.world_mut(), &inspector, &spawner)
        .expect("rematerialize");
    let new_hero_bits = session
        .entity_map()
        .entity_bits("hero")
        .expect("new hero bits");
    assert_ne!(
        old_hero_bits, new_hero_bits,
        "in-place rematerialization must bump entity generation bits"
    );
    assert_eq!(session.entity_map().node_id(new_hero_bits), Some("hero"));
    assert_eq!(session.entity_map().node_id(old_hero_bits), None);

    let new_hero_entity = session
        .entity_map()
        .resolve_entity(app.world(), "hero")
        .expect("resolved new hero entity");
    assert_eq!(
        inspector
            .get_field(app.world(), new_hero_entity, "SsotTransform", "speed")
            .expect("speed after rematerialize"),
        FieldValue::F32(42.0)
    );

    let undo_outcome = session
        .undo_and_sync(app.world_mut(), &inspector, &spawner)
        .expect("undo after rematerialize")
        .expect("undo outcome");
    assert_eq!(undo_outcome.mode, SceneSyncMode::Incremental);
    assert_eq!(
        inspector
            .get_field(app.world(), new_hero_entity, "SsotTransform", "speed")
            .expect("undone speed on new entity"),
        FieldValue::F32(5.0)
    );

    let redo_outcome = session
        .redo_and_sync(app.world_mut(), &inspector, &spawner)
        .expect("redo after rematerialize")
        .expect("redo outcome");
    assert_eq!(redo_outcome.mode, SceneSyncMode::Incremental);
    assert_eq!(
        inspector
            .get_field(app.world(), new_hero_entity, "SsotTransform", "speed")
            .expect("redone speed on new entity"),
        FieldValue::F32(42.0)
    );
}

#[test]
fn e2_ssot_merge_key_coalesces_ten_continuous_drags_into_single_undo_entry() {
    let (inspector, spawner) = build_ssot_registries();
    let mut app = EngineApp::new();
    let mut session = SceneEditSession::new(
        "ssot_merge_key.scene.ron",
        build_demo_document(),
        PrefabLibrary::new(),
    )
    .expect("create session");
    let _ = session
        .materialize_world(app.world_mut(), &inspector, &spawner)
        .expect("materialize");

    let mut shell = EditorShell::new("ssot_merge_key");
    let _desc = shell
        .property_panel
        .build_descriptor_for_node(
            Rect::new(0.0, 0.0, 320.0, 480.0),
            app.world(),
            &session,
            "hero",
            &inspector,
        )
        .expect("build descriptor for node");

    assert!(shell.property_panel.begin_axis_scrub(
        0,
        0,
        Some(PropertyAxis::X),
        PropertyValue::Vec3([1.0, 2.0, 3.0]),
        100.0,
        1.0,
    ));

    for step in 1..=10 {
        let pointer_x = 100.0 + (step as f32);
        let _ = shell
            .property_panel
            .update_axis_scrub(
                pointer_x,
                &mut session,
                app.world_mut(),
                &inspector,
                &spawner,
            )
            .expect("scrub step");
    }
    let _ = shell
        .property_panel
        .commit_axis_scrub(&mut session, app.world_mut(), &inspector, &spawner)
        .expect("commit scrub");

    assert_eq!(
        session.undo_len(),
        1,
        "10 continuous drags with same MergeKey must coalesce into 1 undo entry"
    );
    let hero_entity = session
        .entity_map()
        .resolve_entity(app.world(), "hero")
        .expect("hero entity");
    assert_eq!(
        inspector
            .get_field(app.world(), hero_entity, "SsotTransform", "position")
            .expect("position after 10 drags"),
        FieldValue::Vec3(Vec3::new(11.0, 2.0, 3.0))
    );

    let _ = session
        .undo_and_sync(app.world_mut(), &inspector, &spawner)
        .expect("single undo");
    assert_eq!(session.undo_len(), 0);
    assert!(!session.is_dirty());
    assert_eq!(
        inspector
            .get_field(app.world(), hero_entity, "SsotTransform", "position")
            .expect("position restored to initial value"),
        FieldValue::Vec3(Vec3::new(1.0, 2.0, 3.0))
    );

    let key = SceneMergeKey::new("hero", "SsotTransform", "speed", 77);
    for step in 1..=10 {
        let _ = session
            .apply_component_field_and_sync(
                "hero",
                "SsotTransform",
                "speed",
                &FieldValue::F32(5.0 + step as f32),
                Some(key.clone()),
                app.world_mut(),
                &inspector,
                &spawner,
            )
            .expect("direct merge key step");
    }
    assert_eq!(session.undo_len(), 1);
    let _ = session
        .undo_and_sync(app.world_mut(), &inspector, &spawner)
        .expect("undo direct merge key");
    assert_eq!(
        inspector
            .get_field(app.world(), hero_entity, "SsotTransform", "speed")
            .expect("speed restored"),
        FieldValue::F32(5.0)
    );
}

#[test]
fn e2_ssot_pie_mode_isolates_runtime_mutations_and_restores_edit_document_cleanly() {
    let (inspector, spawner) = build_ssot_registries();
    let mut editing_app = EngineApp::new();
    let mut session = SceneEditSession::new(
        "ssot_pie.scene.ron",
        build_demo_document(),
        PrefabLibrary::new(),
    )
    .expect("create session");
    let _ = session
        .materialize_world(editing_app.world_mut(), &inspector, &spawner)
        .expect("materialize");

    let mut shell = EditorShell::new("ssot_pie");
    shell.set_scene_session(session);
    shell.hierarchy.sync_from_world(editing_app.world());

    let pre_pie_doc = shell.scene_session().expect("session").document().clone();
    let pre_pie_ron = shell
        .scene_session()
        .expect("session")
        .export_canonical_ron()
        .expect("pre pie ron");
    let pre_pie_dirty = shell.scene_session().expect("session").is_dirty();
    let pre_pie_undo_len = shell.scene_session().expect("session").undo_len();
    assert!(!pre_pie_dirty);
    assert_eq!(pre_pie_undo_len, 0);

    let mut play_app = shell
        .enter_pie_session(&editing_app, &inspector, &spawner, &mut [])
        .expect("enter pie");
    assert!(shell.pie.is_playing());

    let blocked = shell.apply_scene_edit(
        SceneEditCommand::set_component_field(
            "hero",
            "SsotTransform",
            "speed",
            Some(PersistPropertyValue::Float(999.0)),
            None,
        ),
        editing_app.world_mut(),
        &inspector,
        &spawner,
    );
    assert_eq!(blocked, Err(SceneEditError::PieReadOnly));

    for entity in play_app.world().entities_sorted() {
        if inspector
            .get_field(play_app.world(), entity, "SsotTransform", "speed")
            .is_ok()
        {
            let _ = inspector
                .set_field(
                    play_app.world_mut(),
                    entity,
                    "SsotTransform",
                    "speed",
                    FieldValue::F32(777.0),
                )
                .expect("mutate play world");
        }
    }

    let exit_report = shell
        .exit_pie_session(&mut editing_app, play_app, &inspector, &spawner, &mut [])
        .expect("exit pie");
    assert!(exit_report.is_zero_leak());
    assert!(!shell.pie.is_playing());

    let post_session = shell.scene_session().expect("session after pie");
    assert_eq!(post_session.document(), &pre_pie_doc);
    assert_eq!(
        post_session
            .export_canonical_ron()
            .expect("post pie ron")
            .digest,
        pre_pie_ron.digest
    );
    assert_eq!(post_session.is_dirty(), pre_pie_dirty);
    assert_eq!(post_session.undo_len(), pre_pie_undo_len);

    let restored_hero = post_session
        .entity_map()
        .resolve_entity(editing_app.world(), "hero")
        .expect("restored hero");
    assert_eq!(
        inspector
            .get_field(editing_app.world(), restored_hero, "SsotTransform", "speed")
            .expect("restored hero speed"),
        FieldValue::F32(5.0)
    );
}

#[test]
fn e2_ssot_redline_guard_enforces_zero_bypass_zero_hashmap_and_zero_comments() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let editor_src =
        std::fs::read_to_string(manifest_dir.join("src/editor.rs")).expect("read editor.rs");
    let scene_edit_src = std::fs::read_to_string(manifest_dir.join("src/scene_edit.rs"))
        .expect("read scene_edit.rs");
    let undo_src = std::fs::read_to_string(manifest_dir.join("src/undo.rs")).expect("read undo.rs");

    assert!(
        !editor_src.contains("registry.set_field("),
        "editor.rs must not write directly to World via registry.set_field"
    );
    assert!(
        !editor_src.contains("undo.apply_and_record("),
        "editor.rs must not record Edit Mode edits through legacy SceneUndoManager"
    );
    assert!(
        !editor_src.contains("HashMap") && !editor_src.contains("HashSet"),
        "editor.rs must not use HashMap or HashSet"
    );
    assert!(
        !scene_edit_src.contains("HashMap") && !scene_edit_src.contains("HashSet"),
        "scene_edit.rs must not use HashMap or HashSet"
    );
    assert!(
        !undo_src.contains("HashMap") && !undo_src.contains("HashSet"),
        "undo.rs must not use HashMap or HashSet"
    );

    for (name, src) in [
        ("editor.rs", &editor_src),
        ("scene_edit.rs", &scene_edit_src),
        ("undo.rs", &undo_src),
    ] {
        for (idx, line) in src.lines().enumerate() {
            let trimmed = line.trim();
            assert!(
                !trimmed.starts_with("//") && !trimmed.contains("/*"),
                "{name}:{} contains forbidden comment: {line}",
                idx + 1
            );
        }
    }
}
