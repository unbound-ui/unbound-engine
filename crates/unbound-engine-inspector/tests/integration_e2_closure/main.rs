#![cfg(feature = "editor")]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use unbound_engine_assets::{AssetKind, AssetUid, ComponentRegistry, SerializedFieldValue};
use unbound_engine_core::{EngineApp, FieldValue, Inspectable, Stage};
use unbound_engine_inspector::{
    AssetBrowserEntry, AssetBrowserFilter, ConfigTableSession, DOCK_CONTENT_ASSET_BROWSER,
    DOCK_CONTENT_TIMELINE, EditorDockLayout, EditorShell, HeadlessCommand, HeadlessInspector,
    HeadlessResponse, InMemoryAssetBrowserDataSource, InspectorComponentRegistry, SceneEditCommand,
    SceneEditError, SceneEditSession, TimelinePlaybackState,
    ui_property_to_field_value_with_variants,
};
use unbound_engine_persist::{
    ComponentData as PersistComponentData, DenseTable, HotReloadOutcome, HotReloadPolicy,
    PREFAB_SCHEMA_VERSION, PersistResult, PrefabLibrary, PrefabTemplate,
    PropertyValue as PersistPropertyValue, SceneDocument, SceneHotReloadOutcome, SceneNode,
    SceneTransform, ValidatableDb, ValidationReport, atomic_write_ron_file,
};
use unbound_ui::math::Rect;
use unbound_ui::widgets::PropertyValue as UiPropertyValue;

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "unbound_e2_closure_{prefix}_{}_{}",
            std::process::id(),
            id
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
enum AiBehaviorMode {
    #[default]
    Idle,
    Patrol(#[inspect(min = 0.0, max = 30.0, label = "Patrol Speed")] f32),
    Engage {
        #[inspect(min = 1.0, max = 500.0, group = "Combat", tooltip = "Attack power")]
        damage: f32,
    },
}

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct UnitConfig {
    #[inspect(
        min = 0.0,
        max = 100.0,
        step = 0.5,
        label = "Move Speed",
        group = "Movement",
        tooltip = "Maximum horizontal speed in m/s"
    )]
    move_speed: f32,
    #[inspect(label = "AI Behavior", group = "AI", tooltip = "Current behavior mode")]
    behavior: AiBehaviorMode,
    #[inspect(read_only, group = "Identity")]
    unit_id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WeaponRow {
    name: String,
    damage: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WeaponTableDb {
    weapons: BTreeMap<String, WeaponRow>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CompiledWeaponDb {
    weapons: DenseTable<WeaponRow>,
}

impl ValidatableDb for WeaponTableDb {
    type Compiled = CompiledWeaponDb;

    fn validate_db(&self, report: &mut ValidationReport) {
        for (key, row) in &self.weapons {
            report.check_non_empty("weapons", key, "name", &row.name);
            report.check_range_u32("weapons", key, "damage", row.damage, 1, 9999);
        }
    }

    fn compile(self) -> PersistResult<Self::Compiled> {
        let weapons = DenseTable::from_btree(self.weapons)?;
        Ok(CompiledWeaponDb { weapons })
    }
}

fn build_unit_registries() -> (InspectorComponentRegistry, ComponentRegistry) {
    let mut inspector = InspectorComponentRegistry::new();
    inspector.register::<UnitConfig>();
    inspector.register::<AiBehaviorMode>();
    assert!(inspector.register_field_enum_variants::<AiBehaviorMode>("UnitConfig", "behavior"));

    let mut spawner = ComponentRegistry::new();
    spawner.register::<UnitConfig>();
    spawner.register::<AiBehaviorMode>();
    (inspector, spawner)
}

#[test]
fn p0_1_enum_reflection_and_field_ui_meta_roundtrip_end_to_end() {
    let (inspector, spawner) = build_unit_registries();
    let mut app = EngineApp::new();

    let mut doc = SceneDocument::new("e2_p0_1", "EnumAndUiMeta");
    let mut comp = PersistComponentData::new();
    comp.fields.insert(
        String::from("move_speed"),
        PersistPropertyValue::Float(12.5),
    );
    comp.fields.insert(
        String::from("behavior"),
        PersistPropertyValue::Map(BTreeMap::from([(
            String::from("$variant"),
            PersistPropertyValue::String(String::from("Idle")),
        )])),
    );
    comp.fields
        .insert(String::from("unit_id"), PersistPropertyValue::Uint(77));
    let mut node = SceneNode::new("unit_1", "Guard");
    node.components.insert(String::from("UnitConfig"), comp);
    doc.insert_node(node);

    let mut session =
        SceneEditSession::new("p0_1.scene.ron", doc, PrefabLibrary::new()).expect("session");
    let _ = session
        .materialize_world(app.world_mut(), &inspector, &spawner)
        .expect("materialize world with enum field");
    let entity = session
        .entity_map()
        .resolve_entity(app.world(), "unit_1")
        .expect("unit_1 entity");

    let snap = inspector
        .inspect_entity(app.world(), entity)
        .expect("inspect entity");
    assert_eq!(snap.components.len(), 1);
    let comp_snap = &snap.components[0];
    let speed_field = comp_snap
        .fields
        .iter()
        .find(|f| f.name == "move_speed")
        .expect("move_speed field");
    assert_eq!(speed_field.label.as_deref(), Some("Move Speed"));
    assert_eq!(speed_field.group.as_deref(), Some("Movement"));
    assert_eq!(
        speed_field.tooltip.as_deref(),
        Some("Maximum horizontal speed in m/s")
    );

    let behavior_field = comp_snap
        .fields
        .iter()
        .find(|f| f.name == "behavior")
        .expect("behavior field");
    assert!(behavior_field.is_enum());
    assert_eq!(
        behavior_field.enum_variants,
        vec!["Idle".to_owned(), "Patrol".to_owned(), "Engage".to_owned()]
    );
    assert_eq!(behavior_field.label.as_deref(), Some("AI Behavior"));
    assert_eq!(behavior_field.group.as_deref(), Some("AI"));

    let mut shell = EditorShell::new("e2_p0_1");
    shell.set_scene_session(session);
    let desc = shell
        .property_panel
        .build_descriptor(
            Rect::new(0.0, 0.0, 360.0, 480.0),
            app.world(),
            entity,
            &inspector,
        )
        .expect("build grouped property grid desc");
    assert_eq!(desc.sections.len(), 3);
    assert_eq!(desc.sections[0].title, "UnitConfig / AI");
    assert_eq!(desc.sections[0].rows[0].label, "AI Behavior");
    assert_eq!(desc.sections[1].title, "UnitConfig / Identity");
    assert_eq!(desc.sections[2].title, "UnitConfig / Movement");
    assert_eq!(desc.sections[2].rows[0].label, "Move Speed");

    let variants = inspector.field_enum_variants("UnitConfig", "behavior");
    let converted = ui_property_to_field_value_with_variants(
        &UiPropertyValue::Text(String::from("Idle")),
        behavior_field.kind,
        true,
        variants,
    )
    .expect("convert enum text variant");
    assert_eq!(
        converted,
        FieldValue::Enum {
            variant: "Idle",
            fields: BTreeMap::new(),
        }
    );

    let enum_entity = app
        .world_mut()
        .spawn((AiBehaviorMode::Engage { damage: 42.0 },));
    let enum_snap = inspector
        .inspect_entity(app.world(), enum_entity)
        .expect("inspect enum component");
    assert_eq!(
        enum_snap.components[0].active_variant.as_deref(),
        Some("Engage")
    );
    assert_eq!(
        enum_snap.components[0].enum_variants,
        vec!["Idle".to_owned(), "Patrol".to_owned(), "Engage".to_owned()]
    );
    assert_eq!(enum_snap.components[0].fields[0].name, "damage");
    assert_eq!(
        enum_snap.components[0].fields[0].group.as_deref(),
        Some("Combat")
    );
    assert_eq!(
        enum_snap.components[0].fields[0].value,
        SerializedFieldValue::F32(42.0)
    );
}

#[test]
fn p0_2_editor_shell_mounts_asset_browser_timeline_and_extended_dock_layout() {
    let mut shell = EditorShell::new("e2_p0_2");

    let layout_ron = shell.dock_layout.to_ron().expect("dock layout ron");
    assert!(layout_ron.contains("105"));
    assert!(layout_ron.contains("106"));
    let parsed_layout = EditorDockLayout::from_ron(&layout_ron).expect("dock layout from ron");
    assert!(
        shell
            .dock_layout
            .is_topology_equivalent(&parsed_layout, 1e-6)
            .expect("dock topology equivalent")
    );
    assert_ne!(DOCK_CONTENT_ASSET_BROWSER, DOCK_CONTENT_TIMELINE);

    let mut source = InMemoryAssetBrowserDataSource::new();
    let uid_scene = AssetUid::from_u128(u128::from_be_bytes([1; 16]));
    let uid_tex = AssetUid::from_u128(u128::from_be_bytes([2; 16]));
    source.insert(
        AssetBrowserEntry::new(uid_scene, AssetKind::Scene, "levels/arena.scene.ron")
            .with_tag("playable"),
    );
    source.insert(
        AssetBrowserEntry::new(uid_tex, AssetKind::Texture, "textures/hero.png").with_tag("ui"),
    );
    shell.asset_browser.refresh(&source);
    assert_eq!(shell.asset_browser.total_asset_count(), 2);
    shell
        .asset_browser
        .set_filter(AssetBrowserFilter::new().with_kind(AssetKind::Scene));
    assert_eq!(shell.asset_browser.visible_count(), 1);
    assert!(shell.asset_browser.select_uid(Some(uid_scene)));
    assert_eq!(
        shell
            .asset_browser
            .selected_entry()
            .map(|e| e.path.as_str()),
        Some("levels/arena.scene.ron")
    );

    let (inspector_reg, _) = build_unit_registries();
    let headless = HeadlessInspector::with_registry(inspector_reg);
    let mut app = EngineApp::new();
    app.add_system(Stage::FixedUpdate, "noop", |_ctx| {});

    for _ in 0..5 {
        if let HeadlessResponse::Stepped(report) = headless
            .execute(&mut app, HeadlessCommand::StepFixedTicks { ticks: 1 })
            .expect("step tick")
        {
            shell.timeline.record_step(report);
        }
    }
    shell.timeline.add_marker(3, "BossSpawn");
    assert_eq!(shell.timeline.markers().len(), 1);
    assert_eq!(
        shell.timeline.toggle_play_pause(),
        TimelinePlaybackState::Playing
    );
    assert_eq!(shell.timeline.scrub_to(3), 3);
    assert_eq!(shell.timeline.selected_report().map(|r| r.tick), Some(3));
    assert_eq!(shell.timeline.step_forward(), 4);
    assert_eq!(shell.timeline.step_backward(), 3);
    shell.timeline.stop();
    assert_eq!(
        shell.timeline.playback_state(),
        TimelinePlaybackState::Stopped
    );

    shell.reset();
    assert_eq!(shell.asset_browser.total_asset_count(), 0);
    assert!(shell.timeline.markers().is_empty());
}

#[test]
fn p0_3_scene_hot_reload_atomic_save_and_config_table_hot_edit_end_to_end() {
    let temp = TempTestDir::new("p0_3");
    let scene_path = temp.path().join("arena.scene.ron");
    let config_path = temp.path().join("weapons.table.ron");

    let (inspector, spawner) = build_unit_registries();
    let mut app = EngineApp::new();

    let mut doc = SceneDocument::new("arena_v1", "ArenaV1");
    let mut comp = PersistComponentData::new();
    comp.fields.insert(
        String::from("move_speed"),
        PersistPropertyValue::Float(10.0),
    );
    comp.fields.insert(
        String::from("behavior"),
        PersistPropertyValue::Map(BTreeMap::from([(
            String::from("$variant"),
            PersistPropertyValue::String(String::from("Idle")),
        )])),
    );
    comp.fields
        .insert(String::from("unit_id"), PersistPropertyValue::Uint(1));
    let mut node = SceneNode::new("hero", "Hero");
    node.components.insert(String::from("UnitConfig"), comp);
    doc.insert_node(node);

    let mut session =
        SceneEditSession::new("arena.scene.ron", doc, PrefabLibrary::new()).expect("session");
    let _ = session
        .materialize_world(app.world_mut(), &inspector, &spawner)
        .expect("materialize initial");

    let mut shell = EditorShell::new("arena_v1");
    shell.set_scene_session(session);
    shell
        .bind_scene_file(&scene_path, HotReloadPolicy::immediate())
        .expect("bind scene file");

    let saved = shell.save_scene_atomic().expect("atomic save initial");
    assert!(!saved.as_str().is_empty());
    assert!(scene_path.exists());

    let unchanged = shell
        .poll_scene_hot_reload(app.world_mut(), &inspector, &spawner)
        .expect("poll unchanged");
    assert!(matches!(unchanged, SceneHotReloadOutcome::Unchanged { .. }));

    fs::write(&scene_path, "(schema_version: 1, unclosed").expect("write broken ron");
    let rejected = shell
        .poll_scene_hot_reload(app.world_mut(), &inspector, &spawner)
        .expect("poll broken ron");
    assert!(matches!(
        rejected,
        SceneHotReloadOutcome::Rejected {
            suspected_partial_write: true,
            ..
        }
    ));
    assert!(shell.last_hot_reload_diagnostics().is_some());
    let hero_ent = shell
        .scene_session()
        .expect("session")
        .entity_map()
        .resolve_entity(app.world(), "hero")
        .expect("hero entity intact");
    assert_eq!(
        inspector
            .get_field(app.world(), hero_ent, "UnitConfig", "move_speed")
            .expect("speed preserved"),
        FieldValue::F32(10.0)
    );

    let mut updated_doc = shell.scene_session().expect("session").document().clone();
    updated_doc
        .nodes
        .get_mut("hero")
        .expect("hero node")
        .components
        .get_mut("UnitConfig")
        .expect("unit config")
        .fields
        .insert(
            String::from("move_speed"),
            PersistPropertyValue::Float(24.0),
        );
    let _ = atomic_write_ron_file(&scene_path, &updated_doc).expect("write updated scene");

    let reloaded = shell
        .poll_scene_hot_reload(app.world_mut(), &inspector, &spawner)
        .expect("poll valid update");
    assert!(matches!(reloaded, SceneHotReloadOutcome::Reloaded { .. }));
    assert!(shell.last_hot_reload_diagnostics().is_none());
    let hero_ent_after = shell
        .scene_session()
        .expect("session")
        .entity_map()
        .resolve_entity(app.world(), "hero")
        .expect("hero entity after reload");
    assert_eq!(
        inspector
            .get_field(app.world(), hero_ent_after, "UnitConfig", "move_speed")
            .expect("reloaded speed"),
        FieldValue::F32(24.0)
    );

    let _ = shell
        .apply_scene_edit(
            SceneEditCommand::SetComponentField {
                node_id: String::from("hero"),
                component: String::from("UnitConfig"),
                field: String::from("move_speed"),
                value: Some(PersistPropertyValue::Float(33.0)),
                merge_key: None,
            },
            app.world_mut(),
            &inspector,
            &spawner,
        )
        .expect("edit after reload");
    let _ = shell.save_scene_atomic().expect("atomic save edited");
    assert!(matches!(
        shell
            .poll_scene_hot_reload(app.world_mut(), &inspector, &spawner)
            .expect("poll after self save"),
        SceneHotReloadOutcome::Unchanged { .. }
    ));

    let mut initial_db = WeaponTableDb {
        weapons: BTreeMap::new(),
    };
    initial_db.weapons.insert(
        String::from("iron_sword"),
        WeaponRow {
            name: String::from("Iron Sword"),
            damage: 15,
        },
    );
    let mut table_session = ConfigTableSession::new(
        "weapons.table.ron",
        initial_db,
        HotReloadPolicy::immediate(),
    )
    .expect("create config table session");
    let _ = table_session
        .apply_edit(|db| {
            db.weapons.insert(
                String::from("iron_sword"),
                WeaponRow {
                    name: String::from("Steel Sword"),
                    damage: 25,
                },
            );
        })
        .expect("apply valid config edit");
    assert_eq!(table_session.undo_len(), 1);
    assert_eq!(
        table_session
            .raw()
            .weapons
            .get("iron_sword")
            .map(|r| r.damage),
        Some(25)
    );
    let sword_id = table_session
        .compiled()
        .weapons
        .id_of("iron_sword")
        .expect("compiled iron_sword id");
    assert_eq!(
        table_session
            .compiled()
            .weapons
            .get(sword_id)
            .map(|r| r.damage),
        Some(25)
    );

    let invalid = table_session.apply_edit(|db| {
        db.weapons.insert(
            String::from("iron_sword"),
            WeaponRow {
                name: String::from("Broken Sword"),
                damage: 0,
            },
        );
    });
    assert!(invalid.is_err());
    assert_eq!(
        table_session
            .raw()
            .weapons
            .get("iron_sword")
            .map(|r| r.damage),
        Some(25)
    );

    let _ = table_session
        .save_atomic(&config_path)
        .expect("atomic save config table");
    let mut external_db = table_session.raw().clone();
    external_db.weapons.insert(
        String::from("plasma_bow"),
        WeaponRow {
            name: String::from("Plasma Bow"),
            damage: 40,
        },
    );
    let _ = atomic_write_ron_file(&config_path, &external_db).expect("write external config");
    let cfg_outcome = table_session
        .reload_from_file(&config_path)
        .expect("reload config table");
    assert!(matches!(cfg_outcome, HotReloadOutcome::Reloaded { .. }));
    assert_eq!(
        table_session
            .raw()
            .weapons
            .get("plasma_bow")
            .map(|r| r.damage),
        Some(40)
    );

    assert!(table_session.undo().expect("undo reload"));
    assert!(!table_session.raw().weapons.contains_key("plasma_bow"));
    assert!(table_session.undo().expect("undo steel edit"));
    assert_eq!(
        table_session
            .raw()
            .weapons
            .get("iron_sword")
            .map(|r| r.damage),
        Some(15)
    );
    assert!(table_session.redo().expect("redo steel edit"));
    assert_eq!(
        table_session
            .raw()
            .weapons
            .get("iron_sword")
            .map(|r| r.damage),
        Some(25)
    );
}

#[test]
fn p1_enum_variant_switch_undo_redo_and_pie_restore_end_to_end() {
    let (inspector, spawner) = build_unit_registries();
    let mut app = EngineApp::new();

    let mut doc = SceneDocument::new("e2_p1_enum_pie", "EnumUndoRedoPie");
    let mut comp = PersistComponentData::new();
    comp.fields.insert(
        String::from("move_speed"),
        PersistPropertyValue::Float(12.5),
    );
    comp.fields.insert(
        String::from("behavior"),
        PersistPropertyValue::Map(BTreeMap::from([(
            String::from("$variant"),
            PersistPropertyValue::String(String::from("Idle")),
        )])),
    );
    comp.fields
        .insert(String::from("unit_id"), PersistPropertyValue::Uint(77));
    let mut node = SceneNode::new("unit_1", "Guard");
    node.components.insert(String::from("UnitConfig"), comp);
    doc.insert_node(node);

    let mut session =
        SceneEditSession::new("p1_enum_pie.scene.ron", doc, PrefabLibrary::new()).expect("session");
    let _ = session
        .materialize_world(app.world_mut(), &inspector, &spawner)
        .expect("materialize world");

    let mut shell = EditorShell::new("e2_p1_enum_pie");
    shell.set_scene_session(session);

    let engage_variant = PersistPropertyValue::Map(BTreeMap::from([
        (
            String::from("$variant"),
            PersistPropertyValue::String(String::from("Engage")),
        ),
        (String::from("damage"), PersistPropertyValue::Float(85.0)),
    ]));
    let _ = shell
        .apply_scene_edit(
            SceneEditCommand::set_component_field(
                "unit_1",
                "UnitConfig",
                "behavior",
                Some(engage_variant),
                None,
            ),
            app.world_mut(),
            &inspector,
            &spawner,
        )
        .expect("switch enum variant to Engage");

    let unit_ent = shell
        .scene_session()
        .expect("session")
        .entity_map()
        .resolve_entity(app.world(), "unit_1")
        .expect("unit_1 entity");
    assert_eq!(
        app.world()
            .get::<UnitConfig>(unit_ent)
            .expect("UnitConfig after Engage switch")
            .behavior,
        AiBehaviorMode::Engage { damage: 85.0 }
    );

    let undone = shell
        .undo_scene_edit(app.world_mut(), &inspector, &spawner)
        .expect("undo enum variant switch");
    assert!(undone.is_some());
    let unit_ent_after_undo = shell
        .scene_session()
        .expect("session")
        .entity_map()
        .resolve_entity(app.world(), "unit_1")
        .expect("unit_1 entity after undo");
    assert_eq!(
        app.world()
            .get::<UnitConfig>(unit_ent_after_undo)
            .expect("UnitConfig after undo")
            .behavior,
        AiBehaviorMode::Idle
    );

    let redone = shell
        .redo_scene_edit(app.world_mut(), &inspector, &spawner)
        .expect("redo enum variant switch");
    assert!(redone.is_some());
    let unit_ent_after_redo = shell
        .scene_session()
        .expect("session")
        .entity_map()
        .resolve_entity(app.world(), "unit_1")
        .expect("unit_1 entity after redo");
    assert_eq!(
        app.world()
            .get::<UnitConfig>(unit_ent_after_redo)
            .expect("UnitConfig after redo")
            .behavior,
        AiBehaviorMode::Engage { damage: 85.0 }
    );

    let pre_pie_ron = shell
        .scene_session()
        .expect("session")
        .export_canonical_ron()
        .expect("pre pie ron");
    let pre_pie_undo_len = shell.scene_session().expect("session").undo_len();
    assert_eq!(pre_pie_undo_len, 1);

    let mut play_app = shell
        .enter_pie_session(&app, &inspector, &spawner, &mut [])
        .expect("enter pie session");
    assert!(shell.pie.is_playing());

    let blocked = shell.apply_scene_edit(
        SceneEditCommand::set_component_field(
            "unit_1",
            "UnitConfig",
            "move_speed",
            Some(PersistPropertyValue::Float(99.0)),
            None,
        ),
        app.world_mut(),
        &inspector,
        &spawner,
    );
    assert_eq!(blocked, Err(SceneEditError::PieReadOnly));

    for entity in play_app.world().entities_sorted() {
        if inspector
            .get_field(play_app.world(), entity, "UnitConfig", "behavior")
            .is_ok()
        {
            let _ = inspector
                .set_field(
                    play_app.world_mut(),
                    entity,
                    "UnitConfig",
                    "behavior",
                    FieldValue::Enum {
                        variant: "Patrol",
                        fields: BTreeMap::from([(String::from("0"), FieldValue::F32(14.5))]),
                    },
                )
                .expect("mutate enum variant in play world");
            let _ = inspector
                .set_field(
                    play_app.world_mut(),
                    entity,
                    "UnitConfig",
                    "move_speed",
                    FieldValue::F32(42.0),
                )
                .expect("mutate speed in play world");
        }
    }

    let exit_report = shell
        .exit_pie_session(&mut app, play_app, &inspector, &spawner, &mut [])
        .expect("exit pie session");
    assert!(exit_report.is_zero_leak());
    assert!(!shell.pie.is_playing());

    let post_session = shell.scene_session().expect("session after pie");
    assert_eq!(
        post_session
            .export_canonical_ron()
            .expect("post pie ron")
            .digest,
        pre_pie_ron.digest
    );
    assert_eq!(post_session.undo_len(), pre_pie_undo_len);

    let restored_ent = post_session
        .entity_map()
        .resolve_entity(app.world(), "unit_1")
        .expect("restored unit_1 entity");
    let restored_cfg = app
        .world()
        .get::<UnitConfig>(restored_ent)
        .expect("restored UnitConfig");
    assert_eq!(
        restored_cfg.behavior,
        AiBehaviorMode::Engage { damage: 85.0 }
    );
    assert_eq!(restored_cfg.move_speed, 12.5);
}

#[test]
fn p1_asset_browser_selected_prefab_instantiates_into_scene_session() {
    let (inspector, spawner) = build_unit_registries();
    let mut app = EngineApp::new();

    let mut prefab_root = SceneNode::new("root", "GuardPrefabRoot");
    let mut comp = PersistComponentData::new();
    comp.fields.insert(
        String::from("move_speed"),
        PersistPropertyValue::Float(16.0),
    );
    comp.fields.insert(
        String::from("behavior"),
        PersistPropertyValue::Map(BTreeMap::from([
            (
                String::from("$variant"),
                PersistPropertyValue::String(String::from("Patrol")),
            ),
            (String::from("0"), PersistPropertyValue::Float(9.5)),
        ])),
    );
    comp.fields
        .insert(String::from("unit_id"), PersistPropertyValue::Uint(501));
    prefab_root
        .components
        .insert(String::from("UnitConfig"), comp);

    let mut prefabs = PrefabLibrary::new();
    prefabs.insert(PrefabTemplate {
        schema_version: PREFAB_SCHEMA_VERSION,
        id: String::from("prefabs/guard"),
        name: String::from("Guard"),
        root_node_id: String::from("root"),
        nodes: BTreeMap::from([(prefab_root.id.clone(), prefab_root)]),
        metadata: BTreeMap::new(),
    });

    let doc = SceneDocument::new("e2_p1_prefab_bridge", "PrefabBridge");
    let mut session =
        SceneEditSession::new("p1_prefab_bridge.scene.ron", doc, prefabs).expect("session");
    let _ = session
        .materialize_world(app.world_mut(), &inspector, &spawner)
        .expect("materialize empty scene");

    let mut shell = EditorShell::new("e2_p1_prefab_bridge");
    shell.set_scene_session(session);

    let mut source = InMemoryAssetBrowserDataSource::new();
    let uid_prefab = AssetUid::from_u128(u128::from_be_bytes([11; 16]));
    let uid_tex = AssetUid::from_u128(u128::from_be_bytes([12; 16]));
    source.insert(AssetBrowserEntry::new(
        uid_prefab,
        AssetKind::Prefab,
        "prefabs/guard.prefab.ron",
    ));
    source.insert(AssetBrowserEntry::new(
        uid_tex,
        AssetKind::Texture,
        "textures/guard.png",
    ));
    shell.asset_browser.refresh(&source);

    assert!(shell.asset_browser.select_uid(Some(uid_tex)));
    let non_prefab_err = shell.instantiate_selected_prefab(
        "bad_inst",
        None,
        SceneTransform::IDENTITY,
        app.world_mut(),
        &inspector,
        &spawner,
    );
    assert!(matches!(
        non_prefab_err,
        Err(SceneEditError::InvalidArgument { .. })
    ));

    assert!(shell.asset_browser.select_uid(Some(uid_prefab)));
    let outcome = shell
        .instantiate_selected_prefab(
            "guard_inst_1",
            None,
            SceneTransform::from_translation([3.0, 0.0, -2.0]),
            app.world_mut(),
            &inspector,
            &spawner,
        )
        .expect("instantiate selected prefab");
    assert!(
        outcome
            .synced_nodes
            .iter()
            .any(|node_id| node_id == "guard_inst_1")
    );

    let inst_ent = shell
        .scene_session()
        .expect("session")
        .entity_map()
        .resolve_entity(app.world(), "guard_inst_1")
        .expect("guard_inst_1 entity materialized");
    let cfg = app
        .world()
        .get::<UnitConfig>(inst_ent)
        .expect("instantiated UnitConfig");
    assert_eq!(cfg.move_speed, 16.0);
    assert_eq!(cfg.behavior, AiBehaviorMode::Patrol(9.5));
    assert_eq!(cfg.unit_id, 501);
    drop(cfg);

    assert!(
        shell
            .undo_scene_edit(app.world_mut(), &inspector, &spawner)
            .expect("undo prefab instantiation")
            .is_some()
    );
    assert!(
        shell
            .scene_session()
            .expect("session")
            .entity_map()
            .resolve_entity(app.world(), "guard_inst_1")
            .is_none()
    );

    assert!(
        shell
            .redo_scene_edit(app.world_mut(), &inspector, &spawner)
            .expect("redo prefab instantiation")
            .is_some()
    );
    assert!(
        shell
            .scene_session()
            .expect("session")
            .entity_map()
            .resolve_entity(app.world(), "guard_inst_1")
            .is_some()
    );
}
