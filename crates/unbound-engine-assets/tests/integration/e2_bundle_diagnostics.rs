use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_assets::{
    ASSET_MANIFEST_SCHEMA_VERSION, AssetBundleValidator, AssetDiagnostic, AssetError, AssetKind,
    AssetManifest, AssetManifestEntry, AssetMeta, AssetRef, AssetServer, AssetUid,
    AssetValidationOptions, DiagnosticCategory, DiagnosticSeverity, LocalId, PrefabAsset,
    PrefabInstance, ReloadDebounceQueue, SLANG_SHADER_EXTENSION, ScanOptions, SceneAsset,
    ValidationMode, ValidationSeverity, is_slang_shader_path, meta_path_for,
};

fn write_meta(root: &Path, rel_path: &str) {
    let meta = AssetMeta::deterministic_for_path(rel_path);
    let text = meta.to_ron_pretty().expect("serialize meta");
    fs::write(meta_path_for(&root.join(rel_path)), text).expect("write meta");
}

#[test]
fn e2_manifest_ron_roundtrip_and_field_error_diagnostics() {
    let uid_scene = AssetUid::from_path("scenes/entry.scene.ron");
    let uid_prefab = AssetUid::from_path("prefabs/hero.prefab.ron");

    let mut manifest = AssetManifest::new();
    manifest.push_entry(AssetManifestEntry::new(
        uid_prefab,
        "prefabs/hero.prefab.ron",
        AssetKind::Prefab,
    ));
    manifest.push_entry(
        AssetManifestEntry::new(uid_scene, "scenes/entry.scene.ron", AssetKind::Scene)
            .with_dependencies(vec![AssetRef::by_uid(uid_prefab)])
            .as_entry_point(true),
    );

    let ron_text = manifest.to_ron_pretty().expect("serialize manifest");
    let parsed = AssetManifest::from_ron_str("bundle.manifest.ron", &ron_text)
        .expect("deserialize manifest");
    assert_eq!(parsed.version, ASSET_MANIFEST_SCHEMA_VERSION);
    assert_eq!(parsed.entries.len(), 2);
    assert_eq!(parsed.entries[0].path, "prefabs/hero.prefab.ron");
    assert_eq!(parsed.entries[1].path, "scenes/entry.scene.ron");

    let opts = AssetValidationOptions::default();
    let report_from_ron =
        AssetBundleValidator::validate_manifest_ron("bundle.manifest.ron", &ron_text, &opts);
    assert!(report_from_ron.is_clean());
    assert!(!report_from_ron.has_errors());
    assert!(report_from_ron.format_terminal().contains("status: CLEAN"));

    let unknown_field_ron = r#"AssetManifest(version: 1, entries: [], unexpected_knob: true)"#;
    let parse_report =
        AssetBundleValidator::validate_manifest_ron("bad.manifest.ron", unknown_field_ron, &opts);
    assert!(parse_report.has_errors());
    assert_eq!(parse_report.diagnostics.len(), 1);
    let diag = &parse_report.diagnostics[0];
    assert_eq!(diag.code, "E_MANIFEST_PARSE");
    assert_eq!(diag.category, DiagnosticCategory::ManifestSchema);
    assert_eq!(diag.asset_path.as_deref(), Some("bad.manifest.ron"));
    assert_eq!(diag.field.as_deref(), Some("unexpected_knob"));
    assert!(!diag.hint.is_empty());

    let mut invalid_manifest = AssetManifest {
        version: 99,
        entries: vec![
            AssetManifestEntry::new(AssetUid::NIL, "textures/nil.png", AssetKind::Texture),
            AssetManifestEntry::new(
                AssetUid::from_path("bad"),
                "../escape.png",
                AssetKind::Texture,
            ),
            AssetManifestEntry::new(uid_prefab, "prefabs/hero.prefab.ron", AssetKind::Prefab)
                .with_dependencies(vec![AssetRef {
                    uid: None,
                    path: None,
                }]),
            AssetManifestEntry::new(
                uid_prefab,
                "prefabs/z_dup_uid.prefab.ron",
                AssetKind::Prefab,
            ),
            AssetManifestEntry::new(
                AssetUid::from_path("prefabs/dup_path_a.prefab.ron"),
                "prefabs/shared_path.prefab.ron",
                AssetKind::Prefab,
            ),
            AssetManifestEntry::new(
                AssetUid::from_path("prefabs/dup_path_b.prefab.ron"),
                "prefabs/shared_path.prefab.ron",
                AssetKind::Prefab,
            ),
        ],
    };
    invalid_manifest.entries[0].entry_point = true;

    let (_, invalid_report) = AssetBundleValidator::validate_manifest(&invalid_manifest, &opts);
    let codes: BTreeSet<&str> = invalid_report
        .diagnostics
        .iter()
        .map(|d| d.code.as_str())
        .collect();
    assert!(codes.contains("E_MANIFEST_FIELD"));
    assert!(codes.contains("E_MANIFEST_DUPLICATE_UID"));
    assert!(codes.contains("E_MANIFEST_DUPLICATE_PATH"));
    assert!(codes.contains("E_MANIFEST_EMPTY_REF"));
    for d in &invalid_report.diagnostics {
        assert!(!d.hint.is_empty());
    }
}

#[test]
fn e2_multi_cycle_missing_refs_and_orphan_detection_is_deterministic() {
    let uid_scene = AssetUid::from_path("scenes/arena.scene.ron");
    let uid_self = AssetUid::from_path("prefabs/self_loop.prefab.ron");
    let uid_a = AssetUid::from_path("prefabs/cycle_a.prefab.ron");
    let uid_b = AssetUid::from_path("prefabs/cycle_b.prefab.ron");
    let uid_c = AssetUid::from_path("prefabs/cycle_c.prefab.ron");
    let uid_leaf = AssetUid::from_path("textures/reachable.png");
    let uid_orphan_1 = AssetUid::from_path("audio/orphan_bgm.ogg");
    let uid_orphan_2 = AssetUid::from_path("meshes/orphan_prop.glb");
    let uid_missing = AssetUid::from_path("prefabs/does_not_exist.prefab.ron");

    let entries = vec![
        AssetManifestEntry::new(uid_scene, "scenes/arena.scene.ron", AssetKind::Scene)
            .with_dependencies(vec![
                AssetRef::by_uid(uid_leaf),
                AssetRef::by_uid(uid_a),
                AssetRef::by_uid(uid_self),
                AssetRef::by_uid(uid_missing),
                AssetRef::by_path("textures/missing_albedo.png"),
            ]),
        AssetManifestEntry::new(uid_self, "prefabs/self_loop.prefab.ron", AssetKind::Prefab)
            .with_dependencies(vec![AssetRef::by_uid(uid_self)]),
        AssetManifestEntry::new(uid_a, "prefabs/cycle_a.prefab.ron", AssetKind::Prefab)
            .with_dependencies(vec![AssetRef::by_uid(uid_b)]),
        AssetManifestEntry::new(uid_b, "prefabs/cycle_b.prefab.ron", AssetKind::Prefab)
            .with_dependencies(vec![AssetRef::by_uid(uid_c)]),
        AssetManifestEntry::new(uid_c, "prefabs/cycle_c.prefab.ron", AssetKind::Prefab)
            .with_dependencies(vec![AssetRef::by_uid(uid_a)]),
        AssetManifestEntry::new(uid_leaf, "textures/reachable.png", AssetKind::Texture),
        AssetManifestEntry::new(uid_orphan_1, "audio/orphan_bgm.ogg", AssetKind::Audio),
        AssetManifestEntry::new(uid_orphan_2, "meshes/orphan_prop.glb", AssetKind::Gltf),
    ];

    let manifest_a = AssetManifest {
        version: ASSET_MANIFEST_SCHEMA_VERSION,
        entries: entries.clone(),
    };
    let manifest_b = AssetManifest {
        version: ASSET_MANIFEST_SCHEMA_VERSION,
        entries: entries.into_iter().rev().collect(),
    };

    let dev_opts = AssetValidationOptions::default();
    let (graph_a, report_a) = AssetBundleValidator::validate_manifest(&manifest_a, &dev_opts);
    let (graph_b, report_b) = AssetBundleValidator::validate_manifest(&manifest_b, &dev_opts);

    assert_eq!(graph_a, graph_b);
    assert_eq!(report_a, report_b);
    assert_eq!(report_a.to_json(), report_b.to_json());
    assert_eq!(report_a.to_pretty_json(), report_b.to_pretty_json());
    assert_eq!(report_a.format_terminal(), report_b.format_terminal());

    assert_eq!(report_a.total_assets, 8);
    assert_eq!(report_a.missing_references.len(), 2);
    assert_eq!(report_a.dependency_cycles.len(), 2);
    assert_eq!(report_a.orphan_assets.len(), 2);
    assert_eq!(report_a.orphan_assets[0].path, "audio/orphan_bgm.ogg");
    assert_eq!(report_a.orphan_assets[1].path, "meshes/orphan_prop.glb");
    assert_eq!(report_a.warning_count(), 2);
    assert_eq!(report_a.error_count(), 4);

    let ship_opts = AssetValidationOptions::strict_ship();
    let (_, ship_report) = AssetBundleValidator::validate_manifest(&manifest_a, &ship_opts);
    assert_eq!(ship_report.mode, ValidationMode::ShipCook);
    assert_eq!(ship_report.warning_count(), 0);
    assert_eq!(ship_report.error_count(), 6);
    assert!(
        ship_report
            .diagnostics
            .iter()
            .filter(|d| d.category == DiagnosticCategory::OrphanAsset)
            .all(|d| d.severity == DiagnosticSeverity::Error && d.code == "E_ORPHAN_ASSET")
    );

    let mut custom_opts = AssetValidationOptions {
        mode: ValidationMode::Dev,
        explicit_entry_points: BTreeSet::from([uid_orphan_1]),
        treat_scenes_as_entry_points: false,
        orphan_severity: ValidationSeverity::Warning,
    };
    custom_opts.explicit_entry_points.insert(uid_scene);
    let (_, custom_report) = AssetBundleValidator::validate_manifest(&manifest_a, &custom_opts);
    assert_eq!(custom_report.orphan_assets.len(), 1);
    assert_eq!(custom_report.orphan_assets[0].uid, uid_orphan_2);
}

#[test]
fn e2_directory_validation_detects_scene_prefab_cycles_missing_refs_corrupt_meta_and_orphans() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    fs::create_dir_all(root.join("scenes")).expect("mkdir scenes");
    fs::create_dir_all(root.join("prefabs")).expect("mkdir prefabs");
    fs::create_dir_all(root.join("textures")).expect("mkdir textures");

    let prefab_a = PrefabAsset {
        version: unbound_engine_assets::PREFAB_SCHEMA_VERSION,
        name: String::from("PrefabA"),
        entities: Vec::new(),
        nested_prefabs: vec![PrefabInstance {
            instance_id: LocalId(1),
            name: String::from("NestedB"),
            parent: None,
            prefab: AssetRef::by_path("prefabs/b.prefab.ron"),
            overrides: Vec::new(),
        }],
    };
    let prefab_b = PrefabAsset {
        version: unbound_engine_assets::PREFAB_SCHEMA_VERSION,
        name: String::from("PrefabB"),
        entities: Vec::new(),
        nested_prefabs: vec![PrefabInstance {
            instance_id: LocalId(2),
            name: String::from("NestedA"),
            parent: None,
            prefab: AssetRef::by_path("prefabs/a.prefab.ron"),
            overrides: Vec::new(),
        }],
    };
    let scene = SceneAsset {
        version: unbound_engine_assets::SCENE_SCHEMA_VERSION,
        name: String::from("MainScene"),
        entities: Vec::new(),
        prefab_instances: vec![
            PrefabInstance {
                instance_id: LocalId(10),
                name: String::from("InstA"),
                parent: None,
                prefab: AssetRef::by_path("prefabs/a.prefab.ron"),
                overrides: Vec::new(),
            },
            PrefabInstance {
                instance_id: LocalId(11),
                name: String::from("InstGhost"),
                parent: None,
                prefab: AssetRef::by_path("prefabs/ghost.prefab.ron"),
                overrides: Vec::new(),
            },
        ],
    };

    fs::write(
        root.join("prefabs/a.prefab.ron"),
        prefab_a.to_ron_pretty().expect("ser a"),
    )
    .expect("write a");
    fs::write(
        root.join("prefabs/b.prefab.ron"),
        prefab_b.to_ron_pretty().expect("ser b"),
    )
    .expect("write b");
    fs::write(
        root.join("scenes/main.scene.ron"),
        scene.to_ron_pretty().expect("ser scene"),
    )
    .expect("write scene");
    fs::write(root.join("textures/orphan.png"), b"not-used").expect("write orphan");

    write_meta(root, "prefabs/a.prefab.ron");
    write_meta(root, "prefabs/b.prefab.ron");
    write_meta(root, "scenes/main.scene.ron");
    fs::write(
        meta_path_for(&root.join("textures/orphan.png")),
        "corrupt ron {{{",
    )
    .expect("write corrupt meta");

    let (graph, report) =
        AssetBundleValidator::validate_directory(root, &AssetValidationOptions::default())
            .expect("validate_directory should produce report");

    assert_eq!(graph.node_count(), 4);
    assert_eq!(report.missing_references.len(), 1);
    assert_eq!(
        report.missing_references[0].target,
        AssetRef::by_path("prefabs/ghost.prefab.ron")
    );
    assert_eq!(report.dependency_cycles.len(), 1);
    assert_eq!(report.orphan_assets.len(), 1);
    assert_eq!(report.orphan_assets[0].path, "textures/orphan.png");

    let categories: BTreeSet<DiagnosticCategory> =
        report.diagnostics.iter().map(|d| d.category).collect();
    assert!(categories.contains(&DiagnosticCategory::MissingReference));
    assert!(categories.contains(&DiagnosticCategory::DependencyCycle));
    assert!(categories.contains(&DiagnosticCategory::OrphanAsset));
    assert!(categories.contains(&DiagnosticCategory::MetaIntegrity));

    let terminal = report.format_terminal();
    assert!(terminal.contains("E_MISSING_REF"));
    assert!(terminal.contains("E_DEP_CYCLE"));
    assert!(terminal.contains("W_ORPHAN_ASSET"));
    assert!(terminal.contains("hint:"));

    let json = report.to_json();
    assert!(json.contains("\"missing_references\":[{"));
    assert!(json.contains("\"dependency_cycles\":[{"));
    assert!(json.contains("\"orphan_assets\":[{"));
    assert!(json.contains("\"diagnostics\":[{"));
}

#[test]
fn e2_load_and_hot_reload_failure_diagnostics_format_terminal_and_json() {
    let uid = AssetUid::from_path("scenes/test.scene.ron");
    let errors = vec![
        AssetError::NotFound {
            reference: String::from("path:missing.ron"),
        },
        AssetError::MissingLoader {
            type_name: "CustomAsset",
        },
        AssetError::TypeMismatch {
            uid,
            expected: "SceneAsset",
            actual: "PrefabAsset",
        },
        AssetError::ChecksumMismatch {
            path: String::from("textures/albedo.png"),
            expected: 0x1122_3344,
            actual: 0x5566_7788,
        },
        AssetError::UnsupportedSchemaVersion {
            kind: "scene",
            expected: 1,
            found: 2,
        },
        AssetError::UnknownOverrideTarget {
            local_id: 42,
            component: String::from("Transform"),
        },
    ];

    for err in &errors {
        let diag = AssetDiagnostic::from_asset_error(err, Some(uid), Some("scenes/test.scene.ron"));
        assert_eq!(diag.severity, DiagnosticSeverity::Error);
        assert!(!diag.code.is_empty());
        assert!(!diag.hint.is_empty());
        assert!(diag.format_terminal().contains("hint:"));
        let json = diag.to_json();
        assert!(json.starts_with('{') && json.ends_with('}'));
        assert!(json.contains(&diag.code));
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    fs::create_dir_all(root.join("scenes")).expect("mkdir scenes");
    let scene_rel = "scenes/live.scene.ron";
    let scene_full = root.join(scene_rel);
    let valid_scene = SceneAsset {
        version: unbound_engine_assets::SCENE_SCHEMA_VERSION,
        name: String::from("LiveV1"),
        entities: Vec::new(),
        prefab_instances: Vec::new(),
    };
    fs::write(&scene_full, valid_scene.to_ron_pretty().expect("ser scene")).expect("write scene");
    write_meta(root, scene_rel);

    let mut server = AssetServer::from_dev_dir(root, ScanOptions::default()).expect("dev server");
    server.set_reload_debounce_ms(50);
    server.set_reload_retry_backoff_ms(vec![20]);

    let handle = server
        .load_by_path::<SceneAsset>(scene_rel)
        .expect("initial load");
    assert_eq!(server.asset_version(handle), Some(1));

    fs::write(&scene_full, "SceneAsset(version: 1, bad_field: 123)").expect("write corrupt");
    server.notify_path_changed(scene_rel, 100);

    let first_attempt = server.process_reloads(150, None);
    assert_eq!(first_attempt.retries_scheduled, 1);
    assert!(first_attempt.failed.is_empty());
    assert!(
        first_attempt
            .format_diagnostics_terminal()
            .contains("Hot Reload OK")
    );

    let exhausted = server.process_reloads(170, None);
    assert_eq!(exhausted.failed.len(), 1);
    let diags = exhausted.diagnostics();
    assert_eq!(diags.len(), 1);
    let diag = &diags[0];
    assert_eq!(diag.category, DiagnosticCategory::HotReload);
    assert_eq!(diag.asset_path.as_deref(), Some(scene_rel));
    assert_eq!(diag.field.as_deref(), Some("bad_field"));
    assert!(diag.message.contains("kept version 1"));
    assert!(diag.hint.contains("Previous valid version 1"));

    let term = exhausted.format_diagnostics_terminal();
    assert!(term.contains("Hot Reload Diagnostics"));
    assert!(term.contains(scene_rel));
    assert!(term.contains("hint:"));

    let json = exhausted.format_diagnostics_json();
    assert!(json.starts_with('[') && json.ends_with(']'));
    assert!(json.contains("\"category\":\"hot_reload\""));
    assert!(json.contains("\"field\":\"bad_field\""));

    let kept = server.get(handle).expect("old version must remain valid");
    assert_eq!(kept.name, "LiveV1");
}

#[test]
fn e2_hot_reload_high_frequency_burst_debounce_and_slang_routing_regression() {
    assert_eq!(SLANG_SHADER_EXTENSION, "slang");
    assert!(is_slang_shader_path("shaders/toon.slang"));
    assert!(is_slang_shader_path("shaders/POST_FX.SLANG"));
    assert!(!is_slang_shader_path("scenes/main.scene.ron"));

    let mut queue = ReloadDebounceQueue::new(100);

    for step in 0_u64..25 {
        let ts = step * 10;
        queue.enqueue_batch(
            [
                "./shaders\\toon_body.slang",
                "shaders/toon_body.slang",
                "shaders//PBR_MAIN.SLANG",
                "./scenes\\arena.scene.ron",
                "scenes/arena.scene.ron",
            ],
            ts,
        );
    }

    assert_eq!(queue.pending_len(), 3);
    assert!(queue.drain_ready(339).is_empty());

    queue.enqueue("prefabs/late_edit.prefab.ron", 300);
    assert_eq!(queue.pending_len(), 4);

    let mut routed_shaders: Vec<PathBuf> = Vec::new();
    let ready_assets =
        queue.route_ready_slang_paths(340, Some(Path::new("/project/assets")), |paths| {
            routed_shaders.extend_from_slice(paths);
        });

    assert_eq!(ready_assets, vec![String::from("scenes/arena.scene.ron")]);
    assert_eq!(
        routed_shaders,
        vec![
            PathBuf::from("/project/assets/shaders/PBR_MAIN.SLANG"),
            PathBuf::from("/project/assets/shaders/toon_body.slang"),
        ]
    );
    assert_eq!(queue.pending_len(), 1);

    let late_partitioned = queue.drain_ready_partitioned(400);
    assert!(late_partitioned.slang_paths.is_empty());
    assert_eq!(
        late_partitioned.asset_paths,
        vec![String::from("prefabs/late_edit.prefab.ron")]
    );
    assert_eq!(queue.pending_len(), 0);
}
