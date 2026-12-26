use std::fs;
use std::path::Path;

use unbound_engine_assets::{
    AssetRef, AssetSource, LocalId, PrefabAsset, PrefabInstance, SceneAsset, ShipVfsSource,
};
use unbound_engine_hub::{EXIT_DOCTOR_FAILED, EXIT_VALIDATION_FAILED, HubError, run_hub_args};

use super::{TempDir, create_healthy_workspace, minimal_png_bytes, parse_json, write_meta_for};

fn create_valid_asset_graph_dir(assets_dir: &Path) {
    fs::create_dir_all(assets_dir.join("scenes")).expect("mkdir scenes");
    fs::create_dir_all(assets_dir.join("prefabs")).expect("mkdir prefabs");
    fs::create_dir_all(assets_dir.join("textures")).expect("mkdir textures");

    let leaf = PrefabAsset::new("leaf_prop");
    fs::write(
        assets_dir.join("prefabs/leaf.prefab.ron"),
        leaf.to_ron_pretty().expect("serialize leaf"),
    )
    .expect("write leaf prefab");

    let mut parent = PrefabAsset::new("parent_prop");
    parent.nested_prefabs.push(PrefabInstance {
        instance_id: LocalId(1),
        name: String::from("nested_leaf"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/leaf.prefab.ron"),
        overrides: Vec::new(),
    });
    fs::write(
        assets_dir.join("prefabs/parent.prefab.ron"),
        parent.to_ron_pretty().expect("serialize parent"),
    )
    .expect("write parent prefab");

    let mut scene = SceneAsset::new("main_scene");
    scene.prefab_instances.push(PrefabInstance {
        instance_id: LocalId(2),
        name: String::from("root_parent"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/parent.prefab.ron"),
        overrides: Vec::new(),
    });
    fs::write(
        assets_dir.join("scenes/main.scene.ron"),
        scene.to_ron_pretty().expect("serialize scene"),
    )
    .expect("write main scene");

    fs::write(
        assets_dir.join("textures/orphan_unused.png"),
        minimal_png_bytes(16, 16),
    )
    .expect("write orphan texture");

    for rel in [
        "prefabs/leaf.prefab.ron",
        "prefabs/parent.prefab.ron",
        "scenes/main.scene.ron",
        "textures/orphan_unused.png",
    ] {
        write_meta_for(assets_dir, rel);
    }
}

#[test]
fn healthy_asset_graph_passes_validate_cook_and_doctor_with_deterministic_bundle_report() {
    let dir = TempDir::new("bundle_validator_ok");
    let workspace_dir = dir.path().join("workspace");
    create_healthy_workspace(&workspace_dir);
    let assets_dir = dir.path().join("assets");
    create_valid_asset_graph_dir(&assets_dir);

    let assets_str = assets_dir.to_string_lossy().into_owned();
    let workspace_str = workspace_dir.to_string_lossy().into_owned();

    let val_text = run_hub_args(["validate", &assets_str, "--mode", "ship-cook"])
        .expect("healthy graph validate text should pass");
    assert!(
        val_text.contains(
            "bundle_validation: assets=4 dependencies=2 missing_references=0 dependency_cycles=0 orphan_assets=1"
        ),
        "unexpected validate text:\n{val_text}"
    );
    assert!(
        val_text.contains("W_ORPHAN_ASSET") && val_text.contains("textures/orphan_unused.png"),
        "expected orphan asset diagnostic in validate text:\n{val_text}"
    );

    let val_json_a = run_hub_args(["validate", &assets_str, "--mode", "ship-cook", "--json"])
        .expect("first validate json should pass");
    let val_json_b = run_hub_args(["validate", &assets_str, "--mode", "ship-cook", "--json"])
        .expect("second validate json should pass");
    assert_eq!(val_json_a, val_json_b);

    let val_parsed = parse_json(&val_json_a);
    let val_map = val_parsed.as_object().expect("validate json object");
    assert_eq!(
        val_map
            .get("status")
            .expect("status")
            .as_str()
            .expect("str"),
        "ok"
    );
    let bv = val_map
        .get("bundle_validation")
        .expect("bundle_validation")
        .as_object()
        .expect("bundle_validation object");
    assert_eq!(
        bv.get("total_assets")
            .expect("total_assets")
            .as_u64()
            .expect("u64"),
        4
    );
    assert_eq!(
        bv.get("total_dependencies")
            .expect("total_dependencies")
            .as_u64()
            .expect("u64"),
        2
    );
    assert!(
        bv.get("missing_references")
            .expect("missing_references")
            .as_array()
            .expect("array")
            .is_empty()
    );
    assert!(
        bv.get("dependency_cycles")
            .expect("dependency_cycles")
            .as_array()
            .expect("array")
            .is_empty()
    );
    let orphans = bv
        .get("orphan_assets")
        .expect("orphan_assets")
        .as_array()
        .expect("array");
    assert_eq!(orphans.len(), 1);
    assert_eq!(
        orphans[0]
            .as_object()
            .expect("orphan obj")
            .get("path")
            .expect("path")
            .as_str()
            .expect("str"),
        "textures/orphan_unused.png"
    );

    let pak_path = dir.path().join("out/healthy.ubpk");
    let pak_str = pak_path.to_string_lossy().into_owned();
    let cook_json_a = run_hub_args(["cook", &assets_str, &pak_str, "--json"])
        .expect("first cook json should pass");
    let cook_json_b = run_hub_args(["cook", &assets_str, &pak_str, "--json"])
        .expect("second cook json should pass");
    assert_eq!(cook_json_a, cook_json_b);
    let cook_parsed = parse_json(&cook_json_a);
    let cook_bv = cook_parsed
        .as_object()
        .expect("cook obj")
        .get("bundle_validation")
        .expect("bundle_validation")
        .as_object()
        .expect("bv obj");
    assert_eq!(
        cook_bv
            .get("total_dependencies")
            .expect("total_dependencies")
            .as_u64()
            .expect("u64"),
        2
    );
    let vfs = ShipVfsSource::from_file(&pak_path).expect("load cooked ubpk");
    assert_eq!(vfs.index().len(), 4);

    let doc_json_a = run_hub_args([
        "doctor",
        &workspace_str,
        "--assets",
        &assets_str,
        "--mode",
        "ship-cook",
        "--json",
    ])
    .expect("first doctor json should pass");
    let doc_json_b = run_hub_args([
        "doctor",
        &workspace_str,
        "--assets",
        &assets_str,
        "--mode",
        "ship-cook",
        "--json",
    ])
    .expect("second doctor json should pass");
    assert_eq!(doc_json_a, doc_json_b);
    let doc_parsed = parse_json(&doc_json_a);
    let doc_inv = doc_parsed
        .as_object()
        .expect("doctor obj")
        .get("inventory")
        .expect("inventory")
        .as_object()
        .expect("inventory obj");
    assert_eq!(
        doc_inv
            .get("dependency_edges")
            .expect("dependency_edges")
            .as_u64()
            .expect("u64"),
        2
    );
    assert!(
        doc_inv
            .get("missing_references")
            .expect("missing_references")
            .as_array()
            .expect("array")
            .is_empty()
    );
    assert!(
        doc_inv
            .get("dependency_cycles")
            .expect("dependency_cycles")
            .as_array()
            .expect("array")
            .is_empty()
    );
    let doc_orphans: Vec<&str> = doc_inv
        .get("orphan_assets")
        .expect("orphan_assets")
        .as_array()
        .expect("array")
        .iter()
        .map(|v| v.as_str().expect("str"))
        .collect();
    assert_eq!(doc_orphans, vec!["textures/orphan_unused.png"]);
}

#[test]
fn broken_reference_blocks_validate_cook_and_reports_doctor_diagnostics_deterministically() {
    let dir = TempDir::new("bundle_validator_missing_ref");
    let workspace_dir = dir.path().join("workspace");
    create_healthy_workspace(&workspace_dir);
    let assets_dir = dir.path().join("assets");
    fs::create_dir_all(assets_dir.join("scenes")).expect("mkdir scenes");
    fs::create_dir_all(assets_dir.join("prefabs")).expect("mkdir prefabs");

    let mut broken_prefab = PrefabAsset::new("broken_parent");
    broken_prefab.nested_prefabs.push(PrefabInstance {
        instance_id: LocalId(10),
        name: String::from("dangling_child"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/missing_child.prefab.ron"),
        overrides: Vec::new(),
    });
    fs::write(
        assets_dir.join("prefabs/broken_parent.prefab.ron"),
        broken_prefab.to_ron_pretty().expect("serialize prefab"),
    )
    .expect("write broken_parent");
    write_meta_for(&assets_dir, "prefabs/broken_parent.prefab.ron");

    let mut scene = SceneAsset::new("broken_scene");
    scene.prefab_instances.push(PrefabInstance {
        instance_id: LocalId(11),
        name: String::from("root"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/broken_parent.prefab.ron"),
        overrides: Vec::new(),
    });
    fs::write(
        assets_dir.join("scenes/main.scene.ron"),
        scene.to_ron_pretty().expect("serialize scene"),
    )
    .expect("write scene");
    write_meta_for(&assets_dir, "scenes/main.scene.ron");

    let assets_str = assets_dir.to_string_lossy().into_owned();
    let workspace_str = workspace_dir.to_string_lossy().into_owned();

    let val_err_a = run_hub_args(["validate", &assets_str, "--mode", "ship-cook", "--json"])
        .expect_err("ship-cook validate must fail on missing dependency");
    let val_err_b = run_hub_args(["validate", &assets_str, "--mode", "ship-cook", "--json"])
        .expect_err("second ship-cook validate must fail on missing dependency");
    assert_eq!(val_err_a.exit_code(), EXIT_VALIDATION_FAILED);
    let HubError::ValidationFailed {
        report: val_json_a, ..
    } = val_err_a
    else {
        panic!("expected ValidationFailed");
    };
    let HubError::ValidationFailed {
        report: val_json_b, ..
    } = val_err_b
    else {
        panic!("expected ValidationFailed");
    };
    assert_eq!(val_json_a, val_json_b);
    let val_parsed = parse_json(&val_json_a);
    let val_bv = val_parsed
        .as_object()
        .expect("obj")
        .get("bundle_validation")
        .expect("bundle_validation")
        .as_object()
        .expect("bv obj");
    let missing_refs = val_bv
        .get("missing_references")
        .expect("missing_references")
        .as_array()
        .expect("array");
    assert_eq!(missing_refs.len(), 1);
    assert_eq!(
        missing_refs[0]
            .as_object()
            .expect("missing obj")
            .get("source_path")
            .expect("source_path")
            .as_str()
            .expect("str"),
        "prefabs/broken_parent.prefab.ron"
    );
    assert!(
        missing_refs[0]
            .as_object()
            .expect("missing obj")
            .get("target")
            .expect("target")
            .as_str()
            .expect("str")
            .contains("prefabs/missing_child.prefab.ron")
    );

    let val_dev = run_hub_args(["validate", &assets_str, "--mode", "dev", "--json"])
        .expect("dev mode validate should degrade cleanly with structured report");
    let val_dev_parsed = parse_json(&val_dev);
    assert_eq!(
        val_dev_parsed
            .as_object()
            .expect("obj")
            .get("bundle_validation")
            .expect("bundle_validation")
            .as_object()
            .expect("bv obj")
            .get("missing_references")
            .expect("missing_references")
            .as_array()
            .expect("array")
            .len(),
        1
    );

    let pak_path = dir.path().join("dist/should_not_exist.ubpk");
    let pak_str = pak_path.to_string_lossy().into_owned();
    let cook_err = run_hub_args(["cook", &assets_str, &pak_str, "--json"])
        .expect_err("cook must reject broken asset references");
    assert_eq!(cook_err.exit_code(), EXIT_VALIDATION_FAILED);
    assert!(
        !pak_path.exists(),
        "failed cook must not materialize output .ubpk archive"
    );
    let HubError::ValidationFailed {
        report: cook_fail_json,
        ..
    } = cook_err
    else {
        panic!("expected ValidationFailed from cook");
    };
    let cook_parsed = parse_json(&cook_fail_json);
    let cook_map = cook_parsed.as_object().expect("cook fail obj");
    assert_eq!(
        cook_map
            .get("command")
            .expect("command")
            .as_str()
            .expect("str"),
        "cook"
    );
    assert_eq!(
        cook_map
            .get("status")
            .expect("status")
            .as_str()
            .expect("str"),
        "failed"
    );
    assert_eq!(
        cook_map
            .get("bundle_validation")
            .expect("bundle_validation")
            .as_object()
            .expect("bv obj")
            .get("missing_references")
            .expect("missing_references")
            .as_array()
            .expect("array")
            .len(),
        1
    );

    let doc_err_a = run_hub_args([
        "doctor",
        &workspace_str,
        "--assets",
        &assets_str,
        "--mode",
        "ship-cook",
        "--json",
    ])
    .expect_err("doctor must fail on broken dependency");
    let doc_err_b = run_hub_args([
        "doctor",
        &workspace_str,
        "--assets",
        &assets_str,
        "--mode",
        "ship-cook",
        "--json",
    ])
    .expect_err("second doctor must fail on broken dependency");
    assert_eq!(doc_err_a.exit_code(), EXIT_DOCTOR_FAILED);
    let HubError::DoctorFailed {
        report: doc_json_a, ..
    } = doc_err_a
    else {
        panic!("expected DoctorFailed");
    };
    let HubError::DoctorFailed {
        report: doc_json_b, ..
    } = doc_err_b
    else {
        panic!("expected DoctorFailed");
    };
    assert_eq!(doc_json_a, doc_json_b);
    let doc_parsed = parse_json(&doc_json_a);
    let doc_map = doc_parsed.as_object().expect("doctor fail obj");
    let diag_codes: Vec<&str> = doc_map
        .get("diagnostics")
        .expect("diagnostics")
        .as_array()
        .expect("array")
        .iter()
        .map(|item| {
            item.as_object()
                .expect("diag obj")
                .get("code")
                .expect("code")
                .as_str()
                .expect("str")
        })
        .collect();
    assert!(
        diag_codes.contains(&"MISSING_DEPENDENCY"),
        "expected MISSING_DEPENDENCY in {diag_codes:?}"
    );
    assert_eq!(
        doc_map
            .get("inventory")
            .expect("inventory")
            .as_object()
            .expect("inv obj")
            .get("missing_references")
            .expect("missing_references")
            .as_array()
            .expect("array")
            .len(),
        1
    );
}

#[test]
fn cyclic_prefab_dependency_blocks_validate_cook_and_reports_doctor_cycle_deterministically() {
    let dir = TempDir::new("bundle_validator_cycle");
    let workspace_dir = dir.path().join("workspace");
    create_healthy_workspace(&workspace_dir);
    let assets_dir = dir.path().join("assets");
    fs::create_dir_all(assets_dir.join("prefabs")).expect("mkdir prefabs");

    let mut prefab_a = PrefabAsset::new("loop_a");
    prefab_a.nested_prefabs.push(PrefabInstance {
        instance_id: LocalId(1),
        name: String::from("to_b"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/loop_b.prefab.ron"),
        overrides: Vec::new(),
    });
    let mut prefab_b = PrefabAsset::new("loop_b");
    prefab_b.nested_prefabs.push(PrefabInstance {
        instance_id: LocalId(2),
        name: String::from("to_a"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/loop_a.prefab.ron"),
        overrides: Vec::new(),
    });

    fs::write(
        assets_dir.join("prefabs/loop_a.prefab.ron"),
        prefab_a.to_ron_pretty().expect("serialize loop_a"),
    )
    .expect("write loop_a");
    fs::write(
        assets_dir.join("prefabs/loop_b.prefab.ron"),
        prefab_b.to_ron_pretty().expect("serialize loop_b"),
    )
    .expect("write loop_b");
    write_meta_for(&assets_dir, "prefabs/loop_a.prefab.ron");
    write_meta_for(&assets_dir, "prefabs/loop_b.prefab.ron");

    let assets_str = assets_dir.to_string_lossy().into_owned();
    let workspace_str = workspace_dir.to_string_lossy().into_owned();

    let val_err = run_hub_args(["validate", &assets_str, "--mode", "ship-cook"])
        .expect_err("ship-cook validate must fail on cyclic prefab dependency");
    assert_eq!(val_err.exit_code(), EXIT_VALIDATION_FAILED);
    let HubError::ValidationFailed {
        report: val_text, ..
    } = val_err
    else {
        panic!("expected ValidationFailed");
    };
    assert!(
        val_text.contains("E_DEP_CYCLE"),
        "expected E_DEP_CYCLE in validate text:\n{val_text}"
    );
    assert!(
        val_text.contains("prefabs/loop_a.prefab.ron")
            && val_text.contains("prefabs/loop_b.prefab.ron"),
        "expected cycle paths in validate text:\n{val_text}"
    );

    let val_json_err_a = run_hub_args(["validate", &assets_str, "--mode", "ship-cook", "--json"])
        .expect_err("validate json must fail on cycle");
    let val_json_err_b = run_hub_args(["validate", &assets_str, "--mode", "ship-cook", "--json"])
        .expect_err("second validate json must fail on cycle");
    let HubError::ValidationFailed {
        report: val_json_a, ..
    } = val_json_err_a
    else {
        panic!("expected ValidationFailed");
    };
    let HubError::ValidationFailed {
        report: val_json_b, ..
    } = val_json_err_b
    else {
        panic!("expected ValidationFailed");
    };
    assert_eq!(val_json_a, val_json_b);
    let val_parsed = parse_json(&val_json_a);
    let cycles = val_parsed
        .as_object()
        .expect("obj")
        .get("bundle_validation")
        .expect("bundle_validation")
        .as_object()
        .expect("bv obj")
        .get("dependency_cycles")
        .expect("dependency_cycles")
        .as_array()
        .expect("array");
    assert_eq!(cycles.len(), 1);

    let pak_path = dir.path().join("dist/cyclic.ubpk");
    let pak_str = pak_path.to_string_lossy().into_owned();
    let cook_err = run_hub_args(["cook", &assets_str, &pak_str])
        .expect_err("cook must block cyclic asset dependency");
    assert_eq!(cook_err.exit_code(), EXIT_VALIDATION_FAILED);
    assert!(
        !pak_path.exists(),
        "failed cook on cycle must not create output .ubpk"
    );
    let HubError::ValidationFailed {
        report: cook_text, ..
    } = cook_err
    else {
        panic!("expected ValidationFailed from cook");
    };
    assert!(
        cook_text.contains("E_DEP_CYCLE"),
        "expected E_DEP_CYCLE in cook failure text:\n{cook_text}"
    );

    let doc_err = run_hub_args([
        "doctor",
        &workspace_str,
        "--assets",
        &assets_str,
        "--mode",
        "ship-cook",
        "--json",
    ])
    .expect_err("doctor must report cyclic dependency error");
    assert_eq!(doc_err.exit_code(), EXIT_DOCTOR_FAILED);
    let HubError::DoctorFailed {
        report: doc_json, ..
    } = doc_err
    else {
        panic!("expected DoctorFailed");
    };
    let doc_parsed = parse_json(&doc_json);
    let doc_map = doc_parsed.as_object().expect("doctor obj");
    let diag_codes: Vec<&str> = doc_map
        .get("diagnostics")
        .expect("diagnostics")
        .as_array()
        .expect("array")
        .iter()
        .map(|item| {
            item.as_object()
                .expect("diag obj")
                .get("code")
                .expect("code")
                .as_str()
                .expect("str")
        })
        .collect();
    assert!(
        diag_codes.contains(&"DEPENDENCY_CYCLE"),
        "expected DEPENDENCY_CYCLE in {diag_codes:?}"
    );
    assert_eq!(
        doc_map
            .get("inventory")
            .expect("inventory")
            .as_object()
            .expect("inv obj")
            .get("dependency_cycles")
            .expect("dependency_cycles")
            .as_array()
            .expect("array")
            .len(),
        1
    );
}
