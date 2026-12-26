use std::fs;
use std::process::Command;

use unbound_engine_assets::{
    AssetRef, AssetSource, LocalId, PrefabInstance, SceneAsset, ShipVfsSource,
};
use unbound_engine_hub::{
    DOCTOR_JSON_SCHEMA_VERSION, EXIT_DOCTOR_FAILED, EXIT_INVALID_ARGS, EXIT_OK,
    EXIT_SCAFFOLD_FAILED, PROJECT_MANIFEST_FILE,
};

use super::{TempDir, create_healthy_workspace, minimal_png_bytes, parse_json, write_meta_for};

fn hub_bin() -> &'static str {
    env!("CARGO_BIN_EXE_unbound-engine-hub")
}

#[test]
fn scaffold_minimal_diorama_and_swarm_pass_self_check_doctor_and_cook() {
    let dir = TempDir::new("scaffold_e2e");

    for (template, expected_prefabs) in [("minimal", 1_u64), ("diorama", 2_u64), ("swarm", 2_u64)] {
        let project_dir = dir.path().join(format!("proj_{template}"));
        let project_str = project_dir.to_string_lossy().into_owned();

        let subcommand = if template == "minimal" {
            "init"
        } else {
            "scaffold"
        };
        let output = Command::new(hub_bin())
            .args([
                subcommand,
                &project_str,
                "--name",
                &format!("demo_{template}"),
                "--template",
                template,
                "--json",
            ])
            .output()
            .expect("spawn scaffold cli");

        assert_eq!(
            output.status.code(),
            Some(i32::from(EXIT_OK)),
            "scaffold failed for {template}: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );

        let stdout = String::from_utf8(output.stdout).expect("utf-8 scaffold stdout");
        let parsed = parse_json(stdout.trim());
        let map = parsed.as_object().expect("json object");
        assert_eq!(
            map.get("command")
                .expect("command")
                .as_str()
                .expect("json str"),
            "scaffold"
        );
        assert_eq!(
            map.get("status")
                .expect("status")
                .as_str()
                .expect("json str"),
            "ok"
        );
        assert_eq!(
            map.get("template")
                .expect("template")
                .as_str()
                .expect("json str"),
            template
        );
        assert_eq!(
            map.get("schema_version")
                .expect("schema_version")
                .as_u64()
                .expect("json u64"),
            DOCTOR_JSON_SCHEMA_VERSION
        );
        assert_eq!(
            map.get("exit_code")
                .expect("exit_code")
                .as_u64()
                .expect("json u64"),
            u64::from(EXIT_OK)
        );

        let self_check = map
            .get("self_check")
            .expect("self_check")
            .as_object()
            .expect("json object");
        assert!(
            self_check
                .get("passed")
                .expect("passed")
                .as_bool()
                .expect("json bool")
        );
        assert_eq!(
            self_check
                .get("scene_count")
                .expect("scene_count")
                .as_u64()
                .expect("json u64"),
            1
        );
        assert_eq!(
            self_check
                .get("prefab_count")
                .expect("prefab_count")
                .as_u64()
                .expect("json u64"),
            expected_prefabs
        );

        let doc_a = Command::new(hub_bin())
            .args(["doctor", &project_str, "--json"])
            .output()
            .expect("spawn doctor on scaffolded project");
        let doc_b = Command::new(hub_bin())
            .args(["doctor", &project_str, "--json"])
            .output()
            .expect("spawn second doctor on scaffolded project");
        assert_eq!(doc_a.status.code(), Some(i32::from(EXIT_OK)));
        assert_eq!(doc_b.status.code(), Some(i32::from(EXIT_OK)));
        assert_eq!(
            doc_a.stdout, doc_b.stdout,
            "doctor --json must be byte-for-byte deterministic on healthy project"
        );

        let doc_stdout = String::from_utf8(doc_a.stdout).expect("utf-8 doctor stdout");
        let doc_json = parse_json(doc_stdout.trim());
        let doc_map = doc_json.as_object().expect("json object");
        assert_eq!(
            doc_map
                .get("scope")
                .expect("scope")
                .as_str()
                .expect("json str"),
            "project"
        );
        assert!(
            doc_map
                .get("healthy")
                .expect("healthy")
                .as_bool()
                .expect("json bool")
        );
        assert_eq!(
            doc_map
                .get("error_count")
                .expect("error_count")
                .as_u64()
                .expect("json u64"),
            0
        );
        assert!(
            doc_map
                .get("diagnostics")
                .expect("diagnostics")
                .as_array()
                .expect("json array")
                .is_empty()
        );

        let inv = doc_map
            .get("inventory")
            .expect("inventory")
            .as_object()
            .expect("json object");
        let scenes: Vec<&str> = inv
            .get("scenes")
            .expect("scenes")
            .as_array()
            .expect("json array")
            .iter()
            .map(|v| v.as_str().expect("json str"))
            .collect();
        assert_eq!(scenes, vec!["scenes/main.scene.ron"]);

        let assets_str = project_dir.join("assets").to_string_lossy().into_owned();
        let pak_path = dir.path().join(format!("dist_{template}.ubpk"));
        let pak_str = pak_path.to_string_lossy().into_owned();
        let cook_out = Command::new(hub_bin())
            .args(["cook", &assets_str, &pak_str, "--json"])
            .output()
            .expect("spawn cook on scaffolded assets");
        assert_eq!(
            cook_out.status.code(),
            Some(i32::from(EXIT_OK)),
            "cook failed on scaffolded project: stderr={}",
            String::from_utf8_lossy(&cook_out.stderr)
        );
        let vfs = ShipVfsSource::from_file(&pak_path).expect("load cooked scaffold ubpk");
        assert!(vfs.index().len() >= 5);
    }

    let copy_a = dir.path().join("det_a");
    let copy_b = dir.path().join("det_b");
    for target in [&copy_a, &copy_b] {
        let out = Command::new(hub_bin())
            .args([
                "scaffold",
                &target.to_string_lossy(),
                "--name",
                "det_project",
                "--template",
                "minimal",
                "--json",
            ])
            .output()
            .expect("spawn deterministic scaffold");
        assert_eq!(out.status.code(), Some(i32::from(EXIT_OK)));
    }
    for rel in [
        PROJECT_MANIFEST_FILE,
        "assets/config/game.ron",
        "assets/config/game.ron.meta",
        "assets/prefabs/player.prefab.ron",
        "assets/prefabs/player.prefab.ron.meta",
        "assets/scenes/main.scene.ron",
        "assets/scenes/main.scene.ron.meta",
    ] {
        assert_eq!(
            fs::read(copy_a.join(rel)).expect("read copy_a file"),
            fs::read(copy_b.join(rel)).expect("read copy_b file"),
            "scaffold file `{rel}` must be byte-for-byte deterministic"
        );
    }
}

#[test]
fn scaffold_rejects_non_empty_file_and_illegal_paths_non_destructively() {
    let dir = TempDir::new("scaffold_guardrails");

    let occupied = dir.path().join("occupied_proj");
    fs::create_dir_all(&occupied).expect("mkdir occupied");
    let sentinel = occupied.join("keep_me.txt");
    fs::write(&sentinel, b"do not touch").expect("write sentinel");

    let out_non_empty = Command::new(hub_bin())
        .args(["scaffold", &occupied.to_string_lossy(), "--json"])
        .output()
        .expect("spawn scaffold on non-empty dir");
    assert_eq!(
        out_non_empty.status.code(),
        Some(i32::from(EXIT_SCAFFOLD_FAILED))
    );
    let parsed_non_empty = parse_json(
        String::from_utf8(out_non_empty.stdout)
            .expect("utf8")
            .trim(),
    );
    let map = parsed_non_empty.as_object().expect("json object");
    assert_eq!(
        map.get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "failed"
    );
    assert_eq!(
        map.get("code").expect("code").as_str().expect("json str"),
        "TARGET_NOT_EMPTY"
    );
    assert_eq!(
        map.get("exit_code")
            .expect("exit_code")
            .as_u64()
            .expect("json u64"),
        u64::from(EXIT_SCAFFOLD_FAILED)
    );
    assert_eq!(
        fs::read(&sentinel).expect("sentinel still readable"),
        b"do not touch"
    );
    assert!(
        !occupied.join(PROJECT_MANIFEST_FILE).exists(),
        "failed scaffold must not write manifest into non-empty directory"
    );

    let existing_file = dir.path().join("existing_file");
    fs::write(&existing_file, b"file payload").expect("write existing file");
    let out_file = Command::new(hub_bin())
        .args([
            "scaffold",
            &existing_file.to_string_lossy(),
            "--name",
            "valid_name",
            "--json",
        ])
        .output()
        .expect("spawn scaffold on regular file");
    assert_eq!(
        out_file.status.code(),
        Some(i32::from(EXIT_SCAFFOLD_FAILED))
    );
    let parsed_file = parse_json(String::from_utf8(out_file.stdout).expect("utf8").trim());
    assert_eq!(
        parsed_file
            .as_object()
            .expect("json object")
            .get("code")
            .expect("code")
            .as_str()
            .expect("json str"),
        "TARGET_IS_FILE"
    );
    assert_eq!(
        fs::read(&existing_file).expect("existing file intact"),
        b"file payload"
    );

    let traversal_path = format!("{}/../escape_attempt", dir.path().to_string_lossy());
    let out_traversal = Command::new(hub_bin())
        .args(["scaffold", &traversal_path, "--name", "escape", "--json"])
        .output()
        .expect("spawn scaffold with traversal path");
    assert_eq!(
        out_traversal.status.code(),
        Some(i32::from(EXIT_SCAFFOLD_FAILED))
    );
    let parsed_traversal = parse_json(
        String::from_utf8(out_traversal.stdout)
            .expect("utf8")
            .trim(),
    );
    assert_eq!(
        parsed_traversal
            .as_object()
            .expect("json object")
            .get("code")
            .expect("code")
            .as_str()
            .expect("json str"),
        "INVALID_TARGET_PATH"
    );

    let bad_name_target = dir.path().join("clean_target_for_bad_name");
    let out_bad_name = Command::new(hub_bin())
        .args([
            "scaffold",
            &bad_name_target.to_string_lossy(),
            "--name",
            "-illegal name!",
            "--json",
        ])
        .output()
        .expect("spawn scaffold with invalid project name");
    assert_eq!(
        out_bad_name.status.code(),
        Some(i32::from(EXIT_SCAFFOLD_FAILED))
    );
    let parsed_bad_name = parse_json(String::from_utf8(out_bad_name.stdout).expect("utf8").trim());
    assert_eq!(
        parsed_bad_name
            .as_object()
            .expect("json object")
            .get("code")
            .expect("code")
            .as_str()
            .expect("json str"),
        "INVALID_PROJECT_NAME"
    );
    assert!(
        !bad_name_target.exists(),
        "invalid project name must not create target directory"
    );

    let out_invalid_arg = Command::new(hub_bin())
        .args(["scaffold", "--unknown-flag"])
        .output()
        .expect("spawn scaffold with unknown flag");
    assert_eq!(
        out_invalid_arg.status.code(),
        Some(i32::from(EXIT_INVALID_ARGS))
    );
}

#[test]
fn project_preflight_detects_missing_meta_orphan_meta_bad_refs_and_config_deterministically() {
    let dir = TempDir::new("preflight_defects");
    let project_dir = dir.path().join("broken_game");
    let project_str = project_dir.to_string_lossy().into_owned();

    let init_out = Command::new(hub_bin())
        .args(["scaffold", &project_str, "--template", "minimal", "--json"])
        .output()
        .expect("scaffold base project");
    assert_eq!(init_out.status.code(), Some(i32::from(EXIT_OK)));

    let assets_dir = project_dir.join("assets");

    fs::remove_file(assets_dir.join("textures/placeholder.png.meta")).expect("remove texture meta");

    fs::write(
        assets_dir.join("textures/ghost.png.meta"),
        "AssetMeta(version: 1)\n",
    )
    .expect("write orphan meta");

    fs::write(
        assets_dir.join("config/game.ron"),
        "(title: \"truncated_config\"",
    )
    .expect("corrupt game.ron");

    let mut broken_scene = SceneAsset::new("broken_ref");
    broken_scene.prefab_instances.push(PrefabInstance {
        instance_id: LocalId(99),
        name: String::from("dangling"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/does_not_exist.prefab.ron"),
        overrides: Vec::new(),
    });
    fs::write(
        assets_dir.join("scenes/broken_ref.scene.ron"),
        broken_scene
            .to_ron_pretty()
            .expect("serialize broken_scene"),
    )
    .expect("write broken_ref.scene.ron");
    write_meta_for(&assets_dir, "scenes/broken_ref.scene.ron");

    fs::write(
        project_dir.join(PROJECT_MANIFEST_FILE),
        "schema_version = 1\nname = \"broken_game\"\ntemplate = \"minimal\"\nassets_dir = \"assets\"\nentry_scene = \"scenes/nonexistent.scene.ron\"\n",
    )
    .expect("rewrite manifest with missing entry_scene");

    let run_a = Command::new(hub_bin())
        .args(["preflight", &project_str, "--json"])
        .output()
        .expect("first preflight run");
    let run_b = Command::new(hub_bin())
        .args(["preflight", &project_str, "--json"])
        .output()
        .expect("second preflight run");

    assert_eq!(run_a.status.code(), Some(i32::from(EXIT_DOCTOR_FAILED)));
    assert_eq!(run_b.status.code(), Some(i32::from(EXIT_DOCTOR_FAILED)));
    assert_eq!(
        run_a.stdout, run_b.stdout,
        "failing preflight --json output must be byte-for-byte deterministic"
    );

    let stdout = String::from_utf8(run_a.stdout).expect("utf-8 preflight stdout");
    let parsed = parse_json(stdout.trim());
    let map = parsed.as_object().expect("json object");
    assert_eq!(
        map.get("command")
            .expect("command")
            .as_str()
            .expect("json str"),
        "preflight"
    );
    assert_eq!(
        map.get("scope").expect("scope").as_str().expect("json str"),
        "project"
    );
    assert_eq!(
        map.get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "failed"
    );
    assert!(
        !map.get("healthy")
            .expect("healthy")
            .as_bool()
            .expect("json bool")
    );
    assert_eq!(
        map.get("exit_code")
            .expect("exit_code")
            .as_u64()
            .expect("json u64"),
        u64::from(EXIT_DOCTOR_FAILED)
    );
    assert!(
        map.get("error_count")
            .expect("error_count")
            .as_u64()
            .expect("json u64")
            >= 5
    );

    let diag_codes: Vec<&str> = map
        .get("diagnostics")
        .expect("diagnostics")
        .as_array()
        .expect("json array")
        .iter()
        .map(|item| {
            item.as_object()
                .expect("json object")
                .get("code")
                .expect("code")
                .as_str()
                .expect("json str")
        })
        .collect();
    for expected_code in [
        "MISSING_META",
        "ORPHAN_META",
        "INVALID_CONFIG",
        "INVALID_REFERENCE",
        "MISSING_ENTRY_SCENE",
    ] {
        assert!(
            diag_codes.contains(&expected_code),
            "expected diagnostic code `{expected_code}` in {diag_codes:?}\nfull json:\n{stdout}"
        );
    }

    let inv = map
        .get("inventory")
        .expect("inventory")
        .as_object()
        .expect("json object");
    let orphan_metas: Vec<&str> = inv
        .get("orphan_meta_files")
        .expect("orphan_meta_files")
        .as_array()
        .expect("json array")
        .iter()
        .map(|v| v.as_str().expect("json str"))
        .collect();
    assert_eq!(orphan_metas, vec!["textures/ghost.png.meta"]);
}

#[test]
fn workspace_doctor_with_assets_flag_validates_assets_and_respects_mode() {
    let dir = TempDir::new("workspace_assets_doctor");
    create_healthy_workspace(dir.path());
    let assets_dir = dir.path().join("custom_assets");
    fs::create_dir_all(assets_dir.join("textures")).expect("mkdir textures");
    fs::write(
        assets_dir.join("textures/untracked.png"),
        minimal_png_bytes(8, 8),
    )
    .expect("write untracked.png");

    let root_str = dir.path().to_string_lossy().into_owned();
    let assets_str = assets_dir.to_string_lossy().into_owned();

    let strict_out = Command::new(hub_bin())
        .args([
            "doctor",
            &root_str,
            "--assets",
            &assets_str,
            "--mode",
            "ship-cook",
            "--json",
        ])
        .output()
        .expect("spawn strict workspace doctor");
    assert_eq!(
        strict_out.status.code(),
        Some(i32::from(EXIT_DOCTOR_FAILED))
    );
    let strict_json = parse_json(String::from_utf8(strict_out.stdout).expect("utf8").trim());
    let strict_map = strict_json.as_object().expect("json object");
    assert_eq!(
        strict_map
            .get("scope")
            .expect("scope")
            .as_str()
            .expect("json str"),
        "workspace"
    );
    assert!(
        !strict_map
            .get("healthy")
            .expect("healthy")
            .as_bool()
            .expect("json bool")
    );
    assert_eq!(
        strict_map
            .get("error_count")
            .expect("error_count")
            .as_u64()
            .expect("json u64"),
        1
    );

    let dev_out = Command::new(hub_bin())
        .args([
            "doctor",
            &root_str,
            "--assets",
            &assets_str,
            "--mode=dev",
            "--json",
        ])
        .output()
        .expect("spawn dev workspace doctor");
    assert_eq!(dev_out.status.code(), Some(i32::from(EXIT_OK)));
    let dev_json = parse_json(String::from_utf8(dev_out.stdout).expect("utf8").trim());
    let dev_map = dev_json.as_object().expect("json object");
    assert!(
        dev_map
            .get("healthy")
            .expect("healthy")
            .as_bool()
            .expect("json bool")
    );
    assert_eq!(
        dev_map
            .get("error_count")
            .expect("error_count")
            .as_u64()
            .expect("json u64"),
        0
    );
    assert!(
        dev_map
            .get("warning_count")
            .expect("warning_count")
            .as_u64()
            .expect("json u64")
            >= 1
    );
}

#[test]
fn hub_new_generates_run_game_hot_reload_save_hooks_and_valid_smoke_replay() {
    let dir = TempDir::new("hub_new_starter");
    let project_dir = dir.path().join("my-first-game");
    let project_str = project_dir.to_string_lossy().into_owned();

    let out = Command::new(hub_bin())
        .args(["new", &project_str, "--template", "minimal", "--json"])
        .output()
        .expect("spawn hub new");
    assert_eq!(
        out.status.code(),
        Some(i32::from(EXIT_OK)),
        "hub new failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let cargo_toml =
        fs::read_to_string(project_dir.join("Cargo.toml")).expect("read generated Cargo.toml");
    assert!(cargo_toml.contains("name = \"my_first_game\""));
    assert!(cargo_toml.contains("unbound-engine"));

    let cargo_config = fs::read_to_string(project_dir.join(".cargo/config.toml"))
        .expect("read generated .cargo/config.toml");
    assert!(cargo_config.contains("[target.'cfg(all(windows, target_env = \"msvc\"))']"));
    assert!(cargo_config.contains("/STACK:8388608"));

    let lib_rs =
        fs::read_to_string(project_dir.join("src/lib.rs")).expect("read generated src/lib.rs");
    assert!(lib_rs.contains("HOT_RELOAD_ASSETS_DIR: &str = \"assets\""));
    assert!(lib_rs.contains("open_hot_reload_assets"));
    assert!(lib_rs.contains("save_checkpoint"));
    assert!(lib_rs.contains("load_checkpoint"));
    assert!(lib_rs.contains("run_headless_replay"));

    let main_rs =
        fs::read_to_string(project_dir.join("src/main.rs")).expect("read generated src/main.rs");
    assert!(main_rs.contains("run_game"));
    assert!(main_rs.contains("GameWindowConfig::new(\"my-first-game\")"));
    assert!(main_rs.contains("open_hot_reload_assets"));
    assert!(main_rs.contains("save_checkpoint"));
    assert!(main_rs.contains("load_checkpoint"));

    let replay_test = fs::read_to_string(project_dir.join("tests/replay_determinism.rs"))
        .expect("read generated tests/replay_determinism.rs");
    // replay-ref-allow: dynamically generated starter project fixture inside temp dir
    assert!(replay_test.contains("replays/smoke.replay"));
    assert!(replay_test.contains("run_headless_replay"));
    assert!(replay_test.contains("save_checkpoint"));

    // replay-ref-allow: dynamically generated starter project fixture inside temp dir
    let replay_path = project_dir.join("replays/smoke.replay");
    // replay-ref-allow: dynamically generated starter project fixture inside temp dir
    assert!(replay_path.is_file(), "replays/smoke.replay must exist");
    let inspect_out = Command::new(hub_bin())
        .args(["replay-inspect", &replay_path.to_string_lossy(), "--json"])
        .output()
        .expect("spawn replay-inspect on generated smoke.replay");
    assert_eq!(inspect_out.status.code(), Some(i32::from(EXIT_OK)));
    let inspect_json = parse_json(
        String::from_utf8(inspect_out.stdout)
            .expect("utf-8 replay-inspect stdout")
            .trim(),
    );
    let inspect_map = inspect_json.as_object().expect("json object");
    assert_eq!(
        inspect_map
            .get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "ok"
    );
    assert_eq!(
        inspect_map
            .get("total_ticks")
            .expect("total_ticks")
            .as_u64()
            .expect("json u64"),
        60
    );
    assert_eq!(
        inspect_map
            .get("checkpoints")
            .expect("checkpoints")
            .as_u64()
            .expect("json u64"),
        1
    );
    assert!(
        inspect_map
            .get("final_layered_hash")
            .expect("final_layered_hash")
            .as_object()
            .expect("json object")
            .contains_key("world_hash")
    );
}

#[test]
fn hub_doctor_surfaces_real_device_pitfalls_with_pass_warn_fail_and_fix_hints() {
    let dir = TempDir::new("doctor_pitfalls");
    let project_dir = dir.path().join("pitfall_game");
    let project_str = project_dir.to_string_lossy().into_owned();

    let init_out = Command::new(hub_bin())
        .args(["new", &project_str, "--template", "minimal"])
        .output()
        .expect("spawn hub new");
    assert_eq!(init_out.status.code(), Some(i32::from(EXIT_OK)));

    let bad_audio = Command::new(hub_bin())
        .args(["doctor", &project_str, "--json"])
        .env("UNBOUND_AUDIO_DRIVER", "invalid_driver")
        .env_remove("WGPU_BACKEND")
        .output()
        .expect("spawn doctor with invalid audio driver");
    assert_eq!(bad_audio.status.code(), Some(i32::from(EXIT_DOCTOR_FAILED)));
    let bad_audio_json = parse_json(
        String::from_utf8(bad_audio.stdout)
            .expect("utf-8 stdout")
            .trim(),
    );
    let bad_audio_map = bad_audio_json.as_object().expect("json object");
    assert!(
        !bad_audio_map
            .get("healthy")
            .expect("healthy")
            .as_bool()
            .expect("json bool")
    );
    let audio_check = bad_audio_map
        .get("preflight_checks")
        .expect("preflight_checks")
        .as_array()
        .expect("json array")
        .iter()
        .find(|item| {
            item.as_object()
                .expect("json object")
                .get("id")
                .expect("id")
                .as_str()
                .expect("json str")
                == "audio_backend"
        })
        .expect("audio_backend preflight check")
        .as_object()
        .expect("json object");
    assert_eq!(
        audio_check
            .get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "fail"
    );
    assert!(
        audio_check
            .get("fix_hint")
            .expect("fix_hint")
            .as_str()
            .expect("json str")
            .contains("UNBOUND_AUDIO_DRIVER")
    );

    let bad_gpu = Command::new(hub_bin())
        .args(["doctor", &project_str, "--json"])
        .env("UNBOUND_AUDIO_DRIVER", "null")
        .env("WGPU_BACKEND", "not_a_backend")
        .output()
        .expect("spawn doctor with invalid WGPU_BACKEND");
    assert_eq!(bad_gpu.status.code(), Some(i32::from(EXIT_DOCTOR_FAILED)));
    let bad_gpu_json = parse_json(
        String::from_utf8(bad_gpu.stdout)
            .expect("utf-8 stdout")
            .trim(),
    );
    let bad_gpu_checks = bad_gpu_json
        .as_object()
        .expect("json object")
        .get("preflight_checks")
        .expect("preflight_checks")
        .as_array()
        .expect("json array");
    let gpu_audio = bad_gpu_checks
        .iter()
        .find(|item| {
            item.as_object()
                .expect("json object")
                .get("id")
                .expect("id")
                .as_str()
                .expect("json str")
                == "audio_backend"
        })
        .expect("audio_backend")
        .as_object()
        .expect("json object");
    assert_eq!(
        gpu_audio
            .get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "pass"
    );
    let gpu_gfx = bad_gpu_checks
        .iter()
        .find(|item| {
            item.as_object()
                .expect("json object")
                .get("id")
                .expect("id")
                .as_str()
                .expect("json str")
                == "graphics_window"
        })
        .expect("graphics_window")
        .as_object()
        .expect("json object");
    assert_eq!(
        gpu_gfx
            .get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "fail"
    );
    assert!(
        gpu_gfx
            .get("fix_hint")
            .expect("fix_hint")
            .as_str()
            .expect("json str")
            .contains("WGPU_BACKEND")
    );

    fs::remove_file(project_dir.join("src/main.rs")).expect("remove src/main.rs");
    let warn_out = Command::new(hub_bin())
        .args(["doctor", &project_str, "--json"])
        .env("UNBOUND_AUDIO_DRIVER", "null")
        .env_remove("WGPU_BACKEND")
        .output()
        .expect("spawn doctor with missing starter src/main.rs");
    assert_eq!(warn_out.status.code(), Some(i32::from(EXIT_OK)));
    let warn_json = parse_json(
        String::from_utf8(warn_out.stdout)
            .expect("utf-8 stdout")
            .trim(),
    );
    let ws_check = warn_json
        .as_object()
        .expect("json object")
        .get("preflight_checks")
        .expect("preflight_checks")
        .as_array()
        .expect("json array")
        .iter()
        .find(|item| {
            item.as_object()
                .expect("json object")
                .get("id")
                .expect("id")
                .as_str()
                .expect("json str")
                == "workspace_health"
        })
        .expect("workspace_health")
        .as_object()
        .expect("json object");
    assert_eq!(
        ws_check
            .get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "warn"
    );
    assert!(
        ws_check
            .get("fix_hint")
            .expect("fix_hint")
            .as_str()
            .expect("json str")
            .contains("unbound-engine-hub new")
    );

    let plain_out = Command::new(hub_bin())
        .args(["doctor", &project_str])
        .env("UNBOUND_AUDIO_DRIVER", "null")
        .env_remove("WGPU_BACKEND")
        .output()
        .expect("spawn plain doctor");
    assert_eq!(plain_out.status.code(), Some(i32::from(EXIT_OK)));
    let plain = String::from_utf8(plain_out.stdout).expect("utf-8 plain stdout");
    assert!(plain.contains("preflight_checks:"), "plain:\n{plain}");
    assert!(plain.contains("[pass] id=audio_backend"), "plain:\n{plain}");
    assert!(
        plain.contains("[warn] id=workspace_health"),
        "plain:\n{plain}"
    );
    assert!(plain.contains("fix="), "plain:\n{plain}");
}

#[test]
fn hub_new_generated_template_matches_real_engine_api_and_avoids_silent_error_swallowing() {
    let dir = TempDir::new("hub_new_api_contract");
    let project_dir = dir.path().join("contract-game");
    let project_str = project_dir.to_string_lossy().into_owned();

    let out = Command::new(hub_bin())
        .args(["new", &project_str, "--template", "minimal", "--json"])
        .output()
        .expect("spawn hub new");
    assert_eq!(
        out.status.code(),
        Some(i32::from(EXIT_OK)),
        "hub new failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let lib_rs =
        fs::read_to_string(project_dir.join("src/lib.rs")).expect("read generated src/lib.rs");
    assert!(
        lib_rs.contains("use unbound_engine::assembly::compute_layered_world_hash;"),
        "generated src/lib.rs must reuse unbound_engine::assembly::compute_layered_world_hash"
    );
    assert!(
        lib_rs.contains("compute_layered_world_hash(&app)"),
        "generated src/lib.rs must call compute_layered_world_hash(&app)"
    );
    assert!(
        !lib_rs.contains("LayeredWorldHash::from_layers"),
        "generated src/lib.rs must not hand-roll a simplified 6-layer hash"
    );

    let main_rs =
        fs::read_to_string(project_dir.join("src/main.rs")).expect("read generated src/main.rs");
    for required in [
        "AppEvent::Key",
        "AppKey::Character('d' | 'D')",
        "AppKey::Right",
        "AppKey::F(5)",
        "AppKey::F(9)",
        "eprintln!",
        ".with_debug_overlay_from_env()",
        "DirtyFlags::LAYOUT | DirtyFlags::PAINT",
        "view.container(",
        "card.text(",
        "Tick:",
        "Score:",
        "Controls:",
        "UNBOUND_DEBUG_OVERLAY",
    ] {
        assert!(
            main_rs.contains(required),
            "generated src/main.rs missing required contract `{required}`:\n{main_rs}"
        );
    }
    for forbidden in [
        "AppEvent::KeyDown",
        "AppKey::Char(",
        "AppKey::ArrowRight",
        "AppKey::F5",
        "AppKey::F9",
        "let _ = save_checkpoint",
        "open_hot_reload_assets(&project_root).is_ok()",
        ".unwrap_or_default()",
        "fn view(&mut self, _state: &Self::State, _view: &mut ViewBuilder<'_>) {}",
    ] {
        assert!(
            !main_rs.contains(forbidden),
            "generated src/main.rs contains forbidden outdated/silent-error pattern `{forbidden}`:\n{main_rs}"
        );
    }
}

#[test]
fn hub_new_engine_path_flag_generates_local_dependency_and_parseable_rust_sources() {
    let dir = TempDir::new("hub_new_engine_path");
    let project_a = dir.path().join("local-game-a");
    let project_a_str = project_a.to_string_lossy().into_owned();

    let out_a = Command::new(hub_bin())
        .args([
            "new",
            &project_a_str,
            "--template",
            "minimal",
            "--engine-path",
            "../../crates/unbound-engine",
            "--json",
        ])
        .output()
        .expect("spawn hub new with --engine-path");
    assert_eq!(
        out_a.status.code(),
        Some(i32::from(EXIT_OK)),
        "hub new --engine-path failed: stderr={}",
        String::from_utf8_lossy(&out_a.stderr)
    );

    let cargo_a =
        fs::read_to_string(project_a.join("Cargo.toml")).expect("read generated Cargo.toml");
    assert!(
        cargo_a.contains("unbound-engine = { path = \"../../crates/unbound-engine\" }"),
        "unexpected Cargo.toml:\n{cargo_a}"
    );
    assert!(!cargo_a.contains("git ="));

    let project_b = dir.path().join("local-game-b");
    let project_b_str = project_b.to_string_lossy().into_owned();
    let out_b = Command::new(hub_bin())
        .args([
            "new",
            &project_b_str,
            "--engine-path=../unbound-engine/crates/unbound-engine",
        ])
        .output()
        .expect("spawn hub new with --engine-path=");
    assert_eq!(
        out_b.status.code(),
        Some(i32::from(EXIT_OK)),
        "hub new --engine-path= failed: stderr={}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    let cargo_b =
        fs::read_to_string(project_b.join("Cargo.toml")).expect("read generated Cargo.toml");
    assert!(
        cargo_b.contains("unbound-engine = { path = \"../unbound-engine/crates/unbound-engine\" }"),
        "unexpected Cargo.toml:\n{cargo_b}"
    );

    let bad_dir = dir.path().join("bad-engine-path");
    let bad_dir_str = bad_dir.to_string_lossy().into_owned();
    let bad_out = Command::new(hub_bin())
        .args(["new", &bad_dir_str, "--engine-path", "   ", "--json"])
        .output()
        .expect("spawn hub new with blank --engine-path");
    assert_eq!(
        bad_out.status.code(),
        Some(i32::from(EXIT_SCAFFOLD_FAILED)),
        "blank --engine-path must fail with EXIT_SCAFFOLD_FAILED"
    );

    let missing_val = Command::new(hub_bin())
        .args(["new", &bad_dir_str, "--engine-path"])
        .output()
        .expect("spawn hub new with missing --engine-path value");
    assert_eq!(
        missing_val.status.code(),
        Some(i32::from(EXIT_INVALID_ARGS))
    );

    for rel in ["src/lib.rs", "src/main.rs", "tests/replay_determinism.rs"] {
        let path = project_a.join(rel);
        let parse_out = Command::new("rustfmt")
            .args(["--edition", "2024", "--emit", "stdout"])
            .arg(&path)
            .output()
            .expect("invoke rustfmt on generated Rust source");
        assert!(
            parse_out.status.success(),
            "generated `{rel}` failed rustfmt AST parse check: stderr={}",
            String::from_utf8_lossy(&parse_out.stderr)
        );
    }
}
