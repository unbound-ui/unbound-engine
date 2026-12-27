use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_assets::{AssetMeta, PrefabAsset, SceneAsset};
use unbound_engine_hub::json::{MAX_JSON_PARSE_DEPTH, ParsedJson};
use unbound_engine_hub::{
    E_AG_DANGLING_REF, E_AG_SCHEMA_VERSION, E_BP_SCHEMA_VERSION, EXIT_ANIM_CHECK_FAILED,
    EXIT_DOCTOR_FAILED, EXIT_IO, EXIT_OK, EXIT_REPLAY_FAILED, EXIT_VALIDATION_FAILED, HubError,
    W_AG_AMBIGUOUS_PRIORITY, run_hub_args,
};

use super::{TempDir, minimal_png_bytes, parse_json, write_meta_for};

fn hub_bin() -> &'static str {
    env!("CARGO_BIN_EXE_unbound-engine-hub")
}

fn normalize_root(text: &str, root: &Path) -> String {
    let raw_root = root.to_string_lossy();
    let posix_root = raw_root.replace('\\', "/");
    let json_escaped_root = raw_root.replace('\\', "\\\\").replace('"', "\\\"");
    let json_posix_root = posix_root.replace('"', "\\\"");
    text.replace(&json_escaped_root, "<ROOT>")
        .replace(&json_posix_root, "<ROOT>")
        .replace(raw_root.as_ref(), "<ROOT>")
        .replace(&posix_root, "<ROOT>")
        .replace("\\\\", "/")
        .replace('\\', "/")
}

const VALID_UTF8_GRAPH_RON: &str = r#"// 中文注释：动画图确定性测试
AnimGraphAssetDef(
    schema_version: 1,
    graph_id: "英雄_locomotion_v1",
    skeleton_ref: "skeletons/humanoid.skel.ron",
    clips: {
        "idle": "clips/hero_idle.gltf#0",
    },
    bone_masks: {},
    parameters: {},
    blackboard_bindings: [],
    root_node: "out",
    nodes: {
        "idle_clip": ClipPlayer(clip_key: "idle", looping: true, speed: 1_0.0),
        "out": OutputPose(source: "idle_clip"),
    },
    editor_layout: None,
)"#;

const DEFECT_GRAPH_RON: &str = r#"AnimGraphAssetDef(
    schema_version: 1,
    graph_id: "boss_broken_v1",
    skeleton_ref: "skeletons/boss.skel.ron",
    clips: { "idle": "clips/boss_idle.gltf#0" },
    bone_masks: {},
    parameters: {},
    blackboard_bindings: [],
    root_node: "sm",
    nodes: {
        "idle_clip": ClipPlayer(clip_key: "missing_clip_ref", looping: true, speed: 1.0),
        "sm": StateMachine(StateMachineDef(
            entry_state: "idle",
            min_transition_interval_sec: 0.0,
            states: {
                "idle": AnimGraphStateDef(pose_node: "idle_clip", looping: true, speed: 1.0, enter_events: [], exit_events: []),
                "run": AnimGraphStateDef(pose_node: "idle_clip", looping: true, speed: 1.0, enter_events: [], exit_events: []),
                "dead": AnimGraphStateDef(pose_node: "idle_clip", looping: true, speed: 1.0, enter_events: [], exit_events: []),
            },
            transitions: [
                GraphTransitionDef(rule_id: "z_rule", from: Some("idle"), to: "run", priority: 10, crossfade_sec: 0.1, exit_time: None, interruptible: true, allow_self_transition: false, condition: Always),
                GraphTransitionDef(rule_id: "a_rule", from: Some("idle"), to: "run", priority: 10, crossfade_sec: 0.1, exit_time: None, interruptible: true, allow_self_transition: false, condition: Always),
            ],
        )),
    },
    editor_layout: None,
)"#;

const VALID_BP_RON: &str = r#"EventBlueprintAssetDef(
    schema_version: 1,
    blueprint_id: "combat_fx_v1",
    rules: [
        EventBlueprintRuleDef(
            rule_id: "hit_sfx",
            priority: 10,
            trigger: OnAnimEvent(event_id: "combat.hit", phase_filter: InstantOrBegin),
            guard: Always,
            cooldown_ticks: 2,
            actions: [
                PlayAudio(cue_id: "sfx/hit", bus: Sfx, spatial_from_entity: true, volume_scale: 1.0, pitch: 1.0),
            ],
        ),
    ],
)"#;

fn populate_anim_tree(root: &Path, reverse: bool) {
    let mut files: Vec<(&str, &str)> = vec![
        ("a_zone/tier1/sub/hero.animgraph.ron", VALID_UTF8_GRAPH_RON),
        ("m_zone/combat/fx.eventbp.ron", VALID_BP_RON),
        ("z_zone/tier2/boss.animgraph.ron", DEFECT_GRAPH_RON),
        ("z_zone/tier2/ignored.txt", "ignored non-anim file"),
    ];
    if reverse {
        files.reverse();
    }
    for (rel, content) in files {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create anim subdir");
        }
        fs::write(&full, content).expect("write anim fixture");
    }
}

#[test]
fn anim_check_multi_file_deep_dir_order_independent_byte_determinism_json_and_text() {
    let dir_a = TempDir::new("anim_det_a");
    let dir_b = TempDir::new("anim_det_b");
    populate_anim_tree(dir_a.path(), false);
    populate_anim_tree(dir_b.path(), true);

    let root_a = dir_a.path().to_string_lossy().into_owned();
    let root_b = dir_b.path().to_string_lossy().into_owned();

    let err_json_a = run_hub_args(["anim-check", &root_a, "--strict", "--json"])
        .expect_err("tree_a must fail anim-check");
    let err_json_b = run_hub_args(["anim-check", &root_b, "--strict", "--json"])
        .expect_err("tree_b must fail anim-check");
    assert_eq!(err_json_a.exit_code(), EXIT_ANIM_CHECK_FAILED);
    assert_eq!(err_json_b.exit_code(), EXIT_ANIM_CHECK_FAILED);

    let HubError::AnimCheckFailed { report: json_a, .. } = err_json_a else {
        panic!("expected AnimCheckFailed for tree_a");
    };
    let HubError::AnimCheckFailed { report: json_b, .. } = err_json_b else {
        panic!("expected AnimCheckFailed for tree_b");
    };
    assert_eq!(
        normalize_root(&json_a, dir_a.path()),
        normalize_root(&json_b, dir_b.path()),
        "anim-check --json must be byte-identical across reversed directory creation orders"
    );

    let parsed = parse_json(&json_a);
    let obj = parsed.as_object().expect("json object");
    assert_eq!(
        obj.get("files_checked").and_then(|v| v.as_u64().ok()),
        Some(3)
    );
    assert_eq!(
        obj.get("anim_graph_count").and_then(|v| v.as_u64().ok()),
        Some(2)
    );
    assert_eq!(
        obj.get("event_blueprint_count")
            .and_then(|v| v.as_u64().ok()),
        Some(1)
    );
    assert!(json_a.contains(E_AG_DANGLING_REF));
    assert!(json_a.contains(W_AG_AMBIGUOUS_PRIORITY));
    assert!(
        json_a.contains("a_rule, z_rule"),
        "ambiguous priority rule list must be deterministically sorted: {json_a}"
    );

    let err_txt_a = run_hub_args(["anim-check", &root_a, "--strict"])
        .expect_err("tree_a text must fail anim-check");
    let err_txt_b = run_hub_args(["anim-check", &root_b, "--strict"])
        .expect_err("tree_b text must fail anim-check");
    assert_eq!(
        normalize_root(&err_txt_a.to_string(), dir_a.path()),
        normalize_root(&err_txt_b.to_string(), dir_b.path()),
        "anim-check plain text must be byte-identical across reversed directory creation orders"
    );

    // Binary invocation must emit structured JSON cleanly to stdout (not stderr) with EXIT_ANIM_CHECK_FAILED.
    let bin_out = Command::new(hub_bin())
        .args(["anim-check", &root_a, "--strict", "--json"])
        .output()
        .expect("spawn unbound-engine-hub anim-check");
    assert_eq!(
        bin_out.status.code(),
        Some(i32::from(EXIT_ANIM_CHECK_FAILED))
    );
    assert!(
        bin_out.stderr.is_empty(),
        "expected empty stderr in --json mode, got: {}",
        String::from_utf8_lossy(&bin_out.stderr)
    );
    let stdout = String::from_utf8(bin_out.stdout).expect("utf-8 stdout");
    assert_eq!(stdout.trim(), json_a);

    // Multi-byte UTF-8 graph_id must round-trip cleanly without Latin-1 corruption.
    let utf8_file = dir_a.path().join("a_zone/tier1/sub/hero.animgraph.ron");
    let utf8_str = utf8_file.to_string_lossy().into_owned();
    let utf8_ok =
        run_hub_args(["anim-check", &utf8_str, "--json"]).expect("valid UTF-8 animgraph must pass");
    let utf8_parsed = parse_json(&utf8_ok);
    assert_eq!(
        utf8_parsed
            .as_object()
            .expect("obj")
            .get("status")
            .and_then(|v| v.as_str().ok()),
        Some("ok")
    );
}

fn populate_bad_assets_tree(root: &Path, reverse: bool) {
    let dup_meta = AssetMeta::deterministic_for_path("prefabs/dup_a.prefab.ron")
        .to_ron_pretty()
        .expect("serialize dup meta");
    let prefab_a = PrefabAsset::new("dup_a")
        .to_ron_pretty()
        .expect("serialize dup_a");
    let prefab_b = PrefabAsset::new("dup_b")
        .to_ron_pretty()
        .expect("serialize dup_b");
    let valid_scene = SceneAsset::new("ok_scene")
        .to_ron_pretty()
        .expect("serialize scene");

    let mut steps: Vec<(&str, Vec<u8>, Option<String>)> = vec![
        (
            "textures/deep/missing_meta.png",
            minimal_png_bytes(8, 8),
            None,
        ),
        (
            "scenes/sub/truncated.scene.ron",
            b"SceneAsset(version: 1, name: \"cut\"".to_vec(),
            Some(String::from("auto")),
        ),
        (
            "prefabs/dup_a.prefab.ron",
            prefab_a.into_bytes(),
            Some(dup_meta.clone()),
        ),
        (
            "prefabs/dup_b.prefab.ron",
            prefab_b.into_bytes(),
            Some(dup_meta),
        ),
        (
            "scenes/ok.scene.ron",
            valid_scene.into_bytes(),
            Some(String::from("auto")),
        ),
    ];
    if reverse {
        steps.reverse();
    }
    for (rel, bytes, meta) in steps {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create asset subdir");
        }
        fs::write(&full, bytes).expect("write asset file");
        match meta.as_deref() {
            Some("auto") => write_meta_for(root, rel),
            Some(raw) => {
                let meta_path = unbound_engine_assets::meta_path_for(&full);
                fs::write(meta_path, raw).expect("write explicit meta");
            }
            None => {}
        }
    }
}

#[test]
fn validate_and_doctor_multi_file_out_of_order_byte_determinism() {
    let assets_a = TempDir::new("val_det_a");
    let assets_b = TempDir::new("val_det_b");
    populate_bad_assets_tree(assets_a.path(), false);
    populate_bad_assets_tree(assets_b.path(), true);

    let str_a = assets_a.path().to_string_lossy().into_owned();
    let str_b = assets_b.path().to_string_lossy().into_owned();

    let ship_json_a = run_hub_args(["validate", &str_a, "--mode", "ship-cook", "--json"])
        .expect_err("ship-cook a must fail");
    let ship_json_b = run_hub_args(["validate", &str_b, "--mode", "ship-cook", "--json"])
        .expect_err("ship-cook b must fail");
    assert_eq!(ship_json_a.exit_code(), EXIT_VALIDATION_FAILED);
    assert_eq!(ship_json_b.exit_code(), EXIT_VALIDATION_FAILED);
    assert_eq!(
        normalize_root(&ship_json_a.to_string(), assets_a.path()),
        normalize_root(&ship_json_b.to_string(), assets_b.path()),
        "validate ship-cook --json must be byte-identical regardless of file creation order"
    );

    let ship_txt_a = run_hub_args(["validate", &str_a, "--mode", "ship-cook"])
        .expect_err("ship-cook text a must fail");
    let ship_txt_b = run_hub_args(["validate", &str_b, "--mode", "ship-cook"])
        .expect_err("ship-cook text b must fail");
    assert_eq!(
        normalize_root(&ship_txt_a.to_string(), assets_a.path()),
        normalize_root(&ship_txt_b.to_string(), assets_b.path()),
        "validate ship-cook text must be byte-identical regardless of file creation order"
    );

    let dev_json_a = run_hub_args(["validate", &str_a, "--mode", "dev", "--json"])
        .expect("dev json a must pass");
    let dev_json_b = run_hub_args(["validate", &str_b, "--mode", "dev", "--json"])
        .expect("dev json b must pass");
    assert_eq!(
        normalize_root(&dev_json_a, assets_a.path()),
        normalize_root(&dev_json_b, assets_b.path()),
        "validate dev --json must be byte-identical regardless of file creation order"
    );

    // Doctor determinism across two workspaces populated in opposite orders.
    let ws_a = TempDir::new("doc_det_a");
    let ws_b = TempDir::new("doc_det_b");
    let ws_files = [
        ("Cargo.toml", "[workspace]\nmembers = []\n"),
        ("README.md", "# test\n"),
        (
            "crates/unbound-engine/examples/swarm_slice.rs",
            "fn main() {}\n",
        ),
        (
            "crates/unbound-engine/examples/diorama_slice.rs",
            "fn main() {}\n",
        ),
    ];
    for (rel, body) in ws_files {
        let p = ws_a.path().join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("mkdir ws_a");
        }
        fs::write(p, body).expect("write ws_a");
    }
    for (rel, body) in ws_files.iter().rev() {
        let p = ws_b.path().join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("mkdir ws_b");
        }
        fs::write(p, body).expect("write ws_b");
    }

    let ws_a_str = ws_a.path().to_string_lossy().into_owned();
    let ws_b_str = ws_b.path().to_string_lossy().into_owned();
    let doc_json_a = run_hub_args(["doctor", &ws_a_str, "--json"]).expect_err("ws_a incomplete");
    let doc_json_b = run_hub_args(["doctor", &ws_b_str, "--json"]).expect_err("ws_b incomplete");
    assert_eq!(doc_json_a.exit_code(), EXIT_DOCTOR_FAILED);
    assert_eq!(
        normalize_root(&doc_json_a.to_string(), ws_a.path()),
        normalize_root(&doc_json_b.to_string(), ws_b.path()),
        "doctor --json must be byte-identical across creation orders"
    );

    let doc_txt_a = run_hub_args(["doctor", &ws_a_str]).expect_err("ws_a text incomplete");
    let doc_txt_b = run_hub_args(["doctor", &ws_b_str]).expect_err("ws_b text incomplete");
    assert_eq!(
        normalize_root(&doc_txt_a.to_string(), ws_a.path()),
        normalize_root(&doc_txt_b.to_string(), ws_b.path()),
        "doctor plain text must be byte-identical across creation orders"
    );
}

#[test]
fn anim_check_fault_injection_truncated_corrupt_utf8_missing_and_depth_exit_codes() {
    let dir = TempDir::new("anim_faults");

    // 1. Missing path -> EXIT_IO + clean JSON on stdout
    let missing_path = dir.path().join("does_not_exist.animgraph.ron");
    let missing_str = missing_path.to_string_lossy().into_owned();
    let out_missing = Command::new(hub_bin())
        .args(["anim-check", &missing_str, "--json"])
        .output()
        .expect("spawn anim-check missing");
    assert_eq!(out_missing.status.code(), Some(i32::from(EXIT_IO)));
    assert!(out_missing.stderr.is_empty());
    let missing_stdout = std::str::from_utf8(&out_missing.stdout).expect("utf-8");
    let missing_json = parse_json(missing_stdout.trim());
    assert_eq!(
        missing_json
            .as_object()
            .expect("obj")
            .get("error_code")
            .and_then(|v| v.as_str().ok()),
        Some("IO_ERROR")
    );

    // 2. Unsupported file extension -> EXIT_ANIM_CHECK_FAILED + UNSUPPORTED_FILE_EXTENSION
    let txt_path = dir.path().join("notes.txt");
    fs::write(&txt_path, "not an anim file").expect("write txt");
    let txt_str = txt_path.to_string_lossy().into_owned();
    let out_ext = Command::new(hub_bin())
        .args(["anim-check", &txt_str, "--json"])
        .output()
        .expect("spawn anim-check unsupported ext");
    assert_eq!(
        out_ext.status.code(),
        Some(i32::from(EXIT_ANIM_CHECK_FAILED))
    );
    assert!(out_ext.stderr.is_empty());
    let ext_json = parse_json(std::str::from_utf8(&out_ext.stdout).expect("utf-8").trim());
    assert_eq!(
        ext_json
            .as_object()
            .expect("obj")
            .get("error_code")
            .and_then(|v| v.as_str().ok()),
        Some("UNSUPPORTED_FILE_EXTENSION")
    );

    // 3. Directory containing empty, truncated, invalid UTF-8, and deeply nested RON
    let corrupt_dir = dir.path().join("corrupt_suite");
    fs::create_dir_all(&corrupt_dir).expect("mkdir corrupt_suite");
    fs::write(corrupt_dir.join("01_empty.animgraph.ron"), "").expect("write empty");
    fs::write(
        corrupt_dir.join("02_truncated.animgraph.ron"),
        "AnimGraphAssetDef(schema_version: 1, graph_id: \"cut",
    )
    .expect("write truncated");
    fs::write(
        corrupt_dir.join("03_bad_utf8.animgraph.ron"),
        [0xff_u8, 0xfe, 0x00, 0x80],
    )
    .expect("write bad utf8 animgraph");
    fs::write(
        corrupt_dir.join("04_bad_utf8.eventbp.ron"),
        [0xc3_u8, 0x28, 0xff],
    )
    .expect("write bad utf8 eventbp");
    let deep_ron = format!(
        "EventBlueprintAssetDef(schema_version: 1, blueprint_id: \"deep\", rules: {}{})",
        "[".repeat(80),
        "]".repeat(80)
    );
    fs::write(corrupt_dir.join("05_deep.eventbp.ron"), deep_ron).expect("write deep ron");

    let corrupt_str = corrupt_dir.to_string_lossy().into_owned();
    let out_corrupt_1 = Command::new(hub_bin())
        .args(["anim-check", &corrupt_str, "--json"])
        .output()
        .expect("spawn anim-check corrupt #1");
    let out_corrupt_2 = Command::new(hub_bin())
        .args(["anim-check", &corrupt_str, "--json"])
        .output()
        .expect("spawn anim-check corrupt #2");
    assert_eq!(
        out_corrupt_1.status.code(),
        Some(i32::from(EXIT_ANIM_CHECK_FAILED))
    );
    assert_eq!(out_corrupt_1.stdout, out_corrupt_2.stdout);
    assert!(out_corrupt_1.stderr.is_empty());

    let corrupt_stdout = String::from_utf8(out_corrupt_1.stdout).expect("utf-8 stdout");
    let corrupt_parsed = parse_json(corrupt_stdout.trim());
    let corrupt_obj = corrupt_parsed.as_object().expect("obj");
    assert_eq!(
        corrupt_obj
            .get("files_checked")
            .and_then(|v| v.as_u64().ok()),
        Some(5)
    );
    assert_eq!(
        corrupt_obj.get("error_count").and_then(|v| v.as_u64().ok()),
        Some(5)
    );
    assert!(corrupt_stdout.contains(E_AG_SCHEMA_VERSION));
    assert!(corrupt_stdout.contains(E_BP_SCHEMA_VERSION));
    assert!(corrupt_stdout.contains("file is not valid UTF-8"));

    // 4. Excessively deep directory (> 64 levels) -> DIRECTORY_DEPTH_EXCEEDED without panic
    let mut deep_dir = dir.path().join("too_deep");
    for idx in 0..66 {
        deep_dir = deep_dir.join(format!("d{idx:02}"));
    }
    fs::create_dir_all(&deep_dir).expect("mkdir deep dir");
    let deep_root_str = dir.path().join("too_deep").to_string_lossy().into_owned();
    let out_deep = Command::new(hub_bin())
        .args(["anim-check", &deep_root_str, "--json"])
        .output()
        .expect("spawn anim-check deep dir");
    assert_eq!(
        out_deep.status.code(),
        Some(i32::from(EXIT_ANIM_CHECK_FAILED))
    );
    assert!(out_deep.stderr.is_empty());
    let deep_json = parse_json(std::str::from_utf8(&out_deep.stdout).expect("utf-8").trim());
    assert_eq!(
        deep_json
            .as_object()
            .expect("obj")
            .get("error_code")
            .and_then(|v| v.as_str().ok()),
        Some("DIRECTORY_DEPTH_EXCEEDED")
    );
}

#[test]
fn cli_fault_injection_missing_and_corrupt_inputs_stable_exit_codes() {
    let dir = TempDir::new("cli_faults");

    // replay-inspect: missing file -> EXIT_IO
    let missing_replay = dir.path().join("missing.replay");
    let missing_replay_str = missing_replay.to_string_lossy().into_owned();
    let rep_missing = Command::new(hub_bin())
        .args(["replay-inspect", &missing_replay_str, "--json"])
        .output()
        .expect("spawn replay-inspect missing");
    assert_eq!(rep_missing.status.code(), Some(i32::from(EXIT_IO)));
    assert!(rep_missing.stderr.is_empty());
    let rep_missing_stdout = std::str::from_utf8(&rep_missing.stdout).expect("utf-8");
    let rep_missing_json = parse_json(rep_missing_stdout.trim());
    assert_eq!(
        rep_missing_json
            .as_object()
            .expect("obj")
            .get("error_code")
            .and_then(|v| v.as_str().ok()),
        Some("IO_ERROR")
    );

    // replay-inspect: empty file -> EXIT_REPLAY_FAILED + EMPTY_REPLAY
    let empty_replay = dir.path().join("empty.replay");
    fs::write(&empty_replay, b"").expect("write empty replay");
    let empty_replay_str = empty_replay.to_string_lossy().into_owned();
    let rep_empty = Command::new(hub_bin())
        .args(["replay-inspect", &empty_replay_str, "--json"])
        .output()
        .expect("spawn replay-inspect empty");
    assert_eq!(rep_empty.status.code(), Some(i32::from(EXIT_REPLAY_FAILED)));
    assert!(rep_empty.stderr.is_empty());
    let rep_empty_stdout = std::str::from_utf8(&rep_empty.stdout).expect("utf-8");
    let rep_empty_json = parse_json(rep_empty_stdout.trim());
    assert_eq!(
        rep_empty_json
            .as_object()
            .expect("obj")
            .get("error_code")
            .and_then(|v| v.as_str().ok()),
        Some("EMPTY_REPLAY")
    );

    // doctor: missing root -> EXIT_DOCTOR_FAILED + clean JSON on stdout
    let missing_ws = dir.path().join("no_such_workspace");
    let missing_ws_str = missing_ws.to_string_lossy().into_owned();
    let doc_missing = Command::new(hub_bin())
        .args(["doctor", &missing_ws_str, "--json"])
        .output()
        .expect("spawn doctor missing");
    assert_eq!(
        doc_missing.status.code(),
        Some(i32::from(EXIT_DOCTOR_FAILED))
    );
    assert!(doc_missing.stderr.is_empty());
    let doc_missing_stdout = std::str::from_utf8(&doc_missing.stdout).expect("utf-8");
    let doc_missing_json = parse_json(doc_missing_stdout.trim());
    assert_eq!(
        doc_missing_json
            .as_object()
            .expect("obj")
            .get("status")
            .and_then(|v| v.as_str().ok()),
        Some("failed")
    );

    // ParsedJson: large multi-byte UTF-8 string round-trip & malformed inputs without panic
    let large_payload = "确定性_payload_".repeat(512);
    let json_doc = format!("{{\"msg\":\"{large_payload}\",\"ok\":true}}");
    let parsed = ParsedJson::parse(&json_doc).expect("parse large UTF-8 JSON");
    assert_eq!(
        parsed
            .as_object()
            .expect("obj")
            .get("msg")
            .and_then(|v| v.as_str().ok()),
        Some(large_payload.as_str())
    );
    assert!(ParsedJson::parse("{\"k\":\"unterminated").is_err());
    assert!(ParsedJson::parse("{\"k\":\"\\u12\"}").is_err());
    assert!(ParsedJson::parse("{\"k\":1,\"k\":2}").is_err());
    let too_deep = format!(
        "{}{}",
        "[".repeat(MAX_JSON_PARSE_DEPTH + 2),
        "]".repeat(MAX_JSON_PARSE_DEPTH + 2)
    );
    assert!(ParsedJson::parse(&too_deep).is_err());

    // Sanity check: help exits 0 cleanly
    let help_out = Command::new(hub_bin())
        .arg("--help")
        .output()
        .expect("spawn --help");
    assert_eq!(help_out.status.code(), Some(i32::from(EXIT_OK)));
}

#[test]
fn normalize_root_handles_windows_json_escaped_raw_and_posix_paths() {
    let win_root_a = Path::new(r"C:\Users\RUNNER~1\Temp\val_a");
    let win_root_b = Path::new(r"C:\Users\RUNNER~1\Temp\val_b");

    let json_a = r#"{"dir":"C:\\Users\\RUNNER~1\\Temp\\val_a","f":"C:\\Users\\RUNNER~1\\Temp\\val_a\\sub\\a.ron"}"#;
    let json_b = r#"{"dir":"C:\\Users\\RUNNER~1\\Temp\\val_b","f":"C:\\Users\\RUNNER~1\\Temp\\val_b\\sub\\a.ron"}"#;
    assert_eq!(
        normalize_root(json_a, win_root_a),
        normalize_root(json_b, win_root_b)
    );
    assert_eq!(
        normalize_root(json_a, win_root_a),
        r#"{"dir":"<ROOT>","f":"<ROOT>/sub/a.ron"}"#
    );

    let raw_a = r"dir=C:\Users\RUNNER~1\Temp\val_a\sub\a.ron";
    let raw_b = r"dir=C:\Users\RUNNER~1\Temp\val_b\sub\a.ron";
    assert_eq!(
        normalize_root(raw_a, win_root_a),
        normalize_root(raw_b, win_root_b)
    );
    assert_eq!(normalize_root(raw_a, win_root_a), "dir=<ROOT>/sub/a.ron");

    let posix_a = "dir=C:/Users/RUNNER~1/Temp/val_a/sub/a.ron";
    assert_eq!(normalize_root(posix_a, win_root_a), "dir=<ROOT>/sub/a.ron");
}
