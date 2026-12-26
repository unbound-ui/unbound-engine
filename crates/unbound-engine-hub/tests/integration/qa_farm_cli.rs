use std::fs;
use std::path::Path;

use unbound_engine_core::{LayeredWorldHash, blake3_hash, hash_to_hex};
use unbound_engine_hub::{
    BISECT_REPORT_JSON_FILE_NAME, BISECT_REPORT_MD_FILE_NAME, CRASH_BUNDLE_DIR_NAME,
    CRASH_DIAGNOSTIC_FILE_NAME, EXIT_QA_FARM_BISECT_FAILED, EXIT_QA_FARM_CONFIG_INVALID,
    EXIT_QA_FARM_MATRIX_FAILED, HubError, MINIMAL_REPRO_SLICE_FILE_NAME, MinimalReproSlice,
    run_hub_args,
};
use unbound_engine_input::{
    ActionId, ActionSnapshot, ActionValue, DigitalState, InputSourceKind, ReplayHeader,
    ReplayRecorder, ReplayTailWindow,
};

use crate::{TempDir, parse_json, sample_layered_hash};

fn python_executable() -> &'static str {
    #[cfg(windows)]
    {
        "python"
    }
    #[cfg(not(windows))]
    {
        "python3"
    }
}

fn build_replay_bytes(
    seed: u64,
    scenario: &str,
    ticks: u64,
    diverge_physics_at_tick: Option<u64>,
) -> Vec<u8> {
    let init = sample_layered_hash(0);
    let header = ReplayHeader::new_layered(seed, "0.2.0", scenario, 60, init, 5);
    let mut recorder = ReplayRecorder::new(header);
    let action = ActionId::from_name("qa_action");
    let mut final_hash = init;
    for tick in 1_u64..=ticks {
        let mut snap = ActionSnapshot::new(tick, InputSourceKind::KeyboardMouse);
        snap.actions.insert(
            action,
            ActionValue::Digital(DigitalState {
                pressed: tick % 2 == 0,
                just_pressed: tick % 2 == 0,
                just_released: tick % 2 == 1,
            }),
        );
        recorder.record_tick(&snap).expect("record tick");
        let mut layered = sample_layered_hash(tick);
        if diverge_physics_at_tick.is_some_and(|t| tick >= t) {
            layered = LayeredWorldHash::from_layers(
                layered.ecs_hash,
                blake3_hash(format!("diverged-physics-{tick}").as_bytes()),
                layered.nav_hash,
                layered.input_hash,
                layered.rng_clock_hash,
                layered.animation_hash,
            );
        }
        final_hash = layered;
        if tick % 5 == 0 {
            recorder
                .record_layered_checkpoint(tick, layered)
                .expect("record checkpoint");
        }
    }
    recorder
        .finish_layered(ticks, final_hash)
        .expect("finish replay")
        .to_bytes()
}

fn write_valid_crash_bundle(dir: &Path, last_tick: u64, panic_summary: &str) {
    fs::create_dir_all(dir).expect("mkdir crash bundle");
    let init = sample_layered_hash(0);
    let header = ReplayHeader::new_layered(2, "0.2.0", "mixed_faults", 60, init, 5);
    let mut tail_win = ReplayTailWindow::new(header, 10, 256 * 1024).expect("create tail window");
    let action = ActionId::from_name("qa_action");
    for tick in 1_u64..=last_tick {
        let mut snap = ActionSnapshot::new(tick, InputSourceKind::KeyboardMouse);
        snap.actions.insert(
            action,
            ActionValue::Digital(DigitalState {
                pressed: tick % 2 == 0,
                just_pressed: tick % 2 == 0,
                just_released: tick % 2 == 1,
            }),
        );
        tail_win.record_tick(&snap).expect("record tail tick");
        if tick % 5 == 0 {
            tail_win
                .record_layered_checkpoint(tick, sample_layered_hash(tick))
                .expect("record tail checkpoint");
        }
    }
    let final_hash = sample_layered_hash(last_tick);
    let tail_export = tail_win
        .export_tail_replay(last_tick, 0, Some(final_hash))
        .expect("export tail replay");
    let tail_bytes = tail_export.replay.to_bytes();
    fs::write(dir.join("tail.replay"), &tail_bytes).expect("write tail.replay");

    let tail_blake3 = hash_to_hex(&blake3_hash(&tail_bytes));
    let binary_blake3 = hash_to_hex(&blake3_hash(b"qa-farm-mock-bin"));
    let doc = format!(
        r#"{{
  "active_scene": "qa_arena",
  "build_id": "qa-build-001",
  "engine_version": "0.2.0",
  "input_devices": [
    {{
      "active": true,
      "connected": true,
      "device_id": "keyboard_mouse",
      "family": "generic",
      "kind": "keyboard_mouse",
      "name": "Keyboard & Mouse"
    }}
  ],
  "last_tick": {last_tick},
  "layered_world_hash": {{
    "animation_hash": "{}",
    "ecs_hash": "{}",
    "input_hash": "{}",
    "nav_hash": "{}",
    "physics_hash": "{}",
    "rng_clock_hash": "{}",
    "world_hash": "{}"
  }},
  "panic_summary": "{panic_summary}",
  "schema_version": 1,
  "symbolization_input": {{
    "binary_blake3": "{binary_blake3}",
    "build_id": "qa-build-001",
    "frames": [
      {{
        "index": 0,
        "instruction_addr": "0x0000555555601234",
        "module_base_addr": "0x0000555555554000",
        "module_name": "qa_runner",
        "relative_offset": "0xad234"
      }}
    ],
    "target_triple": "x86_64-unknown-linux-gnu"
  }},
  "tail_replay": {{
    "anchor_tick": {},
    "blake3": "{tail_blake3}",
    "bytes": {},
    "dropped_frames": {},
    "first_tick": {},
    "frame_count": {},
    "last_tick": {last_tick},
    "path": "tail.replay"
  }},
  "target_triple": "x86_64-unknown-linux-gnu"
}}
"#,
        hash_to_hex(&final_hash.animation_hash),
        hash_to_hex(&final_hash.ecs_hash),
        hash_to_hex(&final_hash.input_hash),
        hash_to_hex(&final_hash.nav_hash),
        hash_to_hex(&final_hash.physics_hash),
        hash_to_hex(&final_hash.rng_clock_hash),
        hash_to_hex(&final_hash.world_hash),
        tail_export.anchor_tick,
        tail_bytes.len(),
        tail_export.dropped_frames,
        tail_export.first_tick,
        tail_export.frame_count,
    );
    fs::write(dir.join(CRASH_DIAGNOSTIC_FILE_NAME), doc).expect("write crash diagnostic");
}

#[test]
fn qa_farm_single_shard_and_three_shard_merge_produce_identical_farm_matrix_hash() {
    let tmp = TempDir::new("qa_farm_shards");
    let manifest_path = tmp.path().join("qa-farm-manifest.ron");
    let manifest_ron = r#"
QaFarmManifest(
    schema_version: 1,
    farm_id: "nightly-core-matrix",
    default_tick_hz: 60,
    default_checkpoint_interval: 30,
    per_seed_timeout_secs: 60,
    max_repro_artifacts_per_scenario: 8,
    scenarios: [
        ScenarioMatrixEntry(
            name: "beta_swarm",
            runner_cmd: None,
            seed_range: (10, 14),
            ticks: 60,
            entities: 16,
            verify_determinism: true,
        ),
        ScenarioMatrixEntry(
            name: "alpha_wave",
            runner_cmd: Some("builtin:synthetic"),
            seed_range: (0, 5),
            ticks: 60,
            entities: 24,
            verify_determinism: false,
        ),
    ],
)
"#;
    fs::write(&manifest_path, manifest_ron).expect("write manifest");

    let single_dir = tmp.path().join("single");
    let single_out = run_hub_args([
        "qa-farm",
        "run",
        "--manifest",
        manifest_path.to_str().expect("utf8"),
        "--shard",
        "0/1",
        "--out-dir",
        single_dir.to_str().expect("utf8"),
        "--workers",
        "2",
        "--omit-wall-clock",
        "--json",
    ])
    .expect("single shard run succeeds");
    let single_json = parse_json(&single_out);
    let single_shard_hash = single_json
        .as_object()
        .expect("obj")
        .get("farm_matrix_hash")
        .expect("farm_matrix_hash")
        .as_str()
        .expect("hash str")
        .to_owned();

    let single_merged_path = tmp.path().join("merged-single.json");
    let single_merged_out = run_hub_args([
        "qa-farm",
        "merge",
        "--inputs",
        single_dir.to_str().expect("utf8"),
        "--out",
        single_merged_path.to_str().expect("utf8"),
        "--omit-wall-clock",
        "--json",
    ])
    .expect("single merge succeeds");
    let single_merged_json = parse_json(&single_merged_out);
    let single_merged_hash = single_merged_json
        .as_object()
        .expect("obj")
        .get("farm_matrix_hash")
        .expect("farm_matrix_hash")
        .as_str()
        .expect("hash str")
        .to_owned();
    assert_eq!(single_shard_hash, single_merged_hash);

    let mut shard_dirs = Vec::new();
    for shard_idx in 0..3 {
        let dir = tmp.path().join(format!("shard_{shard_idx}"));
        let shard_spec = format!("{shard_idx}/3");
        let out = run_hub_args([
            "qa-farm",
            "run",
            "--manifest",
            manifest_path.to_str().expect("utf8"),
            "--shard",
            &shard_spec,
            "--out-dir",
            dir.to_str().expect("utf8"),
            "--workers",
            "2",
            "--omit-wall-clock",
            "--json",
        ])
        .expect("shard run succeeds");
        let parsed = parse_json(&out);
        assert_eq!(
            parsed
                .as_object()
                .expect("obj")
                .get("assigned_tasks")
                .expect("assigned_tasks")
                .as_u64()
                .expect("u64"),
            3
        );
        shard_dirs.push(dir);
    }

    let three_merged_path = tmp.path().join("merged-three.json");
    let three_merged_out = run_hub_args([
        "qa-farm",
        "merge",
        "--inputs",
        shard_dirs[2].to_str().expect("utf8"),
        shard_dirs[0].to_str().expect("utf8"),
        shard_dirs[1].to_str().expect("utf8"),
        "--out",
        three_merged_path.to_str().expect("utf8"),
        "--omit-wall-clock",
        "--json",
    ])
    .expect("three-shard merge succeeds");
    let three_merged_json = parse_json(&three_merged_out);
    let three_obj = three_merged_json.as_object().expect("obj");
    let three_merged_hash = three_obj
        .get("farm_matrix_hash")
        .expect("farm_matrix_hash")
        .as_str()
        .expect("hash str")
        .to_owned();

    assert_eq!(
        single_merged_hash, three_merged_hash,
        "0/1 and 0/3+1/3+2/3 merged farm_matrix_hash must be byte-identical"
    );
    assert_eq!(
        three_obj
            .get("total_seeds")
            .expect("total_seeds")
            .as_u64()
            .expect("u64"),
        9
    );
    assert_eq!(
        three_obj
            .get("passed_seeds")
            .expect("passed_seeds")
            .as_u64()
            .expect("u64"),
        9
    );
    assert_eq!(
        three_obj
            .get("failed_seeds")
            .expect("failed_seeds")
            .as_u64()
            .expect("u64"),
        0
    );
    assert!(three_merged_path.is_file());
}

#[test]
fn qa_farm_invalid_manifest_and_shard_fail_fast_with_config_invalid_exit_code() {
    let tmp = TempDir::new("qa_farm_invalid");
    let out_dir = tmp.path().join("out");

    let empty_manifest = tmp.path().join("empty.ron");
    fs::write(
        &empty_manifest,
        r#"QaFarmManifest(schema_version: 1, farm_id: "bad", scenarios: [])"#,
    )
    .expect("write empty manifest");
    let err = run_hub_args([
        "qa-farm",
        "run",
        "--manifest",
        empty_manifest.to_str().expect("utf8"),
        "--out-dir",
        out_dir.to_str().expect("utf8"),
        "--json",
    ])
    .expect_err("empty scenarios must fail fast");
    assert_eq!(err.exit_code(), EXIT_QA_FARM_CONFIG_INVALID);
    assert!(matches!(err, HubError::QaFarmConfigInvalid { .. }));

    let dup_manifest = tmp.path().join("dup.ron");
    fs::write(
        &dup_manifest,
        r#"
QaFarmManifest(
    schema_version: 1,
    farm_id: "dup",
    scenarios: [
        ScenarioMatrixEntry(name: "same", seed_range: (0, 2), ticks: 30),
        ScenarioMatrixEntry(name: "same", seed_range: (2, 4), ticks: 30),
    ],
)
"#,
    )
    .expect("write dup manifest");
    let err = run_hub_args([
        "qa-farm",
        "run",
        "--manifest",
        dup_manifest.to_str().expect("utf8"),
        "--out-dir",
        out_dir.to_str().expect("utf8"),
    ])
    .expect_err("duplicate scenarios must fail fast");
    assert_eq!(err.exit_code(), EXIT_QA_FARM_CONFIG_INVALID);

    let valid_manifest = tmp.path().join("valid.ron");
    fs::write(
        &valid_manifest,
        r#"
QaFarmManifest(
    schema_version: 1,
    farm_id: "ok",
    scenarios: [
        ScenarioMatrixEntry(name: "s1", seed_range: (0, 3), ticks: 30),
    ],
)
"#,
    )
    .expect("write valid manifest");

    for bad_shard in ["0/0", "1/1", "3/3", "abc"] {
        let err = run_hub_args([
            "qa-farm",
            "run",
            "--manifest",
            valid_manifest.to_str().expect("utf8"),
            "--shard",
            bad_shard,
            "--out-dir",
            out_dir.to_str().expect("utf8"),
        ])
        .expect_err("invalid shard must fail fast");
        assert_eq!(err.exit_code(), EXIT_QA_FARM_CONFIG_INVALID);
    }

    let missing_baseline = tmp.path().join("missing_baseline.ron");
    fs::write(
        &missing_baseline,
        r#"
QaFarmManifest(
    schema_version: 1,
    farm_id: "missing-base",
    scenarios: [
        ScenarioMatrixEntry(
            name: "s1",
            seed_range: (0, 2),
            ticks: 30,
            baseline_path: Some("does-not-exist.json"),
        ),
    ],
)
"#,
    )
    .expect("write missing baseline manifest");
    let err = run_hub_args([
        "qa-farm",
        "run",
        "--manifest",
        missing_baseline.to_str().expect("utf8"),
        "--out-dir",
        out_dir.to_str().expect("utf8"),
    ])
    .expect_err("missing baseline must fail fast");
    assert_eq!(err.exit_code(), EXIT_QA_FARM_CONFIG_INVALID);

    let shard0 = tmp.path().join("partial_0");
    run_hub_args([
        "qa-farm",
        "run",
        "--manifest",
        valid_manifest.to_str().expect("utf8"),
        "--shard",
        "0/3",
        "--out-dir",
        shard0.to_str().expect("utf8"),
    ])
    .expect("shard 0/3 succeeds");
    let err = run_hub_args([
        "qa-farm",
        "merge",
        "--inputs",
        shard0.to_str().expect("utf8"),
    ])
    .expect_err("incomplete shard set must fail fast");
    assert_eq!(err.exit_code(), EXIT_QA_FARM_CONFIG_INVALID);
}

#[test]
fn qa_farm_external_runner_chains_crash_inspect_and_replay_diff_window_overlap() {
    let tmp = TempDir::new("qa_farm_triage");
    let baseline_replays_dir = tmp.path().join("baseline_replays");
    fs::create_dir_all(&baseline_replays_dir).expect("mkdir baseline_replays");

    let ok_replay_bytes = build_replay_bytes(1, "mixed_faults", 20, None);
    let expected_seed3_replay = build_replay_bytes(3, "mixed_faults", 20, None);
    let diverged_seed3_replay = build_replay_bytes(3, "mixed_faults", 20, Some(10));

    let fixtures_dir = tmp.path().join("fixtures");
    fs::create_dir_all(&fixtures_dir).expect("mkdir fixtures");
    fs::write(fixtures_dir.join("seed1_ok.replay"), &ok_replay_bytes).expect("write ok replay");
    fs::write(
        baseline_replays_dir.join("seed_0000000000000003.replay"),
        &expected_seed3_replay,
    )
    .expect("write baseline replay");
    fs::write(
        fixtures_dir.join("seed3_diverged.replay"),
        &diverged_seed3_replay,
    )
    .expect("write diverged replay");

    let crash_template = fixtures_dir.join("crash_template");
    write_valid_crash_bundle(&crash_template, 15, "physics solver NaN in qa_arena");

    let ok_layered = sample_layered_hash(20);
    let ok_hash_hex = hash_to_hex(&ok_layered.world_hash);
    let diverged_final = LayeredWorldHash::from_layers(
        ok_layered.ecs_hash,
        blake3_hash(b"diverged-physics-20"),
        ok_layered.nav_hash,
        ok_layered.input_hash,
        ok_layered.rng_clock_hash,
        ok_layered.animation_hash,
    );
    let layered_to_py_dict = |h: &LayeredWorldHash| -> String {
        format!(
            r#"{{"ecs": "{}", "physics": "{}", "nav": "{}", "input": "{}", "rng_clock": "{}", "animation": "{}"}}"#,
            hash_to_hex(&h.ecs_hash),
            hash_to_hex(&h.physics_hash),
            hash_to_hex(&h.nav_hash),
            hash_to_hex(&h.input_hash),
            hash_to_hex(&h.rng_clock_hash),
            hash_to_hex(&h.animation_hash),
        )
    };
    let ok_layered_py = layered_to_py_dict(&ok_layered);
    let diverged_layered_py = layered_to_py_dict(&diverged_final);

    let baseline_path = tmp.path().join("mixed_faults_baseline.json");
    let baseline_json = format!(
        r#"{{
  "schema_version": 1,
  "scenario": "mixed_faults",
  "expected_seed_hashes": {{
    "1": "{ok_hash_hex}",
    "3": "{ok_hash_hex}"
  }}
}}"#
    );
    fs::write(&baseline_path, baseline_json).expect("write baseline");

    let script_path = tmp.path().join("mock_qa_runner.py");
    let script = format!(
        r#"import json, os, shutil, sys

args = sys.argv[1:]
def get_arg(flag):
    if flag in args:
        idx = args.index(flag)
        if idx + 1 < len(args):
            return args[idx + 1]
    return None

seed = int(get_arg("--seed"))
ticks = int(get_arg("--ticks"))
replay_out = get_arg("--replay-out")
crash_dir = get_arg("--crash-dir")

fixtures = {fixtures:?}
if seed == 2:
    if crash_dir:
        dst = os.path.join(crash_dir, {bundle_dir:?}, "0001-tick-15")
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copytree(os.path.join(fixtures, "crash_template"), dst, dirs_exist_ok=True)
    sys.stderr.write("panic: physics solver NaN in qa_arena\n")
    sys.exit(101)
elif seed == 3:
    if replay_out:
        os.makedirs(os.path.dirname(replay_out), exist_ok=True)
        shutil.copyfile(os.path.join(fixtures, "seed3_diverged.replay"), replay_out)
    print(json.dumps({{
        "contract_version": 2,
        "seed": seed,
        "survived_ticks": ticks,
        "total_ticks": ticks,
        "won": True,
        "assertion_failed": None,
        "final_layered_hash": {diverged_layered},
        "wall_elapsed_us": 100
    }}))
else:
    if replay_out:
        os.makedirs(os.path.dirname(replay_out), exist_ok=True)
        shutil.copyfile(os.path.join(fixtures, "seed1_ok.replay"), replay_out)
    print(json.dumps({{
        "contract_version": 2,
        "seed": seed,
        "survived_ticks": ticks,
        "total_ticks": ticks,
        "won": True,
        "assertion_failed": None,
        "final_layered_hash": {ok_layered},
        "wall_elapsed_us": 100
    }}))
"#,
        fixtures = fixtures_dir.to_str().expect("utf8"),
        bundle_dir = CRASH_BUNDLE_DIR_NAME,
        diverged_layered = diverged_layered_py,
        ok_layered = ok_layered_py,
    );
    fs::write(&script_path, script).expect("write mock runner script");

    let manifest_path = tmp.path().join("triage-manifest.ron");
    let manifest_ron = format!(
        r#"
QaFarmManifest(
    schema_version: 1,
    farm_id: "nightly-triage-test",
    default_tick_hz: 60,
    default_checkpoint_interval: 5,
    per_seed_timeout_secs: 30,
    max_repro_artifacts_per_scenario: 8,
    scenarios: [
        ScenarioMatrixEntry(
            name: "mixed_faults",
            runner_cmd: {py:?},
            runner_extra_args: [{script:?}],
            seeds: [1, 2, 3],
            ticks: 20,
            entities: 8,
            verify_determinism: false,
            baseline_path: Some("mixed_faults_baseline.json"),
            baseline_replay_dir: Some("baseline_replays"),
        ),
    ],
)
"#,
        py = python_executable(),
        script = script_path.to_str().expect("utf8"),
    );
    fs::write(&manifest_path, manifest_ron).expect("write triage manifest");

    let shard0 = tmp.path().join("shard0");
    let shard1 = tmp.path().join("shard1");

    let res0 = run_hub_args([
        "qa-farm",
        "run",
        "--manifest",
        manifest_path.to_str().expect("utf8"),
        "--shard",
        "0/2",
        "--out-dir",
        shard0.to_str().expect("utf8"),
        "--workers",
        "1",
        "--omit-wall-clock",
        "--json",
    ]);
    assert!(
        matches!(res0, Err(HubError::QaFarmMatrixFailed { .. })),
        "shard 0/2 contains diverged seed 3 and must exit with QaFarmMatrixFailed: {res0:?}"
    );

    let res1 = run_hub_args([
        "qa-farm",
        "run",
        "--manifest",
        manifest_path.to_str().expect("utf8"),
        "--shard",
        "1/2",
        "--out-dir",
        shard1.to_str().expect("utf8"),
        "--workers",
        "1",
        "--omit-wall-clock",
        "--json",
    ]);
    assert!(
        matches!(res1, Err(HubError::QaFarmMatrixFailed { .. })),
        "shard 1/2 contains crashed seed 2 and must exit with QaFarmMatrixFailed: {res1:?}"
    );

    let merged_path = tmp.path().join("merged-triage.json");
    let merge_err = run_hub_args([
        "qa-farm",
        "merge",
        "--inputs",
        shard0.to_str().expect("utf8"),
        shard1.to_str().expect("utf8"),
        "--out",
        merged_path.to_str().expect("utf8"),
        "--omit-wall-clock",
        "--json",
    ])
    .expect_err("merged report with crash+desync must return QaFarmMatrixFailed");
    assert_eq!(merge_err.exit_code(), EXIT_QA_FARM_MATRIX_FAILED);

    let merged_raw = fs::read_to_string(&merged_path).expect("read merged report");
    let merged_json = parse_json(&merged_raw);
    let root = merged_json.as_object().expect("root obj");
    assert_eq!(root.get("total_seeds").unwrap().as_u64().unwrap(), 3);
    assert_eq!(root.get("passed_seeds").unwrap().as_u64().unwrap(), 1);
    assert_eq!(root.get("crashed_seeds").unwrap().as_u64().unwrap(), 1);
    assert_eq!(root.get("desynced_seeds").unwrap().as_u64().unwrap(), 1);

    let scen = root
        .get("scenarios")
        .unwrap()
        .as_object()
        .unwrap()
        .get("mixed_faults")
        .unwrap()
        .as_object()
        .unwrap();

    let crash_triage = scen.get("crash_triage").unwrap().as_array().unwrap();
    assert_eq!(crash_triage.len(), 1);
    let crash_entry = crash_triage[0].as_object().unwrap();
    assert_eq!(crash_entry.get("seed").unwrap().as_u64().unwrap(), 2);
    assert!(crash_entry.get("verified").unwrap().as_bool().unwrap());
    assert_eq!(crash_entry.get("last_tick").unwrap().as_u64().unwrap(), 15);
    assert_eq!(
        crash_entry.get("panic_summary").unwrap().as_str().unwrap(),
        "physics solver NaN in qa_arena"
    );

    let desync_triage = scen.get("desync_triage").unwrap().as_array().unwrap();
    assert_eq!(desync_triage.len(), 1);
    let desync_entry = desync_triage[0].as_object().unwrap();
    assert_eq!(desync_entry.get("seed").unwrap().as_u64().unwrap(), 3);
    assert!(!desync_entry.get("matched").unwrap().as_bool().unwrap());
    assert!(
        desync_entry
            .get("window_aligned")
            .unwrap()
            .as_bool()
            .unwrap()
    );
    assert_eq!(
        desync_entry
            .get("first_divergent_tick")
            .unwrap()
            .as_u64()
            .unwrap(),
        10
    );
    assert_eq!(
        desync_entry
            .get("first_divergent_layer")
            .unwrap()
            .as_str()
            .unwrap(),
        "physics"
    );
    let bisect_summary = desync_entry
        .get("bisect")
        .unwrap()
        .as_object()
        .expect("desync triage should automatically attach headless bisect summary");
    assert_eq!(
        bisect_summary
            .get("first_divergent_tick")
            .unwrap()
            .as_u64()
            .unwrap(),
        10
    );
    assert_eq!(
        bisect_summary
            .get("first_divergent_subsystem")
            .unwrap()
            .as_str()
            .unwrap(),
        "physics"
    );
    assert!(
        bisect_summary
            .get("verified_repro")
            .unwrap()
            .as_bool()
            .unwrap()
    );
    let slice_digest = bisect_summary
        .get("slice_digest")
        .unwrap()
        .as_str()
        .unwrap();
    assert_eq!(slice_digest.len(), 64);
    let slice_path = bisect_summary
        .get("minimal_repro_slice_path")
        .unwrap()
        .as_str()
        .unwrap();
    let slice_raw = fs::read_to_string(slice_path).expect("read auto-exported minimal repro slice");
    let slice = MinimalReproSlice::from_json_str(&slice_raw).expect("parse minimal repro slice");
    slice
        .verify_integrity()
        .expect("auto-exported minimal repro slice must pass integrity check");
}

#[test]
fn qa_farm_bisect_cli_pinpoints_tick_exports_verified_slice_and_markdown() {
    let tmp = TempDir::new("qa-farm-bisect-cli");
    let expected_path = tmp.path().join("baseline.replay");
    let actual_path = tmp.path().join("diverged.replay");
    let matched_path = tmp.path().join("matched.replay");

    let expected_bytes = build_replay_bytes(77, "arena_physics", 100, None);
    let diverged_bytes = build_replay_bytes(77, "arena_physics", 100, Some(40));
    fs::write(&expected_path, &expected_bytes).expect("write expected");
    fs::write(&actual_path, &diverged_bytes).expect("write diverged");
    fs::write(&matched_path, &expected_bytes).expect("write matched");

    let out_dir = tmp.path().join("bisect-out");
    let out = run_hub_args([
        "qa-farm",
        "bisect",
        "--expected",
        expected_path.to_str().expect("utf8"),
        "--actual",
        actual_path.to_str().expect("utf8"),
        "--out-dir",
        out_dir.to_str().expect("utf8"),
        "--scenario",
        "arena_physics",
        "--seed",
        "77",
        "--pre-ticks",
        "20",
        "--post-ticks",
        "5",
        "--json",
    ])
    .expect("qa-farm bisect should succeed");

    let parsed = parse_json(&out);
    let root = parsed.as_object().expect("bisect root object");
    assert!(root.get("diverged").unwrap().as_bool().unwrap());
    assert!(root.get("verified_repro").unwrap().as_bool().unwrap());
    assert!(!root.get("flaky_or_unverified").unwrap().as_bool().unwrap());
    let slice_digest = root.get("slice_digest").unwrap().as_str().unwrap();
    assert_eq!(slice_digest.len(), 64);

    let report = root.get("report").unwrap().as_object().unwrap();
    assert_eq!(
        report
            .get("first_divergent_tick")
            .unwrap()
            .as_u64()
            .unwrap(),
        40
    );
    assert_eq!(
        report
            .get("first_divergent_subsystem")
            .unwrap()
            .as_str()
            .unwrap(),
        "physics"
    );
    let input_window = report.get("input_window").unwrap().as_array().unwrap();
    assert_eq!(input_window.len(), 6);

    let verification = root.get("verification").unwrap().as_object().unwrap();
    assert!(verification.get("reproduced").unwrap().as_bool().unwrap());
    assert!(
        verification
            .get("matches_expected_tick")
            .unwrap()
            .as_bool()
            .unwrap()
    );
    assert!(
        verification
            .get("matches_expected_subsystem")
            .unwrap()
            .as_bool()
            .unwrap()
    );

    assert!(out_dir.join(BISECT_REPORT_JSON_FILE_NAME).is_file());
    let md = fs::read_to_string(out_dir.join(BISECT_REPORT_MD_FILE_NAME)).expect("read bisect md");
    assert!(md.contains("First Divergent Tick (`T*`): `40`"));
    assert!(md.contains("First Divergent Subsystem: `physics`"));
    assert!(md.contains(slice_digest));
    assert!(md.contains("## Input Window (`[T*-5, T*]`)"));
    assert!(md.contains("Verified Repro: `true`"));

    let slice_raw =
        fs::read_to_string(out_dir.join(MINIMAL_REPRO_SLICE_FILE_NAME)).expect("read slice json");
    let slice = MinimalReproSlice::from_json_str(&slice_raw).expect("parse slice");
    assert_eq!(slice.metadata.slice_start_tick, 20);
    assert_eq!(slice.metadata.slice_end_tick, 45);
    assert_eq!(slice.frames.len(), 26);
    assert_eq!(slice.metadata.slice_digest, slice_digest);
    slice.verify_integrity().expect("slice integrity must pass");

    // Identical replays report diverged = false.
    let no_div_dir = tmp.path().join("bisect-matched");
    let no_div_out = run_hub_args([
        "qa-farm",
        "bisect",
        "--expected",
        expected_path.to_str().expect("utf8"),
        "--actual",
        matched_path.to_str().expect("utf8"),
        "--out-dir",
        no_div_dir.to_str().expect("utf8"),
        "--json",
    ])
    .expect("matched bisect should succeed");
    let no_div_json = parse_json(&no_div_out);
    assert!(
        !no_div_json
            .as_object()
            .unwrap()
            .get("diverged")
            .unwrap()
            .as_bool()
            .unwrap()
    );

    // Missing required flags return EXIT_QA_FARM_CONFIG_INVALID.
    let cfg_err = run_hub_args(["qa-farm", "bisect", "--json"])
        .expect_err("missing flags must return config invalid");
    assert_eq!(cfg_err.exit_code(), EXIT_QA_FARM_CONFIG_INVALID);

    // Missing input file returns EXIT_QA_FARM_BISECT_FAILED.
    let missing_err = run_hub_args([
        "qa-farm",
        "bisect",
        "--expected",
        tmp.path()
            .join("does-not-exist.replay")
            .to_str()
            .expect("utf8"),
        "--actual",
        actual_path.to_str().expect("utf8"),
        "--out-dir",
        tmp.path().join("bisect-err").to_str().expect("utf8"),
        "--json",
    ])
    .expect_err("unreadable replay must fail bisect");
    assert_eq!(missing_err.exit_code(), EXIT_QA_FARM_BISECT_FAILED);
}

#[test]
fn qa_farm_bisect_cli_two_stage_with_external_bisect_cmd_pinpoints_between_checkpoints() {
    let tmp = TempDir::new("qa-farm-bisect-two-stage");

    // Build sparse replays with checkpoints every 10 ticks (0, 10, ..., 60)
    // where nav layer diverges at tick 33 (strictly between checkpoints 30 and 40).
    let make_layered = |tick: u64, diverged: bool| -> LayeredWorldHash {
        let base = sample_layered_hash(tick);
        if diverged && tick >= 33 {
            LayeredWorldHash::from_layers(
                base.ecs_hash,
                base.physics_hash,
                blake3_hash(format!("diverged-nav-{tick}").as_bytes()),
                base.input_hash,
                base.rng_clock_hash,
                base.animation_hash,
            )
        } else {
            base
        }
    };

    let build_sparse = |diverged: bool| -> Vec<u8> {
        let init = make_layered(0, diverged);
        let header = ReplayHeader::new_layered(9, "0.2.0", "nav_corridor", 60, init, 10);
        let mut recorder = ReplayRecorder::new(header);
        for tick in 1_u64..=60 {
            if tick % 10 == 0 {
                recorder
                    .record_layered_checkpoint(tick, make_layered(tick, diverged))
                    .expect("record checkpoint");
            }
        }
        recorder
            .finish_layered(60, make_layered(60, diverged))
            .expect("finish")
            .to_bytes()
    };

    let expected_path = tmp.path().join("expected.replay");
    let actual_path = tmp.path().join("actual.replay");
    fs::write(&expected_path, build_sparse(false)).expect("write expected");
    fs::write(&actual_path, build_sparse(true)).expect("write actual");

    // Precompute tick table JSON for the Python external probe script so hashes match Rust BLAKE3 exactly.
    let mut table_entries = Vec::new();
    for tick in 0_u64..=60 {
        let exp = make_layered(tick, false);
        let act = make_layered(tick, true);
        let fmt_h = |h: &LayeredWorldHash| {
            format!(
                r#"{{"ecs_hash":"{}","physics_hash":"{}","nav_hash":"{}","input_hash":"{}","rng_clock_hash":"{}","animation_hash":"{}","world_hash":"{}"}}"#,
                hash_to_hex(&h.ecs_hash),
                hash_to_hex(&h.physics_hash),
                hash_to_hex(&h.nav_hash),
                hash_to_hex(&h.input_hash),
                hash_to_hex(&h.rng_clock_hash),
                hash_to_hex(&h.animation_hash),
                hash_to_hex(&h.world_hash),
            )
        };
        table_entries.push(format!(
            r#""{tick}": {{"expected_hash": {}, "actual_hash": {}}}"#,
            fmt_h(&exp),
            fmt_h(&act)
        ));
    }
    let table_path = tmp.path().join("tick_table.json");
    fs::write(&table_path, format!("{{{}}}", table_entries.join(","))).expect("write table");

    let probe_script = tmp.path().join("bisect_probe.py");
    let script_body = format!(
        r#"import json, sys
args = sys.argv[1:]
tick = None
include_diffs = False
i = 0
while i < len(args):
    if args[i] == "--tick":
        tick = args[i + 1]
        i += 2
    elif args[i] == "--entity-diffs":
        include_diffs = True
        i += 1
    else:
        i += 1
with open(r"{}", "r", encoding="utf-8") as f:
    table = json.load(f)
entry = table[str(tick)]
resp = {{
    "tick": int(tick),
    "expected_hash": entry["expected_hash"],
    "actual_hash": entry["actual_hash"],
    "input_summary": f"steer_corridor({{tick}})",
}}
if include_diffs:
    resp["entity_diffs"] = [
        {{
            "entity_bits": 1024,
            "component": "NavAgent",
            "field": "path_node_idx",
            "expected_value": "4",
            "actual_value": "5",
        }}
    ]
print(json.dumps(resp))
"#,
        table_path.to_str().expect("utf8")
    );
    fs::write(&probe_script, script_body).expect("write probe script");

    let bisect_cmd = format!(
        "{} {}",
        python_executable(),
        probe_script.to_str().expect("utf8")
    );
    let out_dir = tmp.path().join("two-stage-out");
    let out = run_hub_args([
        "qa-farm",
        "bisect",
        "--expected",
        expected_path.to_str().expect("utf8"),
        "--actual",
        actual_path.to_str().expect("utf8"),
        "--out-dir",
        out_dir.to_str().expect("utf8"),
        "--pre-ticks",
        "10",
        "--post-ticks",
        "5",
        "--bisect-cmd",
        &bisect_cmd,
        "--json",
    ])
    .expect("two-stage bisect should succeed");

    let parsed = parse_json(&out);
    let root = parsed.as_object().expect("root obj");
    assert!(root.get("diverged").unwrap().as_bool().unwrap());
    assert!(root.get("verified_repro").unwrap().as_bool().unwrap());
    let report = root.get("report").unwrap().as_object().unwrap();
    assert_eq!(
        report
            .get("first_divergent_tick")
            .unwrap()
            .as_u64()
            .unwrap(),
        33
    );
    assert_eq!(
        report
            .get("first_divergent_subsystem")
            .unwrap()
            .as_str()
            .unwrap(),
        "nav"
    );
    let top_diffs = report.get("top_entity_diffs").unwrap().as_array().unwrap();
    assert_eq!(top_diffs.len(), 1);
    assert_eq!(
        top_diffs[0]
            .as_object()
            .unwrap()
            .get("component")
            .unwrap()
            .as_str()
            .unwrap(),
        "NavAgent"
    );

    let md = fs::read_to_string(out_dir.join(BISECT_REPORT_MD_FILE_NAME)).expect("read md");
    assert!(md.contains("First Divergent Tick (`T*`): `33`"));
    assert!(md.contains("First Divergent Subsystem: `nav`"));
    assert!(md.contains("NavAgent"));
    assert!(md.contains("path_node_idx"));
}
