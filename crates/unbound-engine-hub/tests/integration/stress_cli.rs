use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{LayeredWorldHash, PerfPercentiles, blake3_hash, hash_to_hex};
use unbound_engine_hub::{
    CRASH_BUNDLE_DIR_NAME, CRASH_DIAGNOSTIC_FILE_NAME, DEFAULT_SYNTHETIC_SCENARIO,
    EXIT_INVALID_ARGS, EXIT_STRESS_DETERMINISM_FAILED, EXIT_STRESS_EXECUTION_FAILED,
    EXIT_STRESS_THRESHOLD_FAILED, ExternalCommandRunner, HubError, RUNNER_CONTRACT_V1,
    RUNNER_CONTRACT_VERSION, SeedExecutionStatus, StressBaseline, StressMatrixConfig,
    StressRunSpec, StressRunner, StressSeedOutcome, SyntheticCoreRunner, parse_contract_outcome,
    parse_contract_v1_outcome, run_hub_args, run_stress_matrix_with_runner,
};
use unbound_engine_input::{
    ActionId, ActionSnapshot, ActionValue, DigitalState, InputSourceKind, ReplayFile, ReplayHeader,
    ReplayRecorder, ReplayTailWindow, fold_blake3_to_u64,
};

use crate::{ParsedJson, TempDir, parse_json, sample_layered_hash};

struct FaultyRunner {
    call_count: AtomicU64,
    desync_seed: Option<u64>,
    assert_seed: Option<u64>,
}

impl StressRunner for FaultyRunner {
    fn name(&self) -> &str {
        "faulty-integration-runner"
    }

    fn run_seed(&self, spec: &StressRunSpec) -> Result<StressSeedOutcome, String> {
        let seq = self.call_count.fetch_add(1, Ordering::Relaxed);
        let salt = if self.desync_seed == Some(spec.seed) {
            format!("desync:{}:{seq}", spec.seed)
        } else {
            format!("stable:{}", spec.seed)
        };
        let layered = LayeredWorldHash::from_layers(
            blake3_hash(salt.as_bytes()),
            blake3_hash(b"physics"),
            blake3_hash(b"nav"),
            blake3_hash(b"input"),
            blake3_hash(b"rng_clock"),
            blake3_hash(b"animation"),
        );
        let assertion_failed = if self.assert_seed == Some(spec.seed) {
            Some(String::from("synthetic invariant violated"))
        } else {
            None
        };
        let replay = if spec.record_replay {
            let header = ReplayHeader::new_layered(
                spec.seed,
                "0.1.0",
                &spec.scenario,
                spec.tick_hz,
                LayeredWorldHash::default(),
                spec.checkpoint_interval_ticks,
            );
            Some(
                ReplayRecorder::new(header)
                    .finish_layered(spec.ticks.saturating_sub(1), layered)
                    .expect("finish replay"),
            )
        } else {
            None
        };
        Ok(StressSeedOutcome {
            seed: spec.seed,
            survived_ticks: spec.ticks,
            total_ticks: spec.ticks,
            won: assertion_failed.is_none(),
            assertion_failed,
            final_layered_hash: layered,
            final_world_hash: fold_blake3_to_u64(&layered.world_hash),
            step_percentiles: PerfPercentiles::default(),
            wall_elapsed_us: 25,
            replay,
        })
    }
}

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

fn build_replay_with_frames(seed: u64, scenario: &str, ticks: u64) -> Vec<u8> {
    let init = sample_layered_hash(0);
    let header = ReplayHeader::new_layered(seed, "0.2.0", scenario, 60, init, 10);
    let mut recorder = ReplayRecorder::new(header);
    let action = ActionId::from_name("mock_action");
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
        recorder.record_tick(&snap).expect("record mock tick");
        if tick % 10 == 0 {
            recorder
                .record_layered_checkpoint(tick, sample_layered_hash(tick))
                .expect("record mock checkpoint");
        }
    }
    recorder
        .finish_layered(ticks, sample_layered_hash(ticks))
        .expect("finish mock replay")
        .to_bytes()
}

fn write_valid_crash_bundle_template(dir: &Path, last_tick: u64, panic_summary: &str) {
    fs::create_dir_all(dir).expect("mkdir crash template");
    let init = sample_layered_hash(0);
    let header = ReplayHeader::new_layered(2, "0.2.0", "mock-v2-suite", 60, init, 5);
    let mut tail_win = ReplayTailWindow::new(header, 10, 256 * 1024).expect("create tail window");
    let action = ActionId::from_name("mock_action");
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
    let binary_blake3 = hash_to_hex(&blake3_hash(b"mock-v2-runner-bin"));
    let doc = format!(
        r#"{{
  "active_scene": "mock_arena",
  "build_id": "mock-build-001",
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
    "build_id": "mock-build-001",
    "frames": [
      {{
        "index": 0,
        "instruction_addr": "0x0000555555601234",
        "module_base_addr": "0x0000555555554000",
        "module_name": "mock_runner",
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
        tail_export.anchor_tick,
        tail_export.frame_count,
    );
    fs::write(dir.join(CRASH_DIAGNOSTIC_FILE_NAME), doc).expect("write crash-diagnostic.json");
}

fn write_mock_v2_runner_script(
    root: &Path,
    crash_template: &Path,
    replay_fixture_dir: &Path,
) -> PathBuf {
    let script_path = root.join("mock_v2_runner.py");
    let state_dir = root.join("mock_state");
    fs::create_dir_all(&state_dir).expect("mkdir mock_state");
    let script = format!(
        r#"import json
import os
import shutil
import sys
import time

args = sys.argv[1:]
opts = {{}}
i = 0
while i < len(args):
    k = args[i]
    v = args[i + 1]
    opts[k] = v
    i += 2

version = int(opts["--contract-version"])
seed = int(opts["--seed"])
ticks = int(opts["--ticks"])
replay_out = opts.get("--replay-out")
crash_dir = opts.get("--crash-dir")
crash_template = r"{crash_template}"
replay_fixture_dir = r"{replay_fixture_dir}"
state_dir = r"{state_dir}"

assert version == 2, f"expected v2, got {{version}}"

fixture_replay = os.path.join(replay_fixture_dir, f"seed_{{seed}}.replay")
if replay_out and os.path.isfile(fixture_replay):
    os.makedirs(os.path.dirname(replay_out), exist_ok=True)
    shutil.copyfile(fixture_replay, replay_out)

if seed == 2:
    if crash_dir:
        dest = os.path.join(crash_dir, "{bundle_dir}", "0001-tick-15")
        os.makedirs(dest, exist_ok=True)
        for name in os.listdir(crash_template):
            shutil.copyfile(os.path.join(crash_template, name), os.path.join(dest, name))
    sys.stderr.write("thread 'main' panicked at mock panic in wave spawner\n")
    sys.exit(101)

if seed == 3:
    time.sleep(10.0)
    sys.exit(0)

hash_char = "a"
if seed == 5:
    counter_file = os.path.join(state_dir, "seed_5_calls.txt")
    count = 0
    if os.path.isfile(counter_file):
        with open(counter_file, "r", encoding="utf-8") as fh:
            count = int(fh.read().strip() or "0")
    with open(counter_file, "w", encoding="utf-8") as fh:
        fh.write(str(count + 1))
    hash_char = "b" if count % 2 == 0 else "c"

assertion = "invariant violated on seed 6" if seed == 6 else None
payload = {{
    "contract_version": 2,
    "seed": seed,
    "total_ticks": ticks,
    "survived_ticks": ticks,
    "won": assertion is None,
    "assertion_failed": assertion,
    "final_world_hash_hex": hash_char * 64,
    "p50_us": 10,
    "p95_us": 20,
    "wall_elapsed_us": 100,
}}
print(json.dumps(payload))
"#,
        crash_template = crash_template.display(),
        replay_fixture_dir = replay_fixture_dir.display(),
        state_dir = state_dir.display(),
        bundle_dir = CRASH_BUNDLE_DIR_NAME,
    );
    fs::write(&script_path, script).expect("write mock_v2_runner.py");
    script_path
}

#[test]
fn stress_run_merges_seeds_ascending_and_is_byte_deterministic_with_omit_wall_clock() {
    let json_a = run_hub_args([
        "stress",
        "run",
        "--seeds",
        "12,3,7,3,1",
        "--ticks",
        "90",
        "--entities",
        "16",
        "--workers",
        "4",
        "--verify-determinism",
        "--omit-wall-clock",
        "--json",
    ])
    .expect("first stress run should pass");

    let json_b = run_hub_args([
        "stress",
        "run",
        "--seeds",
        "1,7,12,3",
        "--ticks",
        "90",
        "--entities",
        "16",
        "--workers",
        "4",
        "--verify-determinism",
        "--omit-wall-clock",
        "--json",
    ])
    .expect("second stress run should pass");

    assert_eq!(
        json_a, json_b,
        "stress run --omit-wall-clock --json must be byte-for-byte deterministic"
    );

    let parsed = parse_json(&json_a);
    let obj = parsed.as_object().expect("json object");
    assert_eq!(
        obj.get("command")
            .expect("command")
            .as_str()
            .expect("json str"),
        "stress run"
    );
    assert_eq!(
        obj.get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "ok"
    );
    assert!(
        obj.get("determinism_ok")
            .expect("determinism_ok")
            .as_bool()
            .expect("json bool")
    );
    assert!(
        obj.get("omit_wall_clock")
            .expect("omit_wall_clock")
            .as_bool()
            .expect("json bool")
    );

    let seeds: Vec<u64> = obj
        .get("seeds")
        .expect("seeds")
        .as_array()
        .expect("json array")
        .iter()
        .map(|entry| {
            entry
                .as_object()
                .expect("json object")
                .get("seed")
                .expect("seed")
                .as_u64()
                .expect("json u64")
        })
        .collect();
    assert_eq!(seeds, vec![1, 3, 7, 12]);

    let summary = obj
        .get("summary")
        .expect("summary")
        .as_object()
        .expect("json object");
    assert_eq!(
        summary
            .get("total_seeds")
            .expect("total_seeds")
            .as_u64()
            .expect("json u64"),
        4
    );
    assert_eq!(
        summary
            .get("total_wall_elapsed_us")
            .expect("total_wall_elapsed_us"),
        &ParsedJson::Null
    );

    let single_worker = run_hub_args([
        "stress",
        "run",
        "--seeds",
        "1,3,7,12",
        "--ticks",
        "90",
        "--entities",
        "16",
        "--workers",
        "1",
        "--omit-wall-clock",
        "--json",
    ])
    .expect("single worker stress run should pass");
    let single_parsed = parse_json(&single_worker);
    assert_eq!(
        obj.get("matrix_hash")
            .expect("matrix_hash")
            .as_str()
            .expect("json str"),
        single_parsed
            .as_object()
            .expect("json object")
            .get("matrix_hash")
            .expect("matrix_hash")
            .as_str()
            .expect("json str"),
        "parallel vs single-worker matrix_hash must be identical"
    );
}

#[test]
fn stress_bench_outputs_deterministic_json_when_wall_clock_omitted_and_writes_out_file() {
    let dir = TempDir::new("stress_bench");
    let out_path = dir.path().join("reports/bench.json");
    let out_str = out_path.to_string_lossy().into_owned();

    let bench_a = run_hub_args([
        "stress",
        "bench",
        "--seed-range",
        "10..14",
        "--ticks",
        "120",
        "--entities",
        "16",
        "--workers",
        "2",
        "--omit-wall-clock",
        "--out",
        &out_str,
        "--json",
    ])
    .expect("first bench should pass");

    let bench_b = run_hub_args([
        "stress",
        "bench",
        "--seed-range",
        "10..=13",
        "--ticks",
        "120",
        "--entities",
        "16",
        "--workers",
        "2",
        "--omit-wall-clock",
        "--json",
    ])
    .expect("second bench should pass");

    assert_eq!(bench_a, bench_b);
    let written = fs::read_to_string(&out_path).expect("read bench out file");
    assert_eq!(written, bench_a);

    let parsed = parse_json(&bench_a);
    let obj = parsed.as_object().expect("json object");
    assert_eq!(
        obj.get("command")
            .expect("command")
            .as_str()
            .expect("json str"),
        "stress bench"
    );
    assert_eq!(
        obj.get("seed_count")
            .expect("seed_count")
            .as_u64()
            .expect("json u64"),
        4
    );
    assert_eq!(
        obj.get("total_ticks_executed")
            .expect("total_ticks_executed")
            .as_u64()
            .expect("json u64"),
        480
    );
    assert_eq!(
        obj.get("wall_elapsed_us").expect("wall_elapsed_us"),
        &ParsedJson::Null
    );

    let plain = run_hub_args([
        "stress",
        "bench",
        "--seed-count",
        "2",
        "--base-seed",
        "100",
        "--ticks",
        "60",
        "--entities",
        "8",
        "--workers",
        "1",
    ])
    .expect("plain bench with timing should pass");
    assert!(plain.contains("stress bench: status=ok"), "plain: {plain}");
    assert!(plain.contains("ticks_per_second:"), "plain: {plain}");
}

#[test]
fn stress_check_enforces_green_determinism_exit_11_with_replay_dump_and_threshold_exit_12() {
    let dir = TempDir::new("stress_check");
    let config = StressMatrixConfig {
        scenario: String::from(DEFAULT_SYNTHETIC_SCENARIO),
        seeds: vec![1, 2, 3, 4],
        ticks: 90,
        tick_hz: 60,
        entity_count: 16,
        workers: 2,
        checkpoint_interval_ticks: 30,
        verify_determinism: false,
        omit_wall_clock: true,
        repro_dir: None,
        crash_dir: None,
        per_seed_timeout_secs: None,
        runner_contract_version: RUNNER_CONTRACT_VERSION,
    };
    let (golden_report, _) =
        run_stress_matrix_with_runner(&config, &SyntheticCoreRunner).expect("golden run");
    let baseline = StressBaseline::from_matrix_report(&golden_report);
    let baseline_path = dir.path().join("baseline.json");
    fs::write(&baseline_path, baseline.to_json_string()).expect("write baseline");
    let baseline_str = baseline_path.to_string_lossy().into_owned();

    let ok_json = run_hub_args([
        "stress",
        "check",
        "--baseline",
        &baseline_str,
        "--workers",
        "2",
        "--omit-wall-clock",
        "--json",
    ])
    .expect("matching baseline should pass");
    let ok_parsed = parse_json(&ok_json);
    assert_eq!(
        ok_parsed
            .as_object()
            .expect("json object")
            .get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "ok"
    );
    assert_eq!(
        ok_parsed
            .as_object()
            .expect("json object")
            .get("exit_code")
            .expect("exit_code")
            .as_u64()
            .expect("json u64"),
        0
    );

    let mut bad_hash_baseline = baseline.clone();
    bad_hash_baseline
        .expected_seed_hashes
        .insert(2, "0".repeat(64));
    let desync_baseline_path = dir.path().join("desync_baseline.json");
    fs::write(&desync_baseline_path, bad_hash_baseline.to_json_string())
        .expect("write desync baseline");
    let desync_str = desync_baseline_path.to_string_lossy().into_owned();
    let repro_dir = dir.path().join("repros");
    let repro_str = repro_dir.to_string_lossy().into_owned();

    let desync_err = run_hub_args([
        "stress",
        "check",
        "--baseline",
        &desync_str,
        "--workers",
        "2",
        "--repro-dir",
        &repro_str,
        "--omit-wall-clock",
        "--json",
    ])
    .expect_err("desync baseline must fail with exit 11");
    assert_eq!(desync_err.exit_code(), EXIT_STRESS_DETERMINISM_FAILED);
    let HubError::StressDeterminismFailed {
        report: desync_report,
        ..
    } = desync_err
    else {
        panic!("expected StressDeterminismFailed, got {desync_err:?}");
    };
    let desync_parsed = parse_json(&desync_report);
    assert_eq!(
        desync_parsed
            .as_object()
            .expect("json object")
            .get("exit_code")
            .expect("exit_code")
            .as_u64()
            .expect("json u64"),
        u64::from(EXIT_STRESS_DETERMINISM_FAILED)
    );
    let dumped = desync_parsed
        .as_object()
        .expect("json object")
        .get("dumped_replays")
        .expect("dumped_replays")
        .as_array()
        .expect("json array");
    assert_eq!(dumped.len(), 1);
    let dumped_path = dumped[0]
        .as_object()
        .expect("json object")
        .get("path")
        .expect("path")
        .as_str()
        .expect("json str");
    let inspect = run_hub_args(["replay-inspect", dumped_path, "--json"])
        .expect("auto-dumped replay must be valid for replay-inspect");
    let inspect_parsed = parse_json(&inspect);
    assert_eq!(
        inspect_parsed
            .as_object()
            .expect("json object")
            .get("seed")
            .expect("seed")
            .as_str()
            .expect("json str"),
        "0x0000000000000002"
    );

    let mut bad_thresh_baseline = baseline;
    bad_thresh_baseline.min_mean_survived_ticks = Some(99_999);
    let thresh_baseline_path = dir.path().join("threshold_baseline.json");
    fs::write(&thresh_baseline_path, bad_thresh_baseline.to_json_string())
        .expect("write threshold baseline");
    let thresh_str = thresh_baseline_path.to_string_lossy().into_owned();

    let thresh_err = run_hub_args([
        "stress",
        "check",
        "--baseline",
        &thresh_str,
        "--workers",
        "2",
        "--omit-wall-clock",
        "--json",
    ])
    .expect_err("threshold violation must fail with exit 12");
    assert_eq!(thresh_err.exit_code(), EXIT_STRESS_THRESHOLD_FAILED);

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let ok_out = Command::new(bin)
        .args(["stress", "check", "--baseline", &baseline_str, "--json"])
        .output()
        .expect("spawn hub binary for green check");
    assert_eq!(ok_out.status.code(), Some(0));

    let det_out = Command::new(bin)
        .args(["stress", "check", "--baseline", &desync_str, "--json"])
        .output()
        .expect("spawn hub binary for desync check");
    assert_eq!(
        det_out.status.code(),
        Some(i32::from(EXIT_STRESS_DETERMINISM_FAILED))
    );
    let det_stdout = String::from_utf8(det_out.stdout).expect("utf-8 stdout");
    assert_eq!(
        parse_json(det_stdout.trim())
            .as_object()
            .expect("json object")
            .get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "determinism_failed"
    );

    let thr_out = Command::new(bin)
        .args(["stress", "check", "--baseline", &thresh_str, "--json"])
        .output()
        .expect("spawn hub binary for threshold check");
    assert_eq!(
        thr_out.status.code(),
        Some(i32::from(EXIT_STRESS_THRESHOLD_FAILED))
    );

    let bad_args_out = Command::new(bin)
        .args(["stress", "check"])
        .output()
        .expect("spawn hub binary with missing baseline");
    assert_eq!(
        bad_args_out.status.code(),
        Some(i32::from(EXIT_INVALID_ARGS))
    );
}

#[test]
fn auto_dumps_replay_packages_on_runner_desync_and_assertion_failure() {
    let dir = TempDir::new("stress_auto_dump");
    let repro_dir = dir.path().join("repros");
    let runner = FaultyRunner {
        call_count: AtomicU64::new(0),
        desync_seed: Some(5),
        assert_seed: Some(9),
    };
    let config = StressMatrixConfig {
        scenario: String::from("faulty-suite"),
        seeds: vec![1, 5, 9],
        ticks: 40,
        tick_hz: 60,
        entity_count: 8,
        workers: 2,
        checkpoint_interval_ticks: 20,
        verify_determinism: true,
        omit_wall_clock: true,
        repro_dir: Some(repro_dir),
        crash_dir: None,
        per_seed_timeout_secs: None,
        runner_contract_version: RUNNER_CONTRACT_VERSION,
    };

    let (report, _) = run_stress_matrix_with_runner(&config, &runner).expect("matrix run");
    assert!(!report.determinism_ok);
    assert_eq!(report.summary.determinism_failures, 1);
    assert_eq!(report.summary.failed_assertion_seeds, 1);
    assert_eq!(report.dumped_replays.len(), 2);
    assert_eq!(report.dumped_replays[0].seed, 5);
    assert_eq!(report.dumped_replays[0].reason, "desync");
    assert_eq!(report.dumped_replays[1].seed, 9);
    assert_eq!(report.dumped_replays[1].reason, "assertion");

    for dump in &report.dumped_replays {
        let bytes = fs::read(&dump.path).expect("read dumped replay");
        let parsed = ReplayFile::from_bytes(&bytes).expect("valid dumped replay binary");
        assert_eq!(parsed.header.seed, dump.seed);
    }
}

#[test]
fn runner_contract_v1_parser_accepts_valid_payload_and_rejects_wrong_version() {
    let spec = StressRunSpec {
        seed: 42,
        ticks: 100,
        tick_hz: 60,
        entity_count: 16,
        checkpoint_interval_ticks: 50,
        record_replay: true,
        scenario: String::from("external-sim"),
    };
    let digest = "a".repeat(64);
    let valid_json = format!(
        "{{\"contract_version\":{RUNNER_CONTRACT_VERSION},\"seed\":42,\"total_ticks\":100,\"survived_ticks\":100,\"won\":true,\"final_world_hash_hex\":\"{digest}\",\"p50_us\":12,\"p95_us\":18}}"
    );
    let outcome = parse_contract_v1_outcome(&valid_json, &spec, 500).expect("valid contract");
    assert_eq!(outcome.seed, 42);
    assert!(outcome.won);
    assert_eq!(outcome.step_percentiles.p95_us, 18);
    assert!(outcome.replay.is_some());

    let valid_v1_json = format!(
        "{{\"contract_version\":{RUNNER_CONTRACT_V1},\"seed\":42,\"total_ticks\":100,\"survived_ticks\":100,\"won\":true,\"final_world_hash_hex\":\"{digest}\"}}"
    );
    let v1_outcome = parse_contract_outcome(&valid_v1_json, &spec, 500).expect("valid contract v1");
    assert_eq!(v1_outcome.seed, 42);

    let bad_version = format!(
        "{{\"contract_version\":99,\"seed\":42,\"survived_ticks\":100,\"won\":true,\"final_world_hash_hex\":\"{digest}\"}}"
    );
    assert!(parse_contract_v1_outcome(&bad_version, &spec, 500).is_err());
}

#[test]
fn runner_contract_v2_isolates_crash_timeout_desync_and_assertion_while_completing_batch() {
    let dir = TempDir::new("stress_contract_v2_isolation");
    let root = dir.path();
    let crash_template = root.join("crash_template");
    write_valid_crash_bundle_template(&crash_template, 15, "mock panic in wave spawner");

    let replay_fixture_dir = root.join("replay_fixtures");
    fs::create_dir_all(&replay_fixture_dir).expect("mkdir replay_fixtures");
    for seed in [1_u64, 4, 5, 6] {
        let bytes = build_replay_with_frames(seed, "mock-v2-suite", 20);
        fs::write(
            replay_fixture_dir.join(format!("seed_{seed}.replay")),
            bytes,
        )
        .expect("write fixture replay");
    }

    let script_path = write_mock_v2_runner_script(root, &crash_template, &replay_fixture_dir);
    let runner = ExternalCommandRunner {
        program: String::from(python_executable()),
        extra_args: vec![script_path.to_string_lossy().into_owned()],
        contract_version: RUNNER_CONTRACT_VERSION,
    };

    let repro_dir = root.join("repros");
    let crash_dir = root.join("crashes");
    let config = StressMatrixConfig {
        scenario: String::from("mock-v2-suite"),
        seeds: vec![6, 3, 1, 5, 2, 4],
        ticks: 20,
        tick_hz: 60,
        entity_count: 8,
        workers: 2,
        checkpoint_interval_ticks: 10,
        verify_determinism: true,
        omit_wall_clock: true,
        repro_dir: Some(repro_dir),
        crash_dir: Some(crash_dir),
        per_seed_timeout_secs: Some(1),
        runner_contract_version: RUNNER_CONTRACT_VERSION,
    };

    let (report, _) = run_stress_matrix_with_runner(&config, &runner)
        .expect("single-seed faults must not abort the matrix");

    let ordered_seeds: Vec<u64> = report.seeds.iter().map(|s| s.seed).collect();
    assert_eq!(ordered_seeds, vec![1, 2, 3, 4, 5, 6]);
    assert_eq!(report.seeds[0].status, SeedExecutionStatus::Ok);
    assert_eq!(report.seeds[1].status, SeedExecutionStatus::Crashed);
    assert_eq!(report.seeds[2].status, SeedExecutionStatus::TimedOut);
    assert_eq!(report.seeds[3].status, SeedExecutionStatus::Ok);
    assert_eq!(report.seeds[4].status, SeedExecutionStatus::Desynced);
    assert_eq!(report.seeds[5].status, SeedExecutionStatus::AssertionFailed);

    assert_eq!(report.seeds[1].exit_code, Some(101));
    assert_eq!(report.seeds[1].survived_ticks, 15);
    assert_eq!(report.seeds[1].crash_bundles.len(), 1);
    assert!(report.seeds[1].crash_bundles[0].verified);
    assert_eq!(
        report.seeds[1].crash_bundles[0].panic_summary.as_deref(),
        Some("mock panic in wave spawner")
    );
    assert_eq!(report.seeds[1].crash_bundles[0].last_tick, Some(15));
    assert!(report.seeds[1].crash_bundles[0].tail_replay_path.is_some());

    assert_eq!(report.summary.total_seeds, 6);
    assert_eq!(report.summary.crashed_seeds, 1);
    assert_eq!(report.summary.timed_out_seeds, 1);
    assert_eq!(report.summary.determinism_failures, 1);
    assert_eq!(report.summary.failed_assertion_seeds, 1);
    assert_eq!(report.summary.status_counts.get("ok"), Some(&2));
    assert_eq!(report.summary.status_counts.get("crashed"), Some(&1));
    assert_eq!(report.summary.status_counts.get("timed_out"), Some(&1));
    assert_eq!(report.summary.status_counts.get("desynced"), Some(&1));
    assert_eq!(
        report.summary.status_counts.get("assertion_failed"),
        Some(&1)
    );
    assert!(report.crash_bundles.contains_key(&2));

    let desync_dump = report
        .dumped_replays
        .iter()
        .find(|d| d.seed == 5 && d.reason == "desync")
        .expect("desync replay dumped");
    let desync_bytes = fs::read(&desync_dump.path).expect("read desync replay");
    let desync_replay = ReplayFile::from_bytes(&desync_bytes).expect("parse desync replay");
    assert!(
        !desync_replay.frames.is_empty(),
        "v2 --replay-out should preserve real recorded frames instead of empty v1 minimal header"
    );
    assert!(
        !desync_replay.checkpoints.is_empty(),
        "v2 --replay-out should preserve recorded checkpoints"
    );

    let json = report.to_json_string();
    let parsed = parse_json(&json);
    let obj = parsed.as_object().expect("report json object");
    assert_eq!(
        obj.get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "determinism_failed"
    );
    let bundles_obj = obj
        .get("crash_bundles")
        .expect("crash_bundles")
        .as_object()
        .expect("crash_bundles object");
    assert!(bundles_obj.contains_key("2"));
}

#[test]
fn runner_contract_v1_backward_compat_omits_v2_flags() {
    let dir = TempDir::new("stress_contract_v1_compat");
    let script_path = dir.path().join("mock_v1_runner.py");
    let script = r#"import json
import sys

args = sys.argv[1:]
if "--replay-out" in args or "--crash-dir" in args:
    sys.stderr.write("v1 runner must not receive v2 flags\n")
    sys.exit(2)

opts = {}
i = 0
while i < len(args):
    opts[args[i]] = args[i + 1]
    i += 2

assert opts["--contract-version"] == "1"
seed = int(opts["--seed"])
ticks = int(opts["--ticks"])
print(json.dumps({
    "contract_version": 1,
    "seed": seed,
    "total_ticks": ticks,
    "survived_ticks": ticks,
    "won": True,
    "final_world_hash_hex": "d" * 64,
}))
"#;
    fs::write(&script_path, script).expect("write mock_v1_runner.py");

    let runner = ExternalCommandRunner {
        program: String::from(python_executable()),
        extra_args: vec![script_path.to_string_lossy().into_owned()],
        contract_version: RUNNER_CONTRACT_V1,
    };
    let config = StressMatrixConfig {
        scenario: String::from("compat-v1"),
        seeds: vec![1, 2],
        ticks: 20,
        tick_hz: 60,
        entity_count: 8,
        workers: 2,
        checkpoint_interval_ticks: 10,
        verify_determinism: true,
        omit_wall_clock: true,
        repro_dir: Some(dir.path().join("repros")),
        crash_dir: Some(dir.path().join("crashes")),
        per_seed_timeout_secs: Some(5),
        runner_contract_version: RUNNER_CONTRACT_V1,
    };

    let (report, _) =
        run_stress_matrix_with_runner(&config, &runner).expect("v1 compat run should pass");
    assert!(report.determinism_ok);
    assert!(!report.has_seed_faults());
    assert_eq!(report.seeds.len(), 2);
    assert_eq!(report.seeds[0].status, SeedExecutionStatus::Ok);
    assert_eq!(report.seeds[1].status, SeedExecutionStatus::Ok);
}

#[test]
fn stress_run_cli_completes_matrix_on_single_seed_crash_and_writes_full_json_report() {
    let dir = TempDir::new("stress_cli_crash_isolation");
    let root = dir.path();
    let crash_template = root.join("crash_template");
    write_valid_crash_bundle_template(&crash_template, 15, "mock panic in wave spawner");

    let replay_fixture_dir = root.join("replay_fixtures");
    fs::create_dir_all(&replay_fixture_dir).expect("mkdir replay_fixtures");
    for seed in [1_u64, 4] {
        let bytes = build_replay_with_frames(seed, "mock-v2-suite", 20);
        fs::write(
            replay_fixture_dir.join(format!("seed_{seed}.replay")),
            bytes,
        )
        .expect("write fixture replay");
    }

    let script_path = write_mock_v2_runner_script(root, &crash_template, &replay_fixture_dir);
    let runner_cmd = format!("{} {}", python_executable(), script_path.display());
    let out_path = root.join("report.json");
    let repro_dir = root.join("repros");
    let crash_dir = root.join("crashes");

    let err = run_hub_args([
        "stress",
        "run",
        "--scenario",
        "mock-v2-suite",
        "--seeds",
        "1,2,4",
        "--ticks",
        "20",
        "--entities",
        "8",
        "--workers",
        "2",
        "--repro-dir",
        &repro_dir.to_string_lossy(),
        "--crash-dir",
        &crash_dir.to_string_lossy(),
        "--seed-timeout-secs",
        "5",
        "--runner-cmd",
        &runner_cmd,
        "--omit-wall-clock",
        "--out",
        &out_path.to_string_lossy(),
        "--json",
    ])
    .expect_err("crashed seed should return non-zero exit code");

    assert_eq!(err.exit_code(), EXIT_STRESS_EXECUTION_FAILED);
    let written = fs::read_to_string(&out_path).expect("full JSON report written to --out");
    let parsed = parse_json(&written);
    let obj = parsed.as_object().expect("json object");
    assert_eq!(
        obj.get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "crashed"
    );
    let seeds = obj
        .get("seeds")
        .expect("seeds")
        .as_array()
        .expect("seeds array");
    assert_eq!(seeds.len(), 3);
    assert_eq!(
        seeds[0]
            .as_object()
            .expect("seed 1")
            .get("status")
            .expect("status")
            .as_str()
            .expect("str"),
        "ok"
    );
    assert_eq!(
        seeds[1]
            .as_object()
            .expect("seed 2")
            .get("status")
            .expect("status")
            .as_str()
            .expect("str"),
        "crashed"
    );
    assert_eq!(
        seeds[2]
            .as_object()
            .expect("seed 4")
            .get("status")
            .expect("status")
            .as_str()
            .expect("str"),
        "ok"
    );
}

#[cfg(unix)]
#[test]
fn runner_contract_v2_captures_signal_termination_as_crashed() {
    let dir = TempDir::new("stress_contract_v2_signal");
    let script_path = dir.path().join("mock_signal_runner.py");
    let script = r#"import json
import os
import signal
import sys

args = sys.argv[1:]
opts = {}
i = 0
while i < len(args):
    opts[args[i]] = args[i + 1]
    i += 2

seed = int(opts["--seed"])
ticks = int(opts["--ticks"])
if seed == 2:
    os.kill(os.getpid(), signal.SIGABRT)

print(json.dumps({
    "contract_version": 2,
    "seed": seed,
    "total_ticks": ticks,
    "survived_ticks": ticks,
    "won": True,
    "final_world_hash_hex": "e" * 64,
}))
"#;
    fs::write(&script_path, script).expect("write mock_signal_runner.py");

    let runner = ExternalCommandRunner {
        program: String::from(python_executable()),
        extra_args: vec![script_path.to_string_lossy().into_owned()],
        contract_version: RUNNER_CONTRACT_VERSION,
    };
    let config = StressMatrixConfig {
        scenario: String::from("signal-suite"),
        seeds: vec![1, 2],
        ticks: 20,
        tick_hz: 60,
        entity_count: 8,
        workers: 2,
        checkpoint_interval_ticks: 10,
        verify_determinism: false,
        omit_wall_clock: true,
        repro_dir: None,
        crash_dir: None,
        per_seed_timeout_secs: Some(5),
        runner_contract_version: RUNNER_CONTRACT_VERSION,
    };

    let (report, _) =
        run_stress_matrix_with_runner(&config, &runner).expect("signal crash should be isolated");
    assert_eq!(report.seeds.len(), 2);
    assert_eq!(report.seeds[0].status, SeedExecutionStatus::Ok);
    assert_eq!(report.seeds[1].status, SeedExecutionStatus::Crashed);
    assert_eq!(report.seeds[1].exit_code, None);
    assert!(report.seeds[1].signal.is_some());
}
