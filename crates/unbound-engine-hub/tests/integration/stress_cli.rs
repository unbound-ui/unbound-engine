use std::fs;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{LayeredWorldHash, PerfPercentiles, blake3_hash};
use unbound_engine_hub::{
    DEFAULT_SYNTHETIC_SCENARIO, EXIT_INVALID_ARGS, EXIT_STRESS_DETERMINISM_FAILED,
    EXIT_STRESS_THRESHOLD_FAILED, HubError, RUNNER_CONTRACT_VERSION, StressBaseline,
    StressMatrixConfig, StressRunSpec, StressRunner, StressSeedOutcome, SyntheticCoreRunner,
    parse_contract_v1_outcome, run_hub_args, run_stress_matrix_with_runner,
};
use unbound_engine_input::{ReplayFile, ReplayHeader, ReplayRecorder, fold_blake3_to_u64};

use crate::{ParsedJson, TempDir, parse_json};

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
    let outcome = parse_contract_v1_outcome(&valid_json, &spec, 500).expect("valid contract v1");
    assert_eq!(outcome.seed, 42);
    assert!(outcome.won);
    assert_eq!(outcome.step_percentiles.p95_us, 18);
    assert!(outcome.replay.is_some());

    let bad_version = format!(
        "{{\"contract_version\":99,\"seed\":42,\"survived_ticks\":100,\"won\":true,\"final_world_hash_hex\":\"{digest}\"}}"
    );
    assert!(parse_contract_v1_outcome(&bad_version, &spec, 500).is_err());
}
