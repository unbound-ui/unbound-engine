use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::PieParticipant;
use unbound_engine_hub::{
    EXIT_PERF_GATE_INVALID_INPUT, EXIT_PERF_GATE_REGRESSION, EXIT_PERF_GATE_SCHEMA_MISMATCH,
    PERF_GATE_SCHEMA_VERSION, PERF_GATE_STATE_HASH_DOMAIN, PerfGateExit, PerfGateOutputFormat,
    PerfGatePolicy, PerfGateRunner, PerfMetricSample, PerfSnapshot, compute_delta_bps,
    evaluate_perf_gate, parse_snapshot_json, run_hub_args,
};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(prefix: &str) -> PathBuf {
    let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("unbound_perf_gate_{prefix}_{pid}_{id}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn sample(
    name: &str,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    max_us: u64,
    peak_mem_bytes: u64,
) -> PerfMetricSample {
    PerfMetricSample {
        name: name.to_owned(),
        p50_us,
        p95_us,
        p99_us,
        max_us,
        peak_mem_bytes,
    }
}

fn snapshot(samples: Vec<PerfMetricSample>) -> PerfSnapshot {
    let mut metrics = BTreeMap::new();
    for s in samples {
        metrics.insert(s.name.clone(), s);
    }
    PerfSnapshot {
        schema_version: PERF_GATE_SCHEMA_VERSION.to_owned(),
        metrics,
    }
}

fn snapshot_json_object(samples: &[(&str, u64, u64, u64, u64, u64)]) -> String {
    let mut entries = Vec::new();
    for (name, p50, p95, p99, max, mem) in samples {
        entries.push(format!(
            "    \"{name}\": {{ \"p50_us\": {p50}, \"p95_us\": {p95}, \"p99_us\": {p99}, \"max_us\": {max}, \"peak_mem_bytes\": {mem} }}"
        ));
    }
    format!(
        "{{\n  \"schema_version\": \"{PERF_GATE_SCHEMA_VERSION}\",\n  \"metrics\": {{\n{}\n  }}\n}}",
        entries.join(",\n")
    )
}

#[test]
fn constants_and_exit_codes_match_contract() {
    assert_eq!(
        PERF_GATE_SCHEMA_VERSION,
        "unbound.hub.perf_regression_gate_cli.v1"
    );
    assert_eq!(
        PERF_GATE_STATE_HASH_DOMAIN,
        "unbound.hub.perf_regression_gate_cli.v1"
    );
    assert_eq!(EXIT_PERF_GATE_REGRESSION, 183);
    assert_eq!(EXIT_PERF_GATE_SCHEMA_MISMATCH, 184);
    assert_eq!(EXIT_PERF_GATE_INVALID_INPUT, 185);
    assert_eq!(PerfGateExit::Pass.code(), 0);
    assert_eq!(PerfGateExit::RegressionDetected.code(), 183);
    assert_eq!(PerfGateExit::SchemaOrBaselineMismatch.code(), 184);
    assert_eq!(PerfGateExit::InvalidInput.code(), 185);
}

#[test]
fn pass_within_tolerance_and_bps_math() {
    let base = snapshot(vec![sample(
        "frame.total",
        8_000,
        10_000,
        12_000,
        15_000,
        1000,
    )]);
    let cand = snapshot(vec![sample(
        "frame.total",
        8_200,
        10_500,
        12_600,
        15_500,
        1050,
    )]);
    let policy = PerfGatePolicy {
        max_p95_regression_bps: 500,
        max_p99_regression_bps: 500,
        max_mem_regression_bps: 500,
        absolute_noise_floor_us: 100,
        fail_on_missing_metric: true,
    };

    let report = evaluate_perf_gate(&base, &cand, &policy);
    assert!(report.passed);
    assert_eq!(report.exit, PerfGateExit::Pass);
    assert_eq!(report.exit_code, 0);
    assert_eq!(report.regression_count, 0);
    assert_eq!(report.missing_count, 0);

    let cmp = report.comparisons.get("frame.total").expect("metric");
    assert_eq!(cmp.p95_delta_bps, 500);
    assert_eq!(cmp.p99_delta_bps, 500);
    assert_eq!(cmp.peak_mem_delta_bps, 500);
    assert!(!cmp.regressed);
}

#[test]
fn regression_detected_for_latency_and_memory() {
    let base = snapshot(vec![
        sample("frame.sim", 5_000, 10_000, 12_000, 14_000, 10_000),
        sample("heap.peak", 1_000, 2_000, 2_500, 3_000, 100_000),
    ]);
    let cand = snapshot(vec![
        sample("frame.sim", 5_000, 10_501, 12_000, 14_000, 10_000),
        sample("heap.peak", 1_000, 2_000, 2_500, 3_000, 106_000),
    ]);

    let report = evaluate_perf_gate(&base, &cand, &PerfGatePolicy::default());
    assert!(!report.passed);
    assert_eq!(report.exit, PerfGateExit::RegressionDetected);
    assert_eq!(report.exit_code, 183);
    assert_eq!(report.regression_count, 2);

    let sim = report.comparisons.get("frame.sim").expect("frame.sim");
    assert!(sim.regressed);
    assert!(sim.p95_us.regressed);
    assert!(!sim.p99_us.regressed);

    let mem = report.comparisons.get("heap.peak").expect("heap.peak");
    assert!(mem.regressed);
    assert!(mem.peak_mem_bytes.regressed);
    assert_eq!(mem.peak_mem_delta_bps, 600);
}

#[test]
fn noise_floor_exempts_small_latency_jitter() {
    let base = snapshot(vec![sample("tick.ai", 50, 100, 120, 200, 512)]);
    // +80us is +80% in bps, but within 100us noise floor.
    let cand = snapshot(vec![sample("tick.ai", 50, 180, 200, 260, 512)]);

    let policy = PerfGatePolicy {
        max_p95_regression_bps: 100,
        max_p99_regression_bps: 100,
        max_mem_regression_bps: 100,
        absolute_noise_floor_us: 100,
        fail_on_missing_metric: true,
    };

    let report = evaluate_perf_gate(&base, &cand, &policy);
    assert!(report.passed);
    assert_eq!(report.exit_code, 0);
    let cmp = report.comparisons.get("tick.ai").expect("tick.ai");
    assert!(cmp.noise_floor_exempt);
    assert!(!cmp.regressed);
}

#[test]
fn zero_baseline_handling_never_divides_by_zero() {
    let base = snapshot(vec![
        sample("zero.ok", 0, 0, 0, 0, 0),
        sample("zero.reg", 0, 0, 0, 0, 0),
    ]);
    let cand = snapshot(vec![
        sample("zero.ok", 0, 100, 50, 100, 0),
        sample("zero.reg", 0, 101, 0, 101, 0),
    ]);

    let report = evaluate_perf_gate(&base, &cand, &PerfGatePolicy::default());
    assert_eq!(report.exit, PerfGateExit::RegressionDetected);
    assert_eq!(report.exit_code, 183);

    let ok = report.comparisons.get("zero.ok").expect("zero.ok");
    assert!(!ok.regressed);
    assert!(ok.noise_floor_exempt);

    let reg = report.comparisons.get("zero.reg").expect("zero.reg");
    assert!(reg.regressed);
    assert!(reg.p95_us.zero_baseline_regression);
    assert_eq!(reg.p95_delta_bps, i64::MAX);
}

#[test]
fn missing_metric_respects_policy_flag() {
    let base = snapshot(vec![
        sample("a", 100, 200, 300, 400, 1024),
        sample("b", 100, 200, 300, 400, 1024),
    ]);
    let cand = snapshot(vec![sample("a", 100, 200, 300, 400, 1024)]);

    let strict = evaluate_perf_gate(&base, &cand, &PerfGatePolicy::default());
    assert_eq!(strict.exit, PerfGateExit::SchemaOrBaselineMismatch);
    assert_eq!(strict.exit_code, 184);
    assert_eq!(strict.missing_metrics, vec!["b".to_owned()]);

    let lenient_policy = PerfGatePolicy {
        fail_on_missing_metric: false,
        ..PerfGatePolicy::default()
    };
    let lenient = evaluate_perf_gate(&base, &cand, &lenient_policy);
    assert_eq!(lenient.exit, PerfGateExit::Pass);
    assert_eq!(lenient.exit_code, 0);
    assert_eq!(lenient.missing_metrics, vec!["b".to_owned()]);
}

#[test]
fn empty_tables_and_u64_max_never_panic() {
    let empty = snapshot(Vec::new());
    let empty_report = evaluate_perf_gate(&empty, &empty, &PerfGatePolicy::default());
    assert!(empty_report.passed);
    assert_eq!(empty_report.exit_code, 0);

    assert_eq!(compute_delta_bps(0, 0), 0);
    assert_eq!(compute_delta_bps(0, u64::MAX), i64::MAX);
    assert_eq!(compute_delta_bps(1, u64::MAX), i64::MAX);
    assert_eq!(compute_delta_bps(u64::MAX, u64::MAX), 0);
    assert_eq!(compute_delta_bps(u64::MAX, 0), -10_000);

    let base = snapshot(vec![sample(
        "max",
        u64::MAX,
        1,
        u64::MAX,
        u64::MAX,
        u64::MAX,
    )]);
    let cand = snapshot(vec![sample("max", 0, u64::MAX, 0, u64::MAX, u64::MAX)]);
    let report = evaluate_perf_gate(&base, &cand, &PerfGatePolicy::default());
    assert_eq!(report.exit_code, 183);
    let cmp = report.comparisons.get("max").expect("max");
    assert!(cmp.p95_us.regressed);
    assert_eq!(cmp.p95_delta_bps, i64::MAX);
    assert_eq!(cmp.p99_delta_bps, -10_000);
}

#[test]
fn parse_errors_distinguish_schema_mismatch_and_malformed_json() {
    let (code, _) = parse_snapshot_json("{not valid json").expect_err("malformed json");
    assert_eq!(code, PerfGateExit::InvalidInput);
    assert_eq!(code.code(), 185);

    let wrong_ver =
        r#"{"schema_version":"unbound.hub.perf_regression_gate_cli.v999","metrics":{}}"#;
    let (code, _) = parse_snapshot_json(wrong_ver).expect_err("wrong version");
    assert_eq!(code, PerfGateExit::SchemaOrBaselineMismatch);
    assert_eq!(code.code(), 184);

    let missing_field = format!(
        r#"{{"schema_version":"{PERF_GATE_SCHEMA_VERSION}","metrics":{{"m":{{"p50_us":1,"p95_us":2,"p99_us":3,"max_us":4}}}}}}"#
    );
    let (code, _) = parse_snapshot_json(&missing_field).expect_err("missing peak_mem_bytes");
    assert_eq!(code, PerfGateExit::SchemaOrBaselineMismatch);
    assert_eq!(code.code(), 184);
}

#[test]
fn state_hash_is_deterministic_and_pie_reset_restores_initial_state() {
    let base = snapshot(vec![sample("render.pass", 500, 1_000, 1_500, 2_000, 4096)]);
    let cand = snapshot(vec![sample("render.pass", 510, 1_020, 1_510, 2_010, 4096)]);

    let r1 = evaluate_perf_gate(&base, &cand, &PerfGatePolicy::default());
    let r2 = evaluate_perf_gate(&base, &cand, &PerfGatePolicy::default());
    assert_eq!(r1.state_hash(), r2.state_hash());
    assert_eq!(r1.state_hash_hex, r2.state_hash_hex);
    assert_eq!(
        r1.render(PerfGateOutputFormat::Json),
        r2.render(PerfGateOutputFormat::Json)
    );

    let alt_policy = PerfGatePolicy {
        max_p95_regression_bps: 100,
        ..PerfGatePolicy::default()
    };
    let r3 = evaluate_perf_gate(&base, &cand, &alt_policy);
    assert_ne!(r1.state_hash(), r3.state_hash());

    let default_hash = PerfGateRunner::default().state_hash();
    let mut runner = PerfGateRunner::new(alt_policy);
    assert_eq!(runner.participant_name(), "perf_regression_gate_cli");
    assert_ne!(runner.state_hash(), default_hash);

    runner.evaluate(&base, &cand);
    assert_eq!(runner.evaluation_count(), 1);
    let after_eval_hash = runner.state_hash();
    assert_ne!(after_eval_hash, default_hash);

    runner.capture_pie_snapshot();
    runner.reset_pie_state();
    assert_eq!(runner.state_hash(), default_hash);
    assert_eq!(runner.evaluation_count(), 0);
    assert!(runner.last_report().is_none());

    runner.restore_pie_snapshot();
    assert_eq!(runner.state_hash(), after_eval_hash);
    assert_eq!(runner.evaluation_count(), 1);
    assert!(runner.last_report().is_some());

    runner.reset();
    assert_eq!(runner.state_hash(), default_hash);
}

#[test]
fn cli_end_to_end_exit_codes_and_policy_override() {
    let dir = temp_dir("cli_e2e");
    let base_path = dir.join("baseline.json");
    let pass_path = dir.join("pass.json");
    let reg_path = dir.join("reg.json");
    let bad_path = dir.join("bad.json");
    let policy_path = dir.join("policy.json");

    fs::write(
        &base_path,
        snapshot_json_object(&[("frame.total", 5_000, 10_000, 12_000, 15_000, 2048)]),
    )
    .expect("write baseline");
    fs::write(
        &pass_path,
        snapshot_json_object(&[("frame.total", 5_000, 10_400, 12_400, 15_200, 2048)]),
    )
    .expect("write pass");
    fs::write(
        &reg_path,
        snapshot_json_object(&[("frame.total", 5_000, 11_000, 12_000, 15_000, 2048)]),
    )
    .expect("write reg");
    fs::write(&bad_path, "{invalid").expect("write bad");
    fs::write(
        &policy_path,
        r#"{"max_p95_regression_bps": 1500, "max_p99_regression_bps": 1500, "max_mem_regression_bps": 500, "absolute_noise_floor_us": 100, "fail_on_missing_metric": true}"#,
    )
    .expect("write policy");

    // 1. Pass -> Ok (exit 0)
    let ok_out = run_hub_args(vec![
        "perf-gate".to_owned(),
        base_path.display().to_string(),
        pass_path.display().to_string(),
        "--format".to_owned(),
        "text".to_owned(),
    ])
    .expect("pass text output");
    assert!(ok_out.contains("verdict=pass"));
    assert!(ok_out.contains("exit_code=0"));

    // 2. Regression -> Err with exit code 183
    let err_reg = run_hub_args(vec![
        "perf-gate".to_owned(),
        base_path.display().to_string(),
        reg_path.display().to_string(),
        "--format".to_owned(),
        "json".to_owned(),
    ])
    .expect_err("expected regression");
    assert_eq!(err_reg.exit_code(), 183);

    // 3. Policy override widens threshold -> Pass (exit 0)
    let override_out = run_hub_args(vec![
        "perf-gate".to_owned(),
        base_path.display().to_string(),
        reg_path.display().to_string(),
        "--policy".to_owned(),
        policy_path.display().to_string(),
        "--json".to_owned(),
    ])
    .expect("policy override should pass");
    assert!(override_out.contains("\"passed\": true"));

    // 4. Malformed JSON -> Err with exit code 185
    let err_bad = run_hub_args(vec![
        "perf-gate".to_owned(),
        base_path.display().to_string(),
        bad_path.display().to_string(),
    ])
    .expect_err("expected invalid input");
    assert_eq!(err_bad.exit_code(), 185);

    // 5. Missing file -> Err with exit code 185
    let err_missing = run_hub_args(vec![
        "perf-gate".to_owned(),
        base_path.display().to_string(),
        dir.join("does_not_exist.json").display().to_string(),
    ])
    .expect_err("expected missing file");
    assert_eq!(err_missing.exit_code(), 185);

    // 6. Real binary exit code check (183)
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let status = Command::new(bin)
        .args([
            "perf-gate",
            &base_path.display().to_string(),
            &reg_path.display().to_string(),
            "--json",
        ])
        .output()
        .expect("run hub binary");
    assert_eq!(status.status.code(), Some(183));
    let stdout = String::from_utf8_lossy(&status.stdout);
    assert!(stdout.contains("\"verdict\": \"regression_detected\""));

    let _ = fs::remove_dir_all(&dir);
}
