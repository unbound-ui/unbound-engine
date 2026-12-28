use std::cell::RefCell;
use std::rc::Rc;

use unbound_engine::core::{Blake3Hasher, PieParticipant, hash_to_hex};
use unbound_engine::{
    DeterminismProbe, HarnessError, HarnessVerdict, SCENARIO_DETERMINISM_HARNESS_DOMAIN,
    SCENARIO_DETERMINISM_HARNESS_PARTICIPANT_NAME, SCENARIO_DETERMINISM_HARNESS_SCHEMA_VERSION,
    ScenarioConfig, ScenarioDeterminismHarness,
};

type ExecutionLog = Rc<RefCell<Vec<(u64, String)>>>;

struct DeterministicCounterProbe {
    name: String,
    accumulator: u64,
    ticks_seen: u64,
    execution_log: Option<ExecutionLog>,
}

impl DeterministicCounterProbe {
    fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            accumulator: 0,
            ticks_seen: 0,
            execution_log: None,
        }
    }

    fn with_log(mut self, log: ExecutionLog) -> Self {
        self.execution_log = Some(log);
        self
    }
}

impl DeterminismProbe for DeterministicCounterProbe {
    fn domain_name(&self) -> &str {
        &self.name
    }

    fn step_tick(&mut self, tick: u64, seed: u64) {
        if let Some(log) = &self.execution_log {
            log.borrow_mut().push((tick, self.name.clone()));
        }
        let mixed = tick
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(seed ^ (self.name.len() as u64));
        self.accumulator = self.accumulator.rotate_left(7) ^ mixed;
        self.ticks_seen += 1;
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str("test.probe.counter.v1");
        hasher.write_str(&self.name);
        hasher.write_u64(self.accumulator);
        hasher.write_u64(self.ticks_seen);
        hasher.finalize()
    }

    fn reset_pie(&mut self) {
        self.accumulator = 0;
        self.ticks_seen = 0;
    }
}

struct DriftInjectingProbe {
    name: String,
    accumulator: u64,
    reset_count: u32,
    drift_on_cycle: u32,
    drift_at_tick: u64,
}

impl DriftInjectingProbe {
    fn new(name: impl Into<String>, drift_on_cycle: u32, drift_at_tick: u64) -> Self {
        Self {
            name: name.into(),
            accumulator: 0,
            reset_count: 0,
            drift_on_cycle,
            drift_at_tick,
        }
    }
}

impl DeterminismProbe for DriftInjectingProbe {
    fn domain_name(&self) -> &str {
        &self.name
    }

    fn step_tick(&mut self, tick: u64, seed: u64) {
        self.accumulator = self.accumulator.wrapping_mul(31).wrapping_add(tick ^ seed);
        if self.reset_count == self.drift_on_cycle && tick == self.drift_at_tick {
            self.accumulator ^= 1;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str("test.probe.drift.v1");
        hasher.write_str(&self.name);
        hasher.write_u64(self.accumulator);
        hasher.finalize()
    }

    fn reset_pie(&mut self) {
        self.accumulator = 0;
        self.reset_count += 1;
    }
}

struct LeakyPieProbe {
    name: String,
    accumulator: u64,
    leaked_counter: u64,
}

impl LeakyPieProbe {
    fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            accumulator: 0,
            leaked_counter: 0,
        }
    }
}

impl DeterminismProbe for LeakyPieProbe {
    fn domain_name(&self) -> &str {
        &self.name
    }

    fn step_tick(&mut self, tick: u64, seed: u64) {
        self.accumulator = self.accumulator.wrapping_add(tick ^ seed);
        self.leaked_counter += 1;
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str("test.probe.leaky.v1");
        hasher.write_str(&self.name);
        hasher.write_u64(self.accumulator);
        hasher.write_u64(self.leaked_counter);
        hasher.finalize()
    }

    fn reset_pie(&mut self) {
        self.accumulator = 0;
    }
}

#[test]
fn multi_domain_lexicographical_execution_and_bit_exact_pass() {
    let exec_log = Rc::new(RefCell::new(Vec::new()));
    let mut harness = ScenarioDeterminismHarness::new();
    harness
        .register(DeterministicCounterProbe::new("physics").with_log(Rc::clone(&exec_log)))
        .expect("register physics");
    harness
        .register(DeterministicCounterProbe::new("core").with_log(Rc::clone(&exec_log)))
        .expect("register core");
    harness
        .register(DeterministicCounterProbe::new("nav").with_log(Rc::clone(&exec_log)))
        .expect("register nav");
    harness
        .register(DeterministicCounterProbe::new("ui").with_log(Rc::clone(&exec_log)))
        .expect("register ui");

    assert_eq!(
        harness.domain_names(),
        vec![
            "core".to_owned(),
            "nav".to_owned(),
            "physics".to_owned(),
            "ui".to_owned(),
        ]
    );

    let config = ScenarioConfig::new("arena_soak", 0x2026_0752, 24, 6, 3);
    let verdict = harness.run_gate(&config);
    assert!(verdict.is_passed());
    assert!(!verdict.is_failed());
    assert!(verdict.divergence().is_none());

    match &verdict {
        HarnessVerdict::Passed {
            final_digest,
            cycles_verified,
        } => {
            assert_eq!(*cycles_verified, 3);
            assert_eq!(final_digest.tick, 24);
            assert_eq!(final_digest.domain_hashes.len(), 4);
        }
        HarnessVerdict::Failed(report) => panic!("expected pass, got {report:?}"),
    }

    let recorded = exec_log.borrow();
    assert_eq!(recorded.len(), 4 * 24 * 4);
    let first_tick_domains: Vec<&str> = recorded[0..4].iter().map(|(_, d)| d.as_str()).collect();
    assert_eq!(first_tick_domains, vec!["core", "nav", "physics", "ui"]);

    let summary_json = harness.export_summary_json(&config, &verdict);
    let parsed: serde_json::Value =
        serde_json::from_str(&summary_json).expect("summary json must parse");
    assert_eq!(
        parsed["schema_version"].as_u64(),
        Some(u64::from(SCENARIO_DETERMINISM_HARNESS_SCHEMA_VERSION))
    );
    assert_eq!(parsed["scenario_name"].as_str(), Some("arena_soak"));
    assert_eq!(parsed["verdict"]["status"].as_str(), Some("passed"));
    assert_eq!(parsed["verdict"]["cycles_verified"].as_u64(), Some(3));
    assert_eq!(
        parsed["harness_state_hash"].as_str(),
        Some(hash_to_hex(&harness.state_hash()).as_str())
    );
}

#[test]
fn injected_single_domain_drift_pinpoints_exact_tick_and_domain() {
    let mut harness = ScenarioDeterminismHarness::new();
    harness
        .register(DeterministicCounterProbe::new("core"))
        .expect("register core");
    harness
        .register(DriftInjectingProbe::new("physics", 2, 13))
        .expect("register drifting physics");
    harness
        .register(DeterministicCounterProbe::new("ui"))
        .expect("register ui");

    let config = ScenarioConfig::new("drift_probe", 42, 20, 1, 3);
    let verdict = harness.run_gate(&config);
    assert!(verdict.is_failed());

    let report = verdict
        .divergence()
        .expect("must contain divergence report");
    assert_eq!(report.first_divergent_tick, 13);
    assert_eq!(report.divergent_domains, vec!["physics".to_owned()]);
    assert!(!report.pie_residue_detected);
    assert_ne!(report.expected_hash, report.actual_hash);

    let json = harness.export_summary_json(&config, &verdict);
    let parsed: serde_json::Value =
        serde_json::from_str(&json).expect("failed summary json must parse");
    assert_eq!(parsed["verdict"]["status"].as_str(), Some("failed"));
    assert_eq!(
        parsed["verdict"]["divergence"]["first_divergent_tick"].as_u64(),
        Some(13)
    );
    assert_eq!(
        parsed["verdict"]["divergence"]["pie_residue_detected"].as_bool(),
        Some(false)
    );
}

#[test]
fn injected_pie_residue_is_blocked_immediately_at_tick_zero() {
    let mut harness = ScenarioDeterminismHarness::new();
    harness
        .register(DeterministicCounterProbe::new("core"))
        .expect("register core");
    harness
        .register(LeakyPieProbe::new("persist"))
        .expect("register leaky persist");

    let config = ScenarioConfig::new("pie_leak_check", 99, 10, 2, 2);
    let verdict = harness.run_gate(&config);
    assert!(verdict.is_failed());

    let report = verdict.divergence().expect("must report pie residue");
    assert_eq!(report.first_divergent_tick, 0);
    assert_eq!(report.divergent_domains, vec!["persist".to_owned()]);
    assert!(report.pie_residue_detected);
    assert_ne!(report.expected_hash, report.actual_hash);
}

#[test]
fn boundary_conditions_zero_probes_zero_ticks_zero_interval_zero_cycles_and_duplicate_domain() {
    let mut empty_harness = ScenarioDeterminismHarness::new();
    let zero_cfg = ScenarioConfig::new("empty_zero", 0, 0, 0, 0);
    assert_eq!(zero_cfg.effective_checkpoint_interval(), 1);
    let verdict = empty_harness.run_gate(&zero_cfg);
    assert!(verdict.is_passed());
    match verdict {
        HarnessVerdict::Passed {
            final_digest,
            cycles_verified,
        } => {
            assert_eq!(final_digest.tick, 0);
            assert!(final_digest.domain_hashes.is_empty());
            assert_eq!(cycles_verified, 0);
        }
        HarnessVerdict::Failed(report) => panic!("unexpected failure: {report:?}"),
    }

    let mut zero_interval_harness = ScenarioDeterminismHarness::new();
    zero_interval_harness
        .register(DeterministicCounterProbe::new("input"))
        .expect("register input");
    let clamped_cfg = ScenarioConfig::new("clamped_interval", 7, 5, 0, 2);
    let clamped_verdict = zero_interval_harness.run_gate(&clamped_cfg);
    assert!(clamped_verdict.is_passed());
    assert_eq!(zero_interval_harness.baseline_digests().len(), 5);

    let dup_err = zero_interval_harness
        .register(DeterministicCounterProbe::new("input"))
        .expect_err("duplicate domain must return DuplicateDomain");
    assert_eq!(
        dup_err,
        HarnessError::DuplicateDomain {
            domain_name: "input".to_owned(),
        }
    );

    let empty_name_err = zero_interval_harness
        .register(DeterministicCounterProbe::new("   "))
        .expect_err("blank domain name must fail");
    assert_eq!(empty_name_err, HarnessError::EmptyDomainName);
}

#[test]
fn repeated_runs_and_pie_participant_reset_are_bit_exact() {
    let build_harness = || {
        let mut h = ScenarioDeterminismHarness::new();
        h.register(DeterministicCounterProbe::new("core"))
            .expect("register core");
        h.register(DeterministicCounterProbe::new("physics"))
            .expect("register physics");
        h.register(DeterministicCounterProbe::new("nav"))
            .expect("register nav");
        h
    };

    let config = ScenarioConfig::new("repeatable_gate", 0xCAFE_BABE, 30, 5, 2);
    let mut harness_a = build_harness();
    let mut harness_b = build_harness();

    let initial_hash_a = harness_a.state_hash();
    let initial_hash_b = harness_b.state_hash();
    assert_eq!(initial_hash_a, initial_hash_b);
    assert_eq!(
        SCENARIO_DETERMINISM_HARNESS_DOMAIN,
        "unbound.engine.scenario_determinism_harness.v1"
    );
    assert_eq!(
        harness_a.participant_name(),
        SCENARIO_DETERMINISM_HARNESS_PARTICIPANT_NAME
    );

    harness_a.capture_pie_snapshot();
    let verdict_a = harness_a.run_gate(&config);
    let verdict_b = harness_b.run_gate(&config);
    assert_eq!(verdict_a, verdict_b);
    assert_eq!(harness_a.state_hash(), harness_b.state_hash());
    assert_ne!(harness_a.state_hash(), initial_hash_a);
    assert_eq!(
        harness_a.export_summary_json(&config, &verdict_a),
        harness_b.export_summary_json(&config, &verdict_b)
    );

    harness_a.reset_pie_state();
    assert_eq!(harness_a.state_hash(), initial_hash_a);
    assert_eq!(harness_a.current_cycle(), 0);
    assert!(harness_a.last_checkpoint().is_none());
    assert!(harness_a.baseline_digests().is_empty());
    assert!(harness_a.last_verdict().is_none());

    harness_a.restore_pie_snapshot();
    assert_eq!(harness_a.state_hash(), initial_hash_a);
}
