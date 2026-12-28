//! Offline frame-budget baseline comparison and deterministic performance
//! regression gate CLI (`unbound-engine-hub perf-gate`).
//!
//! Compares two deterministic JSON performance snapshots (`baseline` and
//! `candidate`) using pure `u128`/`i128` integer basis-point arithmetic (zero
//! floating-point math), enforces noise-floor exemptions, emits canonical JSON
//! or text reports, computes domain-isolated BLAKE3 state hashes, and exits
//! with the dedicated exit-code range `183..=185`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_PERF_GATE_INVALID_INPUT, EXIT_PERF_GATE_REGRESSION, EXIT_PERF_GATE_SCHEMA_MISMATCH,
    HubError,
};

/// Canonical schema version and BLAKE3 domain separation prefix for
/// `perf_regression_gate_cli`.
pub const PERF_GATE_SCHEMA_VERSION: &str = "unbound.hub.perf_regression_gate_cli.v1";

/// Domain prefix for BLAKE3 state hashing of reports and runners.
pub const PERF_GATE_STATE_HASH_DOMAIN: &str = "unbound.hub.perf_regression_gate_cli.v1";

/// Maximum allowed input JSON file size in bytes (16 MiB).
pub const MAX_PERF_GATE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum allowed number of metric samples per snapshot.
pub const MAX_PERF_GATE_METRICS: usize = 10_000;

/// Default maximum allowed P95 latency regression in basis points (`+5.00%`).
pub const DEFAULT_MAX_P95_REGRESSION_BPS: u32 = 500;

/// Default maximum allowed P99 latency regression in basis points (`+5.00%`).
pub const DEFAULT_MAX_P99_REGRESSION_BPS: u32 = 500;

/// Default maximum allowed peak memory regression in basis points (`+5.00%`).
pub const DEFAULT_MAX_MEM_REGRESSION_BPS: u32 = 500;

/// Default absolute latency noise floor in microseconds.
pub const DEFAULT_ABSOLUTE_NOISE_FLOOR_US: u64 = 100;

/// Dedicated exit codes for `hub perf-gate` (`0` and `183..=185`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PerfGateExit {
    /// All checked metrics passed within configured tolerances.
    Pass,
    /// One or more latency or memory metrics exceeded regression thresholds.
    RegressionDetected,
    /// Missing required baseline metrics or incompatible schema version.
    SchemaOrBaselineMismatch,
    /// Unreadable input file, malformed JSON, or invalid CLI arguments.
    InvalidInput,
}

impl PerfGateExit {
    /// Returns the numeric process exit code.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Pass => 0,
            Self::RegressionDetected => EXIT_PERF_GATE_REGRESSION,
            Self::SchemaOrBaselineMismatch => EXIT_PERF_GATE_SCHEMA_MISMATCH,
            Self::InvalidInput => EXIT_PERF_GATE_INVALID_INPUT,
        }
    }

    /// Returns a stable machine-readable verdict label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::RegressionDetected => "regression_detected",
            Self::SchemaOrBaselineMismatch => "schema_or_baseline_mismatch",
            Self::InvalidInput => "invalid_input",
        }
    }
}

/// Output format for `hub perf-gate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PerfGateOutputFormat {
    /// Deterministic pretty-printed JSON.
    #[default]
    Json,
    /// Compact human-readable text summary.
    Text,
}

/// Single deterministic metric sample representing frame timings and peak memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerfMetricSample {
    /// Unique metric name (e.g. `"frame.total"`).
    pub name: String,
    /// 50th-percentile duration in microseconds.
    pub p50_us: u64,
    /// 95th-percentile duration in microseconds.
    pub p95_us: u64,
    /// 99th-percentile duration in microseconds.
    pub p99_us: u64,
    /// Maximum observed duration in microseconds.
    pub max_us: u64,
    /// Peak resident/heap memory in bytes.
    pub peak_mem_bytes: u64,
}

/// Parsed performance snapshot containing a schema version and sorted metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerfSnapshot {
    /// Schema version string (`unbound.hub.perf_regression_gate_cli.v1`).
    pub schema_version: String,
    /// Metrics keyed by canonical metric name.
    pub metrics: BTreeMap<String, PerfMetricSample>,
}

/// Tolerance policy governing regression evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerfGatePolicy {
    /// Allowed P95 regression in basis points (100 bps = 1.00%).
    pub max_p95_regression_bps: u32,
    /// Allowed P99 regression in basis points (100 bps = 1.00%).
    pub max_p99_regression_bps: u32,
    /// Allowed peak memory regression in basis points (100 bps = 1.00%).
    pub max_mem_regression_bps: u32,
    /// Absolute microsecond delta at or below which latency jitter is exempted.
    pub absolute_noise_floor_us: u64,
    /// Whether missing baseline metrics in candidate trigger exit code `184`.
    pub fail_on_missing_metric: bool,
}

impl Default for PerfGatePolicy {
    fn default() -> Self {
        Self {
            max_p95_regression_bps: DEFAULT_MAX_P95_REGRESSION_BPS,
            max_p99_regression_bps: DEFAULT_MAX_P99_REGRESSION_BPS,
            max_mem_regression_bps: DEFAULT_MAX_MEM_REGRESSION_BPS,
            absolute_noise_floor_us: DEFAULT_ABSOLUTE_NOISE_FLOOR_US,
            fail_on_missing_metric: true,
        }
    }
}

/// Field-level comparison outcome for one metric dimension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricFieldComparison {
    /// Field name (`p50_us`, `p95_us`, `p99_us`, `max_us`, `peak_mem_bytes`).
    pub field: &'static str,
    /// Baseline value.
    pub baseline: u64,
    /// Candidate value.
    pub candidate: u64,
    /// Signed absolute delta (`candidate - baseline`).
    pub delta_abs: i128,
    /// Signed basis-point delta computed with pure `u128` integer math.
    pub delta_bps: i64,
    /// Configured regression threshold in bps, if gated.
    pub threshold_bps: Option<u32>,
    /// True when the delta was exempted by `absolute_noise_floor_us`.
    pub noise_floor_exempt: bool,
    /// True when this field triggered a regression verdict.
    pub regressed: bool,
    /// True when baseline was `0` and candidate exceeded the allowed floor.
    pub zero_baseline_regression: bool,
}

/// Metric-level comparison summary across all percentile and memory fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerfMetricComparison {
    /// Metric name.
    pub name: String,
    /// P50 delta in basis points.
    pub p50_delta_bps: i64,
    /// P95 delta in basis points.
    pub p95_delta_bps: i64,
    /// P99 delta in basis points.
    pub p99_delta_bps: i64,
    /// Max delta in basis points.
    pub max_delta_bps: i64,
    /// Peak memory delta in basis points.
    pub peak_mem_delta_bps: i64,
    /// Detailed P50 comparison.
    pub p50_us: MetricFieldComparison,
    /// Detailed P95 comparison.
    pub p95_us: MetricFieldComparison,
    /// Detailed P99 comparison.
    pub p99_us: MetricFieldComparison,
    /// Detailed Max comparison.
    pub max_us: MetricFieldComparison,
    /// Detailed peak memory comparison.
    pub peak_mem_bytes: MetricFieldComparison,
    /// True when any gated field was exempted by the noise floor.
    pub noise_floor_exempt: bool,
    /// True when any gated field regressed.
    pub regressed: bool,
    /// Human-readable reasons for regression on this metric.
    pub regression_reasons: Vec<String>,
}

/// Full deterministic evaluation report for `hub perf-gate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerfGateReport {
    /// Schema version string.
    pub schema_version: String,
    /// Effective policy used for evaluation.
    pub policy: PerfGatePolicy,
    /// Per-metric comparisons sorted canonically by metric name.
    pub comparisons: BTreeMap<String, PerfMetricComparison>,
    /// Baseline metrics absent from the candidate snapshot.
    pub missing_metrics: Vec<String>,
    /// Candidate metrics not present in the baseline snapshot.
    pub added_metrics: Vec<String>,
    /// Overall verdict enum.
    pub exit: PerfGateExit,
    /// Numeric exit code (`0`, `183`, or `184`).
    pub exit_code: u8,
    /// True iff `exit == PerfGateExit::Pass`.
    pub passed: bool,
    /// Number of metrics with at least one regressed field.
    pub regression_count: usize,
    /// Number of baseline metrics missing from candidate.
    pub missing_count: usize,
    /// Hex-encoded BLAKE3 state hash of this report.
    pub state_hash_hex: String,
}

impl PerfGateReport {
    /// Computes the domain-isolated BLAKE3 state hash of this report.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(PERF_GATE_STATE_HASH_DOMAIN);
        hasher.write_str(&self.schema_version);
        hash_policy(&mut hasher, &self.policy);
        hasher.write_u64(self.comparisons.len() as u64);
        for (name, cmp) in &self.comparisons {
            hasher.write_str(name);
            hash_field_comparison(&mut hasher, &cmp.p50_us);
            hash_field_comparison(&mut hasher, &cmp.p95_us);
            hash_field_comparison(&mut hasher, &cmp.p99_us);
            hash_field_comparison(&mut hasher, &cmp.max_us);
            hash_field_comparison(&mut hasher, &cmp.peak_mem_bytes);
            hasher.write_bool(cmp.noise_floor_exempt);
            hasher.write_bool(cmp.regressed);
            hasher.write_u64(cmp.regression_reasons.len() as u64);
            for reason in &cmp.regression_reasons {
                hasher.write_str(reason);
            }
        }
        hasher.write_u64(self.missing_metrics.len() as u64);
        for name in &self.missing_metrics {
            hasher.write_str(name);
        }
        hasher.write_u64(self.added_metrics.len() as u64);
        for name in &self.added_metrics {
            hasher.write_str(name);
        }
        hasher.write_u32(u32::from(self.exit_code));
        hasher.write_bool(self.passed);
        hasher.finalize()
    }

    /// Renders this report as canonical pretty-printed JSON.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let comparisons_json = self
            .comparisons
            .iter()
            .map(|(name, cmp)| (name.clone(), metric_comparison_to_json(cmp)))
            .collect::<BTreeMap<_, _>>();

        let root = JsonValue::object([
            (
                "schema_version",
                JsonValue::string(self.schema_version.clone()),
            ),
            ("verdict", JsonValue::string(self.exit.as_str())),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code))),
            ("passed", JsonValue::Bool(self.passed)),
            ("regression_count", JsonValue::usize(self.regression_count)),
            ("missing_count", JsonValue::usize(self.missing_count)),
            ("state_hash", JsonValue::string(self.state_hash_hex.clone())),
            ("policy", policy_to_json(&self.policy)),
            ("comparisons", JsonValue::Object(comparisons_json)),
            (
                "missing_metrics",
                JsonValue::Array(
                    self.missing_metrics
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            ),
            (
                "added_metrics",
                JsonValue::Array(
                    self.added_metrics
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            ),
        ]);
        root.to_pretty_string()
    }

    /// Renders this report as a concise deterministic text summary.
    #[must_use]
    pub fn to_text_string(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "perf-gate: verdict={} exit_code={} metrics={} regressions={} missing={} state_hash={}",
            self.exit.as_str(),
            self.exit_code,
            self.comparisons.len(),
            self.regression_count,
            self.missing_count,
            self.state_hash_hex,
        );
        for name in &self.missing_metrics {
            let _ = writeln!(out, "  MISSING metric={name}");
        }
        for (name, cmp) in &self.comparisons {
            let status = if cmp.regressed {
                "REGRESSED"
            } else if cmp.noise_floor_exempt {
                "EXEMPT"
            } else {
                "OK"
            };
            let _ = writeln!(
                out,
                "  {status} metric={name} p50_bps={} p95_bps={} p99_bps={} max_bps={} mem_bps={}",
                cmp.p50_delta_bps,
                cmp.p95_delta_bps,
                cmp.p99_delta_bps,
                cmp.max_delta_bps,
                cmp.peak_mem_delta_bps,
            );
            for reason in &cmp.regression_reasons {
                let _ = writeln!(out, "    reason: {reason}");
            }
        }
        out.trim_end().to_owned()
    }

    /// Renders this report in the requested output format.
    #[must_use]
    pub fn render(&self, format: PerfGateOutputFormat) -> String {
        match format {
            PerfGateOutputFormat::Json => self.to_json_string(),
            PerfGateOutputFormat::Text => self.to_text_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PerfGateRunnerSnapshot {
    policy: PerfGatePolicy,
    last_report: Option<PerfGateReport>,
    last_state_hash: [u8; 32],
    evaluation_count: u64,
}

/// Resettable, zero-global-state runner for `perf_regression_gate_cli` that
/// implements [`PieParticipant`] for deterministic lifecycle reset.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PerfGateRunner {
    policy: PerfGatePolicy,
    last_report: Option<PerfGateReport>,
    last_state_hash: [u8; 32],
    evaluation_count: u64,
    snapshot: Option<PerfGateRunnerSnapshot>,
}

impl PerfGateRunner {
    /// Creates a new runner with the supplied policy.
    #[must_use]
    pub fn new(policy: PerfGatePolicy) -> Self {
        Self {
            policy,
            ..Self::default()
        }
    }

    /// Returns the active tolerance policy.
    #[must_use]
    pub fn policy(&self) -> &PerfGatePolicy {
        &self.policy
    }

    /// Returns the most recent report produced by this runner, if any.
    #[must_use]
    pub fn last_report(&self) -> Option<&PerfGateReport> {
        self.last_report.as_ref()
    }

    /// Returns how many evaluations this runner has performed since creation or reset.
    #[must_use]
    pub fn evaluation_count(&self) -> u64 {
        self.evaluation_count
    }

    /// Evaluates candidate against baseline using the runner's policy and
    /// records the report and state hash locally (no global statics).
    pub fn evaluate(
        &mut self,
        baseline: &PerfSnapshot,
        candidate: &PerfSnapshot,
    ) -> PerfGateReport {
        let report = evaluate_perf_gate(baseline, candidate, &self.policy);
        self.last_state_hash = report.state_hash();
        self.evaluation_count = self.evaluation_count.saturating_add(1);
        self.last_report = Some(report.clone());
        report
    }

    /// Explicitly resets the runner back to its clean default state.
    pub fn reset(&mut self) {
        self.reset_pie_state();
    }
}

impl PieParticipant for PerfGateRunner {
    fn participant_name(&self) -> &'static str {
        "perf_regression_gate_cli"
    }

    fn capture_pie_snapshot(&mut self) {
        self.snapshot = Some(PerfGateRunnerSnapshot {
            policy: self.policy.clone(),
            last_report: self.last_report.clone(),
            last_state_hash: self.last_state_hash,
            evaluation_count: self.evaluation_count,
        });
    }

    fn reset_pie_state(&mut self) {
        self.policy = PerfGatePolicy::default();
        self.last_report = None;
        self.last_state_hash = [0u8; 32];
        self.evaluation_count = 0;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snap) = self.snapshot.clone() {
            self.policy = snap.policy;
            self.last_report = snap.last_report;
            self.last_state_hash = snap.last_state_hash;
            self.evaluation_count = snap.evaluation_count;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(PERF_GATE_STATE_HASH_DOMAIN);
        hasher.write_str("runner");
        hash_policy(&mut hasher, &self.policy);
        hasher.write_u64(self.evaluation_count);
        hasher.write_bytes(&self.last_state_hash);
        hasher.write_bool(self.last_report.is_some());
        hasher.finalize()
    }
}

/// Evaluates `candidate` against `baseline` under `policy` using pure integer
/// basis-point arithmetic.
#[must_use]
pub fn evaluate_perf_gate(
    baseline: &PerfSnapshot,
    candidate: &PerfSnapshot,
    policy: &PerfGatePolicy,
) -> PerfGateReport {
    let mut comparisons = BTreeMap::new();
    let mut missing_metrics = Vec::new();
    let mut added_metrics = Vec::new();
    let mut regression_count = 0usize;

    for (name, base_sample) in &baseline.metrics {
        let Some(cand_sample) = candidate.metrics.get(name) else {
            missing_metrics.push(name.clone());
            continue;
        };

        let cmp = compare_sample(base_sample, cand_sample, policy);
        if cmp.regressed {
            regression_count = regression_count.saturating_add(1);
        }
        comparisons.insert(name.clone(), cmp);
    }

    for name in candidate.metrics.keys() {
        if !baseline.metrics.contains_key(name) {
            added_metrics.push(name.clone());
        }
    }

    let missing_count = missing_metrics.len();
    let exit = if policy.fail_on_missing_metric && missing_count > 0 {
        PerfGateExit::SchemaOrBaselineMismatch
    } else if regression_count > 0 {
        PerfGateExit::RegressionDetected
    } else {
        PerfGateExit::Pass
    };

    let exit_code = exit.code();
    let passed = exit == PerfGateExit::Pass;

    let mut report = PerfGateReport {
        schema_version: PERF_GATE_SCHEMA_VERSION.to_owned(),
        policy: policy.clone(),
        comparisons,
        missing_metrics,
        added_metrics,
        exit,
        exit_code,
        passed,
        regression_count,
        missing_count,
        state_hash_hex: String::new(),
    };
    let digest = report.state_hash();
    report.state_hash_hex = hash_to_hex(&digest);
    report
}

/// Computes pure integer basis-point delta `((candidate - baseline) * 10_000) / baseline`.
///
/// For `baseline == 0 && candidate > 0`, returns `i64::MAX` without dividing by zero.
/// For `baseline == 0 && candidate == 0`, returns `0`.
#[must_use]
pub fn compute_delta_bps(baseline: u64, candidate: u64) -> i64 {
    if candidate == baseline {
        return 0;
    }
    if baseline == 0 {
        return i64::MAX;
    }
    let base = u128::from(baseline);
    let cand = u128::from(candidate);
    if cand > base {
        let diff = cand - base;
        let bps = diff.saturating_mul(10_000) / base;
        i64::try_from(bps).unwrap_or(i64::MAX)
    } else {
        let diff = base - cand;
        let bps = diff.saturating_mul(10_000) / base;
        let mag = i64::try_from(bps).unwrap_or(i64::MAX);
        mag.saturating_neg()
    }
}

fn compare_sample(
    base: &PerfMetricSample,
    cand: &PerfMetricSample,
    policy: &PerfGatePolicy,
) -> PerfMetricComparison {
    let p50_us = compare_field("p50_us", base.p50_us, cand.p50_us, None, 0, false);
    let p95_us = compare_field(
        "p95_us",
        base.p95_us,
        cand.p95_us,
        Some(policy.max_p95_regression_bps),
        policy.absolute_noise_floor_us,
        true,
    );
    let p99_us = compare_field(
        "p99_us",
        base.p99_us,
        cand.p99_us,
        Some(policy.max_p99_regression_bps),
        policy.absolute_noise_floor_us,
        true,
    );
    let max_us = compare_field("max_us", base.max_us, cand.max_us, None, 0, false);
    let peak_mem_bytes = compare_field(
        "peak_mem_bytes",
        base.peak_mem_bytes,
        cand.peak_mem_bytes,
        Some(policy.max_mem_regression_bps),
        0,
        false,
    );

    let mut regression_reasons = Vec::new();
    for field in [&p95_us, &p99_us, &peak_mem_bytes] {
        if field.regressed {
            if field.zero_baseline_regression {
                regression_reasons.push(format!(
                    "{}: zero baseline regressed to {} (noise_floor_exempt=false)",
                    field.field, field.candidate
                ));
            } else {
                regression_reasons.push(format!(
                    "{}: {} -> {} (delta_bps={} > threshold_bps={})",
                    field.field,
                    field.baseline,
                    field.candidate,
                    field.delta_bps,
                    field.threshold_bps.unwrap_or(0)
                ));
            }
        }
    }

    let noise_floor_exempt = p95_us.noise_floor_exempt || p99_us.noise_floor_exempt;
    let regressed = p95_us.regressed || p99_us.regressed || peak_mem_bytes.regressed;

    PerfMetricComparison {
        name: base.name.clone(),
        p50_delta_bps: p50_us.delta_bps,
        p95_delta_bps: p95_us.delta_bps,
        p99_delta_bps: p99_us.delta_bps,
        max_delta_bps: max_us.delta_bps,
        peak_mem_delta_bps: peak_mem_bytes.delta_bps,
        p50_us,
        p95_us,
        p99_us,
        max_us,
        peak_mem_bytes,
        noise_floor_exempt,
        regressed,
        regression_reasons,
    }
}

fn compare_field(
    field: &'static str,
    baseline: u64,
    candidate: u64,
    threshold_bps: Option<u32>,
    noise_floor: u64,
    apply_noise_floor: bool,
) -> MetricFieldComparison {
    let delta_abs = i128::from(candidate) - i128::from(baseline);
    let delta_bps = compute_delta_bps(baseline, candidate);

    let Some(limit_bps) = threshold_bps else {
        return MetricFieldComparison {
            field,
            baseline,
            candidate,
            delta_abs,
            delta_bps,
            threshold_bps: None,
            noise_floor_exempt: false,
            regressed: false,
            zero_baseline_regression: false,
        };
    };

    if candidate <= baseline {
        return MetricFieldComparison {
            field,
            baseline,
            candidate,
            delta_abs,
            delta_bps,
            threshold_bps: Some(limit_bps),
            noise_floor_exempt: false,
            regressed: false,
            zero_baseline_regression: false,
        };
    }

    let diff_u64 = candidate - baseline;
    if apply_noise_floor && diff_u64 <= noise_floor {
        return MetricFieldComparison {
            field,
            baseline,
            candidate,
            delta_abs,
            delta_bps,
            threshold_bps: Some(limit_bps),
            noise_floor_exempt: true,
            regressed: false,
            zero_baseline_regression: false,
        };
    }

    if baseline == 0 {
        return MetricFieldComparison {
            field,
            baseline,
            candidate,
            delta_abs,
            delta_bps: i64::MAX,
            threshold_bps: Some(limit_bps),
            noise_floor_exempt: false,
            regressed: true,
            zero_baseline_regression: true,
        };
    }

    let lhs = u128::from(diff_u64).saturating_mul(10_000);
    let rhs = u128::from(limit_bps).saturating_mul(u128::from(baseline));
    let regressed = lhs > rhs;

    MetricFieldComparison {
        field,
        baseline,
        candidate,
        delta_abs,
        delta_bps,
        threshold_bps: Some(limit_bps),
        noise_floor_exempt: false,
        regressed,
        zero_baseline_regression: false,
    }
}

/// Parses a JSON string into a [`PerfSnapshot`].
///
/// Errors distinguish malformed JSON (`InvalidInput`, exit `185`) from
/// incompatible schema version or missing required fields (`SchemaOrBaselineMismatch`, exit `184`).
pub fn parse_snapshot_json(input: &str) -> Result<PerfSnapshot, (PerfGateExit, String)> {
    let parsed = ParsedJson::parse(input)
        .map_err(|err| (PerfGateExit::InvalidInput, format!("invalid JSON: {err}")))?;
    let obj = parsed.as_object().map_err(|err| {
        (
            PerfGateExit::InvalidInput,
            format!("snapshot root must be an object: {err}"),
        )
    })?;

    let schema_version = match obj.get("schema_version") {
        Some(v) => v.as_str().map_err(|err| {
            (
                PerfGateExit::SchemaOrBaselineMismatch,
                format!("schema_version must be a string: {err}"),
            )
        })?,
        None => {
            return Err((
                PerfGateExit::SchemaOrBaselineMismatch,
                "missing required field 'schema_version'".to_owned(),
            ));
        }
    };

    if schema_version != PERF_GATE_SCHEMA_VERSION {
        return Err((
            PerfGateExit::SchemaOrBaselineMismatch,
            format!(
                "incompatible schema_version '{schema_version}', expected '{PERF_GATE_SCHEMA_VERSION}'"
            ),
        ));
    }

    let metrics_val = obj.get("metrics").ok_or_else(|| {
        (
            PerfGateExit::SchemaOrBaselineMismatch,
            "missing required field 'metrics'".to_owned(),
        )
    })?;

    let mut metrics = BTreeMap::new();
    match metrics_val {
        ParsedJson::Object(map) => {
            if map.len() > MAX_PERF_GATE_METRICS {
                return Err((
                    PerfGateExit::InvalidInput,
                    format!(
                        "metrics count {} exceeds limit {MAX_PERF_GATE_METRICS}",
                        map.len()
                    ),
                ));
            }
            for (key, sample_val) in map {
                let sample = parse_metric_sample(Some(key.as_str()), sample_val)?;
                metrics.insert(sample.name.clone(), sample);
            }
        }
        ParsedJson::Array(items) => {
            if items.len() > MAX_PERF_GATE_METRICS {
                return Err((
                    PerfGateExit::InvalidInput,
                    format!(
                        "metrics count {} exceeds limit {MAX_PERF_GATE_METRICS}",
                        items.len()
                    ),
                ));
            }
            for item in items {
                let sample = parse_metric_sample(None, item)?;
                if metrics.contains_key(&sample.name) {
                    return Err((
                        PerfGateExit::SchemaOrBaselineMismatch,
                        format!("duplicate metric name '{}'", sample.name),
                    ));
                }
                metrics.insert(sample.name.clone(), sample);
            }
        }
        _ => {
            return Err((
                PerfGateExit::SchemaOrBaselineMismatch,
                "field 'metrics' must be an object or array".to_owned(),
            ));
        }
    }

    Ok(PerfSnapshot {
        schema_version: schema_version.to_owned(),
        metrics,
    })
}

fn parse_metric_sample(
    key_name: Option<&str>,
    val: &ParsedJson,
) -> Result<PerfMetricSample, (PerfGateExit, String)> {
    let obj = val.as_object().map_err(|err| {
        (
            PerfGateExit::InvalidInput,
            format!("metric sample must be an object: {err}"),
        )
    })?;

    let name = match (key_name, obj.get("name")) {
        (Some(k), None) => k.to_owned(),
        (_, Some(v)) => v
            .as_str()
            .map_err(|err| {
                (
                    PerfGateExit::SchemaOrBaselineMismatch,
                    format!("metric 'name' must be a string: {err}"),
                )
            })?
            .to_owned(),
        (None, None) => {
            return Err((
                PerfGateExit::SchemaOrBaselineMismatch,
                "metric sample in array is missing required field 'name'".to_owned(),
            ));
        }
    };

    if name.trim().is_empty() {
        return Err((
            PerfGateExit::SchemaOrBaselineMismatch,
            "metric 'name' must not be empty".to_owned(),
        ));
    }

    let p50_us = read_required_u64(obj, "p50_us", &name)?;
    let p95_us = read_required_u64(obj, "p95_us", &name)?;
    let p99_us = read_required_u64(obj, "p99_us", &name)?;
    let max_us = read_required_u64(obj, "max_us", &name)?;
    let peak_mem_bytes = read_required_u64(obj, "peak_mem_bytes", &name)?;

    Ok(PerfMetricSample {
        name,
        p50_us,
        p95_us,
        p99_us,
        max_us,
        peak_mem_bytes,
    })
}

fn read_required_u64(
    obj: &BTreeMap<String, ParsedJson>,
    field: &str,
    metric_name: &str,
) -> Result<u64, (PerfGateExit, String)> {
    let val = obj.get(field).ok_or_else(|| {
        (
            PerfGateExit::SchemaOrBaselineMismatch,
            format!("metric '{metric_name}' missing required field '{field}'"),
        )
    })?;
    val.as_u64().map_err(|err| {
        (
            PerfGateExit::InvalidInput,
            format!("metric '{metric_name}' field '{field}' must be an unsigned integer: {err}"),
        )
    })
}

/// Parses a JSON string into a [`PerfGatePolicy`], using defaults for omitted fields.
pub fn parse_policy_json(input: &str) -> Result<PerfGatePolicy, (PerfGateExit, String)> {
    let parsed = ParsedJson::parse(input).map_err(|err| {
        (
            PerfGateExit::InvalidInput,
            format!("invalid policy JSON: {err}"),
        )
    })?;
    let obj = parsed.as_object().map_err(|err| {
        (
            PerfGateExit::InvalidInput,
            format!("policy root must be an object: {err}"),
        )
    })?;

    if let Some(version_val) = obj.get("schema_version") {
        let version = version_val.as_str().map_err(|err| {
            (
                PerfGateExit::SchemaOrBaselineMismatch,
                format!("policy schema_version must be a string: {err}"),
            )
        })?;
        if version != PERF_GATE_SCHEMA_VERSION {
            return Err((
                PerfGateExit::SchemaOrBaselineMismatch,
                format!(
                    "incompatible policy schema_version '{version}', expected '{PERF_GATE_SCHEMA_VERSION}'"
                ),
            ));
        }
    }

    let mut policy = PerfGatePolicy::default();
    if let Some(v) = obj.get("max_p95_regression_bps") {
        let raw = v.as_u64().map_err(|err| {
            (
                PerfGateExit::InvalidInput,
                format!("max_p95_regression_bps must be u32: {err}"),
            )
        })?;
        policy.max_p95_regression_bps = u32::try_from(raw).map_err(|_| {
            (
                PerfGateExit::InvalidInput,
                "max_p95_regression_bps overflows u32".to_owned(),
            )
        })?;
    }
    if let Some(v) = obj.get("max_p99_regression_bps") {
        let raw = v.as_u64().map_err(|err| {
            (
                PerfGateExit::InvalidInput,
                format!("max_p99_regression_bps must be u32: {err}"),
            )
        })?;
        policy.max_p99_regression_bps = u32::try_from(raw).map_err(|_| {
            (
                PerfGateExit::InvalidInput,
                "max_p99_regression_bps overflows u32".to_owned(),
            )
        })?;
    }
    if let Some(v) = obj.get("max_mem_regression_bps") {
        let raw = v.as_u64().map_err(|err| {
            (
                PerfGateExit::InvalidInput,
                format!("max_mem_regression_bps must be u32: {err}"),
            )
        })?;
        policy.max_mem_regression_bps = u32::try_from(raw).map_err(|_| {
            (
                PerfGateExit::InvalidInput,
                "max_mem_regression_bps overflows u32".to_owned(),
            )
        })?;
    }
    if let Some(v) = obj.get("absolute_noise_floor_us") {
        policy.absolute_noise_floor_us = v.as_u64().map_err(|err| {
            (
                PerfGateExit::InvalidInput,
                format!("absolute_noise_floor_us must be u64: {err}"),
            )
        })?;
    }
    if let Some(v) = obj.get("fail_on_missing_metric") {
        policy.fail_on_missing_metric = v.as_bool().map_err(|err| {
            (
                PerfGateExit::InvalidInput,
                format!("fail_on_missing_metric must be bool: {err}"),
            )
        })?;
    }

    Ok(policy)
}

/// Evaluates baseline and candidate JSON files on disk.
pub fn evaluate_perf_gate_paths(
    baseline_path: &Path,
    candidate_path: &Path,
    policy_path: Option<&Path>,
) -> Result<PerfGateReport, (PerfGateExit, String)> {
    let base_text = read_bounded_utf8(baseline_path, "baseline")?;
    let cand_text = read_bounded_utf8(candidate_path, "candidate")?;
    let policy = match policy_path {
        Some(path) => {
            let text = read_bounded_utf8(path, "policy")?;
            parse_policy_json(&text)?
        }
        None => PerfGatePolicy::default(),
    };
    let baseline = parse_snapshot_json(&base_text)?;
    let candidate = parse_snapshot_json(&cand_text)?;
    let mut runner = PerfGateRunner::new(policy);
    Ok(runner.evaluate(&baseline, &candidate))
}

/// Returns usage text for `unbound-engine-hub perf-gate`.
#[must_use]
pub fn perf_gate_usage_text() -> String {
    [
        "Usage:",
        "  unbound-engine-hub perf-gate <baseline.json> <candidate.json> [--policy <path>] [--format json|text] [--json]",
        "",
        "Exit codes:",
        "  0    Pass (all checked metrics within tolerance)",
        "  183  RegressionDetected (performance or memory regression exceeded threshold)",
        "  184  SchemaOrBaselineMismatch (missing required metric or incompatible schema_version)",
        "  185  InvalidInput (unreadable file, malformed JSON, or invalid CLI arguments)",
    ]
    .join("\n")
}

/// Entry point invoked by `run_hub_args` for the `perf-gate` subcommand.
pub(crate) fn run_perf_gate(args: &[String]) -> Result<String, HubError> {
    let mut format = PerfGateOutputFormat::Json;
    let mut policy_path: Option<String> = None;
    let mut baseline_flag: Option<String> = None;
    let mut candidate_flag: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "-h" | "--help" => return Ok(perf_gate_usage_text()),
            "--json" => format = PerfGateOutputFormat::Json,
            "--format" => {
                let Some(raw) = args.get(idx + 1) else {
                    return Err(invalid_input_error(
                        format,
                        "PERF_GATE_MISSING_FORMAT_VALUE",
                        "missing value for --format (expected 'json' or 'text')",
                    ));
                };
                format = match raw.as_str() {
                    "json" => PerfGateOutputFormat::Json,
                    "text" => PerfGateOutputFormat::Text,
                    other => {
                        return Err(invalid_input_error(
                            format,
                            "PERF_GATE_INVALID_FORMAT",
                            &format!("unsupported --format '{other}' (expected 'json' or 'text')"),
                        ));
                    }
                };
                idx += 2;
                continue;
            }
            "--policy" => {
                let Some(raw) = args.get(idx + 1) else {
                    return Err(invalid_input_error(
                        format,
                        "PERF_GATE_MISSING_POLICY_PATH",
                        "missing value for --policy",
                    ));
                };
                policy_path = Some(raw.clone());
                idx += 2;
                continue;
            }
            "--baseline" => {
                let Some(raw) = args.get(idx + 1) else {
                    return Err(invalid_input_error(
                        format,
                        "PERF_GATE_MISSING_BASELINE_PATH",
                        "missing value for --baseline",
                    ));
                };
                baseline_flag = Some(raw.clone());
                idx += 2;
                continue;
            }
            "--candidate" => {
                let Some(raw) = args.get(idx + 1) else {
                    return Err(invalid_input_error(
                        format,
                        "PERF_GATE_MISSING_CANDIDATE_PATH",
                        "missing value for --candidate",
                    ));
                };
                candidate_flag = Some(raw.clone());
                idx += 2;
                continue;
            }
            other if other.starts_with('-') => {
                return Err(invalid_input_error(
                    format,
                    "PERF_GATE_UNKNOWN_FLAG",
                    &format!("unknown flag '{other}'"),
                ));
            }
            other => {
                positional.push(other.to_owned());
            }
        }
        idx += 1;
    }

    let baseline_str = baseline_flag
        .or_else(|| positional.first().cloned())
        .ok_or_else(|| {
            invalid_input_error(
                format,
                "PERF_GATE_MISSING_BASELINE",
                "missing required <baseline.json> argument",
            )
        })?;
    let candidate_str = candidate_flag
        .or_else(|| positional.get(1).cloned())
        .ok_or_else(|| {
            invalid_input_error(
                format,
                "PERF_GATE_MISSING_CANDIDATE",
                "missing required <candidate.json> argument",
            )
        })?;

    if positional.len() > 2 {
        return Err(invalid_input_error(
            format,
            "PERF_GATE_EXTRA_ARGS",
            "unexpected extra positional arguments",
        ));
    }

    let report = match evaluate_perf_gate_paths(
        Path::new(&baseline_str),
        Path::new(&candidate_str),
        policy_path.as_deref().map(Path::new),
    ) {
        Ok(report) => report,
        Err((PerfGateExit::SchemaOrBaselineMismatch, msg)) => {
            return Err(HubError::PerfGateSchemaMismatch {
                code: "PERF_GATE_SCHEMA_MISMATCH",
                report: render_error(
                    format,
                    "PERF_GATE_SCHEMA_MISMATCH",
                    &msg,
                    EXIT_PERF_GATE_SCHEMA_MISMATCH,
                ),
            });
        }
        Err((_, msg)) => {
            return Err(invalid_input_error(format, "PERF_GATE_INVALID_INPUT", &msg));
        }
    };

    let rendered = report.render(format);
    match report.exit {
        PerfGateExit::Pass => Ok(rendered),
        PerfGateExit::RegressionDetected => Err(HubError::PerfGateRegression {
            code: "PERF_GATE_REGRESSION_DETECTED",
            report: rendered,
        }),
        PerfGateExit::SchemaOrBaselineMismatch => Err(HubError::PerfGateSchemaMismatch {
            code: "PERF_GATE_MISSING_METRIC",
            report: rendered,
        }),
        PerfGateExit::InvalidInput => Err(HubError::PerfGateInvalidInput {
            code: "PERF_GATE_INVALID_INPUT",
            report: rendered,
        }),
    }
}

fn read_bounded_utf8(path: &Path, label: &str) -> Result<String, (PerfGateExit, String)> {
    let meta = fs::metadata(path).map_err(|err| {
        (
            PerfGateExit::InvalidInput,
            format!("failed to stat {label} file '{}': {err}", path.display()),
        )
    })?;
    if meta.len() > MAX_PERF_GATE_FILE_BYTES {
        return Err((
            PerfGateExit::InvalidInput,
            format!(
                "{label} file '{}' size {} exceeds limit {MAX_PERF_GATE_FILE_BYTES}",
                path.display(),
                meta.len()
            ),
        ));
    }
    fs::read_to_string(path).map_err(|err| {
        (
            PerfGateExit::InvalidInput,
            format!("failed to read {label} file '{}': {err}", path.display()),
        )
    })
}

fn invalid_input_error(
    format: PerfGateOutputFormat,
    code: &'static str,
    message: &str,
) -> HubError {
    HubError::PerfGateInvalidInput {
        code,
        report: render_error(format, code, message, EXIT_PERF_GATE_INVALID_INPUT),
    }
}

fn render_error(format: PerfGateOutputFormat, code: &str, message: &str, exit_code: u8) -> String {
    match format {
        PerfGateOutputFormat::Json => JsonValue::object([
            (
                "schema_version",
                JsonValue::string(PERF_GATE_SCHEMA_VERSION),
            ),
            ("verdict", JsonValue::string("error")),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("passed", JsonValue::Bool(false)),
            ("message", JsonValue::string(message)),
        ])
        .to_pretty_string(),
        PerfGateOutputFormat::Text => {
            format!("perf-gate: error code={code} exit_code={exit_code} message={message}")
        }
    }
}

fn hash_policy(hasher: &mut Blake3Hasher, policy: &PerfGatePolicy) {
    hasher.write_u32(policy.max_p95_regression_bps);
    hasher.write_u32(policy.max_p99_regression_bps);
    hasher.write_u32(policy.max_mem_regression_bps);
    hasher.write_u64(policy.absolute_noise_floor_us);
    hasher.write_bool(policy.fail_on_missing_metric);
}

fn hash_field_comparison(hasher: &mut Blake3Hasher, cmp: &MetricFieldComparison) {
    hasher.write_str(cmp.field);
    hasher.write_u64(cmp.baseline);
    hasher.write_u64(cmp.candidate);
    hasher.write_bytes(&cmp.delta_abs.to_le_bytes());
    hasher.write_i64(cmp.delta_bps);
    match cmp.threshold_bps {
        Some(t) => {
            hasher.write_bool(true);
            hasher.write_u32(t);
        }
        None => hasher.write_bool(false),
    }
    hasher.write_bool(cmp.noise_floor_exempt);
    hasher.write_bool(cmp.regressed);
    hasher.write_bool(cmp.zero_baseline_regression);
}

fn policy_to_json(policy: &PerfGatePolicy) -> JsonValue {
    JsonValue::object([
        (
            "max_p95_regression_bps",
            JsonValue::U64(u64::from(policy.max_p95_regression_bps)),
        ),
        (
            "max_p99_regression_bps",
            JsonValue::U64(u64::from(policy.max_p99_regression_bps)),
        ),
        (
            "max_mem_regression_bps",
            JsonValue::U64(u64::from(policy.max_mem_regression_bps)),
        ),
        (
            "absolute_noise_floor_us",
            JsonValue::U64(policy.absolute_noise_floor_us),
        ),
        (
            "fail_on_missing_metric",
            JsonValue::Bool(policy.fail_on_missing_metric),
        ),
    ])
}

fn field_comparison_to_json(cmp: &MetricFieldComparison) -> JsonValue {
    let threshold_val = match cmp.threshold_bps {
        Some(t) => JsonValue::U64(u64::from(t)),
        None => JsonValue::Null,
    };
    JsonValue::object([
        ("baseline", JsonValue::U64(cmp.baseline)),
        ("candidate", JsonValue::U64(cmp.candidate)),
        ("delta_abs", JsonValue::string(cmp.delta_abs.to_string())),
        ("delta_bps", JsonValue::I64(cmp.delta_bps)),
        ("threshold_bps", threshold_val),
        (
            "noise_floor_exempt",
            JsonValue::Bool(cmp.noise_floor_exempt),
        ),
        ("regressed", JsonValue::Bool(cmp.regressed)),
        (
            "zero_baseline_regression",
            JsonValue::Bool(cmp.zero_baseline_regression),
        ),
    ])
}

fn metric_comparison_to_json(cmp: &PerfMetricComparison) -> JsonValue {
    JsonValue::object([
        ("name", JsonValue::string(cmp.name.clone())),
        ("p50_delta_bps", JsonValue::I64(cmp.p50_delta_bps)),
        ("p95_delta_bps", JsonValue::I64(cmp.p95_delta_bps)),
        ("p99_delta_bps", JsonValue::I64(cmp.p99_delta_bps)),
        ("max_delta_bps", JsonValue::I64(cmp.max_delta_bps)),
        ("peak_mem_delta_bps", JsonValue::I64(cmp.peak_mem_delta_bps)),
        ("p50_us", field_comparison_to_json(&cmp.p50_us)),
        ("p95_us", field_comparison_to_json(&cmp.p95_us)),
        ("p99_us", field_comparison_to_json(&cmp.p99_us)),
        ("max_us", field_comparison_to_json(&cmp.max_us)),
        (
            "peak_mem_bytes",
            field_comparison_to_json(&cmp.peak_mem_bytes),
        ),
        (
            "noise_floor_exempt",
            JsonValue::Bool(cmp.noise_floor_exempt),
        ),
        ("regressed", JsonValue::Bool(cmp.regressed)),
        (
            "regression_reasons",
            JsonValue::Array(
                cmp.regression_reasons
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        ),
    ])
}
