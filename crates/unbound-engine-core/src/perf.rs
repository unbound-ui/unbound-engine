use std::error::Error;
use std::fmt;

pub const DEFAULT_WARN_REGRESSION_PCT: u32 = 25;

pub const DEFAULT_FAIL_REGRESSION_PCT: u32 = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PerfPercentiles {
    pub sample_count: usize,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SimPerfRecorder {
    samples_us: Vec<u64>,
}

impl SimPerfRecorder {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            samples_us: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            samples_us: Vec::with_capacity(capacity),
        }
    }

    pub fn record_sample_us(&mut self, elapsed_us: u64) {
        self.samples_us.push(elapsed_us);
    }

    #[must_use]
    pub fn sample_count(&self) -> usize {
        self.samples_us.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples_us.is_empty()
    }

    #[must_use]
    pub fn samples(&self) -> &[u64] {
        &self.samples_us
    }

    pub fn clear(&mut self) {
        self.samples_us.clear();
    }

    #[must_use]
    pub fn percentiles(&self) -> PerfPercentiles {
        let count = self.samples_us.len();
        if count == 0 {
            return PerfPercentiles::default();
        }

        let mut sorted = self.samples_us.clone();
        sorted.sort_unstable();

        PerfPercentiles {
            sample_count: count,
            p50_us: nearest_rank(&sorted, 50),
            p95_us: nearest_rank(&sorted, 95),
            p99_us: nearest_rank(&sorted, 99),
            max_us: sorted[count - 1],
        }
    }
}

fn nearest_rank(sorted: &[u64], percentile: usize) -> u64 {
    let count = sorted.len();
    debug_assert!(count > 0);
    let rank = ((count as u128) * (percentile as u128)).div_ceil(100) as usize;
    let index = rank.saturating_sub(1).min(count - 1);
    sorted[index]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerfBudgetBaseline {
    pub metric_name: String,
    pub baseline_p95_us: u64,
    pub hard_max_p95_us: u64,
    pub warn_regression_pct: u32,
    pub fail_regression_pct: u32,
}

impl Default for PerfBudgetBaseline {
    fn default() -> Self {
        Self {
            metric_name: String::new(),
            baseline_p95_us: 0,
            hard_max_p95_us: 0,
            warn_regression_pct: DEFAULT_WARN_REGRESSION_PCT,
            fail_regression_pct: DEFAULT_FAIL_REGRESSION_PCT,
        }
    }
}

impl PerfBudgetBaseline {
    #[must_use]
    pub fn new(metric_name: impl Into<String>, baseline_p95_us: u64, hard_max_p95_us: u64) -> Self {
        Self {
            metric_name: metric_name.into(),
            baseline_p95_us,
            hard_max_p95_us,
            warn_regression_pct: DEFAULT_WARN_REGRESSION_PCT,
            fail_regression_pct: DEFAULT_FAIL_REGRESSION_PCT,
        }
    }

    #[must_use]
    pub fn to_ron_string(&self) -> String {
        let escaped_name = escape_ron_string(&self.metric_name);
        format!(
            "(\n    metric_name: \"{escaped_name}\",\n    baseline_p95_us: {},\n    hard_max_p95_us: {},\n    warn_regression_pct: {},\n    fail_regression_pct: {},\n)\n",
            self.baseline_p95_us,
            self.hard_max_p95_us,
            self.warn_regression_pct,
            self.fail_regression_pct,
        )
    }

    pub fn from_ron_str(input: &str) -> Result<Self, PerfBaselineParseError> {
        let mut parser = RonParser::new(input);
        parser.parse_baseline()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerfBaselineParseError {
    message: String,
}

impl PerfBaselineParseError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for PerfBaselineParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for PerfBaselineParseError {}

#[derive(Debug, Clone, PartialEq)]
pub enum BudgetVerdict {
    Pass,
    Warn { regression_pct: f64 },
    Fail { reason: String },
}

impl BudgetVerdict {
    #[must_use]
    pub const fn is_pass(&self) -> bool {
        matches!(self, Self::Pass)
    }

    #[must_use]
    pub const fn is_warn(&self) -> bool {
        matches!(self, Self::Warn { .. })
    }

    #[must_use]
    pub const fn is_fail(&self) -> bool {
        matches!(self, Self::Fail { .. })
    }
}

#[must_use]
pub fn evaluate_budget(measured: &PerfPercentiles, baseline: &PerfBudgetBaseline) -> BudgetVerdict {
    if measured.p95_us > baseline.hard_max_p95_us {
        return BudgetVerdict::Fail {
            reason: format!(
                "metric `{}` p95 {}us exceeded hard_max_p95_us {}us",
                baseline.metric_name, measured.p95_us, baseline.hard_max_p95_us
            ),
        };
    }

    if baseline.baseline_p95_us == 0 {
        if measured.p95_us == 0 {
            return BudgetVerdict::Pass;
        }
        return BudgetVerdict::Fail {
            reason: format!(
                "metric `{}` p95 {}us regressed above zero baseline_p95_us",
                baseline.metric_name, measured.p95_us
            ),
        };
    }

    if measured.p95_us <= baseline.baseline_p95_us {
        return BudgetVerdict::Pass;
    }

    let delta = u128::from(measured.p95_us - baseline.baseline_p95_us);
    let base = u128::from(baseline.baseline_p95_us);
    let scaled_delta = delta * 100;
    let regression_pct = (delta as f64) * 100.0 / (base as f64);

    if scaled_delta > base * u128::from(baseline.fail_regression_pct) {
        return BudgetVerdict::Fail {
            reason: format!(
                "metric `{}` p95 {}us regressed by {:.2}% over baseline {}us (fail threshold > {}%)",
                baseline.metric_name,
                measured.p95_us,
                regression_pct,
                baseline.baseline_p95_us,
                baseline.fail_regression_pct
            ),
        };
    }

    if scaled_delta > base * u128::from(baseline.warn_regression_pct) {
        return BudgetVerdict::Warn { regression_pct };
    }

    BudgetVerdict::Pass
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AllocSnapshot {
    pub alloc_count: u64,
    pub alloc_bytes: u64,
}

impl AllocSnapshot {
    #[must_use]
    pub const fn new(alloc_count: u64, alloc_bytes: u64) -> Self {
        Self {
            alloc_count,
            alloc_bytes,
        }
    }

    #[must_use]
    pub const fn delta_since(self, before: Self) -> Self {
        Self {
            alloc_count: self.alloc_count.saturating_sub(before.alloc_count),
            alloc_bytes: self.alloc_bytes.saturating_sub(before.alloc_bytes),
        }
    }

    #[must_use]
    pub fn into_report(
        self,
        label: impl Into<String>,
        max_allowed_allocs: u64,
    ) -> AllocBudgetReport {
        AllocBudgetReport {
            label: label.into(),
            alloc_count: self.alloc_count,
            alloc_bytes: self.alloc_bytes,
            max_allowed_allocs,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocBudgetReport {
    pub label: String,
    pub alloc_count: u64,
    pub alloc_bytes: u64,
    pub max_allowed_allocs: u64,
}

impl AllocBudgetReport {
    #[must_use]
    pub fn new(
        label: impl Into<String>,
        alloc_count: u64,
        alloc_bytes: u64,
        max_allowed_allocs: u64,
    ) -> Self {
        Self {
            label: label.into(),
            alloc_count,
            alloc_bytes,
            max_allowed_allocs,
        }
    }

    #[must_use]
    pub fn from_snapshots(
        label: impl Into<String>,
        before: AllocSnapshot,
        after: AllocSnapshot,
        max_allowed_allocs: u64,
    ) -> Self {
        after
            .delta_since(before)
            .into_report(label, max_allowed_allocs)
    }

    #[must_use]
    pub const fn is_within_budget(&self) -> bool {
        self.alloc_count <= self.max_allowed_allocs
    }
}

fn escape_ron_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

struct RonParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> RonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn remaining(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.remaining().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), PerfBaselineParseError> {
        loop {
            while let Some(ch) = self.peek() {
                if ch.is_whitespace() {
                    let _ = self.bump();
                } else {
                    break;
                }
            }
            if self.remaining().starts_with("//") {
                self.pos += 2;
                while let Some(ch) = self.bump() {
                    if ch == '\n' {
                        break;
                    }
                }
                continue;
            }
            if self.remaining().starts_with("/*") {
                self.pos += 2;
                if let Some(end_offset) = self.remaining().find("*/") {
                    self.pos += end_offset + 2;
                    continue;
                }
                return Err(PerfBaselineParseError::new("unterminated block comment"));
            }
            break;
        }
        Ok(())
    }

    fn parse_ident(&mut self) -> Result<&'a str, PerfBaselineParseError> {
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                let _ = self.bump();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(PerfBaselineParseError::new(format!(
                "expected identifier at byte {}",
                self.pos
            )));
        }
        Ok(&self.src[start..self.pos])
    }

    fn parse_string(&mut self) -> Result<String, PerfBaselineParseError> {
        if self.bump() != Some('"') {
            return Err(PerfBaselineParseError::new(format!(
                "expected string literal at byte {}",
                self.pos
            )));
        }
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    let esc = self.bump().ok_or_else(|| {
                        PerfBaselineParseError::new("unexpected EOF in escape sequence")
                    })?;
                    match esc {
                        '\\' => out.push('\\'),
                        '"' => out.push('"'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        other => {
                            return Err(PerfBaselineParseError::new(format!(
                                "unsupported escape sequence `\\{other}`"
                            )));
                        }
                    }
                }
                c => out.push(c),
            }
        }
        Err(PerfBaselineParseError::new("unterminated string literal"))
    }

    fn parse_u64(&mut self) -> Result<u64, PerfBaselineParseError> {
        let start = self.pos;
        let mut digits = String::new();
        while let Some(ch) = self.peek() {
            if ch.is_ascii_digit() {
                digits.push(ch);
                let _ = self.bump();
            } else if ch == '_' {
                let _ = self.bump();
            } else {
                break;
            }
        }
        if digits.is_empty() {
            return Err(PerfBaselineParseError::new(format!(
                "expected unsigned integer at byte {start}"
            )));
        }
        digits
            .parse::<u64>()
            .map_err(|err| PerfBaselineParseError::new(format!("invalid u64 literal: {err}")))
    }

    fn parse_u32(&mut self) -> Result<u32, PerfBaselineParseError> {
        let value = self.parse_u64()?;
        u32::try_from(value)
            .map_err(|_| PerfBaselineParseError::new(format!("integer {value} exceeds u32::MAX")))
    }

    fn expect_char(&mut self, expected: char) -> Result<(), PerfBaselineParseError> {
        match self.bump() {
            Some(ch) if ch == expected => Ok(()),
            Some(other) => Err(PerfBaselineParseError::new(format!(
                "expected `{expected}`, found `{other}` at byte {}",
                self.pos
            ))),
            None => Err(PerfBaselineParseError::new(format!(
                "expected `{expected}`, found EOF"
            ))),
        }
    }

    fn parse_baseline(&mut self) -> Result<PerfBudgetBaseline, PerfBaselineParseError> {
        self.skip_ws_and_comments()?;
        if let Some(ch) = self.peek()
            && (ch.is_ascii_alphabetic() || ch == '_')
        {
            let name = self.parse_ident()?;
            if name != "PerfBudgetBaseline" {
                return Err(PerfBaselineParseError::new(format!(
                    "unexpected struct name `{name}`"
                )));
            }
            self.skip_ws_and_comments()?;
        }

        self.expect_char('(')?;

        let mut metric_name: Option<String> = None;
        let mut baseline_p95_us: Option<u64> = None;
        let mut hard_max_p95_us: Option<u64> = None;
        let mut warn_regression_pct: Option<u32> = None;
        let mut fail_regression_pct: Option<u32> = None;

        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(')') {
                let _ = self.bump();
                break;
            }

            let field = self.parse_ident()?;
            self.skip_ws_and_comments()?;
            self.expect_char(':')?;
            self.skip_ws_and_comments()?;

            match field {
                "metric_name" => {
                    if metric_name.is_some() {
                        return Err(PerfBaselineParseError::new("duplicate field `metric_name`"));
                    }
                    metric_name = Some(self.parse_string()?);
                }
                "baseline_p95_us" => {
                    if baseline_p95_us.is_some() {
                        return Err(PerfBaselineParseError::new(
                            "duplicate field `baseline_p95_us`",
                        ));
                    }
                    baseline_p95_us = Some(self.parse_u64()?);
                }
                "hard_max_p95_us" => {
                    if hard_max_p95_us.is_some() {
                        return Err(PerfBaselineParseError::new(
                            "duplicate field `hard_max_p95_us`",
                        ));
                    }
                    hard_max_p95_us = Some(self.parse_u64()?);
                }
                "warn_regression_pct" => {
                    if warn_regression_pct.is_some() {
                        return Err(PerfBaselineParseError::new(
                            "duplicate field `warn_regression_pct`",
                        ));
                    }
                    warn_regression_pct = Some(self.parse_u32()?);
                }
                "fail_regression_pct" => {
                    if fail_regression_pct.is_some() {
                        return Err(PerfBaselineParseError::new(
                            "duplicate field `fail_regression_pct`",
                        ));
                    }
                    fail_regression_pct = Some(self.parse_u32()?);
                }
                other => {
                    return Err(PerfBaselineParseError::new(format!(
                        "unknown field `{other}`"
                    )));
                }
            }

            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(',') => {
                    let _ = self.bump();
                }
                Some(')') => {
                    let _ = self.bump();
                    break;
                }
                _ => {
                    return Err(PerfBaselineParseError::new(format!(
                        "expected `,` or `)` at byte {}",
                        self.pos
                    )));
                }
            }
        }

        self.skip_ws_and_comments()?;
        if !self.remaining().is_empty() {
            return Err(PerfBaselineParseError::new(format!(
                "unexpected trailing tokens at byte {}",
                self.pos
            )));
        }

        Ok(PerfBudgetBaseline {
            metric_name: metric_name
                .ok_or_else(|| PerfBaselineParseError::new("missing field `metric_name`"))?,
            baseline_p95_us: baseline_p95_us
                .ok_or_else(|| PerfBaselineParseError::new("missing field `baseline_p95_us`"))?,
            hard_max_p95_us: hard_max_p95_us
                .ok_or_else(|| PerfBaselineParseError::new("missing field `hard_max_p95_us`"))?,
            warn_regression_pct: warn_regression_pct.unwrap_or(DEFAULT_WARN_REGRESSION_PCT),
            fail_regression_pct: fail_regression_pct.unwrap_or(DEFAULT_FAIL_REGRESSION_PCT),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_single_sample_percentiles() {
        let mut recorder = SimPerfRecorder::with_capacity(4);
        assert_eq!(recorder.sample_count(), 0);
        assert!(recorder.is_empty());
        assert_eq!(recorder.percentiles(), PerfPercentiles::default());

        recorder.record_sample_us(420);
        assert_eq!(recorder.sample_count(), 1);
        assert!(!recorder.is_empty());
        assert_eq!(
            recorder.percentiles(),
            PerfPercentiles {
                sample_count: 1,
                p50_us: 420,
                p95_us: 420,
                p99_us: 420,
                max_us: 420,
            }
        );

        recorder.clear();
        assert_eq!(recorder.sample_count(), 0);
        assert_eq!(recorder.percentiles(), PerfPercentiles::default());
    }

    #[test]
    fn ron_defaults_and_named_struct_parsing() {
        let raw = r#"
            // Baseline for swarm step
            PerfBudgetBaseline(
                metric_name: "swarm_1024",
                baseline_p95_us: 4_000,
                hard_max_p95_us: 8_000,
            )
        "#;
        let parsed = PerfBudgetBaseline::from_ron_str(raw).expect("valid ron");
        assert_eq!(parsed.metric_name, "swarm_1024");
        assert_eq!(parsed.baseline_p95_us, 4000);
        assert_eq!(parsed.hard_max_p95_us, 8000);
        assert_eq!(parsed.warn_regression_pct, 25);
        assert_eq!(parsed.fail_regression_pct, 50);
    }

    #[test]
    fn evaluate_budget_boundary_thresholds_and_precedence() {
        let baseline = PerfBudgetBaseline {
            metric_name: "frame.total".to_owned(),
            baseline_p95_us: 1_000,
            hard_max_p95_us: 2_000,
            warn_regression_pct: 25,
            fail_regression_pct: 50,
        };

        let sample = |p95_us| PerfPercentiles {
            sample_count: 10,
            p50_us: p95_us,
            p95_us,
            p99_us: p95_us,
            max_us: p95_us,
        };

        // Faster or equal to baseline -> Pass.
        assert!(evaluate_budget(&sample(800), &baseline).is_pass());
        assert!(evaluate_budget(&sample(1_000), &baseline).is_pass());

        // Exactly at warn_regression_pct (25% -> 1250us) -> Pass (strict > comparison).
        assert!(evaluate_budget(&sample(1_250), &baseline).is_pass());

        // Just above warn threshold (1251us -> 25.1%) -> Warn.
        match evaluate_budget(&sample(1_251), &baseline) {
            BudgetVerdict::Warn { regression_pct } => {
                assert!((regression_pct - 25.1).abs() < 1e-6);
            }
            other => panic!("expected Warn, got {other:?}"),
        }

        // Exactly at fail_regression_pct (50% -> 1500us) -> Warn.
        match evaluate_budget(&sample(1_500), &baseline) {
            BudgetVerdict::Warn { regression_pct } => {
                assert!((regression_pct - 50.0).abs() < 1e-6);
            }
            other => panic!("expected Warn at exact fail boundary, got {other:?}"),
        }

        // Just above fail threshold (1501us -> 50.1%) -> Fail.
        assert!(evaluate_budget(&sample(1_501), &baseline).is_fail());

        // Hard max takes precedence even when relative regression is within warn/fail limits.
        let hard_capped = PerfBudgetBaseline {
            metric_name: "hard_cap".to_owned(),
            baseline_p95_us: 1_900,
            hard_max_p95_us: 2_000,
            warn_regression_pct: 25,
            fail_regression_pct: 50,
        };
        assert!(evaluate_budget(&sample(2_000), &hard_capped).is_pass());
        assert!(evaluate_budget(&sample(2_001), &hard_capped).is_fail());

        // Zero baseline: 0 passes, any positive value fails.
        let zero_base = PerfBudgetBaseline::new("zero_base", 0, 100);
        assert!(evaluate_budget(&sample(0), &zero_base).is_pass());
        assert!(evaluate_budget(&sample(1), &zero_base).is_fail());

        // Fail takes precedence when warn_regression_pct > fail_regression_pct.
        let inverted = PerfBudgetBaseline {
            metric_name: "inverted".to_owned(),
            baseline_p95_us: 1_000,
            hard_max_p95_us: 5_000,
            warn_regression_pct: 40,
            fail_regression_pct: 20,
        };
        assert!(evaluate_budget(&sample(1_201), &inverted).is_fail());

        // Large values do not overflow intermediate u128 arithmetic.
        let huge = PerfBudgetBaseline {
            metric_name: "huge".to_owned(),
            baseline_p95_us: u64::MAX / 2,
            hard_max_p95_us: u64::MAX,
            warn_regression_pct: 25,
            fail_regression_pct: 50,
        };
        assert!(evaluate_budget(&sample(u64::MAX), &huge).is_fail());
    }

    #[test]
    fn alloc_snapshot_and_budget_report_boundaries() {
        let before = AllocSnapshot::new(10, 1_024);
        let after = AllocSnapshot::new(15, 2_048);
        let delta = after.delta_since(before);
        assert_eq!(delta, AllocSnapshot::new(5, 1_024));

        // Reversed snapshots saturate cleanly to zero instead of underflowing.
        assert_eq!(before.delta_since(after), AllocSnapshot::new(0, 0));

        let zero_ok = AllocBudgetReport::new("hot_loop", 0, 0, 0);
        assert!(zero_ok.is_within_budget());

        let exact_ok = AllocBudgetReport::from_snapshots("step", before, after, 5);
        assert_eq!(exact_ok.alloc_count, 5);
        assert_eq!(exact_ok.alloc_bytes, 1_024);
        assert!(exact_ok.is_within_budget());

        let exceeded = AllocBudgetReport::from_snapshots("step", before, after, 4);
        assert!(!exceeded.is_within_budget());
    }

    #[test]
    fn perf_baseline_ron_roundtrip_and_error_cases() {
        let original = PerfBudgetBaseline {
            metric_name: "stage.\"Fixed\"\\path\n\t".to_owned(),
            baseline_p95_us: 1_234,
            hard_max_p95_us: 5_678,
            warn_regression_pct: 15,
            fail_regression_pct: 35,
        };
        let encoded = original.to_ron_string();
        let decoded = PerfBudgetBaseline::from_ron_str(&encoded).expect("roundtrip ron");
        assert_eq!(decoded, original);

        // Block comments and trailing commas are supported.
        let commented = r#"
            /* header comment */
            (
                metric_name: "frame.total", /* inline */
                baseline_p95_us: 1000,
                hard_max_p95_us: 2000,
                warn_regression_pct: 10,
                fail_regression_pct: 20,
            )
        "#;
        let parsed = PerfBudgetBaseline::from_ron_str(commented).expect("block comments");
        assert_eq!(parsed.warn_regression_pct, 10);
        assert_eq!(parsed.fail_regression_pct, 20);

        // Invalid inputs return structured parse errors without panicking.
        let invalid_cases = [
            r#"(metric_name: "a", baseline_p95_us: 1)"#,
            r#"(metric_name: "a", metric_name: "b", baseline_p95_us: 1, hard_max_p95_us: 2)"#,
            r#"(metric_name: "a", baseline_p95_us: 1, hard_max_p95_us: 2, unknown: 3)"#,
            r#"(metric_name: "\q", baseline_p95_us: 1, hard_max_p95_us: 2)"#,
            "/* unterminated",
            r#"(metric_name: "a", baseline_p95_us: 1, hard_max_p95_us: 2) trailing"#,
            r#"(metric_name: "a", baseline_p95_us: 1, hard_max_p95_us: 2, warn_regression_pct: 4294967296)"#,
        ];
        for raw in invalid_cases {
            assert!(
                PerfBudgetBaseline::from_ron_str(raw).is_err(),
                "expected error for invalid RON: {raw}"
            );
        }
    }

    #[test]
    fn sim_perf_recorder_nearest_rank_determinism() {
        let mut rec_a = SimPerfRecorder::with_capacity(100);
        let mut rec_b = SimPerfRecorder::with_capacity(100);
        for v in 1..=100u64 {
            rec_a.record_sample_us(v * 10);
        }
        for v in (1..=100u64).rev() {
            rec_b.record_sample_us(v * 10);
        }
        let pct_a = rec_a.percentiles();
        let pct_b = rec_b.percentiles();
        assert_eq!(pct_a, pct_b);
        assert_eq!(pct_a.sample_count, 100);
        assert_eq!(pct_a.p50_us, 500);
        assert_eq!(pct_a.p95_us, 950);
        assert_eq!(pct_a.p99_us, 990);
        assert_eq!(pct_a.max_us, 1_000);
    }
}
