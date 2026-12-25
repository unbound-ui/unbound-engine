//! Pure CPU deterministic performance percentile recorder, P95 budget evaluator,
//! and zero-dependency allocation budget reporting primitives.
//!
//! Callers supply explicit microsecond samples via [`SimPerfRecorder::record_sample_us`];
//! this module never reads any wall clock or OS timer.

use std::error::Error;
use std::fmt;

/// Default P95 regression warning threshold in percent (`+25%`).
pub const DEFAULT_WARN_REGRESSION_PCT: u32 = 25;

/// Default P95 regression failure threshold in percent (`+50%`).
pub const DEFAULT_FAIL_REGRESSION_PCT: u32 = 50;

/// Deterministic summary percentiles computed from recorded microsecond samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PerfPercentiles {
    /// Total number of recorded samples.
    pub sample_count: usize,
    /// 50th percentile (median) duration in microseconds.
    pub p50_us: u64,
    /// 95th percentile duration in microseconds.
    pub p95_us: u64,
    /// 99th percentile duration in microseconds.
    pub p99_us: u64,
    /// Maximum recorded sample in microseconds.
    pub max_us: u64,
}

/// Deterministic microsecond sample recorder with exact integer percentile calculation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SimPerfRecorder {
    samples_us: Vec<u64>,
}

impl SimPerfRecorder {
    /// Creates an empty performance recorder.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            samples_us: Vec::new(),
        }
    }

    /// Creates an empty performance recorder with pre-allocated sample capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            samples_us: Vec::with_capacity(capacity),
        }
    }

    /// Records a single explicitly measured microsecond sample.
    pub fn record_sample_us(&mut self, elapsed_us: u64) {
        self.samples_us.push(elapsed_us);
    }

    /// Returns the number of recorded samples.
    #[must_use]
    pub fn sample_count(&self) -> usize {
        self.samples_us.len()
    }

    /// Returns `true` when no samples have been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples_us.is_empty()
    }

    /// Returns a slice of all recorded samples in insertion order.
    #[must_use]
    pub fn samples(&self) -> &[u64] {
        &self.samples_us
    }

    /// Clears all recorded samples while preserving allocated capacity.
    pub fn clear(&mut self) {
        self.samples_us.clear();
    }

    /// Computes deterministic P50/P95/P99/Max percentiles via nearest-rank sorting.
    ///
    /// Returns all zeros when no samples have been recorded.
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

/// Performance budget baseline for P95 regression and hard ceiling evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerfBudgetBaseline {
    /// Human-readable identifier for the benchmark or simulation hot path.
    pub metric_name: String,
    /// Reference P95 latency in microseconds.
    pub baseline_p95_us: u64,
    /// Absolute maximum allowed P95 latency in microseconds.
    pub hard_max_p95_us: u64,
    /// Percentage regression above `baseline_p95_us` that triggers a warning (default: 25).
    pub warn_regression_pct: u32,
    /// Percentage regression above `baseline_p95_us` that triggers a failure (default: 50).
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
    /// Creates a baseline with default warning (`25%`) and failure (`50%`) thresholds.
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

    /// Serializes this baseline into canonical, byte-for-byte deterministic RON text.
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

    /// Parses a [`PerfBudgetBaseline`] from canonical or hand-authored RON struct syntax.
    ///
    /// Supports optional leading struct name (`PerfBudgetBaseline(...)`), line/block comments,
    /// trailing commas, arbitrary field ordering, and defaults for `warn_regression_pct` (`25`)
    /// and `fail_regression_pct` (`50`) when omitted.
    ///
    /// # Errors
    ///
    /// Returns [`PerfBaselineParseError`] if the RON syntax is malformed, contains unknown or
    /// duplicate fields, or omits required fields (`metric_name`, `baseline_p95_us`,
    /// `hard_max_p95_us`).
    pub fn from_ron_str(input: &str) -> Result<Self, PerfBaselineParseError> {
        let mut parser = RonParser::new(input);
        parser.parse_baseline()
    }
}

/// Error returned when parsing a [`PerfBudgetBaseline`] from RON text fails.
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

/// Outcome of evaluating measured [`PerfPercentiles`] against a [`PerfBudgetBaseline`].
#[derive(Debug, Clone, PartialEq)]
pub enum BudgetVerdict {
    /// Measured P95 is within both the hard ceiling and regression thresholds.
    Pass,
    /// Measured P95 exceeded `warn_regression_pct` but stayed within `fail_regression_pct`
    /// and `hard_max_p95_us`.
    Warn {
        /// Percentage increase over `baseline_p95_us`.
        regression_pct: f64,
    },
    /// Measured P95 exceeded `hard_max_p95_us` or `fail_regression_pct`.
    Fail {
        /// Human-readable explanation of the budget violation.
        reason: String,
    },
}

impl BudgetVerdict {
    /// Returns `true` if the verdict is [`BudgetVerdict::Pass`].
    #[must_use]
    pub const fn is_pass(&self) -> bool {
        matches!(self, Self::Pass)
    }

    /// Returns `true` if the verdict is [`BudgetVerdict::Warn`].
    #[must_use]
    pub const fn is_warn(&self) -> bool {
        matches!(self, Self::Warn { .. })
    }

    /// Returns `true` if the verdict is [`BudgetVerdict::Fail`].
    #[must_use]
    pub const fn is_fail(&self) -> bool {
        matches!(self, Self::Fail { .. })
    }
}

/// Evaluates measured performance percentiles against a baseline budget.
///
/// Evaluation rules in precedence order:
/// 1. `measured.p95_us > baseline.hard_max_p95_us` -> [`BudgetVerdict::Fail`].
/// 2. Regression above `baseline.baseline_p95_us` strictly greater than
///    `baseline.fail_regression_pct` -> [`BudgetVerdict::Fail`].
/// 3. Regression above `baseline.baseline_p95_us` strictly greater than
///    `baseline.warn_regression_pct` -> [`BudgetVerdict::Warn`].
/// 4. Otherwise -> [`BudgetVerdict::Pass`].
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

/// Pure Rust snapshot of cumulative allocation counters for delta calculation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AllocSnapshot {
    /// Cumulative number of heap allocations observed.
    pub alloc_count: u64,
    /// Cumulative number of heap bytes allocated.
    pub alloc_bytes: u64,
}

impl AllocSnapshot {
    /// Creates an allocation snapshot from explicit count and byte totals.
    #[must_use]
    pub const fn new(alloc_count: u64, alloc_bytes: u64) -> Self {
        Self {
            alloc_count,
            alloc_bytes,
        }
    }

    /// Computes the saturating delta between `self` (after) and `before`.
    #[must_use]
    pub const fn delta_since(self, before: Self) -> Self {
        Self {
            alloc_count: self.alloc_count.saturating_sub(before.alloc_count),
            alloc_bytes: self.alloc_bytes.saturating_sub(before.alloc_bytes),
        }
    }

    /// Converts this snapshot (typically a delta) into an [`AllocBudgetReport`].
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

/// Allocation budget report for hot-path zero-allocation verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocBudgetReport {
    /// Human-readable label identifying the measured hot path.
    pub label: String,
    /// Observed heap allocation count during the measured window.
    pub alloc_count: u64,
    /// Observed heap bytes allocated during the measured window.
    pub alloc_bytes: u64,
    /// Maximum allowed heap allocation count (`0` for strict zero-allocation paths).
    pub max_allowed_allocs: u64,
}

impl AllocBudgetReport {
    /// Creates an allocation budget report from explicit counts.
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

    /// Creates an allocation budget report from `before` and `after` [`AllocSnapshot`] values.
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

    /// Returns `true` when `alloc_count <= max_allowed_allocs`.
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
}
