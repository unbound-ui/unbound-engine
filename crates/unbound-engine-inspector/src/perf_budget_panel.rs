//! Headless deterministic performance frame budget profiler view model and
//! cross-version subsystem hotspot regression differ.
//!
//! Aggregates bounded frame sample windows for non-render engine subsystems
//! (ECS, Physics, Navigation, Animation, Audio, Scripting, Serialization, and
//! custom subsystems) using pure integer microsecond arithmetic and `BTreeMap`
//! ordering. Compatible with `--no-default-features` and isolated across PIE
//! sessions via [`PieParticipant`].

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use unbound_engine_core::PieParticipant;

use crate::error::InspectorError;

/// Schema version for [`PerfBudgetReport`] and [`PerfRegressionReport`].
pub const PERF_BUDGET_PANEL_SCHEMA_VERSION: u32 = 1;

/// Fixed-point basis-points scale (`10_000` bps = `100.00%`).
pub const PERF_BUDGET_BPS_SCALE: u32 = 10_000;

/// Default bounded frame sample window capacity (120 frames = 2 seconds at 60 FPS).
pub const DEFAULT_PERF_WINDOW_CAPACITY: usize = 120;

/// Default total frame budget in microseconds (16,667 us ≈ 60 FPS).
pub const DEFAULT_FRAME_BUDGET_US: u64 = 16_667;

/// Domain separation prefix for BLAKE3 report digests.
pub const PERF_BUDGET_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector::perf_budget_panel::report::v1";

/// Domain separation prefix for BLAKE3 regression diff report digests.
pub const PERF_BUDGET_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector::perf_budget_panel::diff::v1";

/// Domain separation prefix for `PieParticipant::state_hash`.
const PERF_BUDGET_PIE_HASH_DOMAIN: &[u8] =
    b"unbound-engine-inspector::perf_budget_panel::pie_state::v1";

/// Non-render engine subsystem tracked by [`PerfBudgetPanel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PerfSubsystem {
    Ecs,
    Physics,
    Navigation,
    Animation,
    Audio,
    Scripting,
    Serialization,
    Custom(String),
}

impl PerfSubsystem {
    /// All built-in non-render subsystems in canonical order.
    #[must_use]
    pub const fn built_in_all() -> [Self; 7] {
        [
            Self::Animation,
            Self::Audio,
            Self::Ecs,
            Self::Navigation,
            Self::Physics,
            Self::Scripting,
            Self::Serialization,
        ]
    }

    /// Canonical lowercase subsystem name used for display and tie-breaking.
    #[must_use]
    pub fn canonical_name(&self) -> &str {
        match self {
            Self::Ecs => "ecs",
            Self::Physics => "physics",
            Self::Navigation => "navigation",
            Self::Animation => "animation",
            Self::Audio => "audio",
            Self::Scripting => "scripting",
            Self::Serialization => "serialization",
            Self::Custom(name) => name.as_str(),
        }
    }

    /// Parse a subsystem name into a built-in variant or [`Self::Custom`].
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        match name {
            "ecs" => Self::Ecs,
            "physics" => Self::Physics,
            "navigation" => Self::Navigation,
            "animation" => Self::Animation,
            "audio" => Self::Audio,
            "scripting" => Self::Scripting,
            "serialization" => Self::Serialization,
            other => Self::Custom(other.to_owned()),
        }
    }

    const fn variant_tag(&self) -> u8 {
        match self {
            Self::Ecs => 1,
            Self::Physics => 2,
            Self::Navigation => 3,
            Self::Animation => 4,
            Self::Audio => 5,
            Self::Scripting => 6,
            Self::Serialization => 7,
            Self::Custom(_) => 8,
        }
    }

    fn wire_key(&self) -> Cow<'_, str> {
        match self {
            Self::Custom(name) => Cow::Owned(format!("custom:{name}")),
            _ => Cow::Borrowed(self.canonical_name()),
        }
    }

    fn from_wire_key(raw: &str) -> Self {
        if let Some(custom) = raw.strip_prefix("custom:") {
            Self::Custom(custom.to_owned())
        } else {
            Self::from_name(raw)
        }
    }
}

impl fmt::Display for PerfSubsystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.canonical_name())
    }
}

impl Ord for PerfSubsystem {
    fn cmp(&self, other: &Self) -> Ordering {
        self.canonical_name()
            .cmp(other.canonical_name())
            .then_with(|| self.variant_tag().cmp(&other.variant_tag()))
    }
}

impl PartialOrd for PerfSubsystem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Serialize for PerfSubsystem {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.wire_key().as_ref())
    }
}

impl<'de> Deserialize<'de> for PerfSubsystem {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::from_wire_key(&raw))
    }
}

/// Per-frame integer microsecond timings for non-render subsystems.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfFrameSample {
    pub frame_index: u64,
    pub subsystem_us: BTreeMap<PerfSubsystem, u64>,
}

impl PerfFrameSample {
    /// Create an empty frame sample for `frame_index`.
    #[must_use]
    pub const fn new(frame_index: u64) -> Self {
        Self {
            frame_index,
            subsystem_us: BTreeMap::new(),
        }
    }

    /// Record or replace a subsystem duration in microseconds.
    #[must_use]
    pub fn with_subsystem(mut self, subsystem: PerfSubsystem, duration_us: u64) -> Self {
        self.subsystem_us.insert(subsystem, duration_us);
        self
    }

    /// Insert or replace a subsystem duration in microseconds in place.
    pub fn set_subsystem_us(&mut self, subsystem: PerfSubsystem, duration_us: u64) {
        self.subsystem_us.insert(subsystem, duration_us);
    }

    /// Total frame duration across all recorded subsystems (saturating sum).
    #[must_use]
    pub fn total_us(&self) -> u64 {
        self.subsystem_us
            .values()
            .copied()
            .fold(0u64, u64::saturating_add)
    }
}

/// Custom budget thresholds for a subsystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfBudgetThreshold {
    /// P95 duration warning threshold in microseconds.
    pub warn_p95_us: u64,
    /// P95 duration critical threshold in microseconds.
    pub critical_p95_us: u64,
    /// Maximum allowed P95 share of total frame budget in basis points (`10_000` = 100%).
    pub max_budget_share_bps: u32,
}

impl Default for PerfBudgetThreshold {
    fn default() -> Self {
        Self {
            warn_p95_us: 2_500,
            critical_p95_us: 4_000,
            max_budget_share_bps: 2_500,
        }
    }
}

impl PerfBudgetThreshold {
    /// Construct a threshold, ensuring `critical_p95_us >= warn_p95_us`.
    #[must_use]
    pub const fn new(warn_p95_us: u64, critical_p95_us: u64, max_budget_share_bps: u32) -> Self {
        let normalized_critical = if critical_p95_us < warn_p95_us {
            warn_p95_us
        } else {
            critical_p95_us
        };
        Self {
            warn_p95_us,
            critical_p95_us: normalized_critical,
            max_budget_share_bps,
        }
    }
}

/// Configuration for [`PerfBudgetPanel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfBudgetConfig {
    /// Maximum number of frames retained in the sliding window (clamped to `>= 1`).
    pub window_capacity: usize,
    /// Target total frame budget in microseconds (clamped to `>= 1` for ratio math).
    pub frame_budget_us: u64,
    /// Fallback threshold for subsystems without an explicit override.
    pub default_threshold: PerfBudgetThreshold,
    /// Per-subsystem threshold overrides.
    pub subsystem_thresholds: BTreeMap<PerfSubsystem, PerfBudgetThreshold>,
}

impl Default for PerfBudgetConfig {
    fn default() -> Self {
        Self {
            window_capacity: DEFAULT_PERF_WINDOW_CAPACITY,
            frame_budget_us: DEFAULT_FRAME_BUDGET_US,
            default_threshold: PerfBudgetThreshold::default(),
            subsystem_thresholds: BTreeMap::new(),
        }
    }
}

impl PerfBudgetConfig {
    /// Create a configuration with a custom window capacity and frame budget.
    #[must_use]
    pub fn new(window_capacity: usize, frame_budget_us: u64) -> Self {
        Self {
            window_capacity: window_capacity.max(1),
            frame_budget_us: frame_budget_us.max(1),
            ..Self::default()
        }
    }

    /// Attach a custom threshold for a specific subsystem.
    #[must_use]
    pub fn with_subsystem_threshold(
        mut self,
        subsystem: PerfSubsystem,
        threshold: PerfBudgetThreshold,
    ) -> Self {
        self.subsystem_thresholds.insert(subsystem, threshold);
        self
    }

    /// Resolve the effective threshold for `subsystem`.
    #[must_use]
    pub fn threshold_for(&self, subsystem: &PerfSubsystem) -> PerfBudgetThreshold {
        self.subsystem_thresholds
            .get(subsystem)
            .copied()
            .unwrap_or(self.default_threshold)
    }

    #[must_use]
    fn normalized_window_capacity(&self) -> usize {
        self.window_capacity.max(1)
    }

    #[must_use]
    fn normalized_frame_budget_us(&self) -> u64 {
        self.frame_budget_us.max(1)
    }
}

/// Integer microsecond percentile summary computed over a sample slice.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfPercentilesUs {
    pub sample_count: usize,
    pub min_us: u64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
    pub mean_us: u64,
}

impl PerfPercentilesUs {
    /// Compute deterministic nearest-rank integer percentiles from unsorted microsecond samples.
    #[must_use]
    pub fn from_samples(samples: &[u64]) -> Self {
        if samples.is_empty() {
            return Self::default();
        }
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();

        let sum: u128 = sorted.iter().copied().map(u128::from).sum();
        let mean_u128 = sum / (sorted.len() as u128);
        let mean_us = u64::try_from(mean_u128).unwrap_or(u64::MAX);

        Self {
            sample_count: sorted.len(),
            min_us: sorted[0],
            p50_us: nearest_rank_percentile(&sorted, 50),
            p95_us: nearest_rank_percentile(&sorted, 95),
            p99_us: nearest_rank_percentile(&sorted, 99),
            max_us: sorted[sorted.len() - 1],
            mean_us,
        }
    }

    /// Extract a specific metric value for regression comparison.
    #[must_use]
    pub const fn metric_value(&self, metric: PerfDiffMetric) -> u64 {
        match metric {
            PerfDiffMetric::P50 => self.p50_us,
            PerfDiffMetric::P95 => self.p95_us,
            PerfDiffMetric::P99 => self.p99_us,
            PerfDiffMetric::Max => self.max_us,
            PerfDiffMetric::Mean => self.mean_us,
        }
    }
}

/// Nearest-rank integer percentile on a non-empty sorted slice.
#[must_use]
fn nearest_rank_percentile(sorted: &[u64], percentile: usize) -> u64 {
    let n = sorted.len();
    if n == 0 {
        return 0;
    }
    let rank = (percentile.saturating_mul(n)).div_ceil(100);
    let idx = rank.saturating_sub(1).min(n - 1);
    sorted[idx]
}

/// Compute integer basis-points share (`duration_us / frame_budget_us * 10_000`),
/// rounded half-up and saturated to `u32::MAX`.
#[must_use]
pub fn compute_budget_share_bps(duration_us: u64, frame_budget_us: u64) -> u32 {
    let denom = u128::from(frame_budget_us.max(1));
    let numer = u128::from(duration_us).saturating_mul(u128::from(PERF_BUDGET_BPS_SCALE));
    let rounded = (numer.saturating_add(denom / 2)) / denom;
    u32::try_from(rounded).unwrap_or(u32::MAX)
}

/// Compute integer whole percentage (`0..=u32::MAX`) from basis points (rounded half-up).
#[must_use]
pub const fn bps_to_whole_percent(bps: u32) -> u32 {
    bps.saturating_add(50) / 100
}

/// Severity level for a performance budget alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerfAlertSeverity {
    Critical,
    Warning,
}

impl PerfAlertSeverity {
    const fn tag(self) -> u8 {
        match self {
            Self::Critical => 1,
            Self::Warning => 2,
        }
    }
}

/// Classification of a performance budget alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerfBudgetAlertKind {
    TotalFrameP95ExceedsBudget,
    P95ExceedsCritical,
    P95ExceedsWarn,
    BudgetShareExceedsLimit,
}

impl PerfBudgetAlertKind {
    const fn tag(self) -> u8 {
        match self {
            Self::TotalFrameP95ExceedsBudget => 1,
            Self::P95ExceedsCritical => 2,
            Self::P95ExceedsWarn => 3,
            Self::BudgetShareExceedsLimit => 4,
        }
    }
}

/// Budget violation alert emitted by [`PerfBudgetPanel::build_report`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfBudgetAlert {
    /// Affected subsystem, or `None` for a whole-frame budget alert.
    pub subsystem: Option<PerfSubsystem>,
    pub severity: PerfAlertSeverity,
    pub kind: PerfBudgetAlertKind,
    pub measured_us: u64,
    pub threshold_us: u64,
    pub budget_share_bps: u32,
    pub threshold_share_bps: u32,
    pub message: String,
}

/// Aggregated per-subsystem timing report inside [`PerfBudgetReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfSubsystemReport {
    pub subsystem: PerfSubsystem,
    pub percentiles: PerfPercentilesUs,
    /// P95 duration as a share of `frame_budget_us` in basis points (`10_000` = 100.00%).
    pub p95_budget_share_bps: u32,
    /// Max duration as a share of `frame_budget_us` in basis points (`10_000` = 100.00%).
    pub max_budget_share_bps: u32,
    /// Mean duration as a share of `frame_budget_us` in basis points (`10_000` = 100.00%).
    pub mean_budget_share_bps: u32,
    /// Effective threshold applied to this subsystem.
    pub threshold: PerfBudgetThreshold,
    /// True if any budget alert fired for this subsystem.
    pub over_budget: bool,
}

/// Complete deterministic performance budget report over a bounded frame window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfBudgetReport {
    pub schema_version: u32,
    pub label: String,
    pub window_capacity: usize,
    pub frame_budget_us: u64,
    pub captured_frames: usize,
    pub frame_index_range: Option<[u64; 2]>,
    pub total_frame: PerfPercentilesUs,
    pub total_p95_budget_share_bps: u32,
    pub subsystems: BTreeMap<PerfSubsystem, PerfSubsystemReport>,
    pub alerts: Vec<PerfBudgetAlert>,
    pub digest_hex: String,
}

impl PerfBudgetReport {
    /// Recompute the canonical BLAKE3 hex digest for this report.
    #[must_use]
    pub fn compute_digest_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(PERF_BUDGET_REPORT_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hash_str(&mut hasher, &self.label);
        hasher.update(&(self.window_capacity as u64).to_le_bytes());
        hasher.update(&self.frame_budget_us.to_le_bytes());
        hasher.update(&(self.captured_frames as u64).to_le_bytes());
        match self.frame_index_range {
            Some([start, end]) => {
                hasher.update(&[1]);
                hasher.update(&start.to_le_bytes());
                hasher.update(&end.to_le_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hash_percentiles(&mut hasher, &self.total_frame);
        hasher.update(&self.total_p95_budget_share_bps.to_le_bytes());

        hasher.update(&(self.subsystems.len() as u64).to_le_bytes());
        for (key, entry) in &self.subsystems {
            hash_subsystem(&mut hasher, key);
            hash_subsystem(&mut hasher, &entry.subsystem);
            hash_percentiles(&mut hasher, &entry.percentiles);
            hasher.update(&entry.p95_budget_share_bps.to_le_bytes());
            hasher.update(&entry.max_budget_share_bps.to_le_bytes());
            hasher.update(&entry.mean_budget_share_bps.to_le_bytes());
            hash_threshold(&mut hasher, &entry.threshold);
            hasher.update(&[u8::from(entry.over_budget)]);
        }

        hasher.update(&(self.alerts.len() as u64).to_le_bytes());
        for alert in &self.alerts {
            match &alert.subsystem {
                Some(sub) => {
                    hasher.update(&[1]);
                    hash_subsystem(&mut hasher, sub);
                }
                None => {
                    hasher.update(&[0]);
                }
            }
            hasher.update(&[alert.severity.tag(), alert.kind.tag()]);
            hasher.update(&alert.measured_us.to_le_bytes());
            hasher.update(&alert.threshold_us.to_le_bytes());
            hasher.update(&alert.budget_share_bps.to_le_bytes());
            hasher.update(&alert.threshold_share_bps.to_le_bytes());
            hash_str(&mut hasher, &alert.message);
        }

        hasher.finalize().to_hex().to_string()
    }

    /// Return true if `self.digest_hex` matches the recomputed BLAKE3 digest.
    #[must_use]
    pub fn verify_digest(&self) -> bool {
        self.digest_hex == self.compute_digest_hex()
    }

    /// Serialize this report to deterministic pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, InspectorError> {
        serde_json::to_string_pretty(self).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }

    /// Deserialize a report from JSON.
    pub fn from_json_str(input: &str) -> Result<Self, InspectorError> {
        serde_json::from_str(input).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }

    /// Serialize this report to deterministic pretty-printed RON with `\n` line endings.
    pub fn to_ron_pretty(&self) -> Result<String, InspectorError> {
        let cfg = ron::ser::PrettyConfig::new()
            .new_line("\n")
            .struct_names(true);
        ron::ser::to_string_pretty(self, cfg).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })
    }

    /// Deserialize a report from RON.
    pub fn from_ron_str(input: &str) -> Result<Self, InspectorError> {
        ron::from_str(input).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })
    }
}

#[derive(Debug, Clone)]
struct PerfBudgetPanelPieSnapshot {
    config: PerfBudgetConfig,
    samples: BTreeMap<u64, PerfFrameSample>,
}

/// Headless deterministic frame budget profiler holding a bounded sliding window
/// of frame samples keyed by `frame_index`.
///
/// Retaining the highest `window_capacity` frame indices in a `BTreeMap` ensures
/// that pushing the same set of frames in any order yields bit-identical reports
/// and digests.
#[derive(Debug, Clone)]
pub struct PerfBudgetPanel {
    config: PerfBudgetConfig,
    samples: BTreeMap<u64, PerfFrameSample>,
    pie_snapshot: Option<PerfBudgetPanelPieSnapshot>,
}

impl Default for PerfBudgetPanel {
    fn default() -> Self {
        Self::new(PerfBudgetConfig::default())
    }
}

impl PerfBudgetPanel {
    /// Construct a new empty performance budget panel with `config`.
    #[must_use]
    pub fn new(mut config: PerfBudgetConfig) -> Self {
        config.window_capacity = config.normalized_window_capacity();
        config.frame_budget_us = config.normalized_frame_budget_us();
        Self {
            config,
            samples: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    /// Current panel configuration.
    #[must_use]
    pub const fn config(&self) -> &PerfBudgetConfig {
        &self.config
    }

    /// Replace configuration and enforce the new window capacity immediately.
    pub fn set_config(&mut self, mut config: PerfBudgetConfig) {
        config.window_capacity = config.normalized_window_capacity();
        config.frame_budget_us = config.normalized_frame_budget_us();
        self.config = config;
        self.trim_to_window_capacity();
    }

    /// Number of frames currently retained in the bounded window.
    #[must_use]
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    /// Return true if no frame samples are currently retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Clear all retained frame samples.
    pub fn clear(&mut self) {
        self.samples.clear();
    }

    /// Push a single frame sample into the bounded window.
    ///
    /// When the window exceeds `window_capacity`, the oldest frame (smallest
    /// `frame_index`) is evicted so retention is strictly order-independent.
    pub fn push_sample(&mut self, sample: PerfFrameSample) {
        self.samples.insert(sample.frame_index, sample);
        self.trim_to_window_capacity();
    }

    /// Push a batch of frame samples (in any order).
    pub fn push_samples<I>(&mut self, samples: I)
    where
        I: IntoIterator<Item = PerfFrameSample>,
    {
        for sample in samples {
            self.push_sample(sample);
        }
    }

    /// Build a deterministic [`PerfBudgetReport`] from the currently retained window.
    #[must_use]
    pub fn build_report(&self, label: impl Into<String>) -> PerfBudgetReport {
        let label = label.into();
        let frame_budget_us = self.config.normalized_frame_budget_us();
        let captured_frames = self.samples.len();

        let frame_index_range = self
            .samples
            .keys()
            .next()
            .copied()
            .zip(self.samples.keys().next_back().copied())
            .map(|(first, last)| [first, last]);

        let mut total_durations = Vec::with_capacity(captured_frames);
        let mut subsystem_series: BTreeMap<PerfSubsystem, Vec<u64>> = BTreeMap::new();

        for sample in self.samples.values() {
            total_durations.push(sample.total_us());
            for (subsystem, &duration_us) in &sample.subsystem_us {
                subsystem_series
                    .entry(subsystem.clone())
                    .or_default()
                    .push(duration_us);
            }
        }

        let total_frame = PerfPercentilesUs::from_samples(&total_durations);
        let total_p95_budget_share_bps =
            compute_budget_share_bps(total_frame.p95_us, frame_budget_us);

        let mut alerts = Vec::new();
        if captured_frames > 0 && total_frame.p95_us > frame_budget_us {
            alerts.push(PerfBudgetAlert {
                subsystem: None,
                severity: PerfAlertSeverity::Critical,
                kind: PerfBudgetAlertKind::TotalFrameP95ExceedsBudget,
                measured_us: total_frame.p95_us,
                threshold_us: frame_budget_us,
                budget_share_bps: total_p95_budget_share_bps,
                threshold_share_bps: PERF_BUDGET_BPS_SCALE,
                message: format!(
                    "total frame p95 {}us exceeds frame budget {}us ({} bps)",
                    total_frame.p95_us, frame_budget_us, total_p95_budget_share_bps
                ),
            });
        }

        let mut subsystems = BTreeMap::new();
        for (subsystem, values) in subsystem_series {
            let percentiles = PerfPercentilesUs::from_samples(&values);
            let p95_budget_share_bps =
                compute_budget_share_bps(percentiles.p95_us, frame_budget_us);
            let max_budget_share_bps =
                compute_budget_share_bps(percentiles.max_us, frame_budget_us);
            let mean_budget_share_bps =
                compute_budget_share_bps(percentiles.mean_us, frame_budget_us);
            let threshold = self.config.threshold_for(&subsystem);

            let mut over_budget = false;
            if percentiles.p95_us > threshold.critical_p95_us {
                over_budget = true;
                alerts.push(PerfBudgetAlert {
                    subsystem: Some(subsystem.clone()),
                    severity: PerfAlertSeverity::Critical,
                    kind: PerfBudgetAlertKind::P95ExceedsCritical,
                    measured_us: percentiles.p95_us,
                    threshold_us: threshold.critical_p95_us,
                    budget_share_bps: p95_budget_share_bps,
                    threshold_share_bps: threshold.max_budget_share_bps,
                    message: format!(
                        "subsystem `{}` p95 {}us exceeds critical threshold {}us",
                        subsystem.canonical_name(),
                        percentiles.p95_us,
                        threshold.critical_p95_us
                    ),
                });
            } else if percentiles.p95_us > threshold.warn_p95_us {
                over_budget = true;
                alerts.push(PerfBudgetAlert {
                    subsystem: Some(subsystem.clone()),
                    severity: PerfAlertSeverity::Warning,
                    kind: PerfBudgetAlertKind::P95ExceedsWarn,
                    measured_us: percentiles.p95_us,
                    threshold_us: threshold.warn_p95_us,
                    budget_share_bps: p95_budget_share_bps,
                    threshold_share_bps: threshold.max_budget_share_bps,
                    message: format!(
                        "subsystem `{}` p95 {}us exceeds warning threshold {}us",
                        subsystem.canonical_name(),
                        percentiles.p95_us,
                        threshold.warn_p95_us
                    ),
                });
            }

            if p95_budget_share_bps > threshold.max_budget_share_bps {
                over_budget = true;
                alerts.push(PerfBudgetAlert {
                    subsystem: Some(subsystem.clone()),
                    severity: PerfAlertSeverity::Warning,
                    kind: PerfBudgetAlertKind::BudgetShareExceedsLimit,
                    measured_us: percentiles.p95_us,
                    threshold_us: threshold.warn_p95_us,
                    budget_share_bps: p95_budget_share_bps,
                    threshold_share_bps: threshold.max_budget_share_bps,
                    message: format!(
                        "subsystem `{}` p95 budget share {} bps exceeds limit {} bps",
                        subsystem.canonical_name(),
                        p95_budget_share_bps,
                        threshold.max_budget_share_bps
                    ),
                });
            }

            subsystems.insert(
                subsystem.clone(),
                PerfSubsystemReport {
                    subsystem,
                    percentiles,
                    p95_budget_share_bps,
                    max_budget_share_bps,
                    mean_budget_share_bps,
                    threshold,
                    over_budget,
                },
            );
        }

        alerts.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| a.subsystem.cmp(&b.subsystem))
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| b.measured_us.cmp(&a.measured_us))
        });

        let mut report = PerfBudgetReport {
            schema_version: PERF_BUDGET_PANEL_SCHEMA_VERSION,
            label,
            window_capacity: self.config.normalized_window_capacity(),
            frame_budget_us,
            captured_frames,
            frame_index_range,
            total_frame,
            total_p95_budget_share_bps,
            subsystems,
            alerts,
            digest_hex: String::new(),
        };
        report.digest_hex = report.compute_digest_hex();
        report
    }

    fn trim_to_window_capacity(&mut self) {
        let cap = self.config.normalized_window_capacity();
        while self.samples.len() > cap {
            let _ = self.samples.pop_first();
        }
    }
}

impl PieParticipant for PerfBudgetPanel {
    fn participant_name(&self) -> &'static str {
        "perf_budget_panel"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(PerfBudgetPanelPieSnapshot {
            config: self.config.clone(),
            samples: self.samples.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.samples.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.samples = snapshot.samples;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(PERF_BUDGET_PIE_HASH_DOMAIN);
        hasher.update(&(self.config.window_capacity as u64).to_le_bytes());
        hasher.update(&self.config.frame_budget_us.to_le_bytes());
        hash_threshold(&mut hasher, &self.config.default_threshold);
        hasher.update(&(self.config.subsystem_thresholds.len() as u64).to_le_bytes());
        for (sub, threshold) in &self.config.subsystem_thresholds {
            hash_subsystem(&mut hasher, sub);
            hash_threshold(&mut hasher, threshold);
        }
        hasher.update(&(self.samples.len() as u64).to_le_bytes());
        for (frame_idx, sample) in &self.samples {
            hasher.update(&frame_idx.to_le_bytes());
            hasher.update(&sample.frame_index.to_le_bytes());
            hasher.update(&(sample.subsystem_us.len() as u64).to_le_bytes());
            for (sub, us) in &sample.subsystem_us {
                hash_subsystem(&mut hasher, sub);
                hasher.update(&us.to_le_bytes());
            }
        }
        *hasher.finalize().as_bytes()
    }
}

/// Which percentile metric is compared by [`diff_perf_baselines`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerfDiffMetric {
    P50,
    #[default]
    P95,
    P99,
    Max,
    Mean,
}

impl PerfDiffMetric {
    const fn tag(self) -> u8 {
        match self {
            Self::P50 => 1,
            Self::P95 => 2,
            Self::P99 => 3,
            Self::Max => 4,
            Self::Mean => 5,
        }
    }
}

/// Classification policy for [`diff_perf_baselines`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfRegressionPolicy {
    /// Minimum absolute microsecond delta required before flagging a regression or improvement.
    pub min_abs_delta_us: u64,
    /// Relative increase threshold in basis points (`500` = +5.00%) to flag [`PerfRegressionStatus::Regressed`].
    pub regressed_threshold_bps: u32,
    /// Relative decrease threshold in basis points (`500` = -5.00%) to flag [`PerfRegressionStatus::Improved`].
    pub improved_threshold_bps: u32,
    /// Percentile metric to compare (default: [`PerfDiffMetric::P95`]).
    pub focus_metric: PerfDiffMetric,
}

impl Default for PerfRegressionPolicy {
    fn default() -> Self {
        Self {
            min_abs_delta_us: 50,
            regressed_threshold_bps: 500,
            improved_threshold_bps: 500,
            focus_metric: PerfDiffMetric::P95,
        }
    }
}

/// Regression classification verdict for a subsystem or whole frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerfRegressionStatus {
    Regressed,
    Stable,
    Improved,
}

impl PerfRegressionStatus {
    const fn tag(self) -> u8 {
        match self {
            Self::Regressed => 1,
            Self::Stable => 2,
            Self::Improved => 3,
        }
    }
}

/// Per-subsystem comparison row inside [`PerfRegressionReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfSubsystemDiff {
    pub subsystem: PerfSubsystem,
    pub status: PerfRegressionStatus,
    pub baseline_us: u64,
    pub current_us: u64,
    /// Signed change in microseconds (`current_us - baseline_us`).
    pub delta_us: i64,
    /// Signed relative change in basis points (`+1000` = +10.00%, `-500` = -5.00%).
    pub delta_bps: i64,
    pub baseline_share_bps: u32,
    pub current_share_bps: u32,
    /// Signed change in frame budget share in basis points.
    pub share_delta_bps: i64,
}

/// Total frame comparison summary inside [`PerfRegressionReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfTotalFrameDiff {
    pub status: PerfRegressionStatus,
    pub baseline_us: u64,
    pub current_us: u64,
    pub delta_us: i64,
    pub delta_bps: i64,
    pub baseline_share_bps: u32,
    pub current_share_bps: u32,
    pub share_delta_bps: i64,
}

/// Cross-version performance regression diff report produced by [`diff_perf_baselines`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfRegressionReport {
    pub schema_version: u32,
    pub baseline_label: String,
    pub current_label: String,
    pub baseline_digest_hex: String,
    pub current_digest_hex: String,
    pub policy: PerfRegressionPolicy,
    pub overall_status: PerfRegressionStatus,
    pub total_frame_diff: PerfTotalFrameDiff,
    pub regressed_count: usize,
    pub stable_count: usize,
    pub improved_count: usize,
    /// Subsystem diffs sorted by status (`Regressed` -> `Stable` -> `Improved`),
    /// then regression magnitude (`delta_us` desc, `delta_bps` desc), with strict
    /// lexicographical tie-breaking by `subsystem.canonical_name()`.
    pub entries: Vec<PerfSubsystemDiff>,
    pub digest_hex: String,
}

impl PerfRegressionReport {
    /// Return only the regressed subsystem hotspots in deterministic priority order.
    #[must_use]
    pub fn hotspots(&self) -> Vec<&PerfSubsystemDiff> {
        self.entries
            .iter()
            .filter(|entry| entry.status == PerfRegressionStatus::Regressed)
            .collect()
    }

    /// Recompute the canonical BLAKE3 hex digest for this diff report.
    #[must_use]
    pub fn compute_digest_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(PERF_BUDGET_DIFF_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hash_str(&mut hasher, &self.baseline_label);
        hash_str(&mut hasher, &self.current_label);
        hash_str(&mut hasher, &self.baseline_digest_hex);
        hash_str(&mut hasher, &self.current_digest_hex);
        hasher.update(&self.policy.min_abs_delta_us.to_le_bytes());
        hasher.update(&self.policy.regressed_threshold_bps.to_le_bytes());
        hasher.update(&self.policy.improved_threshold_bps.to_le_bytes());
        hasher.update(&[self.policy.focus_metric.tag()]);
        hasher.update(&[self.overall_status.tag()]);

        hasher.update(&[self.total_frame_diff.status.tag()]);
        hasher.update(&self.total_frame_diff.baseline_us.to_le_bytes());
        hasher.update(&self.total_frame_diff.current_us.to_le_bytes());
        hasher.update(&self.total_frame_diff.delta_us.to_le_bytes());
        hasher.update(&self.total_frame_diff.delta_bps.to_le_bytes());
        hasher.update(&self.total_frame_diff.baseline_share_bps.to_le_bytes());
        hasher.update(&self.total_frame_diff.current_share_bps.to_le_bytes());
        hasher.update(&self.total_frame_diff.share_delta_bps.to_le_bytes());

        hasher.update(&(self.regressed_count as u64).to_le_bytes());
        hasher.update(&(self.stable_count as u64).to_le_bytes());
        hasher.update(&(self.improved_count as u64).to_le_bytes());

        hasher.update(&(self.entries.len() as u64).to_le_bytes());
        for entry in &self.entries {
            hash_subsystem(&mut hasher, &entry.subsystem);
            hasher.update(&[entry.status.tag()]);
            hasher.update(&entry.baseline_us.to_le_bytes());
            hasher.update(&entry.current_us.to_le_bytes());
            hasher.update(&entry.delta_us.to_le_bytes());
            hasher.update(&entry.delta_bps.to_le_bytes());
            hasher.update(&entry.baseline_share_bps.to_le_bytes());
            hasher.update(&entry.current_share_bps.to_le_bytes());
            hasher.update(&entry.share_delta_bps.to_le_bytes());
        }

        hasher.finalize().to_hex().to_string()
    }

    /// Return true if `self.digest_hex` matches the recomputed BLAKE3 digest.
    #[must_use]
    pub fn verify_digest(&self) -> bool {
        self.digest_hex == self.compute_digest_hex()
    }

    /// Serialize this regression report to deterministic pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, InspectorError> {
        serde_json::to_string_pretty(self).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }

    /// Deserialize a regression report from JSON.
    pub fn from_json_str(input: &str) -> Result<Self, InspectorError> {
        serde_json::from_str(input).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }

    /// Serialize this regression report to deterministic pretty-printed RON with `\n` line endings.
    pub fn to_ron_pretty(&self) -> Result<String, InspectorError> {
        let cfg = ron::ser::PrettyConfig::new()
            .new_line("\n")
            .struct_names(true);
        ron::ser::to_string_pretty(self, cfg).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })
    }

    /// Deserialize a regression report from RON.
    pub fn from_ron_str(input: &str) -> Result<Self, InspectorError> {
        ron::from_str(input).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })
    }
}

/// Compare `baseline` and `current` performance reports under `policy` and return
/// a deterministically ordered [`PerfRegressionReport`].
///
/// Entries are ordered by status (`Regressed` -> `Stable` -> `Improved`), then
/// by degradation magnitude (`delta_us` descending, `delta_bps` descending),
/// with strict lexicographical tie-breaking by `subsystem.canonical_name()`.
#[must_use]
pub fn diff_perf_baselines(
    baseline: &PerfBudgetReport,
    current: &PerfBudgetReport,
    policy: &PerfRegressionPolicy,
) -> PerfRegressionReport {
    let mut all_subsystems: BTreeSet<PerfSubsystem> = BTreeSet::new();
    all_subsystems.extend(baseline.subsystems.keys().cloned());
    all_subsystems.extend(current.subsystems.keys().cloned());

    let mut entries = Vec::with_capacity(all_subsystems.len());
    let mut regressed_count = 0usize;
    let mut stable_count = 0usize;
    let mut improved_count = 0usize;

    for subsystem in all_subsystems {
        let baseline_us = baseline
            .subsystems
            .get(&subsystem)
            .map_or(0, |r| r.percentiles.metric_value(policy.focus_metric));
        let current_us = current
            .subsystems
            .get(&subsystem)
            .map_or(0, |r| r.percentiles.metric_value(policy.focus_metric));
        let baseline_share_bps = compute_budget_share_bps(baseline_us, baseline.frame_budget_us);
        let current_share_bps = compute_budget_share_bps(current_us, current.frame_budget_us);

        let (delta_us, delta_bps, status) = classify_delta(baseline_us, current_us, policy);
        match status {
            PerfRegressionStatus::Regressed => regressed_count += 1,
            PerfRegressionStatus::Stable => stable_count += 1,
            PerfRegressionStatus::Improved => improved_count += 1,
        }

        let share_delta_bps = i64::from(current_share_bps) - i64::from(baseline_share_bps);

        entries.push(PerfSubsystemDiff {
            subsystem,
            status,
            baseline_us,
            current_us,
            delta_us,
            delta_bps,
            baseline_share_bps,
            current_share_bps,
            share_delta_bps,
        });
    }

    entries.sort_by(|a, b| {
        a.status
            .cmp(&b.status)
            .then_with(|| match a.status {
                PerfRegressionStatus::Regressed | PerfRegressionStatus::Stable => b
                    .delta_us
                    .cmp(&a.delta_us)
                    .then_with(|| b.delta_bps.cmp(&a.delta_bps)),
                PerfRegressionStatus::Improved => a
                    .delta_us
                    .cmp(&b.delta_us)
                    .then_with(|| a.delta_bps.cmp(&b.delta_bps)),
            })
            .then_with(|| a.subsystem.cmp(&b.subsystem))
    });

    let total_baseline_us = baseline.total_frame.metric_value(policy.focus_metric);
    let total_current_us = current.total_frame.metric_value(policy.focus_metric);
    let total_baseline_share_bps =
        compute_budget_share_bps(total_baseline_us, baseline.frame_budget_us);
    let total_current_share_bps =
        compute_budget_share_bps(total_current_us, current.frame_budget_us);
    let (total_delta_us, total_delta_bps, total_status) =
        classify_delta(total_baseline_us, total_current_us, policy);

    let total_frame_diff = PerfTotalFrameDiff {
        status: total_status,
        baseline_us: total_baseline_us,
        current_us: total_current_us,
        delta_us: total_delta_us,
        delta_bps: total_delta_bps,
        baseline_share_bps: total_baseline_share_bps,
        current_share_bps: total_current_share_bps,
        share_delta_bps: i64::from(total_current_share_bps) - i64::from(total_baseline_share_bps),
    };

    let overall_status = if regressed_count > 0 || total_status == PerfRegressionStatus::Regressed {
        PerfRegressionStatus::Regressed
    } else if improved_count > 0 || total_status == PerfRegressionStatus::Improved {
        PerfRegressionStatus::Improved
    } else {
        PerfRegressionStatus::Stable
    };

    let mut report = PerfRegressionReport {
        schema_version: PERF_BUDGET_PANEL_SCHEMA_VERSION,
        baseline_label: baseline.label.clone(),
        current_label: current.label.clone(),
        baseline_digest_hex: baseline.digest_hex.clone(),
        current_digest_hex: current.digest_hex.clone(),
        policy: *policy,
        overall_status,
        total_frame_diff,
        regressed_count,
        stable_count,
        improved_count,
        entries,
        digest_hex: String::new(),
    };
    report.digest_hex = report.compute_digest_hex();
    report
}

fn classify_delta(
    baseline_us: u64,
    current_us: u64,
    policy: &PerfRegressionPolicy,
) -> (i64, i64, PerfRegressionStatus) {
    let delta_i128 = i128::from(current_us) - i128::from(baseline_us);
    let delta_us = i64::try_from(delta_i128).unwrap_or(if delta_i128.is_negative() {
        i64::MIN
    } else {
        i64::MAX
    });

    let delta_bps = compute_signed_delta_bps(baseline_us, current_us);
    let abs_delta_us = current_us.abs_diff(baseline_us);

    if abs_delta_us < policy.min_abs_delta_us {
        return (delta_us, delta_bps, PerfRegressionStatus::Stable);
    }

    let reg_thresh = i64::from(policy.regressed_threshold_bps);
    let imp_thresh = i64::from(policy.improved_threshold_bps);

    let status = if delta_us > 0 && delta_bps >= reg_thresh {
        PerfRegressionStatus::Regressed
    } else if delta_us < 0 && delta_bps <= -imp_thresh {
        PerfRegressionStatus::Improved
    } else {
        PerfRegressionStatus::Stable
    };

    (delta_us, delta_bps, status)
}

fn compute_signed_delta_bps(baseline_us: u64, current_us: u64) -> i64 {
    if baseline_us == 0 {
        if current_us == 0 {
            return 0;
        }
        return i64::from(PERF_BUDGET_BPS_SCALE);
    }

    let diff = i128::from(current_us) - i128::from(baseline_us);
    let scale = i128::from(PERF_BUDGET_BPS_SCALE);
    let denom = i128::from(baseline_us);
    let abs_numer = diff.unsigned_abs().saturating_mul(scale as u128);
    let rounded = (abs_numer.saturating_add((denom as u128) / 2)) / (denom as u128);
    let clamped = i64::try_from(rounded).unwrap_or(i64::MAX);
    if diff.is_negative() {
        clamped.saturating_neg()
    } else {
        clamped
    }
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

fn hash_subsystem(hasher: &mut blake3::Hasher, subsystem: &PerfSubsystem) {
    hasher.update(&[subsystem.variant_tag()]);
    hash_str(hasher, subsystem.canonical_name());
}

fn hash_percentiles(hasher: &mut blake3::Hasher, p: &PerfPercentilesUs) {
    hasher.update(&(p.sample_count as u64).to_le_bytes());
    hasher.update(&p.min_us.to_le_bytes());
    hasher.update(&p.p50_us.to_le_bytes());
    hasher.update(&p.p95_us.to_le_bytes());
    hasher.update(&p.p99_us.to_le_bytes());
    hasher.update(&p.max_us.to_le_bytes());
    hasher.update(&p.mean_us.to_le_bytes());
}

fn hash_threshold(hasher: &mut blake3::Hasher, t: &PerfBudgetThreshold) {
    hasher.update(&t.warn_p95_us.to_le_bytes());
    hasher.update(&t.critical_p95_us.to_le_bytes());
    hasher.update(&t.max_budget_share_bps.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_nearest_rank_integer_accuracy() {
        let samples: Vec<u64> = (1..=100).map(|v| v * 10).collect();
        let p = PerfPercentilesUs::from_samples(&samples);
        assert_eq!(p.sample_count, 100);
        assert_eq!(p.min_us, 10);
        assert_eq!(p.p50_us, 500);
        assert_eq!(p.p95_us, 950);
        assert_eq!(p.p99_us, 990);
        assert_eq!(p.max_us, 1_000);
        assert_eq!(p.mean_us, 505);
    }

    #[test]
    fn empty_panel_report_is_valid_and_verifies_digest() {
        let panel = PerfBudgetPanel::default();
        let report = panel.build_report("empty");
        assert_eq!(report.captured_frames, 0);
        assert_eq!(report.frame_index_range, None);
        assert!(report.subsystems.is_empty());
        assert!(report.alerts.is_empty());
        assert!(report.verify_digest());
    }

    #[test]
    fn out_of_order_samples_produce_bit_identical_report() {
        let samples: Vec<PerfFrameSample> = (0..150)
            .map(|frame| {
                PerfFrameSample::new(frame)
                    .with_subsystem(PerfSubsystem::Ecs, 400 + (frame % 17) * 20)
                    .with_subsystem(PerfSubsystem::Physics, 1_200 + (frame % 11) * 45)
                    .with_subsystem(PerfSubsystem::Navigation, 300 + (frame % 7) * 30)
                    .with_subsystem(PerfSubsystem::Animation, 600 + (frame % 13) * 25)
                    .with_subsystem(PerfSubsystem::Audio, 250 + (frame % 5) * 15)
                    .with_subsystem(PerfSubsystem::Scripting, 500 + (frame % 9) * 35)
                    .with_subsystem(PerfSubsystem::Serialization, 150 + (frame % 3) * 10)
            })
            .collect();

        let cfg = PerfBudgetConfig::new(64, 16_667);
        let mut forward = PerfBudgetPanel::new(cfg.clone());
        forward.push_samples(samples.clone());

        let mut reversed = PerfBudgetPanel::new(cfg.clone());
        reversed.push_samples(samples.iter().rev().cloned());

        let mut interleaved = PerfBudgetPanel::new(cfg);
        let mut shuffled = Vec::with_capacity(samples.len());
        for i in (0..samples.len()).step_by(3) {
            shuffled.push(samples[i].clone());
        }
        for i in (1..samples.len()).step_by(3) {
            shuffled.push(samples[i].clone());
        }
        for i in (2..samples.len()).step_by(3) {
            shuffled.push(samples[i].clone());
        }
        interleaved.push_samples(shuffled);

        let r_fwd = forward.build_report("v1");
        let r_rev = reversed.build_report("v1");
        let r_shuf = interleaved.build_report("v1");

        assert_eq!(r_fwd.captured_frames, 64);
        assert_eq!(r_fwd.frame_index_range, Some([86, 149]));
        assert_eq!(r_fwd, r_rev);
        assert_eq!(r_fwd, r_shuf);
        assert_eq!(r_fwd.digest_hex, r_rev.digest_hex);
        assert_eq!(r_fwd.digest_hex, r_shuf.digest_hex);
        assert_eq!(
            r_fwd.to_json_pretty().expect("json"),
            r_shuf.to_json_pretty().expect("json")
        );
        assert_eq!(
            r_fwd.to_ron_pretty().expect("ron"),
            r_shuf.to_ron_pretty().expect("ron")
        );
    }

    #[test]
    fn budget_share_and_alerts_detected_accurately() {
        let cfg = PerfBudgetConfig::new(10, 10_000)
            .with_subsystem_threshold(
                PerfSubsystem::Physics,
                PerfBudgetThreshold::new(2_000, 3_500, 3_000),
            )
            .with_subsystem_threshold(
                PerfSubsystem::Scripting,
                PerfBudgetThreshold::new(1_000, 2_000, 1_500),
            );
        let mut panel = PerfBudgetPanel::new(cfg);
        for i in 0..10 {
            panel.push_sample(
                PerfFrameSample::new(i)
                    .with_subsystem(PerfSubsystem::Physics, 4_000)
                    .with_subsystem(PerfSubsystem::Scripting, 1_600)
                    .with_subsystem(PerfSubsystem::Ecs, 5_000),
            );
        }

        let report = panel.build_report("over-budget");
        assert_eq!(report.total_p95_budget_share_bps, 10_600);
        assert_eq!(bps_to_whole_percent(report.total_p95_budget_share_bps), 106);
        assert!(report.subsystems[&PerfSubsystem::Physics].over_budget);
        assert!(report.subsystems[&PerfSubsystem::Scripting].over_budget);
        assert!(
            report
                .alerts
                .iter()
                .any(|a| a.kind == PerfBudgetAlertKind::TotalFrameP95ExceedsBudget)
        );
        assert!(report.alerts.iter().any(|a| {
            a.subsystem == Some(PerfSubsystem::Physics)
                && a.kind == PerfBudgetAlertKind::P95ExceedsCritical
        }));
        assert!(report.alerts.iter().any(|a| {
            a.subsystem == Some(PerfSubsystem::Scripting)
                && a.kind == PerfBudgetAlertKind::BudgetShareExceedsLimit
        }));
    }

    #[test]
    fn diff_baselines_strict_magnitude_and_name_tie_break() {
        let cfg = PerfBudgetConfig::new(10, 16_667);
        let mut base_panel = PerfBudgetPanel::new(cfg.clone());
        let mut cur_panel = PerfBudgetPanel::new(cfg);

        for i in 0..10 {
            base_panel.push_sample(
                PerfFrameSample::new(i)
                    .with_subsystem(PerfSubsystem::Physics, 1_000)
                    .with_subsystem(PerfSubsystem::Navigation, 1_000)
                    .with_subsystem(PerfSubsystem::Animation, 1_000)
                    .with_subsystem(PerfSubsystem::Audio, 1_000)
                    .with_subsystem(PerfSubsystem::Ecs, 2_000),
            );
            cur_panel.push_sample(
                PerfFrameSample::new(i)
                    // Physics & Navigation tie at +300us (+3000 bps) -> Navigation before Physics
                    .with_subsystem(PerfSubsystem::Physics, 1_300)
                    .with_subsystem(PerfSubsystem::Navigation, 1_300)
                    // Animation regresses more (+500us) -> first
                    .with_subsystem(PerfSubsystem::Animation, 1_500)
                    // Audio stable (+10us < min_abs_delta_us)
                    .with_subsystem(PerfSubsystem::Audio, 1_010)
                    // Ecs improved (-400us, -2000 bps)
                    .with_subsystem(PerfSubsystem::Ecs, 1_600),
            );
        }

        let base = base_panel.build_report("v1.0");
        let cur = cur_panel.build_report("v1.1");
        let diff = diff_perf_baselines(&base, &cur, &PerfRegressionPolicy::default());

        assert_eq!(diff.overall_status, PerfRegressionStatus::Regressed);
        assert_eq!(diff.regressed_count, 3);
        assert_eq!(diff.stable_count, 1);
        assert_eq!(diff.improved_count, 1);

        let ordered_names: Vec<&str> = diff
            .entries
            .iter()
            .map(|e| e.subsystem.canonical_name())
            .collect();
        assert_eq!(
            ordered_names,
            vec!["animation", "navigation", "physics", "audio", "ecs"]
        );
        assert_eq!(diff.hotspots().len(), 3);
        assert!(diff.verify_digest());
    }

    #[test]
    fn json_and_ron_round_trip_for_reports_and_diffs() {
        let cfg = PerfBudgetConfig::new(8, 16_667);
        let mut p1 = PerfBudgetPanel::new(cfg.clone());
        let mut p2 = PerfBudgetPanel::new(cfg);

        for i in 0..8 {
            p1.push_sample(
                PerfFrameSample::new(i)
                    .with_subsystem(PerfSubsystem::Ecs, 800)
                    .with_subsystem(PerfSubsystem::Custom("ecs".to_owned()), 200)
                    .with_subsystem(PerfSubsystem::Custom("ai_planner".to_owned()), 400),
            );
            p2.push_sample(
                PerfFrameSample::new(i)
                    .with_subsystem(PerfSubsystem::Ecs, 1_100)
                    .with_subsystem(PerfSubsystem::Custom("ecs".to_owned()), 200)
                    .with_subsystem(PerfSubsystem::Custom("ai_planner".to_owned()), 300),
            );
        }

        let r1 = p1.build_report("base");
        let r2 = p2.build_report("curr");
        let diff = diff_perf_baselines(&r1, &r2, &PerfRegressionPolicy::default());

        let r1_json = r1.to_json_pretty().expect("report json");
        let r1_from_json = PerfBudgetReport::from_json_str(&r1_json).expect("report from json");
        assert_eq!(r1, r1_from_json);
        assert!(r1_from_json.verify_digest());

        let r1_ron = r1.to_ron_pretty().expect("report ron");
        assert!(!r1_ron.contains('\r'));
        let r1_from_ron = PerfBudgetReport::from_ron_str(&r1_ron).expect("report from ron");
        assert_eq!(r1, r1_from_ron);
        assert!(r1_from_ron.verify_digest());

        let diff_json = diff.to_json_pretty().expect("diff json");
        let diff_from_json =
            PerfRegressionReport::from_json_str(&diff_json).expect("diff from json");
        assert_eq!(diff, diff_from_json);
        assert!(diff_from_json.verify_digest());

        let diff_ron = diff.to_ron_pretty().expect("diff ron");
        assert!(!diff_ron.contains('\r'));
        let diff_from_ron = PerfRegressionReport::from_ron_str(&diff_ron).expect("diff from ron");
        assert_eq!(diff, diff_from_ron);
        assert!(diff_from_ron.verify_digest());
    }

    #[test]
    fn pie_participant_round_trip_is_zero_leak() {
        let mut panel = PerfBudgetPanel::new(PerfBudgetConfig::new(16, 16_667));
        panel.push_sample(
            PerfFrameSample::new(1)
                .with_subsystem(PerfSubsystem::Ecs, 500)
                .with_subsystem(PerfSubsystem::Physics, 900),
        );
        let before_hash = panel.state_hash();
        let before_report = panel.build_report("before");

        panel.capture_pie_snapshot();
        // Simulate PIE play-mode mutations
        panel.set_config(PerfBudgetConfig::new(4, 8_333));
        panel
            .push_sample(PerfFrameSample::new(999).with_subsystem(PerfSubsystem::Scripting, 5_500));
        assert_ne!(panel.state_hash(), before_hash);

        panel.reset_pie_state();
        panel.restore_pie_snapshot();

        assert_eq!(panel.state_hash(), before_hash);
        assert_eq!(panel.build_report("before"), before_report);
    }
}
