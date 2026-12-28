//! Headless deterministic subsystem memory and entity quota audit panel with
//! integer-slope leak trend diagnostics.
//!
//! Tracks bounded per-subsystem sliding windows (`VecDeque`) inside a
//! deterministic `BTreeMap` keyed by subsystem name, computes integer basis-point
//! quota utilization, high-water peaks, monotonic integer-slope leak alerts, and
//! domain-separated BLAKE3 state hashes. Compatible with `--no-default-features`
//! and isolated across PIE sessions via [`PieParticipant`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::PieParticipant;

use crate::error::InspectorError;

/// Schema version for [`MemoryAuditSnapshot`].
pub const MEMORY_BUDGET_AUDIT_PANEL_SCHEMA_VERSION: u32 = 1;

/// Fixed-point basis-points scale (`10_000` bps = `100.00%`).
pub const MEMORY_BUDGET_AUDIT_BPS_SCALE: u32 = 10_000;

/// Default bounded sliding window capacity per subsystem.
pub const DEFAULT_MEMORY_AUDIT_WINDOW_CAPACITY: usize = 64;

/// Default number of consecutive strictly-increasing sample points required to
/// flag a suspected memory leak.
pub const DEFAULT_LEAK_MONOTONIC_TICKS: u32 = 5;

/// Default minimum average growth slope (bytes per tick) required to flag a
/// suspected memory leak.
pub const DEFAULT_LEAK_MIN_SLOPE_BYTES_PER_TICK: u64 = 1_024;

/// Domain separation prefix for [`MemoryBudgetAuditPanel::state_hash`].
pub const MEMORY_BUDGET_AUDIT_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.inspector.memory_budget_audit_panel.v1";

/// Domain separation prefix for [`MemoryAuditSnapshot::compute_digest_hex`].
pub const MEMORY_BUDGET_AUDIT_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound.inspector.memory_budget_audit_panel.snapshot.v1";

/// Validation error returned by [`MemoryBudgetAuditPanel`] configuration and
/// quota registration methods.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditPanelError {
    /// Subsystem name was empty or whitespace-only.
    EmptySubsystemName,
    /// Quota soft limit exceeded hard limit.
    InvalidQuotaLimits {
        subsystem: String,
        soft_limit_bytes: u64,
        hard_limit_bytes: u64,
    },
}

impl fmt::Display for AuditPanelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySubsystemName => f.write_str("subsystem name must not be empty"),
            Self::InvalidQuotaLimits {
                subsystem,
                soft_limit_bytes,
                hard_limit_bytes,
            } => write!(
                f,
                "invalid memory quota for subsystem `{subsystem}`: soft_limit_bytes ({soft_limit_bytes}) exceeds hard_limit_bytes ({hard_limit_bytes})"
            ),
        }
    }
}

impl std::error::Error for AuditPanelError {}

/// Static memory and entity quota limits for a single engine subsystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubsystemQuota {
    pub subsystem: String,
    pub soft_limit_bytes: u64,
    pub hard_limit_bytes: u64,
    pub max_entity_count: u64,
}

impl SubsystemQuota {
    /// Construct a subsystem quota, normalizing `hard_limit_bytes` so that it is
    /// never less than `soft_limit_bytes`.
    #[must_use]
    pub fn new(
        subsystem: impl Into<String>,
        soft_limit_bytes: u64,
        hard_limit_bytes: u64,
        max_entity_count: u64,
    ) -> Self {
        Self {
            subsystem: subsystem.into(),
            soft_limit_bytes,
            hard_limit_bytes: hard_limit_bytes.max(soft_limit_bytes),
            max_entity_count,
        }
    }

    /// Construct and validate a subsystem quota without silent clamping.
    pub fn try_new(
        subsystem: impl Into<String>,
        soft_limit_bytes: u64,
        hard_limit_bytes: u64,
        max_entity_count: u64,
    ) -> Result<Self, AuditPanelError> {
        let subsystem = subsystem.into();
        if subsystem.trim().is_empty() {
            return Err(AuditPanelError::EmptySubsystemName);
        }
        if soft_limit_bytes > hard_limit_bytes {
            return Err(AuditPanelError::InvalidQuotaLimits {
                subsystem,
                soft_limit_bytes,
                hard_limit_bytes,
            });
        }
        Ok(Self {
            subsystem,
            soft_limit_bytes,
            hard_limit_bytes,
            max_entity_count,
        })
    }

    /// Return a copy of this quota with `hard_limit_bytes >= soft_limit_bytes`.
    #[must_use]
    pub fn normalized(&self) -> Self {
        Self {
            subsystem: self.subsystem.clone(),
            soft_limit_bytes: self.soft_limit_bytes,
            hard_limit_bytes: self.hard_limit_bytes.max(self.soft_limit_bytes),
            max_entity_count: self.max_entity_count,
        }
    }
}

/// Single deterministic memory and live-entity sample for one subsystem at a
/// specific simulation tick.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemorySample {
    pub tick: u64,
    pub subsystem: String,
    pub allocated_bytes: u64,
    pub live_entities: u64,
}

impl MemorySample {
    /// Create a new memory sample.
    #[must_use]
    pub fn new(
        tick: u64,
        subsystem: impl Into<String>,
        allocated_bytes: u64,
        live_entities: u64,
    ) -> Self {
        Self {
            tick,
            subsystem: subsystem.into(),
            allocated_bytes,
            live_entities,
        }
    }
}

/// Disposition returned by [`MemoryBudgetAuditPanel::record_sample`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SampleDisposition {
    /// Sample appended as a new tick in the subsystem's sliding window.
    Accepted,
    /// Sample matched the latest tick and replaced that tick's measurement.
    UpdatedSameTick,
    /// Sample tick was strictly older than the latest recorded tick and was safely ignored.
    IgnoredOutOfOrder,
    /// Sample had an empty subsystem name and was safely ignored.
    IgnoredEmptySubsystem,
}

/// Configuration for [`MemoryBudgetAuditPanel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditPanelConfig {
    /// Maximum number of samples retained per subsystem (clamped to `>= 1`).
    pub window_capacity: usize,
    /// Number of consecutive strictly-increasing sample points required to flag
    /// [`AlertSeverity::SuspectedLeak`] (clamped to `>= 2` when evaluating slope).
    pub leak_monotonic_ticks: u32,
    /// Minimum average byte growth per tick required to flag a suspected leak.
    pub leak_min_slope_bytes_per_tick: u64,
}

impl Default for AuditPanelConfig {
    fn default() -> Self {
        Self {
            window_capacity: DEFAULT_MEMORY_AUDIT_WINDOW_CAPACITY,
            leak_monotonic_ticks: DEFAULT_LEAK_MONOTONIC_TICKS,
            leak_min_slope_bytes_per_tick: DEFAULT_LEAK_MIN_SLOPE_BYTES_PER_TICK,
        }
    }
}

impl AuditPanelConfig {
    /// Construct a configuration with `window_capacity` clamped to `>= 1`.
    #[must_use]
    pub fn new(
        window_capacity: usize,
        leak_monotonic_ticks: u32,
        leak_min_slope_bytes_per_tick: u64,
    ) -> Self {
        Self {
            window_capacity: window_capacity.max(1),
            leak_monotonic_ticks,
            leak_min_slope_bytes_per_tick,
        }
    }

    #[must_use]
    const fn effective_window_capacity(&self) -> usize {
        if self.window_capacity == 0 {
            1
        } else {
            self.window_capacity
        }
    }

    #[must_use]
    const fn effective_leak_monotonic_ticks(&self) -> u32 {
        if self.leak_monotonic_ticks < 2 {
            2
        } else {
            self.leak_monotonic_ticks
        }
    }
}

/// Severity classification for a subsystem memory/entity audit row.
///
/// Ordered from lowest to highest severity:
/// `Ok < SoftWarning < SuspectedLeak < HardExceeded`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Ok,
    SoftWarning,
    SuspectedLeak,
    HardExceeded,
}

impl AlertSeverity {
    /// Stable numeric tag used in BLAKE3 hashing and wire encoding.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::SoftWarning => 1,
            Self::SuspectedLeak => 2,
            Self::HardExceeded => 3,
        }
    }

    /// Canonical lowercase label for deterministic table rendering.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::SoftWarning => "soft_warning",
            Self::SuspectedLeak => "suspected_leak",
            Self::HardExceeded => "hard_exceeded",
        }
    }
}

impl fmt::Display for AlertSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Audited memory, entity, peak, and leak-trend status for one subsystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubsystemAuditRow {
    pub subsystem: String,
    pub has_quota: bool,
    pub latest_tick: Option<u64>,
    pub current_bytes: u64,
    pub peak_bytes: u64,
    pub current_entities: u64,
    pub peak_entities: u64,
    pub soft_limit_bytes: u64,
    pub hard_limit_bytes: u64,
    pub max_entity_count: u64,
    /// Current bytes as basis points of `soft_limit_bytes` (`10_000` = 100.00%).
    pub soft_utilization_bps: u32,
    /// Current bytes as basis points of `hard_limit_bytes` (`10_000` = 100.00%).
    pub hard_utilization_bps: u32,
    /// Current live entities as basis points of `max_entity_count` (`10_000` = 100.00%).
    pub entity_utilization_bps: u32,
    pub window_len: usize,
    /// Length (in sample points) of the trailing strictly-increasing byte run.
    pub monotonic_growth_points: u32,
    /// Pure-integer average growth slope (bytes per tick) over the trailing
    /// monotonic growth run, or `0` when fewer than 2 increasing points exist.
    pub leak_slope_bytes_per_tick: u64,
    pub exceeds_soft_limit: bool,
    pub exceeds_hard_limit: bool,
    pub exceeds_entity_limit: bool,
    pub suspected_leak: bool,
    pub out_of_order_samples: u64,
    pub severity: AlertSeverity,
}

/// Complete deterministic audit snapshot across tracked subsystems.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryAuditSnapshot {
    pub schema_version: u32,
    pub window_capacity: usize,
    pub total_allocated_bytes: u64,
    pub total_peak_bytes: u64,
    pub total_live_entities: u64,
    pub total_peak_entities: u64,
    pub ok_count: usize,
    pub soft_warning_count: usize,
    pub suspected_leak_count: usize,
    pub hard_exceeded_count: usize,
    /// All rows included in this snapshot, sorted deterministically by
    /// `severity` descending then `subsystem` ascending.
    pub rows: Vec<SubsystemAuditRow>,
    /// Non-`Ok` alert rows in the same deterministic order.
    pub alert_rows: Vec<SubsystemAuditRow>,
    pub digest_hex: String,
}

impl MemoryAuditSnapshot {
    /// Recompute the canonical BLAKE3 hex digest for this snapshot.
    #[must_use]
    pub fn compute_digest_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MEMORY_BUDGET_AUDIT_SNAPSHOT_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hasher.update(&(self.window_capacity as u64).to_le_bytes());
        hasher.update(&self.total_allocated_bytes.to_le_bytes());
        hasher.update(&self.total_peak_bytes.to_le_bytes());
        hasher.update(&self.total_live_entities.to_le_bytes());
        hasher.update(&self.total_peak_entities.to_le_bytes());
        hasher.update(&(self.ok_count as u64).to_le_bytes());
        hasher.update(&(self.soft_warning_count as u64).to_le_bytes());
        hasher.update(&(self.suspected_leak_count as u64).to_le_bytes());
        hasher.update(&(self.hard_exceeded_count as u64).to_le_bytes());

        hasher.update(&(self.rows.len() as u64).to_le_bytes());
        for row in &self.rows {
            hash_audit_row(&mut hasher, row);
        }

        hasher.update(&(self.alert_rows.len() as u64).to_le_bytes());
        for row in &self.alert_rows {
            hash_audit_row(&mut hasher, row);
        }

        hasher.finalize().to_hex().to_string()
    }

    /// Return true if `self.digest_hex` matches the recomputed BLAKE3 digest.
    #[must_use]
    pub fn verify_digest(&self) -> bool {
        self.digest_hex == self.compute_digest_hex()
    }

    /// Render a deterministic plain-text summary table with `\n` line endings.
    #[must_use]
    pub fn format_summary_table(&self) -> String {
        let mut out = String::new();
        out.push_str(
            "subsystem | severity | bytes | peak_bytes | hard_util_bps | entities | peak_entities | slope_bpt | growth_pts\n",
        );
        for row in &self.rows {
            out.push_str(&format!(
                "{} | {} | {} | {} | {} | {} | {} | {} | {}\n",
                row.subsystem,
                row.severity.as_str(),
                row.current_bytes,
                row.peak_bytes,
                row.hard_utilization_bps,
                row.current_entities,
                row.peak_entities,
                row.leak_slope_bytes_per_tick,
                row.monotonic_growth_points,
            ));
        }
        out.push_str(&format!(
            "TOTAL | ok={} soft_warning={} suspected_leak={} hard_exceeded={} | bytes={} | peak_bytes={} | entities={} | peak_entities={}\n",
            self.ok_count,
            self.soft_warning_count,
            self.suspected_leak_count,
            self.hard_exceeded_count,
            self.total_allocated_bytes,
            self.total_peak_bytes,
            self.total_live_entities,
            self.total_peak_entities,
        ));
        out
    }

    /// Serialize this snapshot to deterministic pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, InspectorError> {
        serde_json::to_string_pretty(self).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }

    /// Deserialize a snapshot from JSON.
    pub fn from_json_str(input: &str) -> Result<Self, InspectorError> {
        serde_json::from_str(input).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }

    /// Serialize this snapshot to deterministic pretty-printed RON with `\n` line endings.
    pub fn to_ron_pretty(&self) -> Result<String, InspectorError> {
        let cfg = ron::ser::PrettyConfig::new()
            .new_line("\n")
            .struct_names(true);
        ron::ser::to_string_pretty(self, cfg).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })
    }

    /// Deserialize a snapshot from RON.
    pub fn from_ron_str(input: &str) -> Result<Self, InspectorError> {
        ron::from_str(input).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WindowSample {
    tick: u64,
    allocated_bytes: u64,
    live_entities: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SubsystemTracker {
    window: VecDeque<WindowSample>,
    peak_bytes: u64,
    peak_entities: u64,
    out_of_order_samples: u64,
}

impl SubsystemTracker {
    fn trim_to_capacity(&mut self, capacity: usize) {
        let cap = capacity.max(1);
        while self.window.len() > cap {
            let _ = self.window.pop_front();
        }
    }

    fn record(&mut self, sample: WindowSample, capacity: usize) -> SampleDisposition {
        if let Some(last) = self.window.back_mut() {
            if sample.tick < last.tick {
                self.out_of_order_samples = self.out_of_order_samples.saturating_add(1);
                return SampleDisposition::IgnoredOutOfOrder;
            }
            if sample.tick == last.tick {
                last.allocated_bytes = sample.allocated_bytes;
                last.live_entities = sample.live_entities;
                self.peak_bytes = self.peak_bytes.max(sample.allocated_bytes);
                self.peak_entities = self.peak_entities.max(sample.live_entities);
                return SampleDisposition::UpdatedSameTick;
            }
        }

        self.window.push_back(sample);
        self.trim_to_capacity(capacity);
        self.peak_bytes = self.peak_bytes.max(sample.allocated_bytes);
        self.peak_entities = self.peak_entities.max(sample.live_entities);
        SampleDisposition::Accepted
    }

    fn clear_peaks(&mut self) {
        if let Some(last) = self.window.back() {
            self.peak_bytes = last.allocated_bytes;
            self.peak_entities = last.live_entities;
        } else {
            self.peak_bytes = 0;
            self.peak_entities = 0;
        }
    }

    /// Analyze trailing strictly-increasing byte growth using pure integer math.
    ///
    /// Returns `(monotonic_growth_points, avg_slope_bytes_per_tick, meets_leak_criteria)`.
    fn evaluate_leak_trend(&self, config: &AuditPanelConfig) -> (u32, u64, bool) {
        let len = self.window.len();
        if len == 0 {
            return (0, 0, false);
        }
        if len == 1 {
            return (1, 0, false);
        }

        let mut start = len - 1;
        while start > 0 {
            let prev = self.window[start - 1];
            let curr = self.window[start];
            if curr.allocated_bytes > prev.allocated_bytes && curr.tick > prev.tick {
                start -= 1;
            } else {
                break;
            }
        }

        let run_points_usize = len - start;
        let run_points = u32::try_from(run_points_usize).unwrap_or(u32::MAX);
        if run_points < 2 {
            return (run_points, 0, false);
        }

        let first = self.window[start];
        let last = self.window[len - 1];
        let delta_bytes = last.allocated_bytes.saturating_sub(first.allocated_bytes);
        let delta_ticks = last.tick.saturating_sub(first.tick);
        if delta_ticks == 0 {
            return (run_points, 0, false);
        }

        let avg_slope = delta_bytes / delta_ticks;
        let required_points = config.effective_leak_monotonic_ticks();
        let meets_slope = u128::from(delta_bytes)
            >= u128::from(config.leak_min_slope_bytes_per_tick)
                .saturating_mul(u128::from(delta_ticks));
        let suspected = run_points >= required_points && meets_slope;

        (run_points, avg_slope, suspected)
    }
}

#[derive(Debug, Clone)]
struct MemoryAuditPieSnapshot {
    config: AuditPanelConfig,
    quotas: BTreeMap<String, SubsystemQuota>,
    trackers: BTreeMap<String, SubsystemTracker>,
}

/// Headless deterministic subsystem memory & entity quota audit panel and leak
/// trend diagnostics engine.
#[derive(Debug, Clone)]
pub struct MemoryBudgetAuditPanel {
    config: AuditPanelConfig,
    quotas: BTreeMap<String, SubsystemQuota>,
    trackers: BTreeMap<String, SubsystemTracker>,
    pie_snapshot: Option<MemoryAuditPieSnapshot>,
}

impl Default for MemoryBudgetAuditPanel {
    fn default() -> Self {
        Self::new(AuditPanelConfig::default())
    }
}

impl MemoryBudgetAuditPanel {
    /// Create a new empty audit panel with `config` (clamping `window_capacity`
    /// to `>= 1`).
    #[must_use]
    pub fn new(mut config: AuditPanelConfig) -> Self {
        config.window_capacity = config.effective_window_capacity();
        Self {
            config,
            quotas: BTreeMap::new(),
            trackers: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    /// Return the active panel configuration.
    #[must_use]
    pub const fn config(&self) -> &AuditPanelConfig {
        &self.config
    }

    /// Replace configuration and immediately enforce the new window capacity.
    pub fn set_config(&mut self, mut config: AuditPanelConfig) {
        config.window_capacity = config.effective_window_capacity();
        self.config = config;
        let cap = self.config.effective_window_capacity();
        for tracker in self.trackers.values_mut() {
            tracker.trim_to_capacity(cap);
        }
    }

    /// Register or update a validated subsystem quota.
    ///
    /// Returns [`AuditPanelError::EmptySubsystemName`] if `quota.subsystem` is
    /// empty/whitespace, or [`AuditPanelError::InvalidQuotaLimits`] if
    /// `soft_limit_bytes > hard_limit_bytes`.
    pub fn register_quota(&mut self, quota: SubsystemQuota) -> Result<(), AuditPanelError> {
        if quota.subsystem.trim().is_empty() {
            return Err(AuditPanelError::EmptySubsystemName);
        }
        if quota.soft_limit_bytes > quota.hard_limit_bytes {
            return Err(AuditPanelError::InvalidQuotaLimits {
                subsystem: quota.subsystem,
                soft_limit_bytes: quota.soft_limit_bytes,
                hard_limit_bytes: quota.hard_limit_bytes,
            });
        }
        self.quotas.insert(quota.subsystem.clone(), quota);
        Ok(())
    }

    /// Register or update a subsystem quota, safely normalizing
    /// `hard_limit_bytes = hard_limit_bytes.max(soft_limit_bytes)` instead of
    /// returning an error when `soft > hard`.
    pub fn register_quota_normalized(
        &mut self,
        quota: SubsystemQuota,
    ) -> Result<(), AuditPanelError> {
        if quota.subsystem.trim().is_empty() {
            return Err(AuditPanelError::EmptySubsystemName);
        }
        let normalized = quota.normalized();
        self.quotas.insert(normalized.subsystem.clone(), normalized);
        Ok(())
    }

    /// Remove a registered subsystem quota.
    pub fn remove_quota(&mut self, subsystem: &str) -> Option<SubsystemQuota> {
        self.quotas.remove(subsystem)
    }

    /// Read-only access to all registered subsystem quotas in deterministic key order.
    #[must_use]
    pub const fn quotas(&self) -> &BTreeMap<String, SubsystemQuota> {
        &self.quotas
    }

    /// Number of subsystems that have recorded at least one sample.
    #[must_use]
    pub fn tracked_subsystem_count(&self) -> usize {
        self.trackers.len()
    }

    /// Record a single memory/entity sample into the bounded sliding window.
    ///
    /// Never panics on unregistered subsystems, empty names, duplicate ticks,
    /// out-of-order ticks, or `u64::MAX` values.
    pub fn record_sample(&mut self, sample: MemorySample) -> SampleDisposition {
        if sample.subsystem.trim().is_empty() {
            return SampleDisposition::IgnoredEmptySubsystem;
        }
        let cap = self.config.effective_window_capacity();
        let tracker = self.trackers.entry(sample.subsystem).or_default();
        tracker.record(
            WindowSample {
                tick: sample.tick,
                allocated_bytes: sample.allocated_bytes,
                live_entities: sample.live_entities,
            },
            cap,
        )
    }

    /// Record a batch of memory samples and return how many were accepted or
    /// updated on the same tick.
    pub fn record_samples<I>(&mut self, samples: I) -> usize
    where
        I: IntoIterator<Item = MemorySample>,
    {
        let mut applied = 0usize;
        for sample in samples {
            match self.record_sample(sample) {
                SampleDisposition::Accepted | SampleDisposition::UpdatedSameTick => {
                    applied = applied.saturating_add(1);
                }
                SampleDisposition::IgnoredOutOfOrder | SampleDisposition::IgnoredEmptySubsystem => {
                }
            }
        }
        applied
    }

    /// Clear historical peak watermarks across all tracked subsystems, resetting
    /// each peak to the latest retained sample (or `0` when empty).
    pub fn clear_peaks(&mut self) {
        for tracker in self.trackers.values_mut() {
            tracker.clear_peaks();
        }
    }

    /// Clear all runtime sampling history, peaks, and out-of-order counters while
    /// preserving registered static quotas.
    pub fn clear_samples(&mut self) {
        self.trackers.clear();
    }

    /// Build a complete deterministic [`MemoryAuditSnapshot`] covering all
    /// registered and sampled subsystems.
    #[must_use]
    pub fn snapshot(&self) -> MemoryAuditSnapshot {
        self.build_snapshot_with_predicate(|_| true)
    }

    /// Build a deterministic [`MemoryAuditSnapshot`] containing only rows whose
    /// severity is at least `min_severity`.
    #[must_use]
    pub fn snapshot_filtered(&self, min_severity: AlertSeverity) -> MemoryAuditSnapshot {
        self.build_snapshot_with_predicate(|row| row.severity >= min_severity)
    }

    /// Build a deterministic [`MemoryAuditSnapshot`] containing only rows with
    /// exact severity `severity`.
    #[must_use]
    pub fn snapshot_by_severity(&self, severity: AlertSeverity) -> MemoryAuditSnapshot {
        self.build_snapshot_with_predicate(|row| row.severity == severity)
    }

    /// Render a deterministic summary table for all tracked/registered subsystems.
    #[must_use]
    pub fn format_summary_table(&self) -> String {
        self.snapshot().format_summary_table()
    }

    /// Compute the domain-separated BLAKE3 state hash of this panel.
    ///
    /// Covers panel configuration, registered quotas, sliding-window samples,
    /// peak watermarks, out-of-order counters, and evaluated alert severities.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MEMORY_BUDGET_AUDIT_STATE_HASH_DOMAIN);
        hasher.update(&(self.config.effective_window_capacity() as u64).to_le_bytes());
        hasher.update(&self.config.leak_monotonic_ticks.to_le_bytes());
        hasher.update(&self.config.leak_min_slope_bytes_per_tick.to_le_bytes());

        hasher.update(&(self.quotas.len() as u64).to_le_bytes());
        for (key, quota) in &self.quotas {
            hash_str(&mut hasher, key);
            hash_str(&mut hasher, &quota.subsystem);
            hasher.update(&quota.soft_limit_bytes.to_le_bytes());
            hasher.update(&quota.hard_limit_bytes.to_le_bytes());
            hasher.update(&quota.max_entity_count.to_le_bytes());
        }

        hasher.update(&(self.trackers.len() as u64).to_le_bytes());
        for (subsystem, tracker) in &self.trackers {
            hash_str(&mut hasher, subsystem);
            hasher.update(&tracker.peak_bytes.to_le_bytes());
            hasher.update(&tracker.peak_entities.to_le_bytes());
            hasher.update(&tracker.out_of_order_samples.to_le_bytes());
            hasher.update(&(tracker.window.len() as u64).to_le_bytes());
            for sample in &tracker.window {
                hasher.update(&sample.tick.to_le_bytes());
                hasher.update(&sample.allocated_bytes.to_le_bytes());
                hasher.update(&sample.live_entities.to_le_bytes());
            }
            let row = self.build_row(subsystem, self.quotas.get(subsystem), Some(tracker));
            hasher.update(&[row.severity.tag()]);
        }

        *hasher.finalize().as_bytes()
    }

    fn build_snapshot_with_predicate<F>(&self, predicate: F) -> MemoryAuditSnapshot
    where
        F: Fn(&SubsystemAuditRow) -> bool,
    {
        let mut names = BTreeSet::new();
        names.extend(self.quotas.keys().cloned());
        names.extend(self.trackers.keys().cloned());

        let mut rows = Vec::with_capacity(names.len());
        for name in names {
            let row = self.build_row(&name, self.quotas.get(&name), self.trackers.get(&name));
            if predicate(&row) {
                rows.push(row);
            }
        }

        rows.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.subsystem.cmp(&b.subsystem))
        });

        let mut total_allocated_bytes = 0u64;
        let mut total_peak_bytes = 0u64;
        let mut total_live_entities = 0u64;
        let mut total_peak_entities = 0u64;
        let mut ok_count = 0usize;
        let mut soft_warning_count = 0usize;
        let mut suspected_leak_count = 0usize;
        let mut hard_exceeded_count = 0usize;

        for row in &rows {
            total_allocated_bytes = total_allocated_bytes.saturating_add(row.current_bytes);
            total_peak_bytes = total_peak_bytes.saturating_add(row.peak_bytes);
            total_live_entities = total_live_entities.saturating_add(row.current_entities);
            total_peak_entities = total_peak_entities.saturating_add(row.peak_entities);
            match row.severity {
                AlertSeverity::Ok => ok_count = ok_count.saturating_add(1),
                AlertSeverity::SoftWarning => {
                    soft_warning_count = soft_warning_count.saturating_add(1);
                }
                AlertSeverity::SuspectedLeak => {
                    suspected_leak_count = suspected_leak_count.saturating_add(1);
                }
                AlertSeverity::HardExceeded => {
                    hard_exceeded_count = hard_exceeded_count.saturating_add(1);
                }
            }
        }

        let alert_rows = rows
            .iter()
            .filter(|row| row.severity != AlertSeverity::Ok)
            .cloned()
            .collect();

        let mut snapshot = MemoryAuditSnapshot {
            schema_version: MEMORY_BUDGET_AUDIT_PANEL_SCHEMA_VERSION,
            window_capacity: self.config.effective_window_capacity(),
            total_allocated_bytes,
            total_peak_bytes,
            total_live_entities,
            total_peak_entities,
            ok_count,
            soft_warning_count,
            suspected_leak_count,
            hard_exceeded_count,
            rows,
            alert_rows,
            digest_hex: String::new(),
        };
        snapshot.digest_hex = snapshot.compute_digest_hex();
        snapshot
    }

    fn build_row(
        &self,
        subsystem: &str,
        quota: Option<&SubsystemQuota>,
        tracker: Option<&SubsystemTracker>,
    ) -> SubsystemAuditRow {
        let (
            latest_tick,
            current_bytes,
            peak_bytes,
            current_entities,
            peak_entities,
            window_len,
            out_of_order_samples,
            monotonic_growth_points,
            leak_slope_bytes_per_tick,
            suspected_leak,
        ) = match tracker {
            Some(t) => {
                let (tick, bytes, entities) = t.window.back().map_or((None, 0, 0), |s| {
                    (Some(s.tick), s.allocated_bytes, s.live_entities)
                });
                let (growth_pts, slope, leak) = t.evaluate_leak_trend(&self.config);
                (
                    tick,
                    bytes,
                    t.peak_bytes,
                    entities,
                    t.peak_entities,
                    t.window.len(),
                    t.out_of_order_samples,
                    growth_pts,
                    slope,
                    leak,
                )
            }
            None => (None, 0, 0, 0, 0, 0, 0, 0, 0, false),
        };

        let (
            has_quota,
            soft_limit_bytes,
            hard_limit_bytes,
            max_entity_count,
            soft_utilization_bps,
            hard_utilization_bps,
            entity_utilization_bps,
            exceeds_soft_limit,
            exceeds_hard_limit,
            exceeds_entity_limit,
        ) = match quota {
            Some(q) => {
                let norm = q.normalized();
                let soft_util = compute_utilization_bps(current_bytes, norm.soft_limit_bytes);
                let hard_util = compute_utilization_bps(current_bytes, norm.hard_limit_bytes);
                let entity_util = compute_utilization_bps(current_entities, norm.max_entity_count);
                let over_hard = norm.hard_limit_bytes > 0 && current_bytes > norm.hard_limit_bytes;
                let over_soft = norm.soft_limit_bytes > 0 && current_bytes > norm.soft_limit_bytes;
                let over_entities =
                    norm.max_entity_count > 0 && current_entities > norm.max_entity_count;
                (
                    true,
                    norm.soft_limit_bytes,
                    norm.hard_limit_bytes,
                    norm.max_entity_count,
                    soft_util,
                    hard_util,
                    entity_util,
                    over_soft,
                    over_hard,
                    over_entities,
                )
            }
            None => (false, 0, 0, 0, 0, 0, 0, false, false, false),
        };

        let severity = if exceeds_hard_limit || exceeds_entity_limit {
            AlertSeverity::HardExceeded
        } else if suspected_leak {
            AlertSeverity::SuspectedLeak
        } else if exceeds_soft_limit {
            AlertSeverity::SoftWarning
        } else {
            AlertSeverity::Ok
        };

        SubsystemAuditRow {
            subsystem: subsystem.to_owned(),
            has_quota,
            latest_tick,
            current_bytes,
            peak_bytes,
            current_entities,
            peak_entities,
            soft_limit_bytes,
            hard_limit_bytes,
            max_entity_count,
            soft_utilization_bps,
            hard_utilization_bps,
            entity_utilization_bps,
            window_len,
            monotonic_growth_points,
            leak_slope_bytes_per_tick,
            exceeds_soft_limit,
            exceeds_hard_limit,
            exceeds_entity_limit,
            suspected_leak,
            out_of_order_samples,
            severity,
        }
    }
}

impl PieParticipant for MemoryBudgetAuditPanel {
    fn participant_name(&self) -> &'static str {
        "memory_budget_audit_panel"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(MemoryAuditPieSnapshot {
            config: self.config,
            quotas: self.quotas.clone(),
            trackers: self.trackers.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.trackers.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.quotas = snapshot.quotas;
            self.trackers = snapshot.trackers;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

/// Compute integer basis-points utilization (`current / limit * 10_000`),
/// rounded half-up and saturated to `u32::MAX`. Returns `0` when `limit == 0`.
#[must_use]
pub fn compute_utilization_bps(current: u64, limit: u64) -> u32 {
    if limit == 0 {
        return 0;
    }
    let denom = u128::from(limit);
    let numer = u128::from(current).saturating_mul(u128::from(MEMORY_BUDGET_AUDIT_BPS_SCALE));
    let rounded = (numer.saturating_add(denom / 2)) / denom;
    u32::try_from(rounded).unwrap_or(u32::MAX)
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

fn hash_audit_row(hasher: &mut blake3::Hasher, row: &SubsystemAuditRow) {
    hash_str(hasher, &row.subsystem);
    hasher.update(&[u8::from(row.has_quota)]);
    match row.latest_tick {
        Some(tick) => {
            hasher.update(&[1]);
            hasher.update(&tick.to_le_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hasher.update(&row.current_bytes.to_le_bytes());
    hasher.update(&row.peak_bytes.to_le_bytes());
    hasher.update(&row.current_entities.to_le_bytes());
    hasher.update(&row.peak_entities.to_le_bytes());
    hasher.update(&row.soft_limit_bytes.to_le_bytes());
    hasher.update(&row.hard_limit_bytes.to_le_bytes());
    hasher.update(&row.max_entity_count.to_le_bytes());
    hasher.update(&row.soft_utilization_bps.to_le_bytes());
    hasher.update(&row.hard_utilization_bps.to_le_bytes());
    hasher.update(&row.entity_utilization_bps.to_le_bytes());
    hasher.update(&(row.window_len as u64).to_le_bytes());
    hasher.update(&row.monotonic_growth_points.to_le_bytes());
    hasher.update(&row.leak_slope_bytes_per_tick.to_le_bytes());
    hasher.update(&[
        u8::from(row.exceeds_soft_limit),
        u8::from(row.exceeds_hard_limit),
        u8::from(row.exceeds_entity_limit),
        u8::from(row.suspected_leak),
        row.severity.tag(),
    ]);
    hasher.update(&row.out_of_order_samples.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utilization_bps_handles_zero_and_u64_max_without_panic() {
        assert_eq!(compute_utilization_bps(1_000, 0), 0);
        assert_eq!(compute_utilization_bps(500, 1_000), 5_000);
        assert_eq!(compute_utilization_bps(1_000, 1_000), 10_000);
        assert_eq!(compute_utilization_bps(u64::MAX, 1), u32::MAX);
        assert_eq!(compute_utilization_bps(u64::MAX, u64::MAX), 10_000);
    }

    #[test]
    fn quota_validation_and_normalization() {
        let err = SubsystemQuota::try_new("physics", 200, 100, 50);
        assert_eq!(
            err,
            Err(AuditPanelError::InvalidQuotaLimits {
                subsystem: "physics".to_owned(),
                soft_limit_bytes: 200,
                hard_limit_bytes: 100,
            })
        );
        let norm = SubsystemQuota::new("physics", 200, 100, 50);
        assert_eq!(norm.soft_limit_bytes, 200);
        assert_eq!(norm.hard_limit_bytes, 200);
    }
}
