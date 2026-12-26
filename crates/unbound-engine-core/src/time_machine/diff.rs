use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::hash::{HashLayer, LayerHashDiff, LayeredWorldHash, WorldHashDiagnostic, hash_to_hex};
use crate::time_machine::timeline::SnapshotTimeline;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesyncSearchStrategy {
    Binary,
    Linear,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesyncStatus {
    Synchronized,
    Diverged,
    NoCommonTicks,
}

impl DesyncStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Synchronized => "synchronized",
            Self::Diverged => "diverged",
            Self::NoCommonTicks => "no_common_ticks",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesyncDiff {
    pub status: DesyncStatus,
    pub strategy: DesyncSearchStrategy,
    pub compared_ticks: usize,
    pub probes: usize,
    pub common_tick_range: Option<(u64, u64)>,
    pub last_matching_tick: Option<u64>,
    pub first_divergent_tick: Option<u64>,
    pub first_divergent_layer: Option<HashLayer>,
    pub divergent_layers: Vec<LayerHashDiff>,
    pub divergent_mask: u8,
    pub expected_hash: Option<LayeredWorldHash>,
    pub actual_hash: Option<LayeredWorldHash>,
    pub diagnostic: Option<WorldHashDiagnostic>,
    pub only_in_expected_ticks: BTreeSet<u64>,
    pub only_in_actual_ticks: BTreeSet<u64>,
}

impl DesyncDiff {
    #[must_use]
    pub const fn is_synchronized(&self) -> bool {
        matches!(self.status, DesyncStatus::Synchronized)
    }

    #[must_use]
    pub const fn is_diverged(&self) -> bool {
        matches!(self.status, DesyncStatus::Diverged)
    }

    #[must_use]
    pub fn divergent_layer_names(&self) -> Vec<&'static str> {
        self.divergent_layers
            .iter()
            .map(|diff| diff.layer.as_str())
            .collect()
    }

    #[must_use]
    pub fn format_human_report(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "DesyncDiff status={} compared_ticks={} probes={}",
            self.status.as_str(),
            self.compared_ticks,
            self.probes
        );
        if let Some((start, end)) = self.common_tick_range {
            let _ = writeln!(out, "common_tick_range={start}..={end}");
        }
        if let Some(last_match) = self.last_matching_tick {
            let _ = writeln!(out, "last_matching_tick={last_match}");
        }
        if let Some(tick) = self.first_divergent_tick {
            let layer_name = self
                .first_divergent_layer
                .map_or("world_hash", HashLayer::as_str);
            let _ = writeln!(
                out,
                "first_divergent_tick={tick} first_divergent_layer={layer_name} divergent_mask=0x{:02x}",
                self.divergent_mask
            );
        }
        for diff in &self.divergent_layers {
            let _ = writeln!(out, "  - {}", diff.summary_line());
        }
        if !self.only_in_expected_ticks.is_empty() {
            let _ = writeln!(
                out,
                "only_in_expected_count={}",
                self.only_in_expected_ticks.len()
            );
        }
        if !self.only_in_actual_ticks.is_empty() {
            let _ = writeln!(
                out,
                "only_in_actual_count={}",
                self.only_in_actual_ticks.len()
            );
        }
        out
    }

    #[must_use]
    pub fn format_ai_structured_report(&self) -> String {
        let mut out = String::new();
        let strategy_name = match self.strategy {
            DesyncSearchStrategy::Binary => "binary",
            DesyncSearchStrategy::Linear => "linear",
        };
        let _ = writeln!(out, "status={}", self.status.as_str());
        let _ = writeln!(out, "strategy={strategy_name}");
        let _ = writeln!(out, "compared_ticks={}", self.compared_ticks);
        let _ = writeln!(out, "probes={}", self.probes);

        match self.common_tick_range {
            Some((start, end)) => {
                let _ = writeln!(out, "common_tick_start={start}");
                let _ = writeln!(out, "common_tick_end={end}");
            }
            None => {
                let _ = writeln!(out, "common_tick_start=none");
                let _ = writeln!(out, "common_tick_end=none");
            }
        }

        match self.last_matching_tick {
            Some(tick) => {
                let _ = writeln!(out, "last_matching_tick={tick}");
            }
            None => {
                let _ = writeln!(out, "last_matching_tick=none");
            }
        }

        match self.first_divergent_tick {
            Some(tick) => {
                let _ = writeln!(out, "first_divergent_tick={tick}");
            }
            None => {
                let _ = writeln!(out, "first_divergent_tick=none");
            }
        }

        match self.first_divergent_layer {
            Some(layer) => {
                let _ = writeln!(out, "first_divergent_layer={}", layer.as_str());
            }
            None => {
                let _ = writeln!(out, "first_divergent_layer=none");
            }
        }

        let _ = writeln!(out, "divergent_mask=0x{:02x}", self.divergent_mask);
        let layers_joined = self.divergent_layer_names().join(",");
        let _ = writeln!(
            out,
            "divergent_layers={}",
            if layers_joined.is_empty() {
                "none"
            } else {
                &layers_joined
            }
        );

        if let (Some(expected), Some(actual)) = (self.expected_hash, self.actual_hash) {
            let _ = writeln!(out, "expected_world_hash={}", expected.world_hash_hex());
            let _ = writeln!(out, "actual_world_hash={}", actual.world_hash_hex());
        }

        for diff in &self.divergent_layers {
            let _ = writeln!(
                out,
                "layer_diff.{}={}->{}",
                diff.layer.as_str(),
                hash_to_hex(&diff.expected),
                hash_to_hex(&diff.actual)
            );
        }

        let _ = writeln!(
            out,
            "only_in_expected_count={}",
            self.only_in_expected_ticks.len()
        );
        let _ = writeln!(
            out,
            "only_in_actual_count={}",
            self.only_in_actual_ticks.len()
        );
        out
    }
}

#[must_use]
pub fn diff_snapshot_timelines(
    expected: &SnapshotTimeline,
    actual: &SnapshotTimeline,
    strategy: DesyncSearchStrategy,
) -> DesyncDiff {
    diff_timelines(expected.hash_timeline(), actual.hash_timeline(), strategy)
}

#[must_use]
pub fn diff_timelines(
    expected: &BTreeMap<u64, LayeredWorldHash>,
    actual: &BTreeMap<u64, LayeredWorldHash>,
    strategy: DesyncSearchStrategy,
) -> DesyncDiff {
    let mut common_ticks = Vec::new();
    let mut only_in_expected_ticks = BTreeSet::new();
    let mut only_in_actual_ticks = BTreeSet::new();

    for &tick in expected.keys() {
        if actual.contains_key(&tick) {
            common_ticks.push(tick);
        } else {
            only_in_expected_ticks.insert(tick);
        }
    }
    for &tick in actual.keys() {
        if !expected.contains_key(&tick) {
            only_in_actual_ticks.insert(tick);
        }
    }

    if common_ticks.is_empty() {
        return DesyncDiff {
            status: DesyncStatus::NoCommonTicks,
            strategy,
            compared_ticks: 0,
            probes: 0,
            common_tick_range: None,
            last_matching_tick: None,
            first_divergent_tick: None,
            first_divergent_layer: None,
            divergent_layers: Vec::new(),
            divergent_mask: 0,
            expected_hash: None,
            actual_hash: None,
            diagnostic: None,
            only_in_expected_ticks,
            only_in_actual_ticks,
        };
    }

    let common_tick_range = Some((common_ticks[0], common_ticks[common_ticks.len() - 1]));
    let mut probes = 0_usize;

    let first_divergent_idx = match strategy {
        DesyncSearchStrategy::Linear => {
            let mut found = None;
            for (idx, &tick) in common_ticks.iter().enumerate() {
                probes = probes.saturating_add(1);
                if !hashes_consistent(&expected[&tick], &actual[&tick]) {
                    found = Some(idx);
                    break;
                }
            }
            found
        }
        DesyncSearchStrategy::Binary => {
            let last_idx = common_ticks.len() - 1;
            probes = probes.saturating_add(1);
            if hashes_consistent(
                &expected[&common_ticks[last_idx]],
                &actual[&common_ticks[last_idx]],
            ) {
                None
            } else {
                let mut low = 0_usize;
                let mut high = last_idx;
                while low < high {
                    let mid = low + (high - low) / 2;
                    probes = probes.saturating_add(1);
                    let tick = common_ticks[mid];
                    if hashes_consistent(&expected[&tick], &actual[&tick]) {
                        low = mid + 1;
                    } else {
                        high = mid;
                    }
                }
                Some(low)
            }
        }
    };

    match first_divergent_idx {
        None => DesyncDiff {
            status: DesyncStatus::Synchronized,
            strategy,
            compared_ticks: common_ticks.len(),
            probes,
            common_tick_range,
            last_matching_tick: common_ticks.last().copied(),
            first_divergent_tick: None,
            first_divergent_layer: None,
            divergent_layers: Vec::new(),
            divergent_mask: 0,
            expected_hash: None,
            actual_hash: None,
            diagnostic: None,
            only_in_expected_ticks,
            only_in_actual_ticks,
        },
        Some(idx) => {
            let tick = common_ticks[idx];
            let last_matching_tick = if idx > 0 {
                Some(common_ticks[idx - 1])
            } else {
                None
            };
            let expected_hash = expected[&tick];
            let actual_hash = actual[&tick];
            let diagnostic = expected_hash.diagnose_against(&actual_hash);
            let first_divergent_layer = diagnostic.first_divergent;
            let divergent_layers = diagnostic.divergent_layers.clone();
            let divergent_mask = diagnostic.divergent_mask;

            DesyncDiff {
                status: DesyncStatus::Diverged,
                strategy,
                compared_ticks: common_ticks.len(),
                probes,
                common_tick_range,
                last_matching_tick,
                first_divergent_tick: Some(tick),
                first_divergent_layer,
                divergent_layers,
                divergent_mask,
                expected_hash: Some(expected_hash),
                actual_hash: Some(actual_hash),
                diagnostic: Some(diagnostic),
                only_in_expected_ticks,
                only_in_actual_ticks,
            }
        }
    }
}

fn hashes_consistent(expected: &LayeredWorldHash, actual: &LayeredWorldHash) -> bool {
    expected.verify_world_hash() && actual.verify_world_hash() && expected == actual
}
