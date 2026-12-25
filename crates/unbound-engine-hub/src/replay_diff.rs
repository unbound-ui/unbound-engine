//! Deterministic `.replay` and tick hash-log diffing with `LayeredWorldHash`
//! subsystem attribution and machine-readable JSON reporting.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_core::{
    HashLayer, LayeredWorldHash, WorldHashDiagnostic, hash_to_hex, hex_to_hash,
};
use unbound_engine_input::{InputError, REPLAY_MAGIC, ReplayFile, fold_blake3_to_u64};

use crate::doctor::normalize_display_path;
use crate::json::JsonValue;
use crate::{EXIT_OK, EXIT_REPLAY_DIVERGED, EXIT_REPLAY_FAILED, HubError};

/// Stable JSON schema version for machine-readable `replay-diff` reports.
pub const REPLAY_DIFF_JSON_SCHEMA_VERSION: u64 = 1;

/// Maximum single replay or hash-log file size accepted by `replay-inspect` and `replay-diff` (64 MiB).
pub const MAX_REPLAY_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum number of files scanned per directory in batch `replay-diff`.
const MAX_BATCH_REPLAY_FILES: usize = 4096;

/// Maximum directory recursion depth in batch `replay-diff`.
const MAX_BATCH_DIR_DEPTH: usize = 32;

/// Input artifact format detected for a replay diff operand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaySourceKind {
    /// Binary `.replay` recording decoded via `ReplayFile::from_bytes`.
    BinaryReplay,
    /// Line-oriented deterministic hash log (key-value or JSONL).
    HashLog,
}

impl ReplaySourceKind {
    /// Returns the stable lowercase label emitted in plain-text and JSON output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BinaryReplay => "replay",
            Self::HashLog => "hash_log",
        }
    }
}

/// Optional replay header metadata extracted from binary `.replay` inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayMetadata {
    /// Replay binary format version (`1` or `2`).
    pub format_version: u16,
    /// Engine semantic version string.
    pub engine_version: String,
    /// Deterministic map or slice identifier.
    pub map_id: String,
    /// Root simulation seed.
    pub seed: u64,
    /// Fixed simulation tick rate in Hz.
    pub tick_hz: u32,
    /// Final simulated tick recorded in the replay.
    pub final_tick: u64,
}

/// Single deterministic tick hash sample on a replay timeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayTickEntry {
    /// Fixed simulation tick index.
    pub tick: u64,
    /// 64-bit world hash summary for this tick.
    pub world_hash: u64,
    /// Optional 6-layer `BLAKE3` world hash for subsystem attribution.
    pub layered_hash: Option<LayeredWorldHash>,
}

/// Normalized deterministic timeline extracted from either a binary `.replay` file
/// or a text hash log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayTimeline {
    /// Detected input source format.
    pub source_kind: ReplaySourceKind,
    /// Optional header metadata (present for binary `.replay` inputs).
    pub metadata: Option<ReplayMetadata>,
    /// Optional initial world hash prior to tick progression.
    pub initial_world_hash: Option<u64>,
    /// Optional initial 6-layer world hash prior to tick progression.
    pub initial_layered_hash: Option<LayeredWorldHash>,
    /// Strictly ordered tick hash samples keyed by simulation tick.
    pub entries: BTreeMap<u64, ReplayTickEntry>,
}

impl ReplayTimeline {
    /// Builds a normalized timeline from a decoded [`ReplayFile`].
    #[must_use]
    pub fn from_replay_file(replay: &ReplayFile) -> Self {
        let mut entries = BTreeMap::new();
        for cp in &replay.checkpoints {
            entries.insert(
                cp.tick,
                ReplayTickEntry {
                    tick: cp.tick,
                    world_hash: cp.world_hash,
                    layered_hash: cp.layered_hash,
                },
            );
        }
        // Always include the final tick record if no checkpoint already recorded it.
        entries.entry(replay.final_tick).or_insert(ReplayTickEntry {
            tick: replay.final_tick,
            world_hash: replay.final_world_hash,
            layered_hash: replay.final_layered_hash,
        });

        Self {
            source_kind: ReplaySourceKind::BinaryReplay,
            metadata: Some(ReplayMetadata {
                format_version: replay.header.format_version,
                engine_version: replay.header.engine_version.clone(),
                map_id: replay.header.map_id.clone(),
                seed: replay.header.seed,
                tick_hz: replay.header.tick_hz,
                final_tick: replay.final_tick,
            }),
            initial_world_hash: Some(replay.header.initial_world_hash),
            initial_layered_hash: replay.header.initial_layered_hash,
            entries,
        }
    }

    /// Parses a line-oriented deterministic hash log (key-value or flat JSONL)
    /// into a normalized [`ReplayTimeline`].
    pub fn parse_hash_log(content: &str) -> Result<Self, String> {
        let mut entries = BTreeMap::new();
        let mut prev_tick: Option<u64> = None;

        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }

            let kv = if trimmed.starts_with('{') {
                parse_flat_json_line(trimmed, line_no)?
            } else {
                parse_kv_line(trimmed, line_no)?
            };

            let entry = build_tick_entry_from_kv(&kv, line_no)?;
            if let Some(prev) = prev_tick
                && entry.tick <= prev
            {
                return Err(format!(
                    "line {line_no}: non-monotonic tick {} (previous tick was {prev})",
                    entry.tick
                ));
            }
            prev_tick = Some(entry.tick);
            entries.insert(entry.tick, entry);
        }

        if entries.is_empty() {
            return Err(String::from("hash log contains no tick records"));
        }

        Ok(Self {
            source_kind: ReplaySourceKind::HashLog,
            metadata: None,
            initial_world_hash: None,
            initial_layered_hash: None,
            entries,
        })
    }

    /// Loads a `.replay` binary recording or text hash log from disk.
    pub fn load_from_path(path: &Path) -> Result<Self, HubError> {
        let display = normalize_display_path(path);
        let meta = fs::metadata(path).map_err(|err| HubError::Io {
            path: display.clone(),
            message: err.to_string(),
        })?;
        if meta.is_dir() {
            return Err(HubError::Io {
                path: display,
                message: String::from("path is a directory, expected a replay file or hash log"),
            });
        }
        if meta.len() > MAX_REPLAY_FILE_BYTES {
            return Err(HubError::ReplayLogInvalid {
                path: display,
                message: format!(
                    "replay input size {} exceeds maximum allowed size of {MAX_REPLAY_FILE_BYTES} bytes",
                    meta.len()
                ),
            });
        }

        let bytes = fs::read(path).map_err(|err| HubError::Io {
            path: display,
            message: err.to_string(),
        })?;

        let is_binary_replay = bytes.starts_with(REPLAY_MAGIC)
            || path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("replay"));

        if is_binary_replay {
            let replay = ReplayFile::from_bytes(&bytes)?;
            return Ok(Self::from_replay_file(&replay));
        }

        let text = String::from_utf8(bytes).map_err(|err| HubError::ReplayLogInvalid {
            path: normalize_display_path(path),
            message: format!("invalid UTF-8 in hash log: {err}"),
        })?;
        Self::parse_hash_log(&text).map_err(|message| HubError::ReplayLogInvalid {
            path: normalize_display_path(path),
            message,
        })
    }
}

/// High-level classification of a `replay-diff` comparison outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DivergenceKind {
    /// Both timelines matched completely with zero hash or metadata divergence.
    Matched,
    /// Initial world hashes diverged before tick progression.
    InitialHashMismatch,
    /// Tick hashes diverged at `first_divergent_tick`.
    HashMismatch,
    /// Expected timeline has a tick missing from the actual timeline.
    MissingTickInActual,
    /// Actual timeline has an extra tick missing from the expected timeline.
    MissingTickInExpected,
    /// All compared hashes matched, but binary replay header metadata diverged.
    MetadataMismatch,
}

impl DivergenceKind {
    /// Returns the stable snake_case identifier emitted in plain-text and JSON output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Matched => "none",
            Self::InitialHashMismatch => "initial_hash_mismatch",
            Self::HashMismatch => "hash_mismatch",
            Self::MissingTickInActual => "missing_tick_in_actual",
            Self::MissingTickInExpected => "missing_tick_in_expected",
            Self::MetadataMismatch => "metadata_mismatch",
        }
    }
}

/// Single mismatched subsystem entry within a [`LayeredWorldHash`] comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayLayerDiffEntry {
    /// Canonical subsystem layer name (`ecs`, `physics`, `nav`, `input`, `rng_clock`, `animation`).
    pub layer: &'static str,
    /// Expected 64-character lowercase hex `BLAKE3` digest.
    pub expected: String,
    /// Actual 64-character lowercase hex `BLAKE3` digest.
    pub actual: String,
}

/// Detailed 6-layer `LayeredWorldHash` divergence report at the first divergent tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayLayeredDiff {
    /// Whether the expected snapshot's `world_hash` matches its 6 sub-layer hashes.
    pub expected_valid: bool,
    /// Whether the actual snapshot's `world_hash` matches its 6 sub-layer hashes.
    pub actual_valid: bool,
    /// Whether the 32-byte `world_hash` digests are byte-identical.
    pub world_hash_matches: bool,
    /// Expected 64-character hex `world_hash`.
    pub expected_world_hash: String,
    /// Actual 64-character hex `world_hash`.
    pub actual_world_hash: String,
    /// 6-bit subsystem divergence bitmask (`HashLayer::bit_mask`).
    pub divergent_mask: u8,
    /// Earliest divergent subsystem in canonical `HashLayer::ALL` order.
    pub first_divergent_layer: Option<&'static str>,
    /// All mismatched subsystem layers in canonical `HashLayer::ALL` order.
    pub divergent_layers: Vec<ReplayLayerDiffEntry>,
    /// All matching subsystem layers in canonical `HashLayer::ALL` order.
    pub matching_layers: Vec<&'static str>,
}

impl ReplayLayeredDiff {
    /// Builds a [`ReplayLayeredDiff`] from expected and actual [`LayeredWorldHash`] values.
    #[must_use]
    pub fn from_hashes(expected: &LayeredWorldHash, actual: &LayeredWorldHash) -> Self {
        let diag: WorldHashDiagnostic = expected.diagnose_against(actual);
        let divergent_layers = diag
            .divergent_layers
            .iter()
            .map(|diff| ReplayLayerDiffEntry {
                layer: diff.layer.as_str(),
                expected: diff.expected_hex(),
                actual: diff.actual_hex(),
            })
            .collect();
        let matching_layers = diag
            .matching_layers
            .iter()
            .map(|layer| layer.as_str())
            .collect();

        Self {
            expected_valid: diag.expected_valid,
            actual_valid: diag.actual_valid,
            world_hash_matches: diag.world_hash_matches,
            expected_world_hash: expected.world_hash_hex(),
            actual_world_hash: actual.world_hash_hex(),
            divergent_mask: diag.divergent_mask,
            first_divergent_layer: diag.first_divergent.map(HashLayer::as_str),
            divergent_layers,
            matching_layers,
        }
    }
}

/// Complete deterministic report produced by `replay-diff`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayDiffReport {
    /// Display path or label of the expected (baseline) replay or hash log.
    pub expected_file: String,
    /// Display path or label of the actual (candidate) replay or hash log.
    pub actual_file: String,
    /// Detected format of the expected input.
    pub expected_format: ReplaySourceKind,
    /// Detected format of the actual input.
    pub actual_format: ReplaySourceKind,
    /// `true` when zero hash or metadata divergences were found.
    pub matched: bool,
    /// Standardized semantic exit code (`EXIT_OK` when matched, `EXIT_REPLAY_DIVERGED` otherwise).
    pub exit_code: u8,
    /// High-level classification of the diff outcome.
    pub divergence_kind: DivergenceKind,
    /// Number of ticks compared before stopping (or total matched ticks).
    pub compared_ticks: usize,
    /// Total tick entries present in the expected timeline.
    pub expected_tick_count: usize,
    /// Total tick entries present in the actual timeline.
    pub actual_tick_count: usize,
    /// Earliest tick where divergence was observed, if any.
    pub first_divergent_tick: Option<u64>,
    /// Last tick that matched prior to the first divergence, if any.
    pub last_matched_tick: Option<u64>,
    /// Expected 64-bit world hash at the first divergent point, if available.
    pub expected_world_hash: Option<u64>,
    /// Actual 64-bit world hash at the first divergent point, if available.
    pub actual_world_hash: Option<u64>,
    /// Detailed 6-layer `LayeredWorldHash` attribution when layered hashes are present.
    pub layered_diff: Option<ReplayLayeredDiff>,
    /// Sorted list of binary replay header metadata mismatches, if any.
    pub metadata_mismatches: Vec<String>,
    /// Deterministic human-readable summary detail for the divergence.
    pub detail: String,
}

impl ReplayDiffReport {
    /// Returns `true` when both inputs are completely consistent.
    #[must_use]
    pub const fn is_match(&self) -> bool {
        self.matched
    }

    /// Renders this report as deterministic plain text.
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.matched { "ok" } else { "diverged" };
        let mut lines = vec![
            format!(
                "replay-diff: status={status} divergence={} compared_ticks={} expected_ticks={} actual_ticks={}",
                self.divergence_kind.as_str(),
                self.compared_ticks,
                self.expected_tick_count,
                self.actual_tick_count
            ),
            format!(
                "expected: {} ({})",
                self.expected_file,
                self.expected_format.as_str()
            ),
            format!(
                "actual: {} ({})",
                self.actual_file,
                self.actual_format.as_str()
            ),
        ];

        if let Some(tick) = self.first_divergent_tick {
            lines.push(format!("first_divergent_tick: {tick}"));
        }
        if let Some(last) = self.last_matched_tick {
            lines.push(format!("last_matched_tick: {last}"));
        }
        if let Some(exp_hash) = self.expected_world_hash {
            lines.push(format!("expected_world_hash: 0x{exp_hash:016x}"));
        }
        if let Some(act_hash) = self.actual_world_hash {
            lines.push(format!("actual_world_hash: 0x{act_hash:016x}"));
        }
        if let Some(layered) = &self.layered_diff {
            lines.push(format!(
                "layered_world_hash: expected={} actual={} divergent_mask=0x{:02x}",
                layered.expected_world_hash, layered.actual_world_hash, layered.divergent_mask
            ));
            if let Some(first_layer) = layered.first_divergent_layer {
                lines.push(format!("first_divergent_layer: {first_layer}"));
            }
            for diff in &layered.divergent_layers {
                lines.push(format!(
                    "  - layer={} expected={} actual={}",
                    diff.layer, diff.expected, diff.actual
                ));
            }
        }
        for mismatch in &self.metadata_mismatches {
            lines.push(format!("  - metadata: {mismatch}"));
        }
        if !self.detail.is_empty() {
            lines.push(format!("detail: {}", self.detail));
        }

        lines.join("\n")
    }

    /// Renders this report as deterministic, pretty-printed JSON.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let layered_json = match &self.layered_diff {
            Some(layered) => {
                let divergent_json = layered
                    .divergent_layers
                    .iter()
                    .map(|entry| {
                        JsonValue::object([
                            ("actual", JsonValue::string(&entry.actual)),
                            ("expected", JsonValue::string(&entry.expected)),
                            ("layer", JsonValue::string(entry.layer)),
                        ])
                    })
                    .collect();
                let matching_json = layered
                    .matching_layers
                    .iter()
                    .map(|name| JsonValue::string(*name))
                    .collect();
                JsonValue::object([
                    ("actual_valid", JsonValue::Bool(layered.actual_valid)),
                    (
                        "actual_world_hash",
                        JsonValue::string(&layered.actual_world_hash),
                    ),
                    ("divergent_layers", JsonValue::Array(divergent_json)),
                    (
                        "divergent_mask",
                        JsonValue::string(format!("0x{:02x}", layered.divergent_mask)),
                    ),
                    (
                        "divergent_mask_bits",
                        JsonValue::U64(u64::from(layered.divergent_mask)),
                    ),
                    ("expected_valid", JsonValue::Bool(layered.expected_valid)),
                    (
                        "expected_world_hash",
                        JsonValue::string(&layered.expected_world_hash),
                    ),
                    (
                        "first_divergent_layer",
                        match layered.first_divergent_layer {
                            Some(layer) => JsonValue::string(layer),
                            None => JsonValue::Null,
                        },
                    ),
                    ("matching_layers", JsonValue::Array(matching_json)),
                    (
                        "world_hash_matches",
                        JsonValue::Bool(layered.world_hash_matches),
                    ),
                ])
            }
            None => JsonValue::Null,
        };

        let metadata_json = self
            .metadata_mismatches
            .iter()
            .map(JsonValue::string)
            .collect();

        let payload = JsonValue::object([
            ("actual_file", JsonValue::string(&self.actual_file)),
            (
                "actual_format",
                JsonValue::string(self.actual_format.as_str()),
            ),
            (
                "actual_tick_count",
                JsonValue::usize(self.actual_tick_count),
            ),
            (
                "actual_world_hash",
                match self.actual_world_hash {
                    Some(hash) => JsonValue::string(format!("0x{hash:016x}")),
                    None => JsonValue::Null,
                },
            ),
            ("command", JsonValue::string("replay-diff")),
            ("compared_ticks", JsonValue::usize(self.compared_ticks)),
            ("detail", JsonValue::string(&self.detail)),
            (
                "divergence_kind",
                JsonValue::string(self.divergence_kind.as_str()),
            ),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code))),
            ("expected_file", JsonValue::string(&self.expected_file)),
            (
                "expected_format",
                JsonValue::string(self.expected_format.as_str()),
            ),
            (
                "expected_tick_count",
                JsonValue::usize(self.expected_tick_count),
            ),
            (
                "expected_world_hash",
                match self.expected_world_hash {
                    Some(hash) => JsonValue::string(format!("0x{hash:016x}")),
                    None => JsonValue::Null,
                },
            ),
            (
                "first_divergent_tick",
                match self.first_divergent_tick {
                    Some(tick) => JsonValue::U64(tick),
                    None => JsonValue::Null,
                },
            ),
            (
                "last_matched_tick",
                match self.last_matched_tick {
                    Some(tick) => JsonValue::U64(tick),
                    None => JsonValue::Null,
                },
            ),
            ("layered_diff", layered_json),
            ("matched", JsonValue::Bool(self.matched)),
            ("metadata_mismatches", JsonValue::Array(metadata_json)),
            (
                "schema_version",
                JsonValue::U64(REPLAY_DIFF_JSON_SCHEMA_VERSION),
            ),
            (
                "status",
                JsonValue::string(if self.matched { "ok" } else { "diverged" }),
            ),
        ]);

        payload.to_pretty_string()
    }
}

/// Compares two in-memory [`ReplayFile`] recordings and produces a deterministic
/// [`ReplayDiffReport`].
#[must_use]
pub fn diff_replay_files(expected: &ReplayFile, actual: &ReplayFile) -> ReplayDiffReport {
    let exp_timeline = ReplayTimeline::from_replay_file(expected);
    let act_timeline = ReplayTimeline::from_replay_file(actual);
    diff_replay_timelines(&exp_timeline, &act_timeline, "<expected>", "<actual>")
}

/// Loads and compares two `.replay` files or deterministic hash logs on disk.
pub fn diff_replay_paths(
    expected_path: &Path,
    actual_path: &Path,
) -> Result<ReplayDiffReport, HubError> {
    let expected = ReplayTimeline::load_from_path(expected_path)?;
    let actual = ReplayTimeline::load_from_path(actual_path)?;
    let exp_label = normalize_display_path(expected_path);
    let act_label = normalize_display_path(actual_path);
    Ok(diff_replay_timelines(
        &expected, &actual, &exp_label, &act_label,
    ))
}

/// Compares two normalized [`ReplayTimeline`] instances, locating the earliest divergent
/// tick and computing full 6-layer `LayeredWorldHash` attribution when available.
#[must_use]
pub fn diff_replay_timelines(
    expected: &ReplayTimeline,
    actual: &ReplayTimeline,
    expected_label: &str,
    actual_label: &str,
) -> ReplayDiffReport {
    let metadata_mismatches = collect_metadata_mismatches(&expected.metadata, &actual.metadata);

    // 1. Check initial world hashes when both inputs carry them (binary `.replay` files).
    if let (Some(exp_init), Some(act_init)) =
        (expected.initial_world_hash, actual.initial_world_hash)
    {
        let init_layered_diff = match (expected.initial_layered_hash, actual.initial_layered_hash) {
            (Some(exp_l), Some(act_l)) => {
                let diff = ReplayLayeredDiff::from_hashes(&exp_l, &act_l);
                if diff.expected_valid
                    && diff.actual_valid
                    && diff.world_hash_matches
                    && diff.divergent_layers.is_empty()
                {
                    None
                } else {
                    Some(diff)
                }
            }
            _ => None,
        };

        if exp_init != act_init || init_layered_diff.is_some() {
            let detail = match &init_layered_diff {
                Some(layered) => format!(
                    "initial world hash diverged before tick 0 (first_divergent_layer={})",
                    layered.first_divergent_layer.unwrap_or("world_hash")
                ),
                None => String::from("initial 64-bit world hash diverged before tick 0"),
            };
            return ReplayDiffReport {
                expected_file: expected_label.to_owned(),
                actual_file: actual_label.to_owned(),
                expected_format: expected.source_kind,
                actual_format: actual.source_kind,
                matched: false,
                exit_code: EXIT_REPLAY_DIVERGED,
                divergence_kind: DivergenceKind::InitialHashMismatch,
                compared_ticks: 0,
                expected_tick_count: expected.entries.len(),
                actual_tick_count: actual.entries.len(),
                first_divergent_tick: Some(0),
                last_matched_tick: None,
                expected_world_hash: Some(exp_init),
                actual_world_hash: Some(act_init),
                layered_diff: init_layered_diff,
                metadata_mismatches,
                detail,
            };
        }
    }

    // 2. Walk the sorted union of ticks across both timelines to locate the earliest divergence.
    let mut all_ticks = BTreeSet::new();
    for &tick in expected.entries.keys() {
        all_ticks.insert(tick);
    }
    for &tick in actual.entries.keys() {
        all_ticks.insert(tick);
    }

    let mut compared_ticks = 0_usize;
    let mut last_matched_tick: Option<u64> = None;

    for tick in all_ticks {
        compared_ticks += 1;
        match (expected.entries.get(&tick), actual.entries.get(&tick)) {
            (Some(exp_entry), Some(act_entry)) => {
                let layered_diff = match (exp_entry.layered_hash, act_entry.layered_hash) {
                    (Some(exp_l), Some(act_l)) => {
                        let diff = ReplayLayeredDiff::from_hashes(&exp_l, &act_l);
                        if diff.expected_valid
                            && diff.actual_valid
                            && diff.world_hash_matches
                            && diff.divergent_layers.is_empty()
                        {
                            None
                        } else {
                            Some(diff)
                        }
                    }
                    _ => None,
                };

                let hashes_match =
                    exp_entry.world_hash == act_entry.world_hash && layered_diff.is_none();

                if !hashes_match {
                    let detail = match &layered_diff {
                        Some(layered) => format!(
                            "world hash diverged at tick {tick} (first_divergent_layer={}, divergent_layers={})",
                            layered.first_divergent_layer.unwrap_or("world_hash"),
                            layered.divergent_layers.len()
                        ),
                        None => format!("64-bit world hash diverged at tick {tick}"),
                    };
                    return ReplayDiffReport {
                        expected_file: expected_label.to_owned(),
                        actual_file: actual_label.to_owned(),
                        expected_format: expected.source_kind,
                        actual_format: actual.source_kind,
                        matched: false,
                        exit_code: EXIT_REPLAY_DIVERGED,
                        divergence_kind: DivergenceKind::HashMismatch,
                        compared_ticks,
                        expected_tick_count: expected.entries.len(),
                        actual_tick_count: actual.entries.len(),
                        first_divergent_tick: Some(tick),
                        last_matched_tick,
                        expected_world_hash: Some(exp_entry.world_hash),
                        actual_world_hash: Some(act_entry.world_hash),
                        layered_diff,
                        metadata_mismatches,
                        detail,
                    };
                }

                last_matched_tick = Some(tick);
            }
            (Some(exp_entry), None) => {
                return ReplayDiffReport {
                    expected_file: expected_label.to_owned(),
                    actual_file: actual_label.to_owned(),
                    expected_format: expected.source_kind,
                    actual_format: actual.source_kind,
                    matched: false,
                    exit_code: EXIT_REPLAY_DIVERGED,
                    divergence_kind: DivergenceKind::MissingTickInActual,
                    compared_ticks,
                    expected_tick_count: expected.entries.len(),
                    actual_tick_count: actual.entries.len(),
                    first_divergent_tick: Some(tick),
                    last_matched_tick,
                    expected_world_hash: Some(exp_entry.world_hash),
                    actual_world_hash: None,
                    layered_diff: None,
                    metadata_mismatches,
                    detail: format!(
                        "tick {tick} present in expected timeline but missing in actual"
                    ),
                };
            }
            (None, Some(act_entry)) => {
                return ReplayDiffReport {
                    expected_file: expected_label.to_owned(),
                    actual_file: actual_label.to_owned(),
                    expected_format: expected.source_kind,
                    actual_format: actual.source_kind,
                    matched: false,
                    exit_code: EXIT_REPLAY_DIVERGED,
                    divergence_kind: DivergenceKind::MissingTickInExpected,
                    compared_ticks,
                    expected_tick_count: expected.entries.len(),
                    actual_tick_count: actual.entries.len(),
                    first_divergent_tick: Some(tick),
                    last_matched_tick,
                    expected_world_hash: None,
                    actual_world_hash: Some(act_entry.world_hash),
                    layered_diff: None,
                    metadata_mismatches,
                    detail: format!(
                        "tick {tick} present in actual timeline but missing in expected"
                    ),
                };
            }
            (None, None) => {}
        }
    }

    if !metadata_mismatches.is_empty() {
        return ReplayDiffReport {
            expected_file: expected_label.to_owned(),
            actual_file: actual_label.to_owned(),
            expected_format: expected.source_kind,
            actual_format: actual.source_kind,
            matched: false,
            exit_code: EXIT_REPLAY_DIVERGED,
            divergence_kind: DivergenceKind::MetadataMismatch,
            compared_ticks,
            expected_tick_count: expected.entries.len(),
            actual_tick_count: actual.entries.len(),
            first_divergent_tick: None,
            last_matched_tick,
            expected_world_hash: None,
            actual_world_hash: None,
            layered_diff: None,
            metadata_mismatches,
            detail: String::from(
                "all compared tick hashes matched, but replay header metadata differed",
            ),
        };
    }

    ReplayDiffReport {
        expected_file: expected_label.to_owned(),
        actual_file: actual_label.to_owned(),
        expected_format: expected.source_kind,
        actual_format: actual.source_kind,
        matched: true,
        exit_code: EXIT_OK,
        divergence_kind: DivergenceKind::Matched,
        compared_ticks,
        expected_tick_count: expected.entries.len(),
        actual_tick_count: actual.entries.len(),
        first_divergent_tick: None,
        last_matched_tick,
        expected_world_hash: None,
        actual_world_hash: None,
        layered_diff: None,
        metadata_mismatches,
        detail: format!("all {compared_ticks} tick hashes matched deterministically"),
    }
}

fn collect_metadata_mismatches(
    expected: &Option<ReplayMetadata>,
    actual: &Option<ReplayMetadata>,
) -> Vec<String> {
    let (Some(exp), Some(act)) = (expected, actual) else {
        return Vec::new();
    };
    let mut mismatches = Vec::new();
    if exp.seed != act.seed {
        mismatches.push(format!(
            "seed mismatch: expected=0x{:016x} actual=0x{:016x}",
            exp.seed, act.seed
        ));
    }
    if exp.map_id != act.map_id {
        mismatches.push(format!(
            "map_id mismatch: expected={} actual={}",
            exp.map_id, act.map_id
        ));
    }
    if exp.tick_hz != act.tick_hz {
        mismatches.push(format!(
            "tick_hz mismatch: expected={} actual={}",
            exp.tick_hz, act.tick_hz
        ));
    }
    if exp.engine_version != act.engine_version {
        mismatches.push(format!(
            "engine_version mismatch: expected={} actual={}",
            exp.engine_version, act.engine_version
        ));
    }
    if exp.final_tick != act.final_tick {
        mismatches.push(format!(
            "final_tick mismatch: expected={} actual={}",
            exp.final_tick, act.final_tick
        ));
    }
    mismatches
}

fn parse_kv_line(line: &str, line_no: usize) -> Result<BTreeMap<String, String>, String> {
    let mut kv = BTreeMap::new();
    for raw_token in line.split(|ch: char| ch.is_ascii_whitespace() || ch == ',' || ch == ';') {
        let token = raw_token.trim();
        if token.is_empty() {
            continue;
        }
        let Some((raw_key, raw_val)) = token.split_once('=') else {
            return Err(format!(
                "line {line_no}: expected `key=value` token, got `{token}`"
            ));
        };
        let key = raw_key.trim();
        let val = raw_val.trim().trim_matches('"');
        if key.is_empty() || val.is_empty() {
            return Err(format!("line {line_no}: empty key or value in `{token}`"));
        }
        if kv.insert(key.to_owned(), val.to_owned()).is_some() {
            return Err(format!("line {line_no}: duplicate key `{key}`"));
        }
    }
    if kv.is_empty() {
        return Err(format!("line {line_no}: empty hash log entry"));
    }
    Ok(kv)
}

fn parse_flat_json_line(line: &str, line_no: usize) -> Result<BTreeMap<String, String>, String> {
    let inner = line
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or_else(|| format!("line {line_no}: malformed JSON object line"))?
        .trim();
    if inner.is_empty() {
        return Err(format!("line {line_no}: empty JSON object"));
    }

    let mut kv = BTreeMap::new();
    for raw_pair in inner.split(',') {
        let pair = raw_pair.trim();
        if pair.is_empty() {
            return Err(format!("line {line_no}: trailing comma in JSON object"));
        }
        let Some((raw_key, raw_val)) = pair.split_once(':') else {
            return Err(format!(
                "line {line_no}: expected `\"key\": value` in JSON object"
            ));
        };
        let key = raw_key
            .trim()
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .ok_or_else(|| format!("line {line_no}: JSON key must be double-quoted"))?;
        let val_trimmed = raw_val.trim();
        let val = if let Some(quoted) = val_trimmed
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
        {
            quoted.to_owned()
        } else if !val_trimmed.is_empty() && val_trimmed.bytes().all(|b| b.is_ascii_digit()) {
            val_trimmed.to_owned()
        } else {
            return Err(format!(
                "line {line_no}: unsupported JSON value `{val_trimmed}` for key `{key}`"
            ));
        };

        if kv.insert(key.to_owned(), val).is_some() {
            return Err(format!("line {line_no}: duplicate JSON key `{key}`"));
        }
    }

    Ok(kv)
}

fn build_tick_entry_from_kv(
    kv: &BTreeMap<String, String>,
    line_no: usize,
) -> Result<ReplayTickEntry, String> {
    let raw_tick = kv
        .get("tick")
        .ok_or_else(|| format!("line {line_no}: missing required `tick` field"))?;
    let tick = raw_tick
        .parse::<u64>()
        .map_err(|_| format!("line {line_no}: invalid integer tick `{raw_tick}`"))?;

    let mut layers: BTreeMap<HashLayer, [u8; 32]> = BTreeMap::new();
    let mut world_hash_u64: Option<u64> = None;
    let mut world_hash_blake3: Option<[u8; 32]> = None;

    for (key, value) in kv {
        match key.as_str() {
            "tick" => {}
            "ecs" | "ecs_hash" => {
                layers.insert(HashLayer::Ecs, parse_blake3_field(key, value, line_no)?);
            }
            "physics" | "physics_hash" => {
                layers.insert(HashLayer::Physics, parse_blake3_field(key, value, line_no)?);
            }
            "nav" | "nav_hash" => {
                layers.insert(HashLayer::Nav, parse_blake3_field(key, value, line_no)?);
            }
            "input" | "input_hash" => {
                layers.insert(HashLayer::Input, parse_blake3_field(key, value, line_no)?);
            }
            "rng_clock" | "rng_clock_hash" => {
                layers.insert(
                    HashLayer::RngClock,
                    parse_blake3_field(key, value, line_no)?,
                );
            }
            "animation" | "animation_hash" => {
                layers.insert(
                    HashLayer::Animation,
                    parse_blake3_field(key, value, line_no)?,
                );
            }
            "world_hash" | "world" => {
                if value.len() == 64 {
                    let digest = parse_blake3_field(key, value, line_no)?;
                    world_hash_blake3 = Some(digest);
                } else {
                    world_hash_u64 = Some(parse_u64_hex_field(key, value, line_no)?);
                }
            }
            other => {
                return Err(format!("line {line_no}: unknown hash log field `{other}`"));
            }
        }
    }

    if layers.is_empty() {
        let Some(hash_u64) =
            world_hash_u64.or_else(|| world_hash_blake3.as_ref().map(fold_blake3_to_u64))
        else {
            return Err(format!(
                "line {line_no}: entry must provide `world_hash` or all 6 layered hash fields"
            ));
        };
        return Ok(ReplayTickEntry {
            tick,
            world_hash: hash_u64,
            layered_hash: None,
        });
    }

    if layers.len() != HashLayer::ALL.len() {
        let missing: Vec<&str> = HashLayer::ALL
            .iter()
            .filter(|layer| !layers.contains_key(layer))
            .map(|layer| layer.as_str())
            .collect();
        return Err(format!(
            "line {line_no}: incomplete layered hash record, missing layers: {}",
            missing.join(", ")
        ));
    }

    let mut layered = LayeredWorldHash::from_layer_map(&layers);
    if let Some(explicit_world_hash) = world_hash_blake3 {
        // Preserve explicit world_hash so tampered digests are detected by `verify_world_hash`.
        layered.world_hash = explicit_world_hash;
    }

    let summary_u64 = world_hash_u64.unwrap_or_else(|| fold_blake3_to_u64(&layered.world_hash));
    Ok(ReplayTickEntry {
        tick,
        world_hash: summary_u64,
        layered_hash: Some(layered),
    })
}

fn parse_blake3_field(key: &str, raw: &str, line_no: usize) -> Result<[u8; 32], String> {
    hex_to_hash(raw).ok_or_else(|| {
        format!(
            "line {line_no}: field `{key}` must be a 64-character hex BLAKE3 digest, got `{raw}`"
        )
    })
}

fn parse_u64_hex_field(key: &str, raw: &str, line_no: usize) -> Result<u64, String> {
    let trimmed = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if trimmed.is_empty() || trimmed.len() > 16 {
        return Err(format!(
            "line {line_no}: field `{key}` must be a 64-bit hex hash, got `{raw}`"
        ));
    }
    u64::from_str_radix(trimmed, 16)
        .map_err(|_| format!("line {line_no}: invalid hex u64 for `{key}`: `{raw}`"))
}

/// Formats a [`LayeredWorldHash`] tick entry as a canonical single-line hash log record.
#[must_use]
pub fn format_hash_log_line(tick: u64, layered: &LayeredWorldHash) -> String {
    format!(
        "tick={tick} world_hash={} ecs={} physics={} nav={} input={} rng_clock={} animation={}",
        hash_to_hex(&layered.world_hash),
        hash_to_hex(&layered.ecs_hash),
        hash_to_hex(&layered.physics_hash),
        hash_to_hex(&layered.nav_hash),
        hash_to_hex(&layered.input_hash),
        hash_to_hex(&layered.rng_clock_hash),
        hash_to_hex(&layered.animation_hash),
    )
}

/// Maps an [`InputError`] to a stable uppercase machine-readable error code.
#[must_use]
pub const fn classify_input_error(err: &InputError) -> &'static str {
    match err {
        InputError::InvalidReplayHeader(_) => "INVALID_REPLAY_HEADER",
        InputError::UnsupportedReplayVersion { .. } => "UNSUPPORTED_REPLAY_VERSION",
        InputError::UnexpectedEof => "TRUNCATED_REPLAY",
        InputError::InvalidUtf8 => "INVALID_UTF8",
        InputError::ChecksumMismatch { .. } => "CHECKSUM_MISMATCH",
        InputError::InvalidLayeredWorldHash { .. } => "INVALID_LAYERED_HASH",
        InputError::LayeredCheckpointMismatch { .. } => "CHECKPOINT_MISMATCH",
        InputError::NonMonotonicTick { .. } => "NON_MONOTONIC_TICK",
        _ => "REPLAY_ERROR",
    }
}

/// Classifies a replay-loading [`HubError`] into `(error_code, is_io)`.
#[must_use]
pub fn classify_replay_hub_error(err: &HubError) -> (&'static str, bool) {
    match err {
        HubError::Io { message, .. } => {
            if message.contains("is a directory") {
                ("TARGET_IS_DIRECTORY", true)
            } else {
                ("IO_ERROR", true)
            }
        }
        HubError::Replay(input_err) => (classify_input_error(input_err), false),
        HubError::ReplayLogInvalid { message, .. } => {
            if message.contains("exceeds maximum allowed size") {
                ("FILE_TOO_LARGE", false)
            } else if message.contains("invalid UTF-8") {
                ("INVALID_UTF8", false)
            } else if message.contains("no tick records") {
                ("EMPTY_HASH_LOG", false)
            } else if message.contains("non-monotonic") {
                ("NON_MONOTONIC_TICK", false)
            } else {
                ("INVALID_HASH_LOG", false)
            }
        }
        HubError::ReplayFailed { code, is_io, .. } => (code, *is_io),
        _ => ("REPLAY_ERROR", false),
    }
}

/// Per-file outcome entry inside a deterministic [`ReplayBatchDiffReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayBatchEntryReport {
    /// Lexicographically sorted POSIX relative path within the compared directories.
    pub relative_path: String,
    /// Entry outcome status (`"ok"`, `"diverged"`, `"failed"`, `"missing_in_actual"`, `"missing_in_expected"`).
    pub status: &'static str,
    /// Optional stable uppercase error code when an entry failed or was missing.
    pub error_code: Option<&'static str>,
    /// Optional divergence kind when an entry diverged.
    pub divergence_kind: Option<&'static str>,
    /// Earliest divergent tick observed for this entry, if any.
    pub first_divergent_tick: Option<u64>,
    /// Deterministic human-readable detail for this entry.
    pub detail: String,
}

/// Complete deterministic report produced by batch directory `replay-diff`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayBatchDiffReport {
    /// Normalized display path of the expected replay directory.
    pub expected_dir: String,
    /// Normalized display path of the actual replay directory.
    pub actual_dir: String,
    /// `true` when every compared file matched with zero divergences or load failures.
    pub matched: bool,
    /// Standardized semantic exit code (`EXIT_OK`, `EXIT_REPLAY_DIVERGED`, or `EXIT_REPLAY_FAILED`).
    pub exit_code: u8,
    /// Total distinct relative paths evaluated across both directories.
    pub total_files: usize,
    /// Count of matched files.
    pub matched_count: usize,
    /// Count of diverged or missing files.
    pub diverged_count: usize,
    /// Count of corrupt/unreadable files.
    pub failed_count: usize,
    /// Count of non-UTF-8 directory entries safely skipped without panicking.
    pub non_utf8_skipped: usize,
    /// Deterministically sorted per-file comparison entries.
    pub entries: Vec<ReplayBatchEntryReport>,
}

impl ReplayBatchDiffReport {
    /// Returns `true` when all entries matched cleanly.
    #[must_use]
    pub const fn is_match(&self) -> bool {
        self.matched
    }

    /// Returns the earliest divergent tick across all entries, if any.
    #[must_use]
    pub fn first_divergent_tick(&self) -> Option<u64> {
        self.entries
            .iter()
            .filter_map(|entry| entry.first_divergent_tick)
            .min()
    }

    /// Renders this batch report as deterministic plain text.
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.matched {
            "ok"
        } else if self.failed_count > 0 {
            "failed"
        } else {
            "diverged"
        };
        let mut lines = Vec::with_capacity(self.entries.len() + 4);
        lines.push(format!(
            "replay-diff: status={status} mode=batch total={} matched={} diverged={} failed={} non_utf8_skipped={}",
            self.total_files,
            self.matched_count,
            self.diverged_count,
            self.failed_count,
            self.non_utf8_skipped
        ));
        lines.push(format!("expected_dir: {}", self.expected_dir));
        lines.push(format!("actual_dir: {}", self.actual_dir));
        for entry in &self.entries {
            lines.push(format!(
                "  - [{}] path={} detail={}",
                entry.status, entry.relative_path, entry.detail
            ));
        }
        lines.join("\n")
    }

    /// Renders this batch report as byte-deterministic RFC 8259 JSON.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let status = if self.matched {
            "ok"
        } else if self.failed_count > 0 {
            "failed"
        } else {
            "diverged"
        };
        let entries_json = self
            .entries
            .iter()
            .map(|entry| {
                JsonValue::object([
                    ("detail", JsonValue::string(&entry.detail)),
                    (
                        "divergence_kind",
                        match entry.divergence_kind {
                            Some(kind) => JsonValue::string(kind),
                            None => JsonValue::Null,
                        },
                    ),
                    (
                        "error_code",
                        match entry.error_code {
                            Some(code) => JsonValue::string(code),
                            None => JsonValue::Null,
                        },
                    ),
                    (
                        "first_divergent_tick",
                        match entry.first_divergent_tick {
                            Some(tick) => JsonValue::U64(tick),
                            None => JsonValue::Null,
                        },
                    ),
                    ("relative_path", JsonValue::string(&entry.relative_path)),
                    ("status", JsonValue::string(entry.status)),
                ])
            })
            .collect();

        JsonValue::object([
            ("actual_dir", JsonValue::string(&self.actual_dir)),
            ("command", JsonValue::string("replay-diff")),
            ("diverged_count", JsonValue::usize(self.diverged_count)),
            ("entries", JsonValue::Array(entries_json)),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code))),
            ("expected_dir", JsonValue::string(&self.expected_dir)),
            ("failed_count", JsonValue::usize(self.failed_count)),
            ("matched", JsonValue::Bool(self.matched)),
            ("matched_count", JsonValue::usize(self.matched_count)),
            ("mode", JsonValue::string("batch")),
            ("non_utf8_skipped", JsonValue::usize(self.non_utf8_skipped)),
            (
                "schema_version",
                JsonValue::U64(REPLAY_DIFF_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string(status)),
            ("total_files", JsonValue::usize(self.total_files)),
        ])
        .to_pretty_string()
    }
}

/// Deterministically compares two directories of `.replay` / hash-log files in lexicographical order.
///
/// Handles empty directories, non-UTF-8 filenames, symlink boundaries, missing/extra files,
/// and corrupt/truncated replay entries without panicking.
pub fn diff_replay_directories(
    expected_dir: &Path,
    actual_dir: &Path,
) -> Result<ReplayBatchDiffReport, HubError> {
    let expected_display = normalize_display_path(expected_dir);
    let actual_display = normalize_display_path(actual_dir);

    let mut exp_files = BTreeSet::new();
    let mut act_files = BTreeSet::new();
    let mut non_utf8_skipped = 0_usize;

    collect_replay_dir_files(
        expected_dir,
        expected_dir,
        0,
        &mut exp_files,
        &mut non_utf8_skipped,
    )?;
    collect_replay_dir_files(
        actual_dir,
        actual_dir,
        0,
        &mut act_files,
        &mut non_utf8_skipped,
    )?;

    if exp_files.is_empty() && act_files.is_empty() {
        return Err(HubError::ReplayFailed {
            code: "EMPTY_REPLAY_DIR",
            report: format!(
                "replay directories `{expected_display}` and `{actual_display}` contain no replay or hash log files"
            ),
            is_io: false,
        });
    }

    let mut all_rel_paths = BTreeSet::new();
    for rel in &exp_files {
        all_rel_paths.insert(rel.clone());
    }
    for rel in &act_files {
        all_rel_paths.insert(rel.clone());
    }

    let mut entries = Vec::with_capacity(all_rel_paths.len());
    let mut matched_count = 0_usize;
    let mut diverged_count = 0_usize;
    let mut failed_count = 0_usize;

    for rel in all_rel_paths {
        let in_exp = exp_files.contains(&rel);
        let in_act = act_files.contains(&rel);
        match (in_exp, in_act) {
            (true, false) => {
                diverged_count += 1;
                entries.push(ReplayBatchEntryReport {
                    relative_path: rel,
                    status: "missing_in_actual",
                    error_code: Some("MISSING_IN_ACTUAL"),
                    divergence_kind: None,
                    first_divergent_tick: None,
                    detail: String::from(
                        "file present in expected directory but missing in actual directory",
                    ),
                });
            }
            (false, true) => {
                diverged_count += 1;
                entries.push(ReplayBatchEntryReport {
                    relative_path: rel,
                    status: "missing_in_expected",
                    error_code: Some("MISSING_IN_EXPECTED"),
                    divergence_kind: None,
                    first_divergent_tick: None,
                    detail: String::from(
                        "file present in actual directory but missing in expected directory",
                    ),
                });
            }
            (true, true) => {
                let exp_path = expected_dir.join(&rel);
                let act_path = actual_dir.join(&rel);
                match diff_replay_paths(&exp_path, &act_path) {
                    Ok(report) if report.is_match() => {
                        matched_count += 1;
                        entries.push(ReplayBatchEntryReport {
                            relative_path: rel,
                            status: "ok",
                            error_code: None,
                            divergence_kind: Some(report.divergence_kind.as_str()),
                            first_divergent_tick: None,
                            detail: report.detail,
                        });
                    }
                    Ok(report) => {
                        diverged_count += 1;
                        entries.push(ReplayBatchEntryReport {
                            relative_path: rel,
                            status: "diverged",
                            error_code: None,
                            divergence_kind: Some(report.divergence_kind.as_str()),
                            first_divergent_tick: report.first_divergent_tick,
                            detail: report.detail,
                        });
                    }
                    Err(err) => {
                        failed_count += 1;
                        let (code, _) = classify_replay_hub_error(&err);
                        entries.push(ReplayBatchEntryReport {
                            relative_path: rel,
                            status: "failed",
                            error_code: Some(code),
                            divergence_kind: None,
                            first_divergent_tick: None,
                            detail: err.to_string(),
                        });
                    }
                }
            }
            (false, false) => {}
        }
    }

    let total_files = entries.len();
    let matched = failed_count == 0 && diverged_count == 0;
    let exit_code = if failed_count > 0 {
        EXIT_REPLAY_FAILED
    } else if diverged_count > 0 {
        EXIT_REPLAY_DIVERGED
    } else {
        EXIT_OK
    };

    Ok(ReplayBatchDiffReport {
        expected_dir: expected_display,
        actual_dir: actual_display,
        matched,
        exit_code,
        total_files,
        matched_count,
        diverged_count,
        failed_count,
        non_utf8_skipped,
        entries,
    })
}

fn collect_replay_dir_files(
    root: &Path,
    current: &Path,
    depth: usize,
    out: &mut BTreeSet<String>,
    non_utf8_skipped: &mut usize,
) -> Result<(), HubError> {
    if depth > MAX_BATCH_DIR_DEPTH {
        return Err(HubError::ReplayFailed {
            code: "DIRECTORY_DEPTH_EXCEEDED",
            report: format!(
                "replay directory `{}` exceeds maximum recursion depth of {MAX_BATCH_DIR_DEPTH}",
                normalize_display_path(root)
            ),
            is_io: false,
        });
    }

    let read_dir = fs::read_dir(current).map_err(|err| HubError::Io {
        path: normalize_display_path(current),
        message: err.to_string(),
    })?;

    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in read_dir {
        let Ok(entry) = entry else {
            continue;
        };
        entries.push(entry.path());
    }
    entries.sort();

    for path in entries {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            *non_utf8_skipped += 1;
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_replay_dir_files(root, &path, depth + 1, out, non_utf8_skipped)?;
        } else if meta.is_file() {
            if out.len() >= MAX_BATCH_REPLAY_FILES {
                return Err(HubError::ReplayFailed {
                    code: "BATCH_LIMIT_EXCEEDED",
                    report: format!(
                        "replay directory `{}` exceeds maximum file count of {MAX_BATCH_REPLAY_FILES}",
                        normalize_display_path(root)
                    ),
                    is_io: false,
                });
            }
            if let Ok(rel) = path.strip_prefix(root) {
                out.insert(normalize_display_path(rel));
            }
        }
    }

    Ok(())
}
