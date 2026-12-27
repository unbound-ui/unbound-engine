use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_core::time_machine::{
    DesyncDiff, DesyncSearchStrategy, DesyncStatus, diff_timelines,
};
use unbound_engine_core::{
    HashLayer, LayeredWorldHash, WorldHashDiagnostic, hash_to_hex, hex_to_hash,
};
use unbound_engine_input::{
    InputError, REPLAY_MAGIC, ReplayFile, ReplayModMismatchPolicy, ReplayModStackFingerprint,
    fold_blake3_to_u64,
};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::replay_mod_audit::ReplayModAuditReport;
use crate::{
    EXIT_OK, EXIT_REPLAY_DIVERGED, EXIT_REPLAY_FAILED, EXIT_REPLAY_MOD_MISMATCH, HubError,
};

pub const REPLAY_DIFF_JSON_SCHEMA_VERSION: u64 = 1;

pub const MAX_REPLAY_FILE_BYTES: u64 = 64 * 1024 * 1024;

const MAX_BATCH_REPLAY_FILES: usize = 4096;

const MAX_BATCH_DIR_DEPTH: usize = 32;

#[must_use]
pub const fn search_strategy_name(strategy: DesyncSearchStrategy) -> &'static str {
    match strategy {
        DesyncSearchStrategy::Binary => "binary",
        DesyncSearchStrategy::Linear => "linear",
    }
}

pub fn parse_search_strategy(raw: &str) -> Result<DesyncSearchStrategy, String> {
    match raw {
        "binary" => Ok(DesyncSearchStrategy::Binary),
        "linear" => Ok(DesyncSearchStrategy::Linear),
        other => Err(format!(
            "invalid replay-diff search strategy `{other}` (expected `binary` or `linear`)"
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayDiffOptions {
    pub strategy: DesyncSearchStrategy,
    pub window_overlap: bool,
}

impl Default for ReplayDiffOptions {
    fn default() -> Self {
        Self {
            strategy: DesyncSearchStrategy::Binary,
            window_overlap: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaySourceKind {
    BinaryReplay,
    HashLog,
    TimelineCheckpoint,
}

impl ReplaySourceKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BinaryReplay => "replay",
            Self::HashLog => "hash_log",
            Self::TimelineCheckpoint => "timeline_checkpoint",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayMetadata {
    pub format_version: u16,
    pub engine_version: String,
    pub map_id: String,
    pub seed: u64,
    pub tick_hz: u32,
    pub final_tick: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayTickEntry {
    pub tick: u64,
    pub world_hash: u64,
    pub layered_hash: Option<LayeredWorldHash>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayTimeline {
    pub source_kind: ReplaySourceKind,
    pub metadata: Option<ReplayMetadata>,
    pub mod_fingerprint: Option<ReplayModStackFingerprint>,
    pub initial_world_hash: Option<u64>,
    pub initial_layered_hash: Option<LayeredWorldHash>,
    pub entries: BTreeMap<u64, ReplayTickEntry>,
}

impl ReplayTimeline {
    #[must_use]
    pub fn tick_bounds(&self) -> Option<(u64, u64)> {
        let first = *self.entries.keys().next()?;
        let last = *self.entries.keys().next_back()?;
        Some((first, last))
    }

    #[must_use]
    pub fn is_evicted_window(&self) -> bool {
        let Some((&first_tick, first_entry)) = self.entries.iter().next() else {
            return false;
        };
        if first_tick == 0 {
            return false;
        }
        if self.initial_world_hash != Some(first_entry.world_hash) {
            return false;
        }
        match (self.initial_layered_hash, first_entry.layered_hash) {
            (Some(init_layered), Some(entry_layered)) => init_layered == entry_layered,
            _ => true,
        }
    }

    #[must_use]
    pub fn slice_window(&self, start_tick: u64, end_tick: u64) -> Self {
        let entries = self
            .entries
            .range(start_tick..=end_tick)
            .map(|(&tick, &entry)| (tick, entry))
            .collect();
        Self {
            source_kind: self.source_kind,
            metadata: self.metadata.clone(),
            mod_fingerprint: self.mod_fingerprint.clone(),
            initial_world_hash: None,
            initial_layered_hash: None,
            entries,
        }
    }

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
            mod_fingerprint: replay.header.mod_fingerprint.clone(),
            initial_world_hash: Some(replay.header.initial_world_hash),
            initial_layered_hash: replay.header.initial_layered_hash,
            entries,
        }
    }

    pub fn parse_timeline_checkpoint_json(content: &str) -> Result<Self, String> {
        let parsed = ParsedJson::parse(content)
            .map_err(|err| format!("invalid timeline checkpoint JSON: {err}"))?;
        match parsed {
            ParsedJson::Array(items) => {
                let entries = parse_checkpoint_items(&items)?;
                Ok(Self {
                    source_kind: ReplaySourceKind::TimelineCheckpoint,
                    metadata: None,
                    mod_fingerprint: None,
                    initial_world_hash: None,
                    initial_layered_hash: None,
                    entries,
                })
            }
            ParsedJson::Object(map) => {
                let list_key = ["checkpoints", "timeline", "ticks"]
                    .into_iter()
                    .find(|key| map.contains_key(*key))
                    .ok_or_else(|| {
                        String::from(
                            "timeline checkpoint JSON object must contain `checkpoints`, `timeline`, or `ticks` array",
                        )
                    })?;

                for key in map.keys() {
                    if !matches!(
                        key.as_str(),
                        "checkpoints"
                            | "timeline"
                            | "ticks"
                            | "initial_world_hash"
                            | "initial_layered_hash"
                            | "format_version"
                            | "engine_version"
                            | "map_id"
                            | "seed"
                            | "tick_hz"
                            | "final_tick"
                            | "schema_version"
                    ) {
                        return Err(format!("unknown timeline checkpoint field `{key}`"));
                    }
                }

                let items = map
                    .get(list_key)
                    .ok_or_else(|| format!("missing `{list_key}` field"))?
                    .as_array()
                    .map_err(|_| {
                        format!("timeline checkpoint `{list_key}` must be a JSON array")
                    })?;
                let entries = parse_checkpoint_items(items)?;

                let initial_layered_hash = match map.get("initial_layered_hash") {
                    None | Some(ParsedJson::Null) => None,
                    Some(value) => {
                        let layered = parse_layered_hash_json(value, "initial_layered_hash")?;
                        Some(layered)
                    }
                };
                let initial_world_hash = match map.get("initial_world_hash") {
                    None | Some(ParsedJson::Null) => initial_layered_hash
                        .as_ref()
                        .map(|layered| fold_blake3_to_u64(&layered.world_hash)),
                    Some(value) => {
                        let raw = value.as_str().map_err(|_| {
                            String::from("`initial_world_hash` must be a hex string")
                        })?;
                        if raw.len() == 64 {
                            let digest = hex_to_hash(raw).ok_or_else(|| {
                                format!("invalid 64-char hex `initial_world_hash`: `{raw}`")
                            })?;
                            Some(fold_blake3_to_u64(&digest))
                        } else {
                            Some(parse_u64_hex_field("initial_world_hash", raw, 1)?)
                        }
                    }
                };

                let metadata = parse_optional_checkpoint_metadata(&map, &entries)?;
                Ok(Self {
                    source_kind: ReplaySourceKind::TimelineCheckpoint,
                    metadata,
                    mod_fingerprint: None,
                    initial_world_hash,
                    initial_layered_hash,
                    entries,
                })
            }
            _ => Err(String::from(
                "timeline checkpoint JSON root must be an object or array",
            )),
        }
    }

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
            mod_fingerprint: None,
            initial_world_hash: None,
            initial_layered_hash: None,
            entries,
        })
    }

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
            path: display.clone(),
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
            path: display.clone(),
            message: format!("invalid UTF-8 in hash log: {err}"),
        })?;

        let trimmed = text.trim();
        let is_json_ext = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));

        if trimmed.starts_with('[') {
            return Self::parse_timeline_checkpoint_json(trimmed).map_err(|message| {
                HubError::ReplayLogInvalid {
                    path: display,
                    message,
                }
            });
        }

        if trimmed.starts_with('{') {
            match ParsedJson::parse(trimmed) {
                Ok(ParsedJson::Object(map))
                    if map.contains_key("checkpoints")
                        || map.contains_key("timeline")
                        || map.contains_key("ticks") =>
                {
                    return Self::parse_timeline_checkpoint_json(trimmed).map_err(|message| {
                        HubError::ReplayLogInvalid {
                            path: display,
                            message,
                        }
                    });
                }
                Ok(ParsedJson::Object(map)) if map.contains_key("tick") => {}
                Ok(_) if is_json_ext => {
                    return Self::parse_timeline_checkpoint_json(trimmed).map_err(|message| {
                        HubError::ReplayLogInvalid {
                            path: display,
                            message,
                        }
                    });
                }
                Err(err) if is_json_ext => {
                    return Err(HubError::ReplayLogInvalid {
                        path: display,
                        message: format!("invalid timeline checkpoint JSON: {err}"),
                    });
                }
                Ok(_) | Err(_) => {}
            }
        } else if is_json_ext {
            return Err(HubError::ReplayLogInvalid {
                path: display,
                message: String::from(
                    "invalid timeline checkpoint JSON: expected JSON object or array",
                ),
            });
        }

        Self::parse_hash_log(&text).map_err(|message| HubError::ReplayLogInvalid {
            path: display,
            message,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DivergenceKind {
    Matched,
    InitialHashMismatch,
    HashMismatch,
    MissingTickInActual,
    MissingTickInExpected,
    MetadataMismatch,
    ModStackMismatch,
    NoOverlappingWindow,
}

impl DivergenceKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Matched => "none",
            Self::InitialHashMismatch => "initial_hash_mismatch",
            Self::HashMismatch => "hash_mismatch",
            Self::MissingTickInActual => "missing_tick_in_actual",
            Self::MissingTickInExpected => "missing_tick_in_expected",
            Self::MetadataMismatch => "metadata_mismatch",
            Self::ModStackMismatch => "mod_stack_mismatch",
            Self::NoOverlappingWindow => "no_overlapping_window",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayLayerDiffEntry {
    pub layer: &'static str,
    pub expected: String,
    pub actual: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayLayeredDiff {
    pub expected_valid: bool,
    pub actual_valid: bool,
    pub world_hash_matches: bool,
    pub expected_world_hash: String,
    pub actual_world_hash: String,
    pub divergent_mask: u8,
    pub first_divergent_layer: Option<&'static str>,
    pub divergent_layers: Vec<ReplayLayerDiffEntry>,
    pub matching_layers: Vec<&'static str>,
}

impl ReplayLayeredDiff {
    #[must_use]
    pub fn from_hashes(expected: &LayeredWorldHash, actual: &LayeredWorldHash) -> Self {
        let diag: WorldHashDiagnostic = expected.diagnose_against(actual);
        Self::from_diagnostic(expected, actual, &diag)
    }

    #[must_use]
    pub fn from_diagnostic(
        expected: &LayeredWorldHash,
        actual: &LayeredWorldHash,
        diag: &WorldHashDiagnostic,
    ) -> Self {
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

    #[must_use]
    fn from_desync_diff(diff: &DesyncDiff) -> Option<Self> {
        let expected = diff.expected_hash.as_ref()?;
        let actual = diff.actual_hash.as_ref()?;
        Some(match diff.diagnostic.as_ref() {
            Some(diag) => Self::from_diagnostic(expected, actual, diag),
            None => Self::from_hashes(expected, actual),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayDiffReport {
    pub expected_file: String,
    pub actual_file: String,
    pub expected_format: ReplaySourceKind,
    pub actual_format: ReplaySourceKind,
    pub search_strategy: DesyncSearchStrategy,
    pub probes: usize,
    pub matched: bool,
    pub exit_code: u8,
    pub divergence_kind: DivergenceKind,
    pub compared_ticks: usize,
    pub expected_tick_count: usize,
    pub actual_tick_count: usize,
    pub first_divergent_tick: Option<u64>,
    pub last_matched_tick: Option<u64>,
    pub expected_world_hash: Option<u64>,
    pub actual_world_hash: Option<u64>,
    pub layered_diff: Option<ReplayLayeredDiff>,
    pub metadata_mismatches: Vec<String>,
    pub mod_audit: Option<ReplayModAuditReport>,
    pub window_aligned: bool,
    pub overlap_window: Option<(u64, u64)>,
    pub detail: String,
}

impl ReplayDiffReport {
    #[must_use]
    pub const fn is_match(&self) -> bool {
        self.matched
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.matched {
            "ok"
        } else if self.exit_code == EXIT_REPLAY_FAILED {
            "failed"
        } else if self.exit_code == EXIT_REPLAY_MOD_MISMATCH {
            "mod_mismatch"
        } else {
            "diverged"
        };
        let mut lines = vec![
            format!(
                "replay-diff: status={status} divergence={} strategy={} probes={} compared_ticks={} expected_ticks={} actual_ticks={}",
                self.divergence_kind.as_str(),
                search_strategy_name(self.search_strategy),
                self.probes,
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

        if self.window_aligned {
            match self.overlap_window {
                Some((start_tick, end_tick)) => {
                    lines.push(format!("overlap_window: {start_tick}..={end_tick}"));
                }
                None => {
                    lines.push(String::from("overlap_window: none"));
                }
            }
        }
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
        if let Some(mod_audit) = &self.mod_audit {
            lines.extend(mod_audit.to_plain_lines());
        }
        if !self.detail.is_empty() {
            lines.push(format!("detail: {}", self.detail));
        }

        lines.join("\n")
    }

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
                "mod_audit",
                match &self.mod_audit {
                    Some(audit) => audit.to_json_value(),
                    None => JsonValue::Null,
                },
            ),
            (
                "overlap_window",
                match self.overlap_window {
                    Some((start_tick, end_tick)) => JsonValue::object([
                        ("end_tick", JsonValue::U64(end_tick)),
                        ("start_tick", JsonValue::U64(start_tick)),
                    ]),
                    None => JsonValue::Null,
                },
            ),
            ("probes", JsonValue::usize(self.probes)),
            (
                "schema_version",
                JsonValue::U64(REPLAY_DIFF_JSON_SCHEMA_VERSION),
            ),
            (
                "search_strategy",
                JsonValue::string(search_strategy_name(self.search_strategy)),
            ),
            (
                "status",
                JsonValue::string(if self.matched {
                    "ok"
                } else if self.exit_code == EXIT_REPLAY_FAILED {
                    "failed"
                } else if self.exit_code == EXIT_REPLAY_MOD_MISMATCH {
                    "mod_mismatch"
                } else {
                    "diverged"
                }),
            ),
            ("window_aligned", JsonValue::Bool(self.window_aligned)),
        ]);

        payload.to_pretty_string()
    }
}

#[must_use]
pub fn diff_replay_files(expected: &ReplayFile, actual: &ReplayFile) -> ReplayDiffReport {
    diff_replay_files_with_strategy(expected, actual, DesyncSearchStrategy::Binary)
}

#[must_use]
pub fn diff_replay_files_with_strategy(
    expected: &ReplayFile,
    actual: &ReplayFile,
    strategy: DesyncSearchStrategy,
) -> ReplayDiffReport {
    diff_replay_files_with_options(
        expected,
        actual,
        ReplayDiffOptions {
            strategy,
            window_overlap: false,
        },
    )
}

#[must_use]
pub fn diff_replay_files_with_options(
    expected: &ReplayFile,
    actual: &ReplayFile,
    options: ReplayDiffOptions,
) -> ReplayDiffReport {
    let exp_timeline = ReplayTimeline::from_replay_file(expected);
    let act_timeline = ReplayTimeline::from_replay_file(actual);
    diff_replay_timelines_with_options(
        &exp_timeline,
        &act_timeline,
        "<expected>",
        "<actual>",
        options,
    )
}

pub fn diff_replay_paths(
    expected_path: &Path,
    actual_path: &Path,
) -> Result<ReplayDiffReport, HubError> {
    diff_replay_paths_with_strategy(expected_path, actual_path, DesyncSearchStrategy::Binary)
}

pub fn diff_replay_paths_with_strategy(
    expected_path: &Path,
    actual_path: &Path,
    strategy: DesyncSearchStrategy,
) -> Result<ReplayDiffReport, HubError> {
    diff_replay_paths_with_options(
        expected_path,
        actual_path,
        ReplayDiffOptions {
            strategy,
            window_overlap: false,
        },
    )
}

pub fn diff_replay_paths_with_options(
    expected_path: &Path,
    actual_path: &Path,
    options: ReplayDiffOptions,
) -> Result<ReplayDiffReport, HubError> {
    diff_replay_paths_with_mod_audit(
        expected_path,
        actual_path,
        options,
        None,
        ReplayModMismatchPolicy::Strict,
    )
}

pub fn diff_replay_paths_with_mod_audit(
    expected_path: &Path,
    actual_path: &Path,
    options: ReplayDiffOptions,
    mod_baseline: Option<Option<&ReplayModStackFingerprint>>,
    mod_policy: ReplayModMismatchPolicy,
) -> Result<ReplayDiffReport, HubError> {
    let expected = ReplayTimeline::load_from_path(expected_path)?;
    let actual = ReplayTimeline::load_from_path(actual_path)?;
    let exp_label = normalize_display_path(expected_path);
    let act_label = normalize_display_path(actual_path);
    Ok(diff_replay_timelines_with_mod_audit(
        &expected,
        &actual,
        &exp_label,
        &act_label,
        options,
        mod_baseline,
        mod_policy,
    ))
}

#[must_use]
pub fn diff_replay_timelines(
    expected: &ReplayTimeline,
    actual: &ReplayTimeline,
    expected_label: &str,
    actual_label: &str,
) -> ReplayDiffReport {
    diff_replay_timelines_with_strategy(
        expected,
        actual,
        expected_label,
        actual_label,
        DesyncSearchStrategy::Binary,
    )
}

#[must_use]
pub fn diff_replay_timelines_with_strategy(
    expected: &ReplayTimeline,
    actual: &ReplayTimeline,
    expected_label: &str,
    actual_label: &str,
    strategy: DesyncSearchStrategy,
) -> ReplayDiffReport {
    diff_replay_timelines_with_options(
        expected,
        actual,
        expected_label,
        actual_label,
        ReplayDiffOptions {
            strategy,
            window_overlap: false,
        },
    )
}

#[must_use]
pub fn diff_replay_timelines_with_options(
    expected: &ReplayTimeline,
    actual: &ReplayTimeline,
    expected_label: &str,
    actual_label: &str,
    options: ReplayDiffOptions,
) -> ReplayDiffReport {
    diff_replay_timelines_with_mod_audit(
        expected,
        actual,
        expected_label,
        actual_label,
        options,
        None,
        ReplayModMismatchPolicy::Strict,
    )
}

#[must_use]
pub fn diff_replay_timelines_with_mod_audit(
    expected: &ReplayTimeline,
    actual: &ReplayTimeline,
    expected_label: &str,
    actual_label: &str,
    options: ReplayDiffOptions,
    mod_baseline: Option<Option<&ReplayModStackFingerprint>>,
    mod_policy: ReplayModMismatchPolicy,
) -> ReplayDiffReport {
    let mut report =
        diff_replay_timelines_inner(expected, actual, expected_label, actual_label, options);

    let mod_audit = if let Some(baseline_opt) = mod_baseline {
        ReplayModAuditReport::compare(baseline_opt, actual.mod_fingerprint.as_ref()).ok()
    } else if expected.mod_fingerprint.is_some() || actual.mod_fingerprint.is_some() {
        ReplayModAuditReport::compare(
            expected.mod_fingerprint.as_ref(),
            actual.mod_fingerprint.as_ref(),
        )
        .ok()
    } else {
        None
    };

    if let Some(ref audit) = mod_audit
        && !audit.compatible
        && mod_policy == ReplayModMismatchPolicy::Strict
        && report.matched
    {
        report.matched = false;
        report.exit_code = EXIT_REPLAY_MOD_MISMATCH;
        report.divergence_kind = DivergenceKind::ModStackMismatch;
        report.detail = format!(
            "all compared tick hashes matched, but replay mod stack differed ({} mismatch(es))",
            audit.mismatch_count
        );
    }

    report.mod_audit = mod_audit;
    report
}

#[must_use]
fn diff_replay_timelines_inner(
    expected: &ReplayTimeline,
    actual: &ReplayTimeline,
    expected_label: &str,
    actual_label: &str,
    options: ReplayDiffOptions,
) -> ReplayDiffReport {
    let strategy = options.strategy;
    let use_window_overlap =
        options.window_overlap || expected.is_evicted_window() || actual.is_evicted_window();

    if use_window_overlap {
        return diff_replay_timelines_window_overlap(
            expected,
            actual,
            expected_label,
            actual_label,
            strategy,
        );
    }

    let metadata_mismatches =
        collect_metadata_mismatches(&expected.metadata, &actual.metadata, false);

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
                search_strategy: strategy,
                probes: 0,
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
                mod_audit: None,
                window_aligned: false,
                overlap_window: None,
                detail,
            };
        }
    }

    diff_timelines_body(
        expected,
        actual,
        expected_label,
        actual_label,
        strategy,
        metadata_mismatches,
    )
}

fn diff_replay_timelines_window_overlap(
    expected: &ReplayTimeline,
    actual: &ReplayTimeline,
    expected_label: &str,
    actual_label: &str,
    strategy: DesyncSearchStrategy,
) -> ReplayDiffReport {
    let metadata_mismatches =
        collect_metadata_mismatches(&expected.metadata, &actual.metadata, true);

    let (Some((exp_start, exp_end)), Some((act_start, act_end))) =
        (expected.tick_bounds(), actual.tick_bounds())
    else {
        return ReplayDiffReport {
            expected_file: expected_label.to_owned(),
            actual_file: actual_label.to_owned(),
            expected_format: expected.source_kind,
            actual_format: actual.source_kind,
            search_strategy: strategy,
            probes: 0,
            matched: false,
            exit_code: EXIT_REPLAY_FAILED,
            divergence_kind: DivergenceKind::NoOverlappingWindow,
            compared_ticks: 0,
            expected_tick_count: expected.entries.len(),
            actual_tick_count: actual.entries.len(),
            first_divergent_tick: None,
            last_matched_tick: None,
            expected_world_hash: None,
            actual_world_hash: None,
            layered_diff: None,
            metadata_mismatches,
            mod_audit: None,
            window_aligned: true,
            overlap_window: None,
            detail: String::from("cannot compute overlapping tick window on empty timeline"),
        };
    };

    let overlap_start = exp_start.max(act_start);
    let overlap_end = exp_end.min(act_end);
    if overlap_start > overlap_end {
        return ReplayDiffReport {
            expected_file: expected_label.to_owned(),
            actual_file: actual_label.to_owned(),
            expected_format: expected.source_kind,
            actual_format: actual.source_kind,
            search_strategy: strategy,
            probes: 0,
            matched: false,
            exit_code: EXIT_REPLAY_FAILED,
            divergence_kind: DivergenceKind::NoOverlappingWindow,
            compared_ticks: 0,
            expected_tick_count: expected.entries.len(),
            actual_tick_count: actual.entries.len(),
            first_divergent_tick: None,
            last_matched_tick: None,
            expected_world_hash: None,
            actual_world_hash: None,
            layered_diff: None,
            metadata_mismatches,
            mod_audit: None,
            window_aligned: true,
            overlap_window: None,
            detail: format!(
                "no overlapping tick window between expected [{exp_start}..={exp_end}] and actual [{act_start}..={act_end}]"
            ),
        };
    }

    let sliced_expected = expected.slice_window(overlap_start, overlap_end);
    let sliced_actual = actual.slice_window(overlap_start, overlap_end);
    let has_common_tick = sliced_expected
        .entries
        .keys()
        .any(|tick| sliced_actual.entries.contains_key(tick));
    if !has_common_tick {
        return ReplayDiffReport {
            expected_file: expected_label.to_owned(),
            actual_file: actual_label.to_owned(),
            expected_format: expected.source_kind,
            actual_format: actual.source_kind,
            search_strategy: strategy,
            probes: 0,
            matched: false,
            exit_code: EXIT_REPLAY_FAILED,
            divergence_kind: DivergenceKind::NoOverlappingWindow,
            compared_ticks: 0,
            expected_tick_count: expected.entries.len(),
            actual_tick_count: actual.entries.len(),
            first_divergent_tick: None,
            last_matched_tick: None,
            expected_world_hash: None,
            actual_world_hash: None,
            layered_diff: None,
            metadata_mismatches,
            mod_audit: None,
            window_aligned: true,
            overlap_window: Some((overlap_start, overlap_end)),
            detail: format!(
                "overlapping window [{overlap_start}..={overlap_end}] contains no shared checkpoint ticks"
            ),
        };
    }

    let mut report = diff_timelines_body(
        &sliced_expected,
        &sliced_actual,
        expected_label,
        actual_label,
        strategy,
        metadata_mismatches,
    );
    report.expected_tick_count = expected.entries.len();
    report.actual_tick_count = actual.entries.len();
    report.window_aligned = true;
    report.overlap_window = Some((overlap_start, overlap_end));
    report
}

fn diff_timelines_body(
    expected: &ReplayTimeline,
    actual: &ReplayTimeline,
    expected_label: &str,
    actual_label: &str,
    strategy: DesyncSearchStrategy,
    metadata_mismatches: Vec<String>,
) -> ReplayDiffReport {
    let all_layered = expected
        .entries
        .values()
        .all(|entry| entry.layered_hash.is_some())
        && actual
            .entries
            .values()
            .all(|entry| entry.layered_hash.is_some());

    if all_layered {
        return diff_layered_timelines_via_time_machine(
            expected,
            actual,
            expected_label,
            actual_label,
            strategy,
            metadata_mismatches,
        );
    }

    diff_u64_timelines_linear(
        expected,
        actual,
        expected_label,
        actual_label,
        strategy,
        metadata_mismatches,
    )
}

fn diff_layered_timelines_via_time_machine(
    expected: &ReplayTimeline,
    actual: &ReplayTimeline,
    expected_label: &str,
    actual_label: &str,
    strategy: DesyncSearchStrategy,
    metadata_mismatches: Vec<String>,
) -> ReplayDiffReport {
    let exp_layered: BTreeMap<u64, LayeredWorldHash> = expected
        .entries
        .iter()
        .filter_map(|(&tick, entry)| entry.layered_hash.map(|hash| (tick, hash)))
        .collect();
    let act_layered: BTreeMap<u64, LayeredWorldHash> = actual
        .entries
        .iter()
        .filter_map(|(&tick, entry)| entry.layered_hash.map(|hash| (tick, hash)))
        .collect();

    let tm_diff = diff_timelines(&exp_layered, &act_layered, strategy);
    let first_missing_in_actual = tm_diff.only_in_expected_ticks.iter().next().copied();
    let first_missing_in_expected = tm_diff.only_in_actual_ticks.iter().next().copied();
    let first_hash_div = tm_diff.first_divergent_tick;

    let earliest_event = [
        first_hash_div,
        first_missing_in_actual,
        first_missing_in_expected,
    ]
    .into_iter()
    .flatten()
    .min();

    if let Some(earliest_tick) = earliest_event {
        if first_hash_div == Some(earliest_tick) {
            let exp_world_hash = expected.entries.get(&earliest_tick).map(|e| e.world_hash);
            let act_world_hash = actual.entries.get(&earliest_tick).map(|e| e.world_hash);
            let layered_diff = ReplayLayeredDiff::from_desync_diff(&tm_diff);
            let detail = match &layered_diff {
                Some(layered) => format!(
                    "world hash diverged at tick {earliest_tick} (first_divergent_layer={}, divergent_layers={})",
                    layered.first_divergent_layer.unwrap_or("world_hash"),
                    layered.divergent_layers.len()
                ),
                None => format!("world hash diverged at tick {earliest_tick}"),
            };
            return ReplayDiffReport {
                expected_file: expected_label.to_owned(),
                actual_file: actual_label.to_owned(),
                expected_format: expected.source_kind,
                actual_format: actual.source_kind,
                search_strategy: tm_diff.strategy,
                probes: tm_diff.probes,
                matched: false,
                exit_code: EXIT_REPLAY_DIVERGED,
                divergence_kind: DivergenceKind::HashMismatch,
                compared_ticks: tm_diff.compared_ticks,
                expected_tick_count: expected.entries.len(),
                actual_tick_count: actual.entries.len(),
                first_divergent_tick: Some(earliest_tick),
                last_matched_tick: tm_diff.last_matching_tick,
                expected_world_hash: exp_world_hash,
                actual_world_hash: act_world_hash,
                layered_diff,
                metadata_mismatches,
                mod_audit: None,
                window_aligned: false,
                overlap_window: None,
                detail,
            };
        }

        let last_matched_before = expected
            .entries
            .keys()
            .copied()
            .rfind(|&tick| tick < earliest_tick && actual.entries.contains_key(&tick));

        if first_missing_in_actual == Some(earliest_tick) {
            let exp_world_hash = expected.entries.get(&earliest_tick).map(|e| e.world_hash);
            return ReplayDiffReport {
                expected_file: expected_label.to_owned(),
                actual_file: actual_label.to_owned(),
                expected_format: expected.source_kind,
                actual_format: actual.source_kind,
                search_strategy: tm_diff.strategy,
                probes: tm_diff.probes,
                matched: false,
                exit_code: EXIT_REPLAY_DIVERGED,
                divergence_kind: DivergenceKind::MissingTickInActual,
                compared_ticks: tm_diff.compared_ticks,
                expected_tick_count: expected.entries.len(),
                actual_tick_count: actual.entries.len(),
                first_divergent_tick: Some(earliest_tick),
                last_matched_tick: last_matched_before,
                expected_world_hash: exp_world_hash,
                actual_world_hash: None,
                layered_diff: None,
                metadata_mismatches,
                mod_audit: None,
                window_aligned: false,
                overlap_window: None,
                detail: format!(
                    "tick {earliest_tick} present in expected timeline but missing in actual"
                ),
            };
        }

        let act_world_hash = actual.entries.get(&earliest_tick).map(|e| e.world_hash);
        return ReplayDiffReport {
            expected_file: expected_label.to_owned(),
            actual_file: actual_label.to_owned(),
            expected_format: expected.source_kind,
            actual_format: actual.source_kind,
            search_strategy: tm_diff.strategy,
            probes: tm_diff.probes,
            matched: false,
            exit_code: EXIT_REPLAY_DIVERGED,
            divergence_kind: DivergenceKind::MissingTickInExpected,
            compared_ticks: tm_diff.compared_ticks,
            expected_tick_count: expected.entries.len(),
            actual_tick_count: actual.entries.len(),
            first_divergent_tick: Some(earliest_tick),
            last_matched_tick: last_matched_before,
            expected_world_hash: None,
            actual_world_hash: act_world_hash,
            layered_diff: None,
            metadata_mismatches,
            mod_audit: None,
            window_aligned: false,
            overlap_window: None,
            detail: format!(
                "tick {earliest_tick} present in actual timeline but missing in expected"
            ),
        };
    }

    if tm_diff.status == DesyncStatus::Synchronized {
        for (&tick, exp_entry) in &expected.entries {
            if let Some(act_entry) = actual.entries.get(&tick) {
                let layered_mismatch = match (&exp_entry.layered_hash, &act_entry.layered_hash) {
                    (Some(exp_l), Some(act_l)) => {
                        let diff = ReplayLayeredDiff::from_hashes(exp_l, act_l);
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
                if exp_entry.world_hash != act_entry.world_hash || layered_mismatch.is_some() {
                    let last_matched_before =
                        expected.entries.keys().copied().rfind(|&prev| prev < tick);
                    let detail = match &layered_mismatch {
                        Some(layered) => format!(
                            "tick {tick} diverged (first_divergent_layer={}, mask=0x{:02x})",
                            layered.first_divergent_layer.unwrap_or("world_hash"),
                            layered.divergent_mask
                        ),
                        None => format!("64-bit world hash diverged at tick {tick}"),
                    };
                    return ReplayDiffReport {
                        expected_file: expected_label.to_owned(),
                        actual_file: actual_label.to_owned(),
                        expected_format: expected.source_kind,
                        actual_format: actual.source_kind,
                        search_strategy: tm_diff.strategy,
                        probes: tm_diff.probes,
                        matched: false,
                        exit_code: EXIT_REPLAY_DIVERGED,
                        divergence_kind: DivergenceKind::HashMismatch,
                        compared_ticks: tm_diff.compared_ticks,
                        expected_tick_count: expected.entries.len(),
                        actual_tick_count: actual.entries.len(),
                        first_divergent_tick: Some(tick),
                        last_matched_tick: last_matched_before,
                        expected_world_hash: Some(exp_entry.world_hash),
                        actual_world_hash: Some(act_entry.world_hash),
                        layered_diff: layered_mismatch,
                        metadata_mismatches,
                        mod_audit: None,
                        window_aligned: false,
                        overlap_window: None,
                        detail,
                    };
                }
            }
        }
    }

    finalize_matched_or_metadata_report(
        expected,
        actual,
        expected_label,
        actual_label,
        tm_diff.strategy,
        tm_diff.probes,
        tm_diff.compared_ticks,
        tm_diff.last_matching_tick,
        metadata_mismatches,
    )
}

fn diff_u64_timelines_linear(
    expected: &ReplayTimeline,
    actual: &ReplayTimeline,
    expected_label: &str,
    actual_label: &str,
    strategy: DesyncSearchStrategy,
    metadata_mismatches: Vec<String>,
) -> ReplayDiffReport {
    let mut all_ticks = BTreeSet::new();
    for &tick in expected.entries.keys() {
        all_ticks.insert(tick);
    }
    for &tick in actual.entries.keys() {
        all_ticks.insert(tick);
    }

    let mut compared_ticks = 0_usize;
    let mut probes = 0_usize;
    let mut last_matched_tick: Option<u64> = None;

    for tick in all_ticks {
        compared_ticks += 1;
        match (expected.entries.get(&tick), actual.entries.get(&tick)) {
            (Some(exp_entry), Some(act_entry)) => {
                probes += 1;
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
                        search_strategy: strategy,
                        probes,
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
                        mod_audit: None,
                        window_aligned: false,
                        overlap_window: None,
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
                    search_strategy: strategy,
                    probes,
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
                    mod_audit: None,
                    window_aligned: false,
                    overlap_window: None,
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
                    search_strategy: strategy,
                    probes,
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
                    mod_audit: None,
                    window_aligned: false,
                    overlap_window: None,
                    detail: format!(
                        "tick {tick} present in actual timeline but missing in expected"
                    ),
                };
            }
            (None, None) => {}
        }
    }

    finalize_matched_or_metadata_report(
        expected,
        actual,
        expected_label,
        actual_label,
        strategy,
        probes,
        compared_ticks,
        last_matched_tick,
        metadata_mismatches,
    )
}

#[expect(clippy::too_many_arguments)]
fn finalize_matched_or_metadata_report(
    expected: &ReplayTimeline,
    actual: &ReplayTimeline,
    expected_label: &str,
    actual_label: &str,
    search_strategy: DesyncSearchStrategy,
    probes: usize,
    compared_ticks: usize,
    last_matched_tick: Option<u64>,
    metadata_mismatches: Vec<String>,
) -> ReplayDiffReport {
    if !metadata_mismatches.is_empty() {
        return ReplayDiffReport {
            expected_file: expected_label.to_owned(),
            actual_file: actual_label.to_owned(),
            expected_format: expected.source_kind,
            actual_format: actual.source_kind,
            search_strategy,
            probes,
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
            mod_audit: None,
            window_aligned: false,
            overlap_window: None,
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
        search_strategy,
        probes,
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
        mod_audit: None,
        window_aligned: false,
        overlap_window: None,
        detail: format!("all {compared_ticks} tick hashes matched deterministically"),
    }
}

fn collect_metadata_mismatches(
    expected: &Option<ReplayMetadata>,
    actual: &Option<ReplayMetadata>,
    ignore_final_tick: bool,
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
    if !ignore_final_tick && exp.final_tick != act.final_tick {
        mismatches.push(format!(
            "final_tick mismatch: expected={} actual={}",
            exp.final_tick, act.final_tick
        ));
    }
    mismatches
}

fn parse_checkpoint_items(items: &[ParsedJson]) -> Result<BTreeMap<u64, ReplayTickEntry>, String> {
    if items.is_empty() {
        return Err(String::from("hash log contains no tick records"));
    }
    let mut entries = BTreeMap::new();
    let mut prev_tick: Option<u64> = None;
    for (idx, item) in items.iter().enumerate() {
        let entry_no = idx + 1;
        let obj = item
            .as_object()
            .map_err(|_| format!("checkpoint[{idx}] must be a JSON object"))?;
        let kv = flatten_tick_json_object(obj, entry_no)?;
        let entry = build_tick_entry_from_kv(&kv, entry_no)?;
        if let Some(prev) = prev_tick
            && entry.tick <= prev
        {
            return Err(format!(
                "checkpoint[{idx}]: non-monotonic tick {} (previous tick was {prev})",
                entry.tick
            ));
        }
        prev_tick = Some(entry.tick);
        entries.insert(entry.tick, entry);
    }
    Ok(entries)
}

fn parse_optional_checkpoint_metadata(
    map: &BTreeMap<String, ParsedJson>,
    entries: &BTreeMap<u64, ReplayTickEntry>,
) -> Result<Option<ReplayMetadata>, String> {
    let has_any = ["seed", "map_id", "tick_hz", "engine_version"]
        .into_iter()
        .any(|key| map.get(key).is_some_and(|v| !matches!(v, ParsedJson::Null)));
    if !has_any {
        return Ok(None);
    }

    let seed = match map.get("seed") {
        None | Some(ParsedJson::Null) => 0,
        Some(ParsedJson::String(raw)) => parse_u64_hex_field("seed", raw, 1)?,
        Some(val) => val.as_u64()?,
    };
    let map_id = match map.get("map_id") {
        None | Some(ParsedJson::Null) => String::new(),
        Some(val) => val.as_str()?.to_owned(),
    };
    let tick_hz = match map.get("tick_hz") {
        None | Some(ParsedJson::Null) => 60,
        Some(val) => {
            let raw = val.as_u64()?;
            u32::try_from(raw).map_err(|_| format!("`tick_hz` out of u32 range: {raw}"))?
        }
    };
    let engine_version = match map.get("engine_version") {
        None | Some(ParsedJson::Null) => String::new(),
        Some(val) => val.as_str()?.to_owned(),
    };
    let format_version = match map.get("format_version") {
        None | Some(ParsedJson::Null) => 2,
        Some(val) => {
            let raw = val.as_u64()?;
            u16::try_from(raw).map_err(|_| format!("`format_version` out of u16 range: {raw}"))?
        }
    };
    let final_tick = match map.get("final_tick") {
        None | Some(ParsedJson::Null) => entries.keys().next_back().copied().unwrap_or(0),
        Some(val) => val.as_u64()?,
    };

    Ok(Some(ReplayMetadata {
        format_version,
        engine_version,
        map_id,
        seed,
        tick_hz,
        final_tick,
    }))
}

fn parse_layered_hash_json(value: &ParsedJson, field: &str) -> Result<LayeredWorldHash, String> {
    let map = value
        .as_object()
        .map_err(|_| format!("`{field}` must be a JSON object"))?;
    let mut kv = BTreeMap::new();
    kv.insert(String::from("tick"), String::from("0"));
    for (key, val) in map {
        let text = val
            .as_str()
            .map_err(|_| format!("`{field}.{key}` must be a hex string"))?;
        kv.insert(key.clone(), text.to_owned());
    }
    let entry = build_tick_entry_from_kv(&kv, 1)?;
    entry
        .layered_hash
        .ok_or_else(|| format!("`{field}` must contain all 6 layered hash fields"))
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
    let parsed =
        ParsedJson::parse(line).map_err(|err| format!("line {line_no}: invalid JSON: {err}"))?;
    let obj = parsed
        .as_object()
        .map_err(|_| format!("line {line_no}: expected JSON object"))?;
    if obj.is_empty() {
        return Err(format!("line {line_no}: empty JSON object"));
    }
    flatten_tick_json_object(obj, line_no)
}

fn flatten_tick_json_object(
    obj: &BTreeMap<String, ParsedJson>,
    line_no: usize,
) -> Result<BTreeMap<String, String>, String> {
    let mut kv = BTreeMap::new();
    for (key, value) in obj {
        match (key.as_str(), value) {
            ("layered_hash", ParsedJson::Object(nested)) => {
                for (sub_key, sub_val) in nested {
                    let text = sub_val.as_str().map_err(|_| {
                        format!("line {line_no}: `layered_hash.{sub_key}` must be a JSON string")
                    })?;
                    if kv.insert(sub_key.clone(), text.to_owned()).is_some() {
                        return Err(format!("line {line_no}: duplicate JSON key `{sub_key}`"));
                    }
                }
            }
            ("layered_hash", ParsedJson::Null) => {}
            (_, ParsedJson::String(text)) => {
                if kv.insert(key.clone(), text.clone()).is_some() {
                    return Err(format!("line {line_no}: duplicate JSON key `{key}`"));
                }
            }
            (_, ParsedJson::Number(raw)) if raw.bytes().all(|b| b.is_ascii_digit()) => {
                if kv.insert(key.clone(), raw.clone()).is_some() {
                    return Err(format!("line {line_no}: duplicate JSON key `{key}`"));
                }
            }
            _ => {
                return Err(format!(
                    "line {line_no}: unsupported JSON value for key `{key}`"
                ));
            }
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
        InputError::InvalidModFingerprint(_) => "INVALID_MOD_FINGERPRINT",
        InputError::ModStackMismatch { .. } => "MOD_STACK_MISMATCH",
        _ => "REPLAY_ERROR",
    }
}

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayBatchEntryReport {
    pub relative_path: String,
    pub status: &'static str,
    pub error_code: Option<&'static str>,
    pub divergence_kind: Option<&'static str>,
    pub first_divergent_tick: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayBatchDiffReport {
    pub expected_dir: String,
    pub actual_dir: String,
    pub matched: bool,
    pub exit_code: u8,
    pub total_files: usize,
    pub matched_count: usize,
    pub diverged_count: usize,
    pub failed_count: usize,
    pub non_utf8_skipped: usize,
    pub entries: Vec<ReplayBatchEntryReport>,
}

impl ReplayBatchDiffReport {
    #[must_use]
    pub const fn is_match(&self) -> bool {
        self.matched
    }

    #[must_use]
    pub fn first_divergent_tick(&self) -> Option<u64> {
        self.entries
            .iter()
            .filter_map(|entry| entry.first_divergent_tick)
            .min()
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.matched {
            "ok"
        } else if self.failed_count > 0 {
            "failed"
        } else if self.exit_code == EXIT_REPLAY_MOD_MISMATCH {
            "mod_mismatch"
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

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let status = if self.matched {
            "ok"
        } else if self.failed_count > 0 {
            "failed"
        } else if self.exit_code == EXIT_REPLAY_MOD_MISMATCH {
            "mod_mismatch"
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

pub fn diff_replay_directories(
    expected_dir: &Path,
    actual_dir: &Path,
) -> Result<ReplayBatchDiffReport, HubError> {
    diff_replay_directories_with_strategy(expected_dir, actual_dir, DesyncSearchStrategy::Binary)
}

pub fn diff_replay_directories_with_strategy(
    expected_dir: &Path,
    actual_dir: &Path,
    strategy: DesyncSearchStrategy,
) -> Result<ReplayBatchDiffReport, HubError> {
    diff_replay_directories_with_options(
        expected_dir,
        actual_dir,
        ReplayDiffOptions {
            strategy,
            window_overlap: false,
        },
    )
}

pub fn diff_replay_directories_with_options(
    expected_dir: &Path,
    actual_dir: &Path,
    options: ReplayDiffOptions,
) -> Result<ReplayBatchDiffReport, HubError> {
    diff_replay_directories_with_mod_audit(
        expected_dir,
        actual_dir,
        options,
        None,
        ReplayModMismatchPolicy::Strict,
    )
}

pub fn diff_replay_directories_with_mod_audit(
    expected_dir: &Path,
    actual_dir: &Path,
    options: ReplayDiffOptions,
    mod_baseline: Option<Option<&ReplayModStackFingerprint>>,
    mod_policy: ReplayModMismatchPolicy,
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
    let mut mod_mismatch_count = 0_usize;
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
                match diff_replay_paths_with_mod_audit(
                    &exp_path,
                    &act_path,
                    options,
                    mod_baseline,
                    mod_policy,
                ) {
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
                    Ok(report) if report.exit_code == EXIT_REPLAY_FAILED => {
                        failed_count += 1;
                        entries.push(ReplayBatchEntryReport {
                            relative_path: rel,
                            status: "failed",
                            error_code: Some("NO_OVERLAPPING_WINDOW"),
                            divergence_kind: Some(report.divergence_kind.as_str()),
                            first_divergent_tick: None,
                            detail: report.detail,
                        });
                    }
                    Ok(report) if report.exit_code == EXIT_REPLAY_MOD_MISMATCH => {
                        diverged_count += 1;
                        mod_mismatch_count += 1;
                        entries.push(ReplayBatchEntryReport {
                            relative_path: rel,
                            status: "mod_mismatch",
                            error_code: Some("MOD_STACK_MISMATCH"),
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
    } else if diverged_count > mod_mismatch_count {
        EXIT_REPLAY_DIVERGED
    } else if mod_mismatch_count > 0 {
        EXIT_REPLAY_MOD_MISMATCH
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
