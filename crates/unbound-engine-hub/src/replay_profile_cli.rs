use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_input::{ActionValue, InputSourceKind, ReplayFile};

use crate::doctor::normalize_display_path;
use crate::json::JsonValue;
use crate::replay_diff::{MAX_REPLAY_FILE_BYTES, classify_input_error};
use crate::{
    EXIT_OK, EXIT_REPLAY_PROFILE_ANOMALY, EXIT_REPLAY_PROFILE_IO_ERROR,
    EXIT_REPLAY_PROFILE_MALFORMED, HubError,
};

pub const REPLAY_PROFILE_JSON_SCHEMA_VERSION: u64 = 1;
pub const REPLAY_PROFILE_DIGEST_DOMAIN: &str = "unbound.hub.replay_profile.v1";
pub const REPLAY_PROFILE_BPS_SCALE: u64 = 10_000;
pub const DEFAULT_REPLAY_PROFILE_MAX_TICK_GAP: u64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReplayProfileOutputFormat {
    #[default]
    Text,
    Markdown,
    Json,
}

impl ReplayProfileOutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Markdown => "markdown",
            Self::Json => "json",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "text" | "plain" => Ok(Self::Text),
            "markdown" | "md" => Ok(Self::Markdown),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "invalid `--format` value `{other}` (expected `text`, `markdown`, or `json`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayProfileOptions {
    pub max_tick_gap: u64,
    pub fail_on_anomaly: bool,
    pub output_format: ReplayProfileOutputFormat,
}

impl Default for ReplayProfileOptions {
    fn default() -> Self {
        Self {
            max_tick_gap: DEFAULT_REPLAY_PROFILE_MAX_TICK_GAP,
            fail_on_anomaly: false,
            output_format: ReplayProfileOutputFormat::Text,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayProfileAnomaly {
    pub code: String,
    pub severity: String,
    pub tick: u64,
    pub previous_tick: Option<u64>,
    pub delta_ticks: u64,
    pub message: String,
}

impl ReplayProfileAnomaly {
    fn to_json_value(&self) -> JsonValue {
        let previous_tick = match self.previous_tick {
            Some(prev) => JsonValue::U64(prev),
            None => JsonValue::Null,
        };
        JsonValue::object([
            ("code", JsonValue::string(&self.code)),
            ("delta_ticks", JsonValue::U64(self.delta_ticks)),
            ("message", JsonValue::string(&self.message)),
            ("previous_tick", previous_tick),
            ("severity", JsonValue::string(&self.severity)),
            ("tick", JsonValue::U64(self.tick)),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayActionFrequency {
    pub action_id: u32,
    pub event_count: u64,
    pub trigger_count: u64,
    pub digital_events: u64,
    pub axis1d_events: u64,
    pub axis2d_events: u64,
    pub share_bps: u64,
}

impl ReplayActionFrequency {
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            ("action_id", JsonValue::U64(u64::from(self.action_id))),
            ("axis1d_events", JsonValue::U64(self.axis1d_events)),
            ("axis2d_events", JsonValue::U64(self.axis2d_events)),
            ("digital_events", JsonValue::U64(self.digital_events)),
            ("event_count", JsonValue::U64(self.event_count)),
            ("share_bps", JsonValue::U64(self.share_bps)),
            ("trigger_count", JsonValue::U64(self.trigger_count)),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayProfileReport {
    pub schema_version: u64,
    pub status: String,
    pub exit_code: u8,
    pub file: String,
    pub file_bytes: u64,
    pub file_blake3_hex: String,
    pub profile_blake3_hex: String,
    pub format_version: u16,
    pub engine_version: String,
    pub map_id: String,
    pub seed: u64,
    pub tick_hz: u32,
    pub checkpoint_interval_ticks: u64,
    pub final_tick: u64,
    pub total_ticks: u64,
    pub delta_frame_count: u64,
    pub active_input_frames: u64,
    pub source_only_frames: u64,
    pub empty_frames: u64,
    pub active_frame_ratio_bps: u64,
    pub empty_frame_ratio_bps: u64,
    pub checkpoint_count: u64,
    pub total_action_events: u64,
    pub total_nonzero_edge_changes: u64,
    pub unique_action_count: u64,
    pub first_frame_tick: Option<u64>,
    pub last_frame_tick: Option<u64>,
    pub max_observed_tick_gap: u64,
    pub max_tick_gap_threshold: u64,
    pub anomaly_count: u64,
    pub has_anomalies: bool,
    pub input_source_frames: BTreeMap<String, u64>,
    pub action_frequencies: BTreeMap<u32, ReplayActionFrequency>,
    pub anomalies: Vec<ReplayProfileAnomaly>,
}

impl ReplayProfileReport {
    #[must_use]
    pub fn render(&self, format: ReplayProfileOutputFormat) -> String {
        match format {
            ReplayProfileOutputFormat::Text => self.to_plain_text(),
            ReplayProfileOutputFormat::Markdown => self.to_markdown(),
            ReplayProfileOutputFormat::Json => self.to_json_string(),
        }
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let first_frame_tick = match self.first_frame_tick {
            Some(tick) => JsonValue::U64(tick),
            None => JsonValue::Null,
        };
        let last_frame_tick = match self.last_frame_tick {
            Some(tick) => JsonValue::U64(tick),
            None => JsonValue::Null,
        };
        let mut source_map = BTreeMap::new();
        for (source, count) in &self.input_source_frames {
            source_map.insert(source.clone(), JsonValue::U64(*count));
        }
        let action_array: Vec<JsonValue> = self
            .action_frequencies
            .values()
            .map(ReplayActionFrequency::to_json_value)
            .collect();
        let anomaly_array: Vec<JsonValue> = self
            .anomalies
            .iter()
            .map(ReplayProfileAnomaly::to_json_value)
            .collect();

        JsonValue::object([
            ("action_frequencies", JsonValue::Array(action_array)),
            (
                "active_frame_ratio_bps",
                JsonValue::U64(self.active_frame_ratio_bps),
            ),
            (
                "active_input_frames",
                JsonValue::U64(self.active_input_frames),
            ),
            ("anomalies", JsonValue::Array(anomaly_array)),
            ("anomaly_count", JsonValue::U64(self.anomaly_count)),
            ("checkpoint_count", JsonValue::U64(self.checkpoint_count)),
            (
                "checkpoint_interval_ticks",
                JsonValue::U64(self.checkpoint_interval_ticks),
            ),
            ("command", JsonValue::string("replay-profile")),
            ("delta_frame_count", JsonValue::U64(self.delta_frame_count)),
            (
                "empty_frame_ratio_bps",
                JsonValue::U64(self.empty_frame_ratio_bps),
            ),
            ("empty_frames", JsonValue::U64(self.empty_frames)),
            ("engine_version", JsonValue::string(&self.engine_version)),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code))),
            ("file", JsonValue::string(&self.file)),
            ("file_blake3", JsonValue::string(&self.file_blake3_hex)),
            ("file_bytes", JsonValue::U64(self.file_bytes)),
            ("final_tick", JsonValue::U64(self.final_tick)),
            ("first_frame_tick", first_frame_tick),
            (
                "format_version",
                JsonValue::U64(u64::from(self.format_version)),
            ),
            ("has_anomalies", JsonValue::Bool(self.has_anomalies)),
            ("input_source_frames", JsonValue::Object(source_map)),
            ("last_frame_tick", last_frame_tick),
            ("map_id", JsonValue::string(&self.map_id)),
            (
                "max_observed_tick_gap",
                JsonValue::U64(self.max_observed_tick_gap),
            ),
            (
                "max_tick_gap_threshold",
                JsonValue::U64(self.max_tick_gap_threshold),
            ),
            (
                "profile_blake3",
                JsonValue::string(&self.profile_blake3_hex),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("seed", JsonValue::string(format!("0x{:016x}", self.seed))),
            (
                "source_only_frames",
                JsonValue::U64(self.source_only_frames),
            ),
            ("status", JsonValue::string(&self.status)),
            ("tick_hz", JsonValue::U64(u64::from(self.tick_hz))),
            (
                "total_action_events",
                JsonValue::U64(self.total_action_events),
            ),
            (
                "total_nonzero_edge_changes",
                JsonValue::U64(self.total_nonzero_edge_changes),
            ),
            ("total_ticks", JsonValue::U64(self.total_ticks)),
            (
                "unique_action_count",
                JsonValue::U64(self.unique_action_count),
            ),
        ])
        .to_pretty_string()
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "replay-profile: status={} exit_code={} file={}",
            self.status, self.exit_code, self.file
        );
        let _ = writeln!(out, "file_bytes: {}", self.file_bytes);
        let _ = writeln!(out, "file_blake3: {}", self.file_blake3_hex);
        let _ = writeln!(out, "profile_blake3: {}", self.profile_blake3_hex);
        let _ = writeln!(out, "format_version: {}", self.format_version);
        let _ = writeln!(out, "engine_version: {}", self.engine_version);
        let _ = writeln!(out, "map_id: {}", self.map_id);
        let _ = writeln!(out, "seed: 0x{:016x}", self.seed);
        let _ = writeln!(out, "tick_hz: {}", self.tick_hz);
        let _ = writeln!(out, "total_ticks: {}", self.total_ticks);
        let _ = writeln!(out, "final_tick: {}", self.final_tick);
        let _ = writeln!(out, "delta_frame_count: {}", self.delta_frame_count);
        let _ = writeln!(out, "active_input_frames: {}", self.active_input_frames);
        let _ = writeln!(out, "source_only_frames: {}", self.source_only_frames);
        let _ = writeln!(out, "empty_frames: {}", self.empty_frames);
        let _ = writeln!(
            out,
            "active_frame_ratio_bps: {}",
            self.active_frame_ratio_bps
        );
        let _ = writeln!(out, "empty_frame_ratio_bps: {}", self.empty_frame_ratio_bps);
        let _ = writeln!(out, "checkpoint_count: {}", self.checkpoint_count);
        let _ = writeln!(
            out,
            "checkpoint_interval_ticks: {}",
            self.checkpoint_interval_ticks
        );
        let _ = writeln!(out, "total_action_events: {}", self.total_action_events);
        let _ = writeln!(
            out,
            "total_nonzero_edge_changes: {}",
            self.total_nonzero_edge_changes
        );
        let _ = writeln!(out, "unique_action_count: {}", self.unique_action_count);
        let _ = writeln!(
            out,
            "max_observed_tick_gap: {} (threshold={})",
            self.max_observed_tick_gap, self.max_tick_gap_threshold
        );
        let _ = writeln!(out, "anomalies: {}", self.anomaly_count);

        for (source, count) in &self.input_source_frames {
            let _ = writeln!(out, "input_source.{source}: {count}");
        }

        if self.action_frequencies.is_empty() {
            let _ = writeln!(out, "action_frequencies: none");
        } else {
            let _ = writeln!(out, "action_frequencies:");
            for entry in self.action_frequencies.values() {
                let _ = writeln!(
                    out,
                    "  - action_id={} events={} triggers={} digital={} axis1d={} axis2d={} share_bps={}",
                    entry.action_id,
                    entry.event_count,
                    entry.trigger_count,
                    entry.digital_events,
                    entry.axis1d_events,
                    entry.axis2d_events,
                    entry.share_bps
                );
            }
        }

        if !self.anomalies.is_empty() {
            let _ = writeln!(out, "anomaly_details:");
            for anomaly in &self.anomalies {
                let prev_str = match anomaly.previous_tick {
                    Some(prev) => prev.to_string(),
                    None => String::from("none"),
                };
                let _ = writeln!(
                    out,
                    "  - [{}] {} tick={} prev_tick={} delta_ticks={}: {}",
                    anomaly.severity,
                    anomaly.code,
                    anomaly.tick,
                    prev_str,
                    anomaly.delta_ticks,
                    anomaly.message
                );
            }
        }

        out.trim_end().to_owned()
    }

    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# Replay Profile Report");
        let _ = writeln!(out);
        let _ = writeln!(out, "## Summary");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Metric | Value |");
        let _ = writeln!(out, "| --- | --- |");
        let _ = writeln!(out, "| status | `{}` |", self.status);
        let _ = writeln!(out, "| exit_code | `{}` |", self.exit_code);
        let _ = writeln!(out, "| file | `{}` |", self.file);
        let _ = writeln!(out, "| file_bytes | `{}` |", self.file_bytes);
        let _ = writeln!(out, "| file_blake3 | `{}` |", self.file_blake3_hex);
        let _ = writeln!(out, "| profile_blake3 | `{}` |", self.profile_blake3_hex);
        let _ = writeln!(out, "| format_version | `{}` |", self.format_version);
        let _ = writeln!(out, "| engine_version | `{}` |", self.engine_version);
        let _ = writeln!(out, "| map_id | `{}` |", self.map_id);
        let _ = writeln!(out, "| seed | `0x{:016x}` |", self.seed);
        let _ = writeln!(out, "| tick_hz | `{}` |", self.tick_hz);
        let _ = writeln!(out, "| total_ticks | `{}` |", self.total_ticks);
        let _ = writeln!(
            out,
            "| active_input_frames | `{}` |",
            self.active_input_frames
        );
        let _ = writeln!(out, "| empty_frames | `{}` |", self.empty_frames);
        let _ = writeln!(
            out,
            "| active_frame_ratio_bps | `{}` |",
            self.active_frame_ratio_bps
        );
        let _ = writeln!(
            out,
            "| empty_frame_ratio_bps | `{}` |",
            self.empty_frame_ratio_bps
        );
        let _ = writeln!(
            out,
            "| max_observed_tick_gap | `{}` (threshold `{}`) |",
            self.max_observed_tick_gap, self.max_tick_gap_threshold
        );
        let _ = writeln!(out, "| anomaly_count | `{}` |", self.anomaly_count);

        let _ = writeln!(out);
        let _ = writeln!(out, "## Action Frequency Distribution");
        let _ = writeln!(out);
        if self.action_frequencies.is_empty() {
            let _ = writeln!(out, "_No action events recorded._");
        } else {
            let _ = writeln!(
                out,
                "| Action ID | Events | Triggers | Digital | Axis1D | Axis2D | Share (bps) |"
            );
            let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- | --- |");
            for entry in self.action_frequencies.values() {
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` | `{}` | `{}` | `{}` | `{}` | `{}` |",
                    entry.action_id,
                    entry.event_count,
                    entry.trigger_count,
                    entry.digital_events,
                    entry.axis1d_events,
                    entry.axis2d_events,
                    entry.share_bps
                );
            }
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "## Anomalies");
        let _ = writeln!(out);
        if self.anomalies.is_empty() {
            let _ = writeln!(out, "_None._");
        } else {
            let _ = writeln!(
                out,
                "| Severity | Code | Tick | Previous Tick | Delta Ticks | Message |"
            );
            let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- |");
            for anomaly in &self.anomalies {
                let prev_str = match anomaly.previous_tick {
                    Some(prev) => prev.to_string(),
                    None => String::from("none"),
                };
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` | `{}` | `{}` | `{}` | {} |",
                    anomaly.severity,
                    anomaly.code,
                    anomaly.tick,
                    prev_str,
                    anomaly.delta_ticks,
                    anomaly.message
                );
            }
        }

        out.trim_end().to_owned()
    }
}

#[must_use]
pub fn replay_profile_usage_text() -> String {
    [
        "USAGE:",
        "  unbound-engine-hub replay-profile <file.replay> [--max-tick-gap <ticks>] [--fail-on-anomaly] [--format text|markdown|json] [--markdown] [--json]",
        "",
        "OPTIONS:",
        "  --max-tick-gap <u64>   Threshold for consecutive frame tick-jump warnings (default: 600)",
        "  --fail-on-anomaly      Return dedicated anomaly exit code when tick/monotonicity warnings exist",
        "  --format <fmt>         Output format: text, markdown, or json (default: text)",
        "  --markdown             Shorthand for --format markdown",
        "  --json                 Shorthand for --format json",
    ]
    .join("\n")
}

pub fn profile_replay_path(
    path: &Path,
    options: &ReplayProfileOptions,
) -> Result<ReplayProfileReport, HubError> {
    let display_path = normalize_display_path(path);
    let meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) => {
            let message = err.to_string();
            return Err(HubError::ReplayProfileIoError {
                code: "IO_ERROR",
                report: format_failure_report(
                    options.output_format,
                    &display_path,
                    "IO_ERROR",
                    EXIT_REPLAY_PROFILE_IO_ERROR,
                    &message,
                ),
            });
        }
    };

    if meta.is_dir() {
        let message = "path is a directory, expected a `.replay` file";
        return Err(HubError::ReplayProfileIoError {
            code: "TARGET_IS_DIRECTORY",
            report: format_failure_report(
                options.output_format,
                &display_path,
                "TARGET_IS_DIRECTORY",
                EXIT_REPLAY_PROFILE_IO_ERROR,
                message,
            ),
        });
    }

    if meta.len() > MAX_REPLAY_FILE_BYTES {
        let message = format!(
            "replay file size {} exceeds maximum allowed size of {MAX_REPLAY_FILE_BYTES} bytes",
            meta.len()
        );
        return Err(HubError::ReplayProfileMalformed {
            code: "FILE_TOO_LARGE",
            report: format_failure_report(
                options.output_format,
                &display_path,
                "FILE_TOO_LARGE",
                EXIT_REPLAY_PROFILE_MALFORMED,
                &message,
            ),
        });
    }

    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) => {
            let message = err.to_string();
            return Err(HubError::ReplayProfileIoError {
                code: "IO_ERROR",
                report: format_failure_report(
                    options.output_format,
                    &display_path,
                    "IO_ERROR",
                    EXIT_REPLAY_PROFILE_IO_ERROR,
                    &message,
                ),
            });
        }
    };

    profile_replay_bytes(&display_path, &bytes, options)
}

pub fn profile_replay_bytes(
    display_path: &str,
    bytes: &[u8],
    options: &ReplayProfileOptions,
) -> Result<ReplayProfileReport, HubError> {
    if bytes.is_empty() {
        let message = "replay file is empty (0 bytes)";
        return Err(HubError::ReplayProfileMalformed {
            code: "EMPTY_REPLAY",
            report: format_failure_report(
                options.output_format,
                display_path,
                "EMPTY_REPLAY",
                EXIT_REPLAY_PROFILE_MALFORMED,
                message,
            ),
        });
    }

    let mut file_hasher = Blake3Hasher::new();
    file_hasher.write_bytes(bytes);
    let file_blake3_hex = hash_to_hex(&file_hasher.finalize());

    let replay = match ReplayFile::from_bytes(bytes) {
        Ok(replay) => replay,
        Err(err) => {
            let code = classify_input_error(&err);
            let message = err.to_string();
            return Err(HubError::ReplayProfileMalformed {
                code,
                report: format_failure_report(
                    options.output_format,
                    display_path,
                    code,
                    EXIT_REPLAY_PROFILE_MALFORMED,
                    &message,
                ),
            });
        }
    };

    let report = profile_replay_file(
        display_path,
        bytes.len() as u64,
        file_blake3_hex,
        &replay,
        options,
    );
    Ok(report)
}

#[must_use]
pub fn profile_replay_file(
    display_path: &str,
    file_bytes: u64,
    file_blake3_hex: String,
    replay: &ReplayFile,
    options: &ReplayProfileOptions,
) -> ReplayProfileReport {
    let total_ticks =
        if replay.frames.is_empty() && replay.checkpoints.is_empty() && replay.final_tick == 0 {
            0
        } else {
            replay.final_tick.saturating_add(1)
        };

    let mut active_input_frames: u64 = 0;
    let mut source_only_frames: u64 = 0;
    let mut total_action_events: u64 = 0;
    let mut total_nonzero_edge_changes: u64 = 0;
    let mut max_observed_tick_gap: u64 = 0;
    let mut prev_frame_tick: Option<u64> = None;
    let mut first_frame_tick: Option<u64> = None;
    let mut last_frame_tick: Option<u64> = None;

    let mut input_source_frames: BTreeMap<String, u64> = BTreeMap::new();
    let mut action_acc: BTreeMap<u32, ActionAccumulator> = BTreeMap::new();
    let mut anomalies: Vec<ReplayProfileAnomaly> = Vec::new();
    let mut seen_frame_ticks: BTreeSet<u64> = BTreeSet::new();

    if replay.header.tick_hz == 0 {
        anomalies.push(ReplayProfileAnomaly {
            code: String::from("ZERO_TICK_HZ"),
            severity: String::from("warning"),
            tick: 0,
            previous_tick: None,
            delta_ticks: 0,
            message: String::from("replay header tick_hz is 0"),
        });
    }

    for frame in &replay.frames {
        if first_frame_tick.is_none() {
            first_frame_tick = Some(frame.tick);
        }
        last_frame_tick = Some(frame.tick);

        if let Some(prev) = prev_frame_tick {
            if frame.tick <= prev {
                anomalies.push(ReplayProfileAnomaly {
                    code: String::from("NON_MONOTONIC_FRAME_TICK"),
                    severity: String::from("error"),
                    tick: frame.tick,
                    previous_tick: Some(prev),
                    delta_ticks: 0,
                    message: format!(
                        "frame tick {} is not strictly greater than previous frame tick {prev}",
                        frame.tick
                    ),
                });
            } else {
                let gap = frame.tick.saturating_sub(prev);
                if gap > max_observed_tick_gap {
                    max_observed_tick_gap = gap;
                }
                if gap > options.max_tick_gap {
                    anomalies.push(ReplayProfileAnomaly {
                        code: String::from("LARGE_TICK_GAP"),
                        severity: String::from("warning"),
                        tick: frame.tick,
                        previous_tick: Some(prev),
                        delta_ticks: gap,
                        message: format!(
                            "tick gap {gap} between tick {prev} and {} exceeds threshold {}",
                            frame.tick, options.max_tick_gap
                        ),
                    });
                }
            }
        }
        prev_frame_tick = Some(frame.tick);

        if !seen_frame_ticks.insert(frame.tick) {
            anomalies.push(ReplayProfileAnomaly {
                code: String::from("DUPLICATE_FRAME_TICK"),
                severity: String::from("error"),
                tick: frame.tick,
                previous_tick: Some(frame.tick),
                delta_ticks: 0,
                message: format!("duplicate delta frame recorded at tick {}", frame.tick),
            });
        }

        if frame.tick > replay.final_tick {
            anomalies.push(ReplayProfileAnomaly {
                code: String::from("FRAME_TICK_EXCEEDS_FINAL_TICK"),
                severity: String::from("warning"),
                tick: frame.tick,
                previous_tick: Some(replay.final_tick),
                delta_ticks: frame.tick.saturating_sub(replay.final_tick),
                message: format!(
                    "frame tick {} exceeds replay final_tick {}",
                    frame.tick, replay.final_tick
                ),
            });
        }

        let source_label = input_source_name(frame.active_source);
        let source_count = input_source_frames
            .entry(String::from(source_label))
            .or_insert(0);
        *source_count = source_count.saturating_add(1);

        if frame.changed_actions.is_empty() {
            source_only_frames = source_only_frames.saturating_add(1);
        } else {
            active_input_frames = active_input_frames.saturating_add(1);
        }

        for (&action_id, &value) in &frame.changed_actions {
            total_action_events = total_action_events.saturating_add(1);
            let entry = action_acc.entry(action_id.0).or_default();
            entry.event_count = entry.event_count.saturating_add(1);

            let (is_nonzero_edge, is_trigger) = match value.canonical() {
                ActionValue::Digital(state) => {
                    entry.digital_events = entry.digital_events.saturating_add(1);
                    (
                        state.just_pressed || state.just_released,
                        state.just_pressed,
                    )
                }
                ActionValue::Axis1D(v) => {
                    entry.axis1d_events = entry.axis1d_events.saturating_add(1);
                    let active = v.to_bits() != 0;
                    (active, active)
                }
                ActionValue::Axis2D(v) => {
                    entry.axis2d_events = entry.axis2d_events.saturating_add(1);
                    let active = v.x.to_bits() != 0 || v.y.to_bits() != 0;
                    (active, active)
                }
            };

            if is_nonzero_edge {
                total_nonzero_edge_changes = total_nonzero_edge_changes.saturating_add(1);
            }
            if is_trigger {
                entry.trigger_count = entry.trigger_count.saturating_add(1);
            }
        }
    }

    let mut prev_cp_tick: Option<u64> = None;
    for cp in &replay.checkpoints {
        if let Some(prev) = prev_cp_tick
            && cp.tick <= prev
        {
            anomalies.push(ReplayProfileAnomaly {
                code: String::from("NON_MONOTONIC_CHECKPOINT_TICK"),
                severity: String::from("error"),
                tick: cp.tick,
                previous_tick: Some(prev),
                delta_ticks: 0,
                message: format!(
                    "checkpoint tick {} is not strictly greater than previous checkpoint tick {prev}",
                    cp.tick
                ),
            });
        }
        if cp.tick > replay.final_tick {
            anomalies.push(ReplayProfileAnomaly {
                code: String::from("CHECKPOINT_TICK_EXCEEDS_FINAL_TICK"),
                severity: String::from("warning"),
                tick: cp.tick,
                previous_tick: Some(replay.final_tick),
                delta_ticks: cp.tick.saturating_sub(replay.final_tick),
                message: format!(
                    "checkpoint tick {} exceeds replay final_tick {}",
                    cp.tick, replay.final_tick
                ),
            });
        }
        prev_cp_tick = Some(cp.tick);
    }

    let clamped_active = active_input_frames.min(total_ticks);
    let empty_frames = total_ticks.saturating_sub(clamped_active);
    let (empty_frame_ratio_bps, active_frame_ratio_bps) = if total_ticks == 0 {
        (0, 0)
    } else {
        let empty_bps = compute_ratio_bps(empty_frames, total_ticks);
        let active_bps = REPLAY_PROFILE_BPS_SCALE.saturating_sub(empty_bps);
        (empty_bps, active_bps)
    };

    let mut action_frequencies = BTreeMap::new();
    for (action_id, acc) in action_acc {
        let share_bps = compute_ratio_bps(acc.event_count, total_action_events);
        action_frequencies.insert(
            action_id,
            ReplayActionFrequency {
                action_id,
                event_count: acc.event_count,
                trigger_count: acc.trigger_count,
                digital_events: acc.digital_events,
                axis1d_events: acc.axis1d_events,
                axis2d_events: acc.axis2d_events,
                share_bps,
            },
        );
    }

    let profile_blake3_hex = compute_canonical_profile_blake3_hex(replay);
    let has_anomalies = !anomalies.is_empty();
    let failed_by_anomaly = options.fail_on_anomaly && has_anomalies;
    let status = if failed_by_anomaly {
        String::from("anomaly")
    } else {
        String::from("ok")
    };
    let exit_code = if failed_by_anomaly {
        EXIT_REPLAY_PROFILE_ANOMALY
    } else {
        EXIT_OK
    };

    ReplayProfileReport {
        schema_version: REPLAY_PROFILE_JSON_SCHEMA_VERSION,
        status,
        exit_code,
        file: display_path.to_owned(),
        file_bytes,
        file_blake3_hex,
        profile_blake3_hex,
        format_version: replay.header.format_version,
        engine_version: replay.header.engine_version.clone(),
        map_id: replay.header.map_id.clone(),
        seed: replay.header.seed,
        tick_hz: replay.header.tick_hz,
        checkpoint_interval_ticks: replay.header.checkpoint_interval_ticks,
        final_tick: replay.final_tick,
        total_ticks,
        delta_frame_count: replay.frames.len() as u64,
        active_input_frames,
        source_only_frames,
        empty_frames,
        active_frame_ratio_bps,
        empty_frame_ratio_bps,
        checkpoint_count: replay.checkpoints.len() as u64,
        total_action_events,
        total_nonzero_edge_changes,
        unique_action_count: action_frequencies.len() as u64,
        first_frame_tick,
        last_frame_tick,
        max_observed_tick_gap,
        max_tick_gap_threshold: options.max_tick_gap,
        anomaly_count: anomalies.len() as u64,
        has_anomalies,
        input_source_frames,
        action_frequencies,
        anomalies,
    }
}

pub(crate) fn run_replay_profile(args: &[String]) -> Result<String, HubError> {
    if args
        .first()
        .is_some_and(|arg| arg == "--help" || arg == "-h" || arg == "help")
    {
        return Ok(replay_profile_usage_text());
    }

    let mut replay_path: Option<&str> = None;
    let mut options = ReplayProfileOptions::default();
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(replay_profile_usage_text());
        } else if arg == "--json" {
            options.output_format = ReplayProfileOutputFormat::Json;
            idx += 1;
        } else if arg == "--markdown" || arg == "--md" {
            options.output_format = ReplayProfileOutputFormat::Markdown;
            idx += 1;
        } else if arg == "--format" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--format` (expected `text`, `markdown`, or `json`)",
                )));
            };
            options.output_format =
                ReplayProfileOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            options.output_format =
                ReplayProfileOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--max-tick-gap" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--max-tick-gap` (expected non-negative integer)",
                )));
            };
            options.max_tick_gap = parse_u64_flag("--max-tick-gap", value)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--max-tick-gap=") {
            options.max_tick_gap = parse_u64_flag("--max-tick-gap", value)?;
            idx += 1;
        } else if arg == "--fail-on-anomaly" {
            options.fail_on_anomaly = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `replay-profile`"
            )));
        } else if replay_path.is_none() {
            replay_path = Some(arg);
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `replay-profile`"
            )));
        }
    }

    let Some(replay_path) = replay_path else {
        return Err(HubError::InvalidArguments(replay_profile_usage_text()));
    };

    if replay_path.trim().is_empty() || replay_path.contains('\0') {
        return Err(HubError::InvalidArguments(String::from(
            "replay path must not be empty or contain NUL bytes",
        )));
    }

    let report = profile_replay_path(Path::new(replay_path), &options)?;
    let rendered = report.render(options.output_format);
    if report.exit_code == EXIT_REPLAY_PROFILE_ANOMALY {
        return Err(HubError::ReplayProfileAnomaly {
            code: "REPLAY_ANOMALY_DETECTED",
            report: rendered,
        });
    }
    Ok(rendered)
}

#[derive(Debug, Default)]
struct ActionAccumulator {
    event_count: u64,
    trigger_count: u64,
    digital_events: u64,
    axis1d_events: u64,
    axis2d_events: u64,
}

fn parse_u64_flag(flag: &str, raw: &str) -> Result<u64, HubError> {
    raw.parse::<u64>().map_err(|_| {
        HubError::InvalidArguments(format!(
            "invalid integer `{raw}` for `{flag}` (expected u64)"
        ))
    })
}

const fn input_source_name(source: InputSourceKind) -> &'static str {
    match source {
        InputSourceKind::KeyboardMouse => "keyboard_mouse",
        InputSourceKind::Gamepad => "gamepad",
    }
}

const fn input_source_tag(source: InputSourceKind) -> u8 {
    match source {
        InputSourceKind::KeyboardMouse => 0,
        InputSourceKind::Gamepad => 1,
    }
}

fn compute_ratio_bps(numerator: u64, denominator: u64) -> u64 {
    if denominator == 0 {
        return 0;
    }
    let num = u128::from(numerator);
    let den = u128::from(denominator);
    let scale = u128::from(REPLAY_PROFILE_BPS_SCALE);
    let rounded = num.saturating_mul(scale).saturating_add(den / 2) / den;
    rounded.min(scale) as u64
}

fn compute_canonical_profile_blake3_hex(replay: &ReplayFile) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(REPLAY_PROFILE_DIGEST_DOMAIN);
    hasher.write_u32(u32::from(replay.header.format_version));
    hasher.write_u64(replay.header.seed);
    hasher.write_str(&replay.header.engine_version);
    hasher.write_str(&replay.header.map_id);
    hasher.write_u32(replay.header.tick_hz);
    hasher.write_u64(replay.header.initial_world_hash);
    hasher.write_u64(replay.header.checkpoint_interval_ticks);
    hasher.write_u64(replay.final_tick);
    hasher.write_u64(replay.final_world_hash);

    hasher.write_u64(replay.frames.len() as u64);
    for frame in &replay.frames {
        hasher.write_u64(frame.tick);
        hasher.write_bytes(&[input_source_tag(frame.active_source)]);
        hasher.write_u64(frame.changed_actions.len() as u64);
        for (&action_id, &value) in &frame.changed_actions {
            hasher.write_u32(action_id.0);
            value.write_blake3(&mut hasher);
        }
    }

    hasher.write_u64(replay.checkpoints.len() as u64);
    for cp in &replay.checkpoints {
        hasher.write_u64(cp.tick);
        hasher.write_u64(cp.world_hash);
    }

    hash_to_hex(&hasher.finalize())
}

fn format_failure_report(
    format: ReplayProfileOutputFormat,
    file: &str,
    code: &'static str,
    exit_code: u8,
    message: &str,
) -> String {
    match format {
        ReplayProfileOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string("replay-profile")),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("file", JsonValue::string(file)),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(REPLAY_PROFILE_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        ReplayProfileOutputFormat::Markdown => [
            String::from("# Replay Profile Error"),
            String::new(),
            String::from("- **status**: `failed`"),
            format!("- **error_code**: `{code}`"),
            format!("- **exit_code**: `{exit_code}`"),
            format!("- **file**: `{file}`"),
            format!("- **message**: {message}"),
        ]
        .join("\n"),
        ReplayProfileOutputFormat::Text => format!(
            "replay-profile: status=failed error_code={code} exit_code={exit_code} file={file} message={message}"
        ),
    }
}
