mod bisect;
mod manifest;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_core::time_machine::DesyncSearchStrategy;
use unbound_engine_core::{Blake3Hasher, PerfPercentiles, hash_to_hex, hex_to_hash};

use crate::crash_inspect::inspect_crash_bundle;
use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::replay_diff::{ReplayDiffOptions, diff_replay_paths_with_options};
use crate::stress::{
    DEFAULT_SYNTHETIC_SCENARIO, ExternalCommandRunner, RUNNER_CONTRACT_V2, SeedExecutionContext,
    SeedExecutionStatus, SeedRunRecord, StressBaseline, StressMatrixConfig, StressMatrixReport,
    StressRunSpec, StressRunner, StressSeedOutcome, StressSummary, SyntheticCoreRunner,
    dump_replay_for_seed, run_stress_matrix_with_runner,
};
use crate::{
    EXIT_OK, EXIT_QA_FARM_BISECT_FAILED, EXIT_QA_FARM_CONFIG_INVALID,
    EXIT_QA_FARM_MATRIX_FAILED, HubError,
};

pub use crate::qa_farm::bisect::{
    BISECT_REPORT_JSON_FILE_NAME, BISECT_REPORT_JSON_SCHEMA_VERSION, BISECT_REPORT_MD_FILE_NAME,
    BisectCheckpoint, DEFAULT_REPRO_POST_TICKS, DEFAULT_REPRO_PRE_TICKS, DivergenceReport,
    EntityComponentDiff, EntityDiffSummary, HeadlessReplayBisector, LayerDivergence,
    MAX_TOP_ENTITY_DIFFS, MINIMAL_REPRO_SLICE_FILE_NAME, MinimalReproSlice, QaFarmBisectOptions,
    QaFarmBisectReport, QaFarmBisectSummary, REPRO_SLICE_SCHEMA_VERSION, ReproReplayVerification,
    ReproSliceConfig, ReproSliceFrame, ReproSliceMetadata, ReproSliceWindow,
    SerializedLayeredWorldHash, compute_repro_slice_digest, format_input_window,
    run_qa_farm_bisect,
};
pub use crate::qa_farm::manifest::{
    DEFAULT_MAX_REPRO_ARTIFACTS_PER_SCENARIO, DEFAULT_QA_FARM_CHECKPOINT_INTERVAL,
    DEFAULT_QA_FARM_ENTITIES, DEFAULT_QA_FARM_TICK_HZ, MAX_QA_FARM_MANIFEST_BYTES,
    MAX_SCENARIO_SEED_COUNT, QA_FARM_MANIFEST_SCHEMA_VERSION, QaFarmManifest, QaFarmTask,
    ScenarioMatrixEntry, ShardSpec, resolve_manifest_path,
};

pub const QA_FARM_SHARD_REPORT_SCHEMA_VERSION: u64 = 1;
pub const QA_FARM_MERGED_REPORT_SCHEMA_VERSION: u64 = 1;
pub const SHARD_REPORT_FILE_NAME: &str = "shard-report.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QaFarmCrashTriage {
    pub scenario: String,
    pub seed: u64,
    pub bundle_path: String,
    pub verified: bool,
    pub symbol_bundle_verified: bool,
    pub panic_summary: Option<String>,
    pub active_scene: Option<String>,
    pub last_tick: Option<u64>,
    pub build_id: Option<String>,
    pub target_triple: Option<String>,
    pub tail_replay_path: Option<String>,
    pub symbolization_commands: Vec<String>,
    pub repro_commands: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QaFarmDesyncTriage {
    pub scenario: String,
    pub seed: u64,
    pub expected_replay_path: String,
    pub actual_replay_path: String,
    pub matched: bool,
    pub divergence_kind: String,
    pub window_aligned: bool,
    pub first_divergent_tick: Option<u64>,
    pub last_matched_tick: Option<u64>,
    pub first_divergent_layer: Option<String>,
    pub divergent_mask: Option<u8>,
    pub divergent_layers: Vec<String>,
    pub error: Option<String>,
    pub bisect: Option<QaFarmBisectSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QaFarmSeedRecord {
    pub seed: u64,
    pub status: SeedExecutionStatus,
    pub survived_ticks: u64,
    pub total_ticks: u64,
    pub won: bool,
    pub assertion_failed: Option<String>,
    pub determinism_ok: bool,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub failure_detail: Option<String>,
    pub replay_path: Option<String>,
    pub final_world_hash: u64,
    pub final_layered_world_hash: String,
    pub wall_elapsed_us: u64,
    pub crash_bundle_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QaFarmScenarioMeta {
    pub name: String,
    pub runner: String,
    pub ticks: u64,
    pub tick_hz: u32,
    pub entity_count: usize,
    pub verify_determinism: bool,
    pub expected_seed_count: usize,
    pub baseline_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QaFarmShardScenarioReport {
    pub meta: QaFarmScenarioMeta,
    pub assigned_seed_count: usize,
    pub seeds: Vec<QaFarmSeedRecord>,
    pub crash_triage: Vec<QaFarmCrashTriage>,
    pub desync_triage: Vec<QaFarmDesyncTriage>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QaFarmShardReport {
    pub schema_version: u64,
    pub farm_id: String,
    pub manifest_blake3: String,
    pub shard_index: usize,
    pub total_shards: usize,
    pub total_manifest_tasks: usize,
    pub assigned_tasks: usize,
    pub max_repro_artifacts_per_scenario: usize,
    pub omit_wall_clock: bool,
    pub passed: bool,
    pub farm_matrix_hash: Option<String>,
    pub scenarios: BTreeMap<String, QaFarmShardScenarioReport>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QaFarmScenarioSummary {
    pub name: String,
    pub runner: String,
    pub ticks: u64,
    pub tick_hz: u32,
    pub entity_count: usize,
    pub total_seeds: usize,
    pub won_seeds: usize,
    pub win_rate_bps: u64,
    pub mean_survived_ticks: u64,
    pub ok_seeds: usize,
    pub assertion_failed_seeds: usize,
    pub desynced_seeds: usize,
    pub crashed_seeds: usize,
    pub timed_out_seeds: usize,
    pub baseline_mismatches: Vec<String>,
    pub baseline_threshold_violations: Vec<String>,
    pub status_counts: BTreeMap<String, usize>,
    pub matrix_hash: String,
    pub passed: bool,
    pub retained_repro_artifacts: Vec<String>,
    pub dropped_repro_artifact_count: usize,
    pub crash_triage: Vec<QaFarmCrashTriage>,
    pub desync_triage: Vec<QaFarmDesyncTriage>,
    pub seeds: Vec<QaFarmSeedRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QaFarmMergedReport {
    pub schema_version: u64,
    pub farm_id: String,
    pub manifest_blake3: String,
    pub total_shards: usize,
    pub total_scenarios: usize,
    pub total_seeds: usize,
    pub passed_seeds: usize,
    pub failed_seeds: usize,
    pub crashed_seeds: usize,
    pub desynced_seeds: usize,
    pub timed_out_seeds: usize,
    pub assertion_failed_seeds: usize,
    pub farm_matrix_hash: String,
    pub passed: bool,
    pub omit_wall_clock: bool,
    pub scenarios: BTreeMap<String, QaFarmScenarioSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QaFarmRunOptions {
    pub manifest_path: PathBuf,
    pub shard: ShardSpec,
    pub out_dir: PathBuf,
    pub workers: usize,
    pub symbols_dir: Option<PathBuf>,
    pub bisect_cmd: Option<String>,
    pub omit_wall_clock: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QaFarmMergeOptions {
    pub inputs: Vec<PathBuf>,
    pub out_path: Option<PathBuf>,
    pub symbols_dir: Option<PathBuf>,
    pub bisect_out_dir: Option<PathBuf>,
    pub bisect_cmd: Option<String>,
    pub omit_wall_clock: bool,
}

#[must_use]
pub fn qa_farm_usage_text() -> String {
    [
        "unbound-engine-hub qa-farm - multi-scenario deterministic QA replay farm, shard merger & headless bisector",
        "",
        "USAGE:",
        "  unbound-engine-hub qa-farm run --manifest <path> [--shard <k/n>] --out-dir <dir> [--workers <n>] [--symbols-dir <dir>] [--bisect-cmd <cmd>] [--omit-wall-clock] [--json]",
        "  unbound-engine-hub qa-farm merge --inputs <dir_or_file>... [--out <report.json>] [--symbols-dir <dir>] [--bisect-out-dir <dir>] [--bisect-cmd <cmd>] [--omit-wall-clock] [--json]",
        "  unbound-engine-hub qa-farm bisect --expected <replay> --actual <replay> --out-dir <dir> [--scenario <name>] [--seed <u64>] [--pre-ticks <n>] [--post-ticks <n>] [--bisect-cmd <cmd>] [--json]",
    ]
    .join("\n")
}

pub fn run_qa_farm_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some(subcommand) = args.first().map(String::as_str) else {
        return Err(HubError::InvalidArguments(format!(
            "missing `qa-farm` subcommand\n\n{}",
            qa_farm_usage_text()
        )));
    };
    let rest = &args[1..];
    match subcommand {
        "run" => run_qa_farm_run_cli(rest),
        "merge" => run_qa_farm_merge_cli(rest),
        "bisect" => run_qa_farm_bisect_cli(rest),
        "help" | "--help" | "-h" => Ok(qa_farm_usage_text()),
        other => Err(HubError::InvalidArguments(format!(
            "unknown `qa-farm` subcommand `{other}`\n\n{}",
            qa_farm_usage_text()
        ))),
    }
}

fn run_qa_farm_run_cli(args: &[String]) -> Result<String, HubError> {
    let mut manifest_path: Option<PathBuf> = None;
    let mut shard_raw: Option<String> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut workers: Option<usize> = None;
    let mut symbols_dir: Option<PathBuf> = None;
    let mut bisect_cmd: Option<String> = None;
    let mut omit_wall_clock = false;
    let mut json_output = false;

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--manifest" {
            let Some(val) = args.get(idx + 1) else {
                return Err(config_invalid_err(
                    "MISSING_MANIFEST_PATH",
                    "missing value for `--manifest`",
                    json_output,
                ));
            };
            manifest_path = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--manifest=") {
            manifest_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--shard" {
            let Some(val) = args.get(idx + 1) else {
                return Err(config_invalid_err(
                    "INVALID_SHARD_SPEC",
                    "missing value for `--shard`",
                    json_output,
                ));
            };
            shard_raw = Some(val.clone());
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--shard=") {
            shard_raw = Some(val.to_owned());
            idx += 1;
        } else if arg == "--out-dir" {
            let Some(val) = args.get(idx + 1) else {
                return Err(config_invalid_err(
                    "MISSING_OUT_DIR",
                    "missing value for `--out-dir`",
                    json_output,
                ));
            };
            out_dir = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--out-dir=") {
            out_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--workers" {
            let Some(val) = args.get(idx + 1) else {
                return Err(config_invalid_err(
                    "INVALID_WORKERS",
                    "missing value for `--workers`",
                    json_output,
                ));
            };
            let parsed = val.parse::<usize>().map_err(|_| {
                config_invalid_err(
                    "INVALID_WORKERS",
                    &format!("invalid `--workers` value `{val}`"),
                    json_output,
                )
            })?;
            workers = Some(parsed);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--workers=") {
            let parsed = val.parse::<usize>().map_err(|_| {
                config_invalid_err(
                    "INVALID_WORKERS",
                    &format!("invalid `--workers` value `{val}`"),
                    json_output,
                )
            })?;
            workers = Some(parsed);
            idx += 1;
        } else if arg == "--symbols-dir" {
            let Some(val) = args.get(idx + 1) else {
                return Err(config_invalid_err(
                    "MISSING_SYMBOLS_DIR",
                    "missing value for `--symbols-dir`",
                    json_output,
                ));
            };
            symbols_dir = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--symbols-dir=") {
            symbols_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--bisect-cmd" {
            let Some(val) = args.get(idx + 1) else {
                return Err(config_invalid_err(
                    "MISSING_BISECT_CMD",
                    "missing value for `--bisect-cmd`",
                    json_output,
                ));
            };
            bisect_cmd = Some(val.clone());
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--bisect-cmd=") {
            bisect_cmd = Some(val.to_owned());
            idx += 1;
        } else if arg == "--omit-wall-clock" {
            omit_wall_clock = true;
            idx += 1;
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unknown argument `{arg}` for `qa-farm run`\n\n{}",
                qa_farm_usage_text()
            )));
        }
    }

    let Some(manifest_path) = manifest_path else {
        return Err(config_invalid_err(
            "MISSING_MANIFEST_PATH",
            "`qa-farm run` requires `--manifest <path>`",
            json_output,
        ));
    };
    let Some(out_dir) = out_dir else {
        return Err(config_invalid_err(
            "MISSING_OUT_DIR",
            "`qa-farm run` requires `--out-dir <dir>`",
            json_output,
        ));
    };
    let shard = match shard_raw {
        Some(raw) => ShardSpec::parse(&raw)
            .map_err(|msg| config_invalid_err("INVALID_SHARD_SPEC", &msg, json_output))?,
        None => ShardSpec::single(),
    };
    let effective_workers = workers.unwrap_or_else(|| {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
    });
    if effective_workers == 0 {
        return Err(config_invalid_err(
            "INVALID_WORKERS",
            "`--workers` must be greater than 0",
            json_output,
        ));
    }

    let options = QaFarmRunOptions {
        manifest_path,
        shard,
        out_dir,
        workers: effective_workers,
        symbols_dir,
        bisect_cmd,
        omit_wall_clock,
    };

    let report = match run_qa_farm_shard(&options) {
        Ok(report) => report,
        Err(HubError::QaFarmConfigInvalid { code, report }) => {
            return Err(config_invalid_err(code, &report, json_output));
        }
        Err(other) => return Err(other),
    };

    let rendered = if json_output {
        report.to_json_string()
    } else {
        report.to_plain_text()
    };

    if report.passed {
        Ok(rendered)
    } else {
        Err(HubError::QaFarmMatrixFailed {
            code: "QA_FARM_MATRIX_FAILED",
            report: rendered,
        })
    }
}

fn run_qa_farm_merge_cli(args: &[String]) -> Result<String, HubError> {
    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut out_path: Option<PathBuf> = None;
    let mut symbols_dir: Option<PathBuf> = None;
    let mut bisect_out_dir: Option<PathBuf> = None;
    let mut bisect_cmd: Option<String> = None;
    let mut omit_wall_clock = false;
    let mut json_output = false;

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--inputs" || arg == "--input" {
            idx += 1;
            let start_count = inputs.len();
            while idx < args.len() && !args[idx].starts_with('-') {
                inputs.push(PathBuf::from(&args[idx]));
                idx += 1;
            }
            if inputs.len() == start_count {
                return Err(config_invalid_err(
                    "MISSING_MERGE_INPUTS",
                    "missing path argument(s) after `--inputs`",
                    json_output,
                ));
            }
        } else if let Some(val) = arg
            .strip_prefix("--inputs=")
            .or_else(|| arg.strip_prefix("--input="))
        {
            if val.trim().is_empty() {
                return Err(config_invalid_err(
                    "MISSING_MERGE_INPUTS",
                    "empty path after `--inputs=`",
                    json_output,
                ));
            }
            inputs.push(PathBuf::from(val));
            idx += 1;
        } else if arg == "--out" {
            let Some(val) = args.get(idx + 1) else {
                return Err(config_invalid_err(
                    "MISSING_OUT_PATH",
                    "missing value for `--out`",
                    json_output,
                ));
            };
            out_path = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--symbols-dir" {
            let Some(val) = args.get(idx + 1) else {
                return Err(config_invalid_err(
                    "MISSING_SYMBOLS_DIR",
                    "missing value for `--symbols-dir`",
                    json_output,
                ));
            };
            symbols_dir = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--symbols-dir=") {
            symbols_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--bisect-out-dir" {
            let Some(val) = args.get(idx + 1) else {
                return Err(config_invalid_err(
                    "MISSING_BISECT_OUT_DIR",
                    "missing value for `--bisect-out-dir`",
                    json_output,
                ));
            };
            bisect_out_dir = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--bisect-out-dir=") {
            bisect_out_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--bisect-cmd" {
            let Some(val) = args.get(idx + 1) else {
                return Err(config_invalid_err(
                    "MISSING_BISECT_CMD",
                    "missing value for `--bisect-cmd`",
                    json_output,
                ));
            };
            bisect_cmd = Some(val.clone());
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--bisect-cmd=") {
            bisect_cmd = Some(val.to_owned());
            idx += 1;
        } else if arg == "--omit-wall-clock" {
            omit_wall_clock = true;
            idx += 1;
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unknown argument `{arg}` for `qa-farm merge`\n\n{}",
                qa_farm_usage_text()
            )));
        }
    }

    if inputs.is_empty() {
        return Err(config_invalid_err(
            "MISSING_MERGE_INPUTS",
            "`qa-farm merge` requires `--inputs <dir_or_file>...`",
            json_output,
        ));
    }

    let options = QaFarmMergeOptions {
        inputs,
        out_path,
        symbols_dir,
        bisect_out_dir,
        bisect_cmd,
        omit_wall_clock,
    };

    let report = match merge_qa_farm_shards(&options) {
        Ok(report) => report,
        Err(HubError::QaFarmConfigInvalid { code, report }) => {
            return Err(config_invalid_err(code, &report, json_output));
        }
        Err(other) => return Err(other),
    };

    let rendered = if json_output {
        report.to_json_string()
    } else {
        report.to_plain_text()
    };

    if report.passed {
        Ok(rendered)
    } else {
        Err(HubError::QaFarmMatrixFailed {
            code: "QA_FARM_MATRIX_FAILED",
            report: rendered,
        })
    }
}

fn config_invalid_err(code: &'static str, message: &str, json_output: bool) -> HubError {
    let report = if json_output {
        JsonValue::object([
            ("command", JsonValue::string("qa-farm")),
            ("error_code", JsonValue::string(code)),
            (
                "exit_code",
                JsonValue::U64(u64::from(EXIT_QA_FARM_CONFIG_INVALID)),
            ),
            ("message", JsonValue::string(message)),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string()
    } else {
        format!("qa-farm: status=failed code={code} message={message}")
    };
    HubError::QaFarmConfigInvalid { code, report }
}

fn run_qa_farm_bisect_cli(args: &[String]) -> Result<String, HubError> {
    let mut expected_path: Option<PathBuf> = None;
    let mut actual_path: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut scenario_id: Option<String> = None;
    let mut seed: Option<u64> = None;
    let mut pre_ticks: u64 = DEFAULT_REPRO_PRE_TICKS;
    let mut post_ticks: u64 = DEFAULT_REPRO_POST_TICKS;
    let mut bisect_cmd: Option<String> = None;
    let mut json_output = false;

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--expected" {
            let Some(val) = args.get(idx + 1) else {
                return Err(config_invalid_err(
                    "MISSING_EXPECTED_REPLAY",
                    "missing value for `--expected`",
                    json_output,
                ));
            };
            expected_path = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--expected=") {
            expected_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--actual" {
            let Some(val) = args.get(idx + 1) else {
                return Err(config_invalid_err(
                    "MISSING_ACTUAL_REPLAY",
                    "missing value for `--actual`",
                    json_output,
                ));
            };
            actual_path = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--actual=") {
            actual_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--out-dir" {
            let Some(val) = args.get(idx + 1) else {
                return Err(config_invalid_err(
                    "MISSING_OUT_DIR",
                    "missing value for `--out-dir`",
                    json_output,
                ));
            };
            out_dir = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--out-dir=") {
            out_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--scenario" {
            let Some(val) = args.get(idx + 1) else {
                return Err(config_invalid_err(
                    "MISSING_SCENARIO",
                    "missing value for `--scenario`",
                    json_output,
                ));
            };
            scenario_id = Some(val.clone());
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--scenario=") {
            scenario_id = Some(val.to_owned());
            idx += 1;
        } else if arg == "--seed" {
            let Some(val) = args.get(idx + 1) else {
                return Err(config_invalid_err(
                    "INVALID_SEED",
                    "missing value for `--seed`",
                    json_output,
                ));
            };
            let parsed = val.parse::<u64>().map_err(|_| {
                config_invalid_err(
                    "INVALID_SEED",
                    &format!("invalid `--seed` value `{val}`"),
                    json_output,
                )
            })?;
            seed = Some(parsed);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--seed=") {
            let parsed = val.parse::<u64>().map_err(|_| {
                config_invalid_err(
                    "INVALID_SEED",
                    &format!("invalid `--seed` value `{val}`"),
                    json_output,
                )
            })?;
            seed = Some(parsed);
            idx += 1;
        } else if arg == "--pre-ticks" {
            let Some(val) = args.get(idx + 1) else {
                return Err(config_invalid_err(
                    "INVALID_PRE_TICKS",
                    "missing value for `--pre-ticks`",
                    json_output,
                ));
            };
            pre_ticks = val.parse::<u64>().map_err(|_| {
                config_invalid_err(
                    "INVALID_PRE_TICKS",
                    &format!("invalid `--pre-ticks` value `{val}`"),
                    json_output,
                )
            })?;
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--pre-ticks=") {
            pre_ticks = val.parse::<u64>().map_err(|_| {
                config_invalid_err(
                    "INVALID_PRE_TICKS",
                    &format!("invalid `--pre-ticks` value `{val}`"),
                    json_output,
                )
            })?;
            idx += 1;
        } else if arg == "--post-ticks" {
            let Some(val) = args.get(idx + 1) else {
                return Err(config_invalid_err(
                    "INVALID_POST_TICKS",
                    "missing value for `--post-ticks`",
                    json_output,
                ));
            };
            post_ticks = val.parse::<u64>().map_err(|_| {
                config_invalid_err(
                    "INVALID_POST_TICKS",
                    &format!("invalid `--post-ticks` value `{val}`"),
                    json_output,
                )
            })?;
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--post-ticks=") {
            post_ticks = val.parse::<u64>().map_err(|_| {
                config_invalid_err(
                    "INVALID_POST_TICKS",
                    &format!("invalid `--post-ticks` value `{val}`"),
                    json_output,
                )
            })?;
            idx += 1;
        } else if arg == "--bisect-cmd" {
            let Some(val) = args.get(idx + 1) else {
                return Err(config_invalid_err(
                    "MISSING_BISECT_CMD",
                    "missing value for `--bisect-cmd`",
                    json_output,
                ));
            };
            bisect_cmd = Some(val.clone());
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--bisect-cmd=") {
            bisect_cmd = Some(val.to_owned());
            idx += 1;
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unknown argument `{arg}` for `qa-farm bisect`\n\n{}",
                qa_farm_usage_text()
            )));
        }
    }

    let Some(expected_path) = expected_path else {
        return Err(config_invalid_err(
            "MISSING_EXPECTED_REPLAY",
            "`qa-farm bisect` requires `--expected <replay>`",
            json_output,
        ));
    };
    let Some(actual_path) = actual_path else {
        return Err(config_invalid_err(
            "MISSING_ACTUAL_REPLAY",
            "`qa-farm bisect` requires `--actual <replay>`",
            json_output,
        ));
    };
    let Some(out_dir) = out_dir else {
        return Err(config_invalid_err(
            "MISSING_OUT_DIR",
            "`qa-farm bisect` requires `--out-dir <dir>`",
            json_output,
        ));
    };

    let options = QaFarmBisectOptions {
        expected_path,
        actual_path,
        out_dir,
        scenario_id,
        seed,
        pre_ticks,
        post_ticks,
        bisect_cmd,
    };

    let report = match run_qa_farm_bisect(&options) {
        Ok(report) => report,
        Err(HubError::QaFarmBisectFailed { code, report }) => {
            return Err(bisect_failed_err(code, &report, json_output));
        }
        Err(other) => return Err(other),
    };

    if json_output {
        Ok(report.to_json_string())
    } else {
        Ok(report.to_plain_text())
    }
}

fn bisect_failed_err(code: &'static str, message: &str, json_output: bool) -> HubError {
    let report = if json_output {
        JsonValue::object([
            ("command", JsonValue::string("qa-farm bisect")),
            ("error_code", JsonValue::string(code)),
            (
                "exit_code",
                JsonValue::U64(u64::from(EXIT_QA_FARM_BISECT_FAILED)),
            ),
            ("message", JsonValue::string(message)),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string()
    } else {
        format!("qa-farm bisect: status=failed code={code} message={message}")
    };
    HubError::QaFarmBisectFailed { code, report }
}


pub fn run_qa_farm_shard(options: &QaFarmRunOptions) -> Result<QaFarmShardReport, HubError> {
    if options.workers == 0 {
        return Err(HubError::QaFarmConfigInvalid {
            code: "INVALID_WORKERS",
            report: String::from("workers must be greater than 0"),
        });
    }
    let manifest = QaFarmManifest::load_from_path(&options.manifest_path).map_err(|msg| {
        HubError::QaFarmConfigInvalid {
            code: "MANIFEST_INVALID",
            report: msg,
        }
    })?;
    let manifest_dir = options
        .manifest_path
        .parent()
        .unwrap_or_else(|| Path::new("."));
    let manifest_blake3 =
        manifest
            .manifest_blake3()
            .map_err(|msg| HubError::QaFarmConfigInvalid {
                code: "MANIFEST_INVALID",
                report: msg,
            })?;
    let all_tasks = manifest
        .expand_tasks()
        .map_err(|msg| HubError::QaFarmConfigInvalid {
            code: "MANIFEST_INVALID",
            report: msg,
        })?;
    let shard_tasks =
        manifest
            .shard_tasks(options.shard)
            .map_err(|msg| HubError::QaFarmConfigInvalid {
                code: "INVALID_SHARD_SPEC",
                report: msg,
            })?;

    fs::create_dir_all(&options.out_dir).map_err(|err| HubError::Io {
        path: normalize_display_path(&options.out_dir),
        message: err.to_string(),
    })?;

    let ordered_scenarios = manifest.ordered_scenarios();
    let mut scenario_reports: BTreeMap<String, QaFarmShardScenarioReport> = BTreeMap::new();
    let mut assigned_tasks = 0_usize;
    let mut any_failure = false;

    for (name, entry) in ordered_scenarios {
        let all_scenario_seeds =
            entry
                .expanded_seeds()
                .map_err(|msg| HubError::QaFarmConfigInvalid {
                    code: "MANIFEST_INVALID",
                    report: msg,
                })?;
        let assigned_seeds = shard_tasks.get(&name).cloned().unwrap_or_default();
        assigned_tasks = assigned_tasks.saturating_add(assigned_seeds.len());

        let tick_hz = entry.effective_tick_hz(manifest.default_tick_hz);
        let checkpoint_interval =
            entry.effective_checkpoint_interval(manifest.default_checkpoint_interval);
        let resolved_baseline_path = entry
            .baseline_path
            .as_deref()
            .map(|rel| normalize_display_path(&resolve_manifest_path(manifest_dir, rel)));
        let resolved_baseline_replay_dir = entry
            .baseline_replay_dir
            .as_deref()
            .map(|rel| resolve_manifest_path(manifest_dir, rel));

        let runner_box: Box<dyn StressRunner> = build_scenario_runner(&entry)?;
        let runner_name = runner_box.name().to_owned();

        let meta = QaFarmScenarioMeta {
            name: name.clone(),
            runner: runner_name,
            ticks: entry.ticks,
            tick_hz,
            entity_count: entry.entities,
            verify_determinism: entry.verify_determinism,
            expected_seed_count: all_scenario_seeds.len(),
            baseline_path: resolved_baseline_path.clone(),
        };

        if assigned_seeds.is_empty() {
            scenario_reports.insert(
                name,
                QaFarmShardScenarioReport {
                    meta,
                    assigned_seed_count: 0,
                    seeds: Vec::new(),
                    crash_triage: Vec::new(),
                    desync_triage: Vec::new(),
                },
            );
            continue;
        }

        let scenario_repro_dir = options.out_dir.join("repro").join(&name);
        let scenario_crash_dir = options.out_dir.join("crashes").join(&name);
        let matrix_config = StressMatrixConfig {
            scenario: name.clone(),
            seeds: assigned_seeds.clone(),
            ticks: entry.ticks,
            tick_hz,
            entity_count: entry.entities,
            workers: options.workers,
            checkpoint_interval_ticks: checkpoint_interval,
            verify_determinism: entry.verify_determinism,
            omit_wall_clock: options.omit_wall_clock,
            repro_dir: Some(scenario_repro_dir.clone()),
            crash_dir: Some(scenario_crash_dir.clone()),
            per_seed_timeout_secs: manifest.per_seed_timeout_secs,
            runner_contract_version: RUNNER_CONTRACT_V2,
        };

        let (matrix_report, replays_by_seed) =
            run_stress_matrix_with_runner(&matrix_config, runner_box.as_ref())?;

        let replay_map: BTreeMap<u64, &unbound_engine_input::ReplayFile> = replays_by_seed
            .iter()
            .map(|(seed, replay)| (*seed, replay))
            .collect();

        let baseline_opt = if let Some(path_str) = &resolved_baseline_path {
            let raw = fs::read_to_string(path_str).map_err(|err| HubError::Io {
                path: path_str.clone(),
                message: err.to_string(),
            })?;
            Some(StressBaseline::from_json_str(&raw).map_err(|msg| {
                HubError::QaFarmConfigInvalid {
                    code: "BASELINE_INVALID",
                    report: msg,
                }
            })?)
        } else {
            None
        };

        let mut seed_records = Vec::with_capacity(matrix_report.seeds.len());
        let mut crash_triage = Vec::new();
        let mut desync_triage = Vec::new();

        for mut rec in matrix_report.seeds {
            let mut baseline_seed_mismatch = false;
            if let Some(baseline) = &baseline_opt
                && let Some(expected_hash) = baseline.expected_seed_hashes.get(&rec.seed)
                && rec.final_layered_world_hash != *expected_hash
            {
                baseline_seed_mismatch = true;
                if rec.status == SeedExecutionStatus::Ok {
                    rec.status = SeedExecutionStatus::Desynced;
                    rec.determinism_ok = false;
                }
            }

            if !rec.status.is_ok() {
                any_failure = true;
            }

            let mut bundle_paths = Vec::with_capacity(rec.crash_bundles.len());
            for bundle in &rec.crash_bundles {
                bundle_paths.push(bundle.path.clone());
                let triage = triage_crash_bundle(
                    &name,
                    rec.seed,
                    &bundle.path,
                    options.symbols_dir.as_deref(),
                );
                crash_triage.push(triage);
            }

            if rec.status == SeedExecutionStatus::Desynced || baseline_seed_mismatch {
                if let Some(replay_dir) = &resolved_baseline_replay_dir
                    && let Some(expected_replay_path) =
                        find_baseline_replay(replay_dir, &name, rec.seed)
                {
                    let actual_path = if let Some(existing) = &rec.replay_path {
                        Some(existing.clone())
                    } else if let Some(replay) = replay_map.get(&rec.seed) {
                        let dumped = dump_replay_for_seed(
                            &scenario_repro_dir,
                            rec.seed,
                            "baseline_desync",
                            replay,
                        )?;
                        rec.replay_path = Some(dumped.path.clone());
                        Some(dumped.path)
                    } else {
                        None
                    };
                    if let Some(actual_replay_path) = actual_path {
                        let mut triage = triage_desync_replays(
                            &name,
                            rec.seed,
                            &normalize_display_path(&expected_replay_path),
                            &actual_replay_path,
                        );
                        let bisect_dir = scenario_repro_dir
                            .join("bisect")
                            .join(format!("seed_{:016x}", rec.seed));
                        attach_desync_bisect(
                            &mut triage,
                            &bisect_dir,
                            options.bisect_cmd.as_deref(),
                        );
                        desync_triage.push(triage);
                    }
                } else if entry.verify_determinism && rec.status == SeedExecutionStatus::Desynced {
                    let run1_path = if let Some(existing) = &rec.replay_path {
                        Some(existing.clone())
                    } else if let Some(replay) = replay_map.get(&rec.seed) {
                        let dumped =
                            dump_replay_for_seed(&scenario_repro_dir, rec.seed, "desync", replay)?;
                        rec.replay_path = Some(dumped.path.clone());
                        Some(dumped.path)
                    } else {
                        None
                    };
                    if let Some(expected_replay_path) = run1_path {
                        let run2_replay_path = scenario_repro_dir
                            .join(format!("seed_{:016x}_desync_run2.replay", rec.seed));
                        let spec = StressRunSpec {
                            seed: rec.seed,
                            ticks: entry.ticks,
                            tick_hz,
                            entity_count: entry.entities,
                            checkpoint_interval_ticks: checkpoint_interval,
                            record_replay: true,
                            scenario: name.clone(),
                        };
                        let ctx = SeedExecutionContext {
                            replay_out: Some(run2_replay_path.clone()),
                            crash_dir: None,
                            timeout_secs: manifest.per_seed_timeout_secs,
                            contract_version: Some(RUNNER_CONTRACT_V2),
                        };
                        if let Ok(exec2) = runner_box.run_seed_with_context(&spec, &ctx) {
                            let actual_path = if run2_replay_path.is_file() {
                                Some(normalize_display_path(&run2_replay_path))
                            } else if let Some(replay2) = exec2.outcome.replay.as_ref() {
                                dump_replay_for_seed(
                                    &scenario_repro_dir,
                                    rec.seed,
                                    "desync_run2",
                                    replay2,
                                )
                                .ok()
                                .map(|d| d.path)
                            } else {
                                None
                            };
                            if let Some(actual_replay_path) = actual_path {
                                let mut triage = triage_desync_replays(
                                    &name,
                                    rec.seed,
                                    &expected_replay_path,
                                    &actual_replay_path,
                                );
                                let bisect_dir = scenario_repro_dir
                                    .join("bisect")
                                    .join(format!("seed_{:016x}", rec.seed));
                                attach_desync_bisect(
                                    &mut triage,
                                    &bisect_dir,
                                    options.bisect_cmd.as_deref(),
                                );
                                desync_triage.push(triage);
                            }
                        }
                    }
                }
            }

            let wall_elapsed_us = if options.omit_wall_clock {
                0
            } else {
                rec.wall_elapsed_us
            };
            seed_records.push(QaFarmSeedRecord {
                seed: rec.seed,
                status: rec.status,
                survived_ticks: rec.survived_ticks,
                total_ticks: rec.total_ticks,
                won: rec.won,
                assertion_failed: rec.assertion_failed,
                determinism_ok: rec.determinism_ok,
                exit_code: rec.exit_code,
                signal: rec.signal,
                failure_detail: rec.failure_detail,
                replay_path: rec.replay_path,
                final_world_hash: rec.final_world_hash,
                final_layered_world_hash: rec.final_layered_world_hash,
                wall_elapsed_us,
                crash_bundle_paths: bundle_paths,
            });
        }

        scenario_reports.insert(
            name,
            QaFarmShardScenarioReport {
                meta,
                assigned_seed_count: assigned_seeds.len(),
                seeds: seed_records,
                crash_triage,
                desync_triage,
            },
        );
    }

    let farm_matrix_hash = if options.shard.total == 1 {
        let mut scenario_hashes: BTreeMap<String, String> = BTreeMap::new();
        for (name, scen) in &scenario_reports {
            let hash = compute_scenario_matrix_hash(
                name,
                scen.meta.ticks,
                scen.meta.tick_hz,
                &scen.seeds,
            )?;
            scenario_hashes.insert(name.clone(), hash);
        }
        Some(compute_farm_matrix_hash(&manifest_blake3, &scenario_hashes))
    } else {
        None
    };

    let report = QaFarmShardReport {
        schema_version: QA_FARM_SHARD_REPORT_SCHEMA_VERSION,
        farm_id: manifest.farm_id,
        manifest_blake3,
        shard_index: options.shard.index,
        total_shards: options.shard.total,
        total_manifest_tasks: all_tasks.len(),
        assigned_tasks,
        max_repro_artifacts_per_scenario: manifest.max_repro_artifacts_per_scenario,
        omit_wall_clock: options.omit_wall_clock,
        passed: !any_failure,
        farm_matrix_hash,
        scenarios: scenario_reports,
    };

    let report_path = options.out_dir.join(SHARD_REPORT_FILE_NAME);
    fs::write(&report_path, report.to_json_string()).map_err(|err| HubError::Io {
        path: normalize_display_path(&report_path),
        message: err.to_string(),
    })?;

    Ok(report)
}

pub fn merge_qa_farm_shards(options: &QaFarmMergeOptions) -> Result<QaFarmMergedReport, HubError> {
    if options.inputs.is_empty() {
        return Err(HubError::QaFarmConfigInvalid {
            code: "MISSING_MERGE_INPUTS",
            report: String::from("at least one shard input is required"),
        });
    }

    let mut shard_reports = Vec::with_capacity(options.inputs.len());
    for input in &options.inputs {
        let report_file = if input.is_dir() {
            input.join(SHARD_REPORT_FILE_NAME)
        } else {
            input.clone()
        };
        let raw =
            fs::read_to_string(&report_file).map_err(|err| HubError::QaFarmConfigInvalid {
                code: "SHARD_REPORT_UNREADABLE",
                report: format!(
                    "failed to read shard report `{}`: {err}",
                    normalize_display_path(&report_file)
                ),
            })?;
        let parsed = QaFarmShardReport::from_json_str(&raw).map_err(|msg| {
            HubError::QaFarmConfigInvalid {
                code: "SHARD_REPORT_INVALID",
                report: format!(
                    "invalid shard report `{}`: {msg}",
                    normalize_display_path(&report_file)
                ),
            }
        })?;
        shard_reports.push(parsed);
    }

    let first = &shard_reports[0];
    let farm_id = first.farm_id.clone();
    let manifest_blake3 = first.manifest_blake3.clone();
    let total_shards = first.total_shards;
    let total_manifest_tasks = first.total_manifest_tasks;
    let max_repro_artifacts_per_scenario = first.max_repro_artifacts_per_scenario;

    if total_shards == 0 {
        return Err(HubError::QaFarmConfigInvalid {
            code: "INVALID_SHARD_TOTAL",
            report: String::from("shard report `total_shards` must be greater than 0"),
        });
    }

    let mut seen_shards = BTreeSet::new();
    for shard in &shard_reports {
        if shard.farm_id != farm_id {
            return Err(HubError::QaFarmConfigInvalid {
                code: "SHARD_FARM_ID_MISMATCH",
                report: format!(
                    "shard {} has farm_id `{}` which mismatches `{farm_id}`",
                    shard.shard_index, shard.farm_id
                ),
            });
        }
        if shard.manifest_blake3 != manifest_blake3 {
            return Err(HubError::QaFarmConfigInvalid {
                code: "SHARD_MANIFEST_MISMATCH",
                report: format!(
                    "shard {} has manifest_blake3 `{}` which mismatches `{manifest_blake3}`",
                    shard.shard_index, shard.manifest_blake3
                ),
            });
        }
        if shard.total_shards != total_shards {
            return Err(HubError::QaFarmConfigInvalid {
                code: "SHARD_TOTAL_MISMATCH",
                report: format!(
                    "shard {} declares total_shards={} (expected {total_shards})",
                    shard.shard_index, shard.total_shards
                ),
            });
        }
        if shard.shard_index >= total_shards {
            return Err(HubError::QaFarmConfigInvalid {
                code: "INVALID_SHARD_INDEX",
                report: format!(
                    "shard index {} out of bounds for total_shards={total_shards}",
                    shard.shard_index
                ),
            });
        }
        if !seen_shards.insert(shard.shard_index) {
            return Err(HubError::QaFarmConfigInvalid {
                code: "DUPLICATE_SHARD_INDEX",
                report: format!(
                    "duplicate shard index {} in merge inputs",
                    shard.shard_index
                ),
            });
        }
    }

    if seen_shards.len() != total_shards {
        let missing: Vec<String> = (0..total_shards)
            .filter(|idx| !seen_shards.contains(idx))
            .map(|idx| idx.to_string())
            .collect();
        return Err(HubError::QaFarmConfigInvalid {
            code: "MISSING_SHARDS",
            report: format!(
                "incomplete shard set: expected {total_shards} shards, missing [{}]",
                missing.join(", ")
            ),
        });
    }

    let mut scenario_metas: BTreeMap<String, QaFarmScenarioMeta> = BTreeMap::new();
    let mut seeds_by_scenario: BTreeMap<String, BTreeMap<u64, QaFarmSeedRecord>> = BTreeMap::new();
    let mut crashes_by_scenario: BTreeMap<String, BTreeMap<(u64, String), QaFarmCrashTriage>> =
        BTreeMap::new();
    let mut desyncs_by_scenario: BTreeMap<String, BTreeMap<(u64, String), QaFarmDesyncTriage>> =
        BTreeMap::new();

    for shard in shard_reports {
        for (name, scen) in shard.scenarios {
            if let Some(existing) = scenario_metas.get(&name) {
                if existing.ticks != scen.meta.ticks
                    || existing.tick_hz != scen.meta.tick_hz
                    || existing.expected_seed_count != scen.meta.expected_seed_count
                {
                    return Err(HubError::QaFarmConfigInvalid {
                        code: "SCENARIO_META_MISMATCH",
                        report: format!("scenario `{name}` metadata differs across shards"),
                    });
                }
            } else {
                scenario_metas.insert(name.clone(), scen.meta.clone());
            }

            let scen_seeds = seeds_by_scenario.entry(name.clone()).or_default();
            for mut rec in scen.seeds {
                if options.omit_wall_clock {
                    rec.wall_elapsed_us = 0;
                }
                if scen_seeds.insert(rec.seed, rec.clone()).is_some() {
                    return Err(HubError::QaFarmConfigInvalid {
                        code: "DUPLICATE_SEED",
                        report: format!(
                            "duplicate seed {} for scenario `{name}` across shards",
                            rec.seed
                        ),
                    });
                }
            }

            let scen_crashes = crashes_by_scenario.entry(name.clone()).or_default();
            for mut triage in scen.crash_triage {
                if let Some(symbols_dir) = &options.symbols_dir
                    && !triage.symbol_bundle_verified
                {
                    triage = triage_crash_bundle(
                        &name,
                        triage.seed,
                        &triage.bundle_path,
                        Some(symbols_dir.as_path()),
                    );
                }
                scen_crashes.insert((triage.seed, triage.bundle_path.clone()), triage);
            }

            let scen_desyncs = desyncs_by_scenario.entry(name.clone()).or_default();
            for mut triage in scen.desync_triage {
                if let Some(bisect_root) = &options.bisect_out_dir
                    && triage.bisect.is_none()
                {
                    let bisect_dir = bisect_root
                        .join(&name)
                        .join(format!("seed_{:016x}", triage.seed));
                    attach_desync_bisect(
                        &mut triage,
                        &bisect_dir,
                        options.bisect_cmd.as_deref(),
                    );
                }
                scen_desyncs.insert((triage.seed, triage.actual_replay_path.clone()), triage);
            }
        }
    }

    let mut total_seeds = 0_usize;
    let mut passed_seeds = 0_usize;
    let mut failed_seeds = 0_usize;
    let mut crashed_seeds = 0_usize;
    let mut desynced_seeds = 0_usize;
    let mut timed_out_seeds = 0_usize;
    let mut assertion_failed_seeds = 0_usize;
    let mut any_failure = false;

    let mut merged_scenarios: BTreeMap<String, QaFarmScenarioSummary> = BTreeMap::new();
    let mut scenario_hashes: BTreeMap<String, String> = BTreeMap::new();

    for (name, meta) in scenario_metas {
        let seed_map = seeds_by_scenario.remove(&name).unwrap_or_default();
        if seed_map.len() != meta.expected_seed_count {
            return Err(HubError::QaFarmConfigInvalid {
                code: "INCOMPLETE_SCENARIO_SEEDS",
                report: format!(
                    "scenario `{name}` merged {} seeds, expected {}",
                    seed_map.len(),
                    meta.expected_seed_count
                ),
            });
        }
        let seeds: Vec<QaFarmSeedRecord> = seed_map.into_values().collect();
        let matrix_hash = compute_scenario_matrix_hash(&name, meta.ticks, meta.tick_hz, &seeds)?;
        scenario_hashes.insert(name.clone(), matrix_hash.clone());

        let crash_triage: Vec<QaFarmCrashTriage> = crashes_by_scenario
            .remove(&name)
            .unwrap_or_default()
            .into_values()
            .collect();
        let desync_triage: Vec<QaFarmDesyncTriage> = desyncs_by_scenario
            .remove(&name)
            .unwrap_or_default()
            .into_values()
            .collect();

        let mut status_counts: BTreeMap<String, usize> = BTreeMap::from([
            (
                String::from(SeedExecutionStatus::AssertionFailed.as_str()),
                0,
            ),
            (String::from(SeedExecutionStatus::Crashed.as_str()), 0),
            (String::from(SeedExecutionStatus::Desynced.as_str()), 0),
            (String::from(SeedExecutionStatus::Ok.as_str()), 0),
            (String::from(SeedExecutionStatus::TimedOut.as_str()), 0),
        ]);

        let mut scen_won = 0_usize;
        let mut scen_ok = 0_usize;
        let mut scen_assert = 0_usize;
        let mut scen_desync = 0_usize;
        let mut scen_crash = 0_usize;
        let mut scen_timeout = 0_usize;
        let mut sum_survived = 0_u128;
        let mut min_survived = u64::MAX;
        let mut max_survived = 0_u64;
        let mut total_ticks_executed = 0_u64;

        for rec in &seeds {
            if rec.won {
                scen_won += 1;
            }
            match rec.status {
                SeedExecutionStatus::Ok => scen_ok += 1,
                SeedExecutionStatus::AssertionFailed => scen_assert += 1,
                SeedExecutionStatus::Desynced => scen_desync += 1,
                SeedExecutionStatus::Crashed => scen_crash += 1,
                SeedExecutionStatus::TimedOut => scen_timeout += 1,
            }
            *status_counts
                .entry(String::from(rec.status.as_str()))
                .or_insert(0) += 1;
            sum_survived += u128::from(rec.survived_ticks);
            min_survived = min_survived.min(rec.survived_ticks);
            max_survived = max_survived.max(rec.survived_ticks);
            total_ticks_executed = total_ticks_executed.saturating_add(rec.survived_ticks);
        }

        let scen_total = seeds.len();
        let win_rate_bps = if scen_total == 0 {
            0
        } else {
            ((scen_won as u128) * 10_000 / (scen_total as u128)) as u64
        };
        let mean_survived_ticks = if scen_total == 0 {
            0
        } else {
            (sum_survived / (scen_total as u128)) as u64
        };

        let mut baseline_mismatches = Vec::new();
        let mut baseline_threshold_violations = Vec::new();
        if let Some(baseline_path) = &meta.baseline_path {
            let raw =
                fs::read_to_string(baseline_path).map_err(|err| HubError::QaFarmConfigInvalid {
                    code: "BASELINE_UNREADABLE",
                    report: format!("failed to read baseline `{baseline_path}`: {err}"),
                })?;
            let baseline = StressBaseline::from_json_str(&raw).map_err(|msg| {
                HubError::QaFarmConfigInvalid {
                    code: "BASELINE_INVALID",
                    report: format!("invalid baseline `{baseline_path}`: {msg}"),
                }
            })?;
            let synthetic_matrix = build_matrix_report_for_baseline(
                &meta,
                &matrix_hash,
                &seeds,
                scen_won,
                win_rate_bps,
                if scen_total == 0 { 0 } else { min_survived },
                max_survived,
                mean_survived_ticks,
                scen_assert,
                scen_desync,
                scen_crash,
                scen_timeout,
                &status_counts,
                total_ticks_executed,
                options.omit_wall_clock,
            );
            let eval = baseline.evaluate(&synthetic_matrix);
            baseline_mismatches = eval.determinism_mismatches;
            baseline_threshold_violations = eval.threshold_violations;
        }

        let (retained_repro_artifacts, dropped_repro_artifact_count) = select_repro_artifacts(
            &seeds,
            &crash_triage,
            &desync_triage,
            max_repro_artifacts_per_scenario,
        );

        let scen_passed = scen_assert == 0
            && scen_desync == 0
            && scen_crash == 0
            && scen_timeout == 0
            && baseline_mismatches.is_empty()
            && baseline_threshold_violations.is_empty();
        if !scen_passed {
            any_failure = true;
        }

        total_seeds = total_seeds.saturating_add(scen_total);
        passed_seeds = passed_seeds.saturating_add(scen_ok);
        failed_seeds = failed_seeds.saturating_add(scen_total.saturating_sub(scen_ok));
        crashed_seeds = crashed_seeds.saturating_add(scen_crash);
        desynced_seeds = desynced_seeds.saturating_add(scen_desync);
        timed_out_seeds = timed_out_seeds.saturating_add(scen_timeout);
        assertion_failed_seeds = assertion_failed_seeds.saturating_add(scen_assert);

        merged_scenarios.insert(
            name.clone(),
            QaFarmScenarioSummary {
                name,
                runner: meta.runner,
                ticks: meta.ticks,
                tick_hz: meta.tick_hz,
                entity_count: meta.entity_count,
                total_seeds: scen_total,
                won_seeds: scen_won,
                win_rate_bps,
                mean_survived_ticks,
                ok_seeds: scen_ok,
                assertion_failed_seeds: scen_assert,
                desynced_seeds: scen_desync,
                crashed_seeds: scen_crash,
                timed_out_seeds: scen_timeout,
                baseline_mismatches,
                baseline_threshold_violations,
                status_counts,
                matrix_hash,
                passed: scen_passed,
                retained_repro_artifacts,
                dropped_repro_artifact_count,
                crash_triage,
                desync_triage,
                seeds,
            },
        );
    }

    if total_seeds != total_manifest_tasks {
        return Err(HubError::QaFarmConfigInvalid {
            code: "TASK_COUNT_MISMATCH",
            report: format!(
                "merged {total_seeds} total seeds, expected {total_manifest_tasks} from manifest"
            ),
        });
    }

    let farm_matrix_hash = compute_farm_matrix_hash(&manifest_blake3, &scenario_hashes);
    let report = QaFarmMergedReport {
        schema_version: QA_FARM_MERGED_REPORT_SCHEMA_VERSION,
        farm_id,
        manifest_blake3,
        total_shards,
        total_scenarios: merged_scenarios.len(),
        total_seeds,
        passed_seeds,
        failed_seeds,
        crashed_seeds,
        desynced_seeds,
        timed_out_seeds,
        assertion_failed_seeds,
        farm_matrix_hash,
        passed: !any_failure,
        omit_wall_clock: options.omit_wall_clock,
        scenarios: merged_scenarios,
    };

    if let Some(out_path) = &options.out_path {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| HubError::Io {
                path: normalize_display_path(parent),
                message: err.to_string(),
            })?;
        }
        fs::write(out_path, report.to_json_string()).map_err(|err| HubError::Io {
            path: normalize_display_path(out_path),
            message: err.to_string(),
        })?;
    }

    Ok(report)
}

struct QaFarmSyntheticRunner;

impl StressRunner for QaFarmSyntheticRunner {
    fn name(&self) -> &str {
        DEFAULT_SYNTHETIC_SCENARIO
    }

    fn run_seed(&self, spec: &StressRunSpec) -> Result<StressSeedOutcome, String> {
        let mut adapted = spec.clone();
        adapted.scenario = String::from(DEFAULT_SYNTHETIC_SCENARIO);
        SyntheticCoreRunner.run_seed(&adapted)
    }
}

fn build_scenario_runner(entry: &ScenarioMatrixEntry) -> Result<Box<dyn StressRunner>, HubError> {
    match entry.runner_cmd.as_deref() {
        None | Some("builtin:synthetic") => Ok(Box::new(QaFarmSyntheticRunner)),
        Some(raw_cmd) => {
            let mut runner = if entry.runner_extra_args.is_empty() {
                ExternalCommandRunner::parse_command_line(raw_cmd).map_err(|msg| {
                    HubError::QaFarmConfigInvalid {
                        code: "INVALID_RUNNER_CMD",
                        report: msg,
                    }
                })?
            } else {
                ExternalCommandRunner {
                    program: raw_cmd.to_owned(),
                    extra_args: entry.runner_extra_args.clone(),
                    contract_version: RUNNER_CONTRACT_V2,
                }
            };
            runner.contract_version = RUNNER_CONTRACT_V2;
            Ok(Box::new(runner))
        }
    }
}

fn find_baseline_replay(dir: &Path, scenario: &str, seed: u64) -> Option<PathBuf> {
    let candidates = [
        dir.join(format!("{scenario}_seed_{seed:016x}.replay")),
        dir.join(format!("seed_{seed:016x}.replay")),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

fn triage_crash_bundle(
    scenario: &str,
    seed: u64,
    bundle_path: &str,
    symbols_dir: Option<&Path>,
) -> QaFarmCrashTriage {
    match inspect_crash_bundle(Path::new(bundle_path), symbols_dir) {
        Ok(report) => QaFarmCrashTriage {
            scenario: scenario.to_owned(),
            seed,
            bundle_path: bundle_path.to_owned(),
            verified: true,
            symbol_bundle_verified: report.symbol_bundle_verified,
            panic_summary: Some(report.diagnostic.panic_summary),
            active_scene: Some(report.diagnostic.active_scene),
            last_tick: Some(report.diagnostic.last_tick),
            build_id: Some(report.diagnostic.build_id),
            target_triple: Some(report.diagnostic.target_triple),
            tail_replay_path: report.tail_replay.map(|tail| tail.path),
            symbolization_commands: report
                .symbolization_commands
                .into_iter()
                .map(|g| g.command)
                .collect(),
            repro_commands: report.repro_commands,
            error: None,
        },
        Err(err) => QaFarmCrashTriage {
            scenario: scenario.to_owned(),
            seed,
            bundle_path: bundle_path.to_owned(),
            verified: false,
            symbol_bundle_verified: false,
            panic_summary: None,
            active_scene: None,
            last_tick: None,
            build_id: None,
            target_triple: None,
            tail_replay_path: None,
            symbolization_commands: Vec::new(),
            repro_commands: Vec::new(),
            error: Some(err.message),
        },
    }
}

fn triage_desync_replays(
    scenario: &str,
    seed: u64,
    expected_replay_path: &str,
    actual_replay_path: &str,
) -> QaFarmDesyncTriage {
    let options = ReplayDiffOptions {
        strategy: DesyncSearchStrategy::Binary,
        window_overlap: true,
    };
    match diff_replay_paths_with_options(
        Path::new(expected_replay_path),
        Path::new(actual_replay_path),
        options,
    ) {
        Ok(report) => {
            let (first_divergent_layer, divergent_mask, divergent_layers) =
                if let Some(layered) = report.layered_diff {
                    (
                        layered.first_divergent_layer.map(ToOwned::to_owned),
                        Some(layered.divergent_mask),
                        layered
                            .divergent_layers
                            .into_iter()
                            .map(|entry| entry.layer.to_owned())
                            .collect(),
                    )
                } else {
                    (None, None, Vec::new())
                };
            QaFarmDesyncTriage {
                scenario: scenario.to_owned(),
                seed,
                expected_replay_path: expected_replay_path.to_owned(),
                actual_replay_path: actual_replay_path.to_owned(),
                matched: report.matched,
                divergence_kind: report.divergence_kind.as_str().to_owned(),
                window_aligned: report.window_aligned,
                first_divergent_tick: report.first_divergent_tick,
                last_matched_tick: report.last_matched_tick,
                first_divergent_layer,
                divergent_mask,
                divergent_layers,
                error: None,
                bisect: None,
            }
        }
        Err(err) => QaFarmDesyncTriage {
            scenario: scenario.to_owned(),
            seed,
            expected_replay_path: expected_replay_path.to_owned(),
            actual_replay_path: actual_replay_path.to_owned(),
            matched: false,
            divergence_kind: String::from("error"),
            window_aligned: false,
            first_divergent_tick: None,
            last_matched_tick: None,
            first_divergent_layer: None,
            divergent_mask: None,
            divergent_layers: Vec::new(),
            error: Some(err.to_string()),
            bisect: None,
        },
    }
}

fn attach_desync_bisect(
    triage: &mut QaFarmDesyncTriage,
    out_dir: &Path,
    bisect_cmd: Option<&str>,
) {
    if triage.matched || triage.error.is_some() {
        return;
    }
    let options = QaFarmBisectOptions {
        expected_path: PathBuf::from(&triage.expected_replay_path),
        actual_path: PathBuf::from(&triage.actual_replay_path),
        out_dir: out_dir.to_path_buf(),
        scenario_id: Some(triage.scenario.clone()),
        seed: Some(triage.seed),
        pre_ticks: DEFAULT_REPRO_PRE_TICKS,
        post_ticks: DEFAULT_REPRO_POST_TICKS,
        bisect_cmd: bisect_cmd.map(ToOwned::to_owned),
    };
    if let Ok(report) = run_qa_farm_bisect(&options) {
        triage.bisect = report.to_summary();
    }
}

pub fn compute_scenario_matrix_hash(
    scenario: &str,
    ticks: u64,
    tick_hz: u32,
    seeds: &[QaFarmSeedRecord],
) -> Result<String, HubError> {
    let mut ordered: BTreeMap<u64, &QaFarmSeedRecord> = BTreeMap::new();
    for rec in seeds {
        ordered.insert(rec.seed, rec);
    }
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(b"unbound-engine-hub:stress-matrix:v1");
    hasher.write_str(scenario);
    hasher.write_u64(ticks);
    hasher.write_u32(tick_hz);
    for (seed, rec) in ordered {
        let hash_bytes = hex_to_hash(&rec.final_layered_world_hash).ok_or_else(|| {
            HubError::QaFarmConfigInvalid {
                code: "INVALID_SEED_HASH",
                report: format!(
                    "scenario `{scenario}` seed {seed} has invalid 64-char hex hash `{}`",
                    rec.final_layered_world_hash
                ),
            }
        })?;
        hasher.write_u64(seed);
        hasher.write_bytes(&hash_bytes);
    }
    Ok(hash_to_hex(&hasher.finalize()))
}

#[must_use]
pub fn compute_farm_matrix_hash(
    manifest_blake3: &str,
    scenario_matrix_hashes: &BTreeMap<String, String>,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(b"unbound-engine-hub:qa-farm-matrix:v1");
    hasher.write_str(manifest_blake3);
    for (scenario, matrix_hash) in scenario_matrix_hashes {
        hasher.write_str(scenario);
        hasher.write_str(matrix_hash);
    }
    hash_to_hex(&hasher.finalize())
}

fn select_repro_artifacts(
    seeds: &[QaFarmSeedRecord],
    crash_triage: &[QaFarmCrashTriage],
    desync_triage: &[QaFarmDesyncTriage],
    max_artifacts: usize,
) -> (Vec<String>, usize) {
    let mut crash_key_by_seed: BTreeMap<u64, String> = BTreeMap::new();
    for triage in crash_triage {
        if let Some(summary) = &triage.panic_summary {
            crash_key_by_seed
                .entry(triage.seed)
                .or_insert_with(|| summary.clone());
        }
    }
    let mut desync_layer_by_seed: BTreeMap<u64, String> = BTreeMap::new();
    let mut bisect_slice_by_seed: BTreeMap<u64, String> = BTreeMap::new();
    for triage in desync_triage {
        if let Some(layer) = &triage.first_divergent_layer {
            desync_layer_by_seed
                .entry(triage.seed)
                .or_insert_with(|| layer.clone());
        }
        if let Some(bisect) = &triage.bisect {
            bisect_slice_by_seed
                .entry(triage.seed)
                .or_insert_with(|| bisect.minimal_repro_slice_path.clone());
        }
    }

    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    let mut seen_buckets: BTreeSet<(String, String)> = BTreeSet::new();

    for rec in seeds {
        if rec.status.is_ok() {
            continue;
        }
        let mut artifacts = Vec::new();
        if let Some(replay_path) = &rec.replay_path {
            artifacts.push(replay_path.clone());
        }
        if let Some(slice_path) = bisect_slice_by_seed.get(&rec.seed) {
            artifacts.push(slice_path.clone());
        }
        for bundle in &rec.crash_bundle_paths {
            artifacts.push(bundle.clone());
        }
        if artifacts.is_empty() {
            continue;
        }
        let bucket_detail = match rec.status {
            SeedExecutionStatus::Crashed => crash_key_by_seed
                .get(&rec.seed)
                .cloned()
                .unwrap_or_else(|| String::from("crash")),
            SeedExecutionStatus::Desynced => desync_layer_by_seed
                .get(&rec.seed)
                .cloned()
                .unwrap_or_else(|| String::from("desync")),
            SeedExecutionStatus::AssertionFailed => rec
                .assertion_failed
                .clone()
                .unwrap_or_else(|| String::from("assertion")),
            SeedExecutionStatus::TimedOut => String::from("timeout"),
            SeedExecutionStatus::Ok => continue,
        };
        let bucket = (String::from(rec.status.as_str()), bucket_detail);
        if seen_buckets.insert(bucket) {
            primary.extend(artifacts);
        } else {
            secondary.extend(artifacts);
        }
    }

    let total_candidates = primary.len().saturating_add(secondary.len());
    let mut retained = Vec::with_capacity(max_artifacts.min(total_candidates));
    for path in primary.into_iter().chain(secondary) {
        if retained.len() >= max_artifacts {
            break;
        }
        if !retained.contains(&path) {
            retained.push(path);
        }
    }
    let dropped = total_candidates.saturating_sub(retained.len());
    (retained, dropped)
}

#[allow(clippy::too_many_arguments)]
fn build_matrix_report_for_baseline(
    meta: &QaFarmScenarioMeta,
    matrix_hash: &str,
    seeds: &[QaFarmSeedRecord],
    won_seeds: usize,
    win_rate_bps: u64,
    min_survived_ticks: u64,
    max_survived_ticks: u64,
    mean_survived_ticks: u64,
    failed_assertion_seeds: usize,
    determinism_failures: usize,
    crashed_seeds: usize,
    timed_out_seeds: usize,
    status_counts: &BTreeMap<String, usize>,
    total_ticks_executed: u64,
    omit_wall_clock: bool,
) -> StressMatrixReport {
    let seed_records: Vec<SeedRunRecord> = seeds
        .iter()
        .map(|rec| SeedRunRecord {
            seed: rec.seed,
            status: rec.status,
            survived_ticks: rec.survived_ticks,
            total_ticks: rec.total_ticks,
            won: rec.won,
            assertion_failed: rec.assertion_failed.clone(),
            determinism_ok: rec.determinism_ok,
            exit_code: rec.exit_code,
            signal: rec.signal,
            failure_detail: rec.failure_detail.clone(),
            replay_path: rec.replay_path.clone(),
            crash_bundles: Vec::new(),
            final_world_hash: rec.final_world_hash,
            final_layered_world_hash: rec.final_layered_world_hash.clone(),
            step_percentiles: PerfPercentiles::default(),
            wall_elapsed_us: rec.wall_elapsed_us,
        })
        .collect();

    StressMatrixReport {
        scenario: meta.name.clone(),
        runner: meta.runner.clone(),
        tick_hz: meta.tick_hz,
        ticks_per_seed: meta.ticks,
        entity_count: meta.entity_count,
        workers: 1,
        omit_wall_clock,
        determinism_verified: meta.verify_determinism,
        determinism_ok: determinism_failures == 0,
        matrix_hash: matrix_hash.to_owned(),
        summary: StressSummary {
            total_seeds: seeds.len(),
            won_seeds,
            win_rate_bps,
            min_survived_ticks,
            max_survived_ticks,
            mean_survived_ticks,
            failed_assertion_seeds,
            determinism_failures,
            crashed_seeds,
            timed_out_seeds,
            status_counts: status_counts.clone(),
            total_ticks_executed,
            total_wall_elapsed_us: 0,
            ticks_per_second: 0,
            speedup_vs_realtime_x100: 0,
            step_percentiles: PerfPercentiles::default(),
        },
        dumped_replays: Vec::new(),
        crash_bundles: BTreeMap::new(),
        seeds: seed_records,
    }
}

fn parse_seed_status(raw: &str) -> Result<SeedExecutionStatus, String> {
    match raw {
        "ok" => Ok(SeedExecutionStatus::Ok),
        "assertion_failed" => Ok(SeedExecutionStatus::AssertionFailed),
        "desynced" => Ok(SeedExecutionStatus::Desynced),
        "crashed" => Ok(SeedExecutionStatus::Crashed),
        "timed_out" => Ok(SeedExecutionStatus::TimedOut),
        other => Err(format!("unknown seed execution status `{other}`")),
    }
}

impl QaFarmCrashTriage {
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            (
                "active_scene",
                self.active_scene
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "build_id",
                self.build_id
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            ("bundle_path", JsonValue::string(&self.bundle_path)),
            (
                "error",
                self.error
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "last_tick",
                self.last_tick.map_or(JsonValue::Null, JsonValue::U64),
            ),
            (
                "panic_summary",
                self.panic_summary
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "repro_commands",
                JsonValue::Array(self.repro_commands.iter().map(JsonValue::string).collect()),
            ),
            ("scenario", JsonValue::string(&self.scenario)),
            ("seed", JsonValue::U64(self.seed)),
            (
                "symbol_bundle_verified",
                JsonValue::Bool(self.symbol_bundle_verified),
            ),
            (
                "symbolization_commands",
                JsonValue::Array(
                    self.symbolization_commands
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "tail_replay_path",
                self.tail_replay_path
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "target_triple",
                self.target_triple
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            ("verified", JsonValue::Bool(self.verified)),
        ])
    }

    fn from_json_value(value: &ParsedJson) -> Result<Self, String> {
        let map = value.as_object()?;
        Ok(Self {
            scenario: require_str(map, "scenario")?,
            seed: require_u64(map, "seed")?,
            bundle_path: require_str(map, "bundle_path")?,
            verified: require_bool(map, "verified")?,
            symbol_bundle_verified: require_bool(map, "symbol_bundle_verified")?,
            panic_summary: opt_str(map, "panic_summary")?,
            active_scene: opt_str(map, "active_scene")?,
            last_tick: opt_u64(map, "last_tick")?,
            build_id: opt_str(map, "build_id")?,
            target_triple: opt_str(map, "target_triple")?,
            tail_replay_path: opt_str(map, "tail_replay_path")?,
            symbolization_commands: opt_string_vec(map, "symbolization_commands")?,
            repro_commands: opt_string_vec(map, "repro_commands")?,
            error: opt_str(map, "error")?,
        })
    }
}

impl QaFarmDesyncTriage {
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            (
                "actual_replay_path",
                JsonValue::string(&self.actual_replay_path),
            ),
            (
                "bisect",
                self.bisect
                    .as_ref()
                    .map_or(JsonValue::Null, QaFarmBisectSummary::to_json_value),
            ),
            ("divergence_kind", JsonValue::string(&self.divergence_kind)),
            (
                "divergent_layers",
                JsonValue::Array(
                    self.divergent_layers
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "divergent_mask",
                self.divergent_mask
                    .map_or(JsonValue::Null, |m| JsonValue::U64(u64::from(m))),
            ),
            (
                "error",
                self.error
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "expected_replay_path",
                JsonValue::string(&self.expected_replay_path),
            ),
            (
                "first_divergent_layer",
                self.first_divergent_layer
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "first_divergent_tick",
                self.first_divergent_tick
                    .map_or(JsonValue::Null, JsonValue::U64),
            ),
            (
                "last_matched_tick",
                self.last_matched_tick
                    .map_or(JsonValue::Null, JsonValue::U64),
            ),
            ("matched", JsonValue::Bool(self.matched)),
            ("scenario", JsonValue::string(&self.scenario)),
            ("seed", JsonValue::U64(self.seed)),
            ("window_aligned", JsonValue::Bool(self.window_aligned)),
        ])
    }

    fn from_json_value(value: &ParsedJson) -> Result<Self, String> {
        let map = value.as_object()?;
        let divergent_mask = match opt_u64(map, "divergent_mask")? {
            None => None,
            Some(v) => Some(
                u8::try_from(v).map_err(|_| format!("`divergent_mask` out of u8 range: {v}"))?,
            ),
        };
        Ok(Self {
            scenario: require_str(map, "scenario")?,
            seed: require_u64(map, "seed")?,
            expected_replay_path: require_str(map, "expected_replay_path")?,
            actual_replay_path: require_str(map, "actual_replay_path")?,
            matched: require_bool(map, "matched")?,
            divergence_kind: require_str(map, "divergence_kind")?,
            window_aligned: require_bool(map, "window_aligned")?,
            first_divergent_tick: opt_u64(map, "first_divergent_tick")?,
            last_matched_tick: opt_u64(map, "last_matched_tick")?,
            first_divergent_layer: opt_str(map, "first_divergent_layer")?,
            divergent_mask,
            divergent_layers: opt_string_vec(map, "divergent_layers")?,
            error: opt_str(map, "error")?,
            bisect: match map.get("bisect") {
                None | Some(ParsedJson::Null) => None,
                Some(v) => Some(QaFarmBisectSummary::from_json_value(v)?),
            },
        })
    }
}

impl QaFarmSeedRecord {
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            (
                "assertion_failed",
                self.assertion_failed
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "crash_bundle_paths",
                JsonValue::Array(
                    self.crash_bundle_paths
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            ("determinism_ok", JsonValue::Bool(self.determinism_ok)),
            (
                "exit_code",
                self.exit_code
                    .map_or(JsonValue::Null, |c| JsonValue::I64(i64::from(c))),
            ),
            (
                "failure_detail",
                self.failure_detail
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "final_layered_world_hash",
                JsonValue::string(&self.final_layered_world_hash),
            ),
            ("final_world_hash", JsonValue::U64(self.final_world_hash)),
            (
                "replay_path",
                self.replay_path
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            ("seed", JsonValue::U64(self.seed)),
            (
                "signal",
                self.signal
                    .map_or(JsonValue::Null, |s| JsonValue::I64(i64::from(s))),
            ),
            ("status", JsonValue::string(self.status.as_str())),
            ("survived_ticks", JsonValue::U64(self.survived_ticks)),
            ("total_ticks", JsonValue::U64(self.total_ticks)),
            ("wall_elapsed_us", JsonValue::U64(self.wall_elapsed_us)),
            ("won", JsonValue::Bool(self.won)),
        ])
    }

    fn from_json_value(value: &ParsedJson) -> Result<Self, String> {
        let map = value.as_object()?;
        let status = parse_seed_status(&require_str(map, "status")?)?;
        let exit_code = match opt_i64(map, "exit_code")? {
            None => None,
            Some(v) => {
                Some(i32::try_from(v).map_err(|_| format!("`exit_code` out of i32 range: {v}"))?)
            }
        };
        let signal = match opt_i64(map, "signal")? {
            None => None,
            Some(v) => {
                Some(i32::try_from(v).map_err(|_| format!("`signal` out of i32 range: {v}"))?)
            }
        };
        Ok(Self {
            seed: require_u64(map, "seed")?,
            status,
            survived_ticks: require_u64(map, "survived_ticks")?,
            total_ticks: require_u64(map, "total_ticks")?,
            won: require_bool(map, "won")?,
            assertion_failed: opt_str(map, "assertion_failed")?,
            determinism_ok: require_bool(map, "determinism_ok")?,
            exit_code,
            signal,
            failure_detail: opt_str(map, "failure_detail")?,
            replay_path: opt_str(map, "replay_path")?,
            final_world_hash: require_u64(map, "final_world_hash")?,
            final_layered_world_hash: require_str(map, "final_layered_world_hash")?,
            wall_elapsed_us: require_u64(map, "wall_elapsed_us")?,
            crash_bundle_paths: opt_string_vec(map, "crash_bundle_paths")?,
        })
    }
}

impl QaFarmScenarioMeta {
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            (
                "baseline_path",
                self.baseline_path
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            ("entity_count", JsonValue::usize(self.entity_count)),
            (
                "expected_seed_count",
                JsonValue::usize(self.expected_seed_count),
            ),
            ("name", JsonValue::string(&self.name)),
            ("runner", JsonValue::string(&self.runner)),
            ("tick_hz", JsonValue::U64(u64::from(self.tick_hz))),
            ("ticks", JsonValue::U64(self.ticks)),
            (
                "verify_determinism",
                JsonValue::Bool(self.verify_determinism),
            ),
        ])
    }

    fn from_json_value(value: &ParsedJson) -> Result<Self, String> {
        let map = value.as_object()?;
        let tick_hz = u32::try_from(require_u64(map, "tick_hz")?)
            .map_err(|_| String::from("scenario `tick_hz` out of u32 range"))?;
        let entity_count = usize::try_from(require_u64(map, "entity_count")?)
            .map_err(|_| String::from("scenario `entity_count` out of usize range"))?;
        let expected_seed_count = usize::try_from(require_u64(map, "expected_seed_count")?)
            .map_err(|_| String::from("scenario `expected_seed_count` out of usize range"))?;
        Ok(Self {
            name: require_str(map, "name")?,
            runner: require_str(map, "runner")?,
            ticks: require_u64(map, "ticks")?,
            tick_hz,
            entity_count,
            verify_determinism: require_bool(map, "verify_determinism")?,
            expected_seed_count,
            baseline_path: opt_str(map, "baseline_path")?,
        })
    }
}

impl QaFarmShardReport {
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let scenarios_json = JsonValue::object(self.scenarios.iter().map(|(name, scen)| {
            (
                name.clone(),
                JsonValue::object([
                    (
                        "assigned_seed_count",
                        JsonValue::usize(scen.assigned_seed_count),
                    ),
                    (
                        "crash_triage",
                        JsonValue::Array(
                            scen.crash_triage
                                .iter()
                                .map(QaFarmCrashTriage::to_json_value)
                                .collect(),
                        ),
                    ),
                    (
                        "desync_triage",
                        JsonValue::Array(
                            scen.desync_triage
                                .iter()
                                .map(QaFarmDesyncTriage::to_json_value)
                                .collect(),
                        ),
                    ),
                    ("meta", scen.meta.to_json_value()),
                    (
                        "seeds",
                        JsonValue::Array(
                            scen.seeds
                                .iter()
                                .map(QaFarmSeedRecord::to_json_value)
                                .collect(),
                        ),
                    ),
                ]),
            )
        }));
        let exit_code = if self.passed {
            EXIT_OK
        } else {
            EXIT_QA_FARM_MATRIX_FAILED
        };
        JsonValue::object([
            ("assigned_tasks", JsonValue::usize(self.assigned_tasks)),
            ("command", JsonValue::string("qa-farm run")),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("farm_id", JsonValue::string(&self.farm_id)),
            (
                "farm_matrix_hash",
                self.farm_matrix_hash
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            ("manifest_blake3", JsonValue::string(&self.manifest_blake3)),
            (
                "max_repro_artifacts_per_scenario",
                JsonValue::usize(self.max_repro_artifacts_per_scenario),
            ),
            ("omit_wall_clock", JsonValue::Bool(self.omit_wall_clock)),
            ("passed", JsonValue::Bool(self.passed)),
            ("scenarios", scenarios_json),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("shard_index", JsonValue::usize(self.shard_index)),
            (
                "status",
                JsonValue::string(if self.passed { "ok" } else { "failed" }),
            ),
            (
                "total_manifest_tasks",
                JsonValue::usize(self.total_manifest_tasks),
            ),
            ("total_shards", JsonValue::usize(self.total_shards)),
        ])
        .to_pretty_string()
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.passed { "ok" } else { "failed" };
        let hash_part = self
            .farm_matrix_hash
            .as_deref()
            .map(|h| format!(" farm_matrix_hash={h}"))
            .unwrap_or_default();
        format!(
            "qa-farm run: status={status} farm_id={} shard={}/{} assigned_tasks={}/{} scenarios={}{hash_part}",
            self.farm_id,
            self.shard_index,
            self.total_shards,
            self.assigned_tasks,
            self.total_manifest_tasks,
            self.scenarios.len()
        )
    }

    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let parsed = ParsedJson::parse(raw)?;
        let map = parsed.as_object()?;
        let schema_version = require_u64(map, "schema_version")?;
        if schema_version != QA_FARM_SHARD_REPORT_SCHEMA_VERSION {
            return Err(format!(
                "unsupported shard report schema_version {schema_version} (expected {QA_FARM_SHARD_REPORT_SCHEMA_VERSION})"
            ));
        }
        let scenarios_map = map
            .get("scenarios")
            .ok_or_else(|| String::from("shard report missing `scenarios`"))?
            .as_object()?;
        let mut scenarios = BTreeMap::new();
        for (name, scen_val) in scenarios_map {
            let scen_obj = scen_val.as_object()?;
            let meta = QaFarmScenarioMeta::from_json_value(
                scen_obj
                    .get("meta")
                    .ok_or_else(|| format!("scenario `{name}` missing `meta`"))?,
            )?;
            let assigned_seed_count =
                usize::try_from(require_u64(scen_obj, "assigned_seed_count")?)
                    .map_err(|_| String::from("`assigned_seed_count` out of usize range"))?;
            let seeds_arr = scen_obj
                .get("seeds")
                .ok_or_else(|| format!("scenario `{name}` missing `seeds`"))?
                .as_array()?;
            let mut seeds = Vec::with_capacity(seeds_arr.len());
            for item in seeds_arr {
                seeds.push(QaFarmSeedRecord::from_json_value(item)?);
            }
            let crash_arr = scen_obj
                .get("crash_triage")
                .ok_or_else(|| format!("scenario `{name}` missing `crash_triage`"))?
                .as_array()?;
            let mut crash_triage = Vec::with_capacity(crash_arr.len());
            for item in crash_arr {
                crash_triage.push(QaFarmCrashTriage::from_json_value(item)?);
            }
            let desync_arr = scen_obj
                .get("desync_triage")
                .ok_or_else(|| format!("scenario `{name}` missing `desync_triage`"))?
                .as_array()?;
            let mut desync_triage = Vec::with_capacity(desync_arr.len());
            for item in desync_arr {
                desync_triage.push(QaFarmDesyncTriage::from_json_value(item)?);
            }
            scenarios.insert(
                name.clone(),
                QaFarmShardScenarioReport {
                    meta,
                    assigned_seed_count,
                    seeds,
                    crash_triage,
                    desync_triage,
                },
            );
        }

        Ok(Self {
            schema_version,
            farm_id: require_str(map, "farm_id")?,
            manifest_blake3: require_str(map, "manifest_blake3")?,
            shard_index: usize::try_from(require_u64(map, "shard_index")?)
                .map_err(|_| String::from("`shard_index` out of usize range"))?,
            total_shards: usize::try_from(require_u64(map, "total_shards")?)
                .map_err(|_| String::from("`total_shards` out of usize range"))?,
            total_manifest_tasks: usize::try_from(require_u64(map, "total_manifest_tasks")?)
                .map_err(|_| String::from("`total_manifest_tasks` out of usize range"))?,
            assigned_tasks: usize::try_from(require_u64(map, "assigned_tasks")?)
                .map_err(|_| String::from("`assigned_tasks` out of usize range"))?,
            max_repro_artifacts_per_scenario: usize::try_from(require_u64(
                map,
                "max_repro_artifacts_per_scenario",
            )?)
            .map_err(|_| String::from("`max_repro_artifacts_per_scenario` out of usize range"))?,
            omit_wall_clock: require_bool(map, "omit_wall_clock")?,
            passed: require_bool(map, "passed")?,
            farm_matrix_hash: opt_str(map, "farm_matrix_hash")?,
            scenarios,
        })
    }
}

impl QaFarmMergedReport {
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let scenarios_json = JsonValue::object(self.scenarios.iter().map(|(name, scen)| {
            let status_counts_json = JsonValue::object(
                scen.status_counts
                    .iter()
                    .map(|(k, v)| (k.clone(), JsonValue::usize(*v))),
            );
            (
                name.clone(),
                JsonValue::object([
                    (
                        "assertion_failed_seeds",
                        JsonValue::usize(scen.assertion_failed_seeds),
                    ),
                    (
                        "baseline_mismatches",
                        JsonValue::Array(
                            scen.baseline_mismatches
                                .iter()
                                .map(JsonValue::string)
                                .collect(),
                        ),
                    ),
                    (
                        "baseline_threshold_violations",
                        JsonValue::Array(
                            scen.baseline_threshold_violations
                                .iter()
                                .map(JsonValue::string)
                                .collect(),
                        ),
                    ),
                    (
                        "crash_triage",
                        JsonValue::Array(
                            scen.crash_triage
                                .iter()
                                .map(QaFarmCrashTriage::to_json_value)
                                .collect(),
                        ),
                    ),
                    ("crashed_seeds", JsonValue::usize(scen.crashed_seeds)),
                    (
                        "desync_triage",
                        JsonValue::Array(
                            scen.desync_triage
                                .iter()
                                .map(QaFarmDesyncTriage::to_json_value)
                                .collect(),
                        ),
                    ),
                    ("desynced_seeds", JsonValue::usize(scen.desynced_seeds)),
                    (
                        "dropped_repro_artifact_count",
                        JsonValue::usize(scen.dropped_repro_artifact_count),
                    ),
                    ("entity_count", JsonValue::usize(scen.entity_count)),
                    ("matrix_hash", JsonValue::string(&scen.matrix_hash)),
                    (
                        "mean_survived_ticks",
                        JsonValue::U64(scen.mean_survived_ticks),
                    ),
                    ("name", JsonValue::string(&scen.name)),
                    ("ok_seeds", JsonValue::usize(scen.ok_seeds)),
                    ("passed", JsonValue::Bool(scen.passed)),
                    (
                        "retained_repro_artifacts",
                        JsonValue::Array(
                            scen.retained_repro_artifacts
                                .iter()
                                .map(JsonValue::string)
                                .collect(),
                        ),
                    ),
                    ("runner", JsonValue::string(&scen.runner)),
                    (
                        "seeds",
                        JsonValue::Array(
                            scen.seeds
                                .iter()
                                .map(QaFarmSeedRecord::to_json_value)
                                .collect(),
                        ),
                    ),
                    ("status_counts", status_counts_json),
                    ("tick_hz", JsonValue::U64(u64::from(scen.tick_hz))),
                    ("ticks", JsonValue::U64(scen.ticks)),
                    ("timed_out_seeds", JsonValue::usize(scen.timed_out_seeds)),
                    ("total_seeds", JsonValue::usize(scen.total_seeds)),
                    ("win_rate_bps", JsonValue::U64(scen.win_rate_bps)),
                    ("won_seeds", JsonValue::usize(scen.won_seeds)),
                ]),
            )
        }));
        let exit_code = if self.passed {
            EXIT_OK
        } else {
            EXIT_QA_FARM_MATRIX_FAILED
        };
        JsonValue::object([
            (
                "assertion_failed_seeds",
                JsonValue::usize(self.assertion_failed_seeds),
            ),
            ("command", JsonValue::string("qa-farm merge")),
            ("crashed_seeds", JsonValue::usize(self.crashed_seeds)),
            ("desynced_seeds", JsonValue::usize(self.desynced_seeds)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("failed_seeds", JsonValue::usize(self.failed_seeds)),
            ("farm_id", JsonValue::string(&self.farm_id)),
            (
                "farm_matrix_hash",
                JsonValue::string(&self.farm_matrix_hash),
            ),
            ("manifest_blake3", JsonValue::string(&self.manifest_blake3)),
            ("omit_wall_clock", JsonValue::Bool(self.omit_wall_clock)),
            ("passed", JsonValue::Bool(self.passed)),
            ("passed_seeds", JsonValue::usize(self.passed_seeds)),
            ("scenarios", scenarios_json),
            ("schema_version", JsonValue::U64(self.schema_version)),
            (
                "status",
                JsonValue::string(if self.passed { "ok" } else { "failed" }),
            ),
            ("timed_out_seeds", JsonValue::usize(self.timed_out_seeds)),
            ("total_scenarios", JsonValue::usize(self.total_scenarios)),
            ("total_seeds", JsonValue::usize(self.total_seeds)),
            ("total_shards", JsonValue::usize(self.total_shards)),
        ])
        .to_pretty_string()
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.passed { "ok" } else { "failed" };
        format!(
            "qa-farm merge: status={status} farm_id={} shards={} scenarios={} seeds={}/{} crashed={} desynced={} timed_out={} assertion_failed={} farm_matrix_hash={}",
            self.farm_id,
            self.total_shards,
            self.total_scenarios,
            self.passed_seeds,
            self.total_seeds,
            self.crashed_seeds,
            self.desynced_seeds,
            self.timed_out_seeds,
            self.assertion_failed_seeds,
            self.farm_matrix_hash
        )
    }
}

fn require_str(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<String, String> {
    map.get(key)
        .ok_or_else(|| format!("missing required field `{key}`"))?
        .as_str()
        .map(ToOwned::to_owned)
}

fn opt_str(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<Option<String>, String> {
    match map.get(key) {
        None | Some(ParsedJson::Null) => Ok(None),
        Some(v) => v.as_str().map(|s| Some(s.to_owned())),
    }
}

fn require_u64(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u64, String> {
    map.get(key)
        .ok_or_else(|| format!("missing required field `{key}`"))?
        .as_u64()
}

fn opt_u64(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<Option<u64>, String> {
    match map.get(key) {
        None | Some(ParsedJson::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some),
    }
}

fn opt_i64(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<Option<i64>, String> {
    match map.get(key) {
        None | Some(ParsedJson::Null) => Ok(None),
        Some(v) => v.as_i64().map(Some),
    }
}

fn require_bool(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<bool, String> {
    map.get(key)
        .ok_or_else(|| format!("missing required field `{key}`"))?
        .as_bool()
}

fn opt_string_vec(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<Vec<String>, String> {
    let Some(val) = map.get(key) else {
        return Ok(Vec::new());
    };
    if matches!(val, ParsedJson::Null) {
        return Ok(Vec::new());
    }
    let arr = val.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(item.as_str()?.to_owned());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ron_manifest_parses_adr_schema_and_shards_deterministically() {
        let ron = r#"
// Nightly matrix manifest
QaFarmManifest(
    schema_version: 1,
    farm_id: "nightly-core-matrix",
    default_tick_hz: 60,
    default_checkpoint_interval: 60,
    per_seed_timeout_secs: 120,
    max_repro_artifacts_per_scenario: 16,
    scenarios: [
        ScenarioMatrixEntry(
            name: "zeta_scenario",
            runner_cmd: None,
            runner_extra_args: [],
            seed_range: (10, 14),
            ticks: 60,
            entities: 16,
            verify_determinism: true,
            baseline_path: None,
        ),
        ScenarioMatrixEntry(
            name: "alpha_scenario",
            runner_cmd: Some("builtin:synthetic"),
            runner_extra_args: ["--mode", "combat"],
            seed_range: (0, 5),
            ticks: 60,
            entities: 32,
            verify_determinism: false,
            baseline_path: None,
        ),
    ],
)
"#;
        let manifest = QaFarmManifest::parse_str(ron).expect("parse valid RON manifest");
        assert_eq!(manifest.farm_id, "nightly-core-matrix");
        assert_eq!(manifest.scenarios.len(), 2);

        let tasks = manifest.expand_tasks().expect("expand tasks");
        assert_eq!(tasks.len(), 9);
        assert_eq!(tasks[0].scenario, "alpha_scenario");
        assert_eq!(tasks[0].seed, 0);
        assert_eq!(tasks[5].scenario, "zeta_scenario");
        assert_eq!(tasks[5].seed, 10);

        let mut covered: BTreeSet<(String, u64)> = BTreeSet::new();
        for idx in 0..3 {
            let shard = ShardSpec::new(idx, 3).expect("valid shard");
            let assigned = manifest.shard_tasks(shard).expect("shard tasks");
            let count: usize = assigned.values().map(Vec::len).sum();
            assert_eq!(count, 3);
            for (scenario, seeds) in assigned {
                for seed in seeds {
                    assert!(
                        covered.insert((scenario.clone(), seed)),
                        "shards must not overlap"
                    );
                }
            }
        }
        assert_eq!(covered.len(), 9);
    }

    #[test]
    fn manifest_and_shard_validation_fail_fast() {
        let empty_scenarios = r#"QaFarmManifest(schema_version: 1, farm_id: "f", scenarios: [])"#;
        assert!(QaFarmManifest::parse_str(empty_scenarios).is_err());

        let dup_scenarios = r#"
QaFarmManifest(
    schema_version: 1,
    farm_id: "f",
    scenarios: [
        ScenarioMatrixEntry(name: "dup", seed_range: (0, 2), ticks: 10),
        ScenarioMatrixEntry(name: "dup", seed_range: (2, 4), ticks: 10),
    ],
)
"#;
        assert!(QaFarmManifest::parse_str(dup_scenarios).is_err());

        let huge_range = r#"
QaFarmManifest(
    schema_version: 1,
    farm_id: "f",
    scenarios: [
        ScenarioMatrixEntry(name: "huge", seed_range: (0, 5000), ticks: 10),
    ],
)
"#;
        assert!(QaFarmManifest::parse_str(huge_range).is_err());

        let bad_range = r#"
QaFarmManifest(
    schema_version: 1,
    farm_id: "f",
    scenarios: [
        ScenarioMatrixEntry(name: "rev", seed_range: (10, 10), ticks: 10),
    ],
)
"#;
        assert!(QaFarmManifest::parse_str(bad_range).is_err());

        assert!(ShardSpec::parse("0/0").is_err());
        assert!(ShardSpec::parse("1/1").is_err());
        assert!(ShardSpec::parse("3/3").is_err());
        assert!(ShardSpec::parse("bad").is_err());
        assert_eq!(
            ShardSpec::parse("0/1"),
            Ok(ShardSpec { index: 0, total: 1 })
        );
        assert_eq!(
            ShardSpec::parse("2/3"),
            Ok(ShardSpec { index: 2, total: 3 })
        );
    }

    #[test]
    fn artifact_retention_cap_prioritizes_distinct_failure_buckets() {
        let seeds = vec![
            QaFarmSeedRecord {
                seed: 1,
                status: SeedExecutionStatus::Desynced,
                survived_ticks: 10,
                total_ticks: 10,
                won: false,
                assertion_failed: None,
                determinism_ok: false,
                exit_code: Some(0),
                signal: None,
                failure_detail: None,
                replay_path: Some(String::from("repro/seed_1.replay")),
                final_world_hash: 1,
                final_layered_world_hash: "0".repeat(64),
                wall_elapsed_us: 0,
                crash_bundle_paths: Vec::new(),
            },
            QaFarmSeedRecord {
                seed: 2,
                status: SeedExecutionStatus::Desynced,
                survived_ticks: 10,
                total_ticks: 10,
                won: false,
                assertion_failed: None,
                determinism_ok: false,
                exit_code: Some(0),
                signal: None,
                failure_detail: None,
                replay_path: Some(String::from("repro/seed_2.replay")),
                final_world_hash: 2,
                final_layered_world_hash: "0".repeat(64),
                wall_elapsed_us: 0,
                crash_bundle_paths: Vec::new(),
            },
            QaFarmSeedRecord {
                seed: 3,
                status: SeedExecutionStatus::Crashed,
                survived_ticks: 5,
                total_ticks: 10,
                won: false,
                assertion_failed: None,
                determinism_ok: true,
                exit_code: Some(101),
                signal: None,
                failure_detail: Some(String::from("panic")),
                replay_path: None,
                final_world_hash: 0,
                final_layered_world_hash: "0".repeat(64),
                wall_elapsed_us: 0,
                crash_bundle_paths: vec![String::from("crashes/seed_3/bundle")],
            },
        ];
        let desync_triage = vec![
            QaFarmDesyncTriage {
                scenario: String::from("s"),
                seed: 1,
                expected_replay_path: String::from("e"),
                actual_replay_path: String::from("a"),
                matched: false,
                divergence_kind: String::from("world_hash_mismatch"),
                window_aligned: true,
                first_divergent_tick: Some(5),
                last_matched_tick: Some(4),
                first_divergent_layer: Some(String::from("physics")),
                divergent_mask: Some(2),
                divergent_layers: vec![String::from("physics")],
                error: None,
                bisect: None,
            },
            QaFarmDesyncTriage {
                scenario: String::from("s"),
                seed: 2,
                expected_replay_path: String::from("e"),
                actual_replay_path: String::from("a"),
                matched: false,
                divergence_kind: String::from("world_hash_mismatch"),
                window_aligned: true,
                first_divergent_tick: Some(5),
                last_matched_tick: Some(4),
                first_divergent_layer: Some(String::from("physics")),
                divergent_mask: Some(2),
                divergent_layers: vec![String::from("physics")],
                error: None,
                bisect: None,
            },
        ];
        let (retained, dropped) = select_repro_artifacts(&seeds, &[], &desync_triage, 2);
        assert_eq!(
            retained,
            vec![
                String::from("repro/seed_1.replay"),
                String::from("crashes/seed_3/bundle"),
            ]
        );
        assert_eq!(dropped, 1);
    }
}
