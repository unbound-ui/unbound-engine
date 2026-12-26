mod baseline;
mod contract;
mod runner;
mod synthetic;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::doctor::normalize_display_path;
use crate::json::JsonValue;
use crate::{
    EXIT_IO, EXIT_OK, EXIT_STRESS_DETERMINISM_FAILED, EXIT_STRESS_EXECUTION_FAILED, HubError,
};

pub use crate::stress::baseline::{
    BaselineEvaluation, STRESS_BASELINE_SCHEMA_VERSION, StressBaseline,
};
pub use crate::stress::contract::{
    CRASH_BUNDLE_DIR_NAME, CollectedCrashBundle, ExternalCommandRunner, RUNNER_CONTRACT_V1,
    RUNNER_CONTRACT_V2, RUNNER_CONTRACT_VERSION, SeedExecutionContext, SeedExecutionStatus,
    StressRunSpec, StressRunner, StressSeedExecution, StressSeedOutcome,
    discover_and_verify_crash_bundles, parse_contract_outcome, parse_contract_v1_outcome,
};
pub use crate::stress::runner::{
    DumpedReplayRecord, STRESS_REPORT_JSON_SCHEMA_VERSION, SeedRunRecord, StressBenchReport,
    StressCheckReport, StressMatrixConfig, StressMatrixReport, StressSummary, dump_replay_for_seed,
    run_stress_matrix_with_runner,
};
pub use crate::stress::synthetic::{DEFAULT_SYNTHETIC_SCENARIO, SyntheticCoreRunner};

const DEFAULT_RUN_TICKS: u64 = 300;
const DEFAULT_BENCH_TICKS: u64 = 1200;
const DEFAULT_TICK_HZ: u32 = 60;
const DEFAULT_ENTITY_COUNT: usize = 64;
const DEFAULT_SEED_COUNT: usize = 4;
const DEFAULT_BASE_SEED: u64 = 1;
const DEFAULT_CHECKPOINT_INTERVAL: u64 = 60;
const MAX_SEED_COUNT: usize = 4096;

#[must_use]
pub fn stress_usage_text() -> String {
    [
        "unbound-engine-hub stress - headless deterministic stress & balance verification CLI",
        "",
        "USAGE:",
        "  unbound-engine-hub stress run [--scenario <name>] [--seeds <csv>|--seed-range <a..b>|--seed-count <n>] [--base-seed <s>] [--ticks <n>] [--tick-hz <hz>] [--entities <n>] [--workers <n>] [--checkpoint-interval <n>] [--verify-determinism] [--repro-dir <dir>] [--crash-dir <dir>] [--seed-timeout-secs <n>] [--runner-cmd <cmd>] [--runner-contract-version <1|2>] [--omit-wall-clock] [--out <file>] [--json]",
        "  unbound-engine-hub stress bench [--scenario <name>] [--seeds <csv>|--seed-range <a..b>|--seed-count <n>] [--base-seed <s>] [--ticks <n>] [--tick-hz <hz>] [--entities <n>] [--workers <n>] [--seed-timeout-secs <n>] [--runner-cmd <cmd>] [--runner-contract-version <1|2>] [--omit-wall-clock] [--out <file>] [--json]",
        "  unbound-engine-hub stress check --baseline <file> [--scenario <name>] [--seeds <csv>|--seed-range <a..b>|--seed-count <n>] [--base-seed <s>] [--ticks <n>] [--tick-hz <hz>] [--entities <n>] [--workers <n>] [--verify-determinism] [--repro-dir <dir>] [--crash-dir <dir>] [--seed-timeout-secs <n>] [--runner-cmd <cmd>] [--runner-contract-version <1|2>] [--omit-wall-clock] [--out <file>] [--json]",
    ]
    .join("\n")
}

pub fn run_stress_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some(subcommand) = args.first().map(String::as_str) else {
        return Err(HubError::InvalidArguments(format!(
            "missing `stress` subcommand\n\n{}",
            stress_usage_text()
        )));
    };
    let rest = &args[1..];
    match subcommand {
        "run" => run_stress_run(rest),
        "bench" => run_stress_bench(rest),
        "check" => run_stress_check(rest),
        "help" | "--help" | "-h" => Ok(stress_usage_text()),
        other => Err(HubError::InvalidArguments(format!(
            "unknown `stress` subcommand `{other}`\n\n{}",
            stress_usage_text()
        ))),
    }
}

struct ParsedCommonOptions {
    scenario: Option<String>,
    seeds: Option<Vec<u64>>,
    seed_count: Option<usize>,
    base_seed: Option<u64>,
    ticks: Option<u64>,
    tick_hz: Option<u32>,
    entity_count: Option<usize>,
    workers: Option<usize>,
    checkpoint_interval: Option<u64>,
    verify_determinism: bool,
    omit_wall_clock: bool,
    repro_dir: Option<PathBuf>,
    crash_dir: Option<PathBuf>,
    per_seed_timeout_secs: Option<u64>,
    runner_cmd: Option<String>,
    runner_contract_version: Option<u64>,
    baseline_path: Option<PathBuf>,
    out_path: Option<PathBuf>,
    json_output: bool,
}

fn parse_stress_options(
    subcommand: &str,
    args: &[String],
    allow_baseline: bool,
    allow_repro_and_verify: bool,
) -> Result<ParsedCommonOptions, HubError> {
    let mut opts = ParsedCommonOptions {
        scenario: None,
        seeds: None,
        seed_count: None,
        base_seed: None,
        ticks: None,
        tick_hz: None,
        entity_count: None,
        workers: None,
        checkpoint_interval: None,
        verify_determinism: false,
        omit_wall_clock: false,
        repro_dir: None,
        crash_dir: None,
        per_seed_timeout_secs: None,
        runner_cmd: None,
        runner_contract_version: None,
        baseline_path: None,
        out_path: None,
        json_output: false,
    };

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            opts.json_output = true;
            idx += 1;
        } else if arg == "--omit-wall-clock" {
            opts.omit_wall_clock = true;
            idx += 1;
        } else if arg == "--verify-determinism" && allow_repro_and_verify {
            opts.verify_determinism = true;
            idx += 1;
        } else if let Some((flag, value, step)) = split_flag_value(args, idx)? {
            match flag {
                "--scenario" => opts.scenario = Some(value.to_owned()),
                "--seeds" => {
                    if opts.seeds.is_some() {
                        return Err(HubError::InvalidArguments(format!(
                            "cannot specify `--seeds` or `--seed-range` multiple times for `stress {subcommand}`"
                        )));
                    }
                    opts.seeds = Some(parse_seed_csv(value)?);
                }
                "--seed-range" => {
                    if opts.seeds.is_some() {
                        return Err(HubError::InvalidArguments(format!(
                            "cannot specify `--seeds` or `--seed-range` multiple times for `stress {subcommand}`"
                        )));
                    }
                    opts.seeds = Some(parse_seed_range(value)?);
                }
                "--seed-count" => {
                    let count = parse_usize_flag("--seed-count", value)?;
                    if count == 0 || count > MAX_SEED_COUNT {
                        return Err(HubError::InvalidArguments(format!(
                            "`--seed-count` must be in 1..={MAX_SEED_COUNT}, got {count}"
                        )));
                    }
                    opts.seed_count = Some(count);
                }
                "--base-seed" => {
                    opts.base_seed = Some(parse_seed_value(value)?);
                }
                "--ticks" => {
                    opts.ticks = Some(parse_u64_flag("--ticks", value)?);
                }
                "--tick-hz" => {
                    let raw = parse_u64_flag("--tick-hz", value)?;
                    let hz = u32::try_from(raw).map_err(|_| {
                        HubError::InvalidArguments(format!("`--tick-hz` exceeds u32 range: {raw}"))
                    })?;
                    opts.tick_hz = Some(hz);
                }
                "--entities" => {
                    opts.entity_count = Some(parse_usize_flag("--entities", value)?);
                }
                "--workers" => {
                    opts.workers = Some(parse_usize_flag("--workers", value)?);
                }
                "--checkpoint-interval" if allow_repro_and_verify => {
                    opts.checkpoint_interval =
                        Some(parse_u64_flag("--checkpoint-interval", value)?);
                }
                "--repro-dir" if allow_repro_and_verify => {
                    opts.repro_dir = Some(PathBuf::from(value));
                }
                "--crash-dir" if allow_repro_and_verify => {
                    opts.crash_dir = Some(PathBuf::from(value));
                }
                "--seed-timeout-secs" => {
                    opts.per_seed_timeout_secs =
                        Some(parse_u64_flag("--seed-timeout-secs", value)?);
                }
                "--runner-cmd" => {
                    opts.runner_cmd = Some(value.to_owned());
                }
                "--runner-contract-version" => {
                    let ver = parse_u64_flag("--runner-contract-version", value)?;
                    if ver != RUNNER_CONTRACT_V1 && ver != RUNNER_CONTRACT_V2 {
                        return Err(HubError::InvalidArguments(format!(
                            "`--runner-contract-version` must be {RUNNER_CONTRACT_V1} or {RUNNER_CONTRACT_V2}, got {ver}"
                        )));
                    }
                    opts.runner_contract_version = Some(ver);
                }
                "--baseline" if allow_baseline => {
                    opts.baseline_path = Some(PathBuf::from(value));
                }
                "--out" => {
                    opts.out_path = Some(PathBuf::from(value));
                }
                _ => {
                    return Err(HubError::InvalidArguments(format!(
                        "unknown flag `{flag}` for `stress {subcommand}`"
                    )));
                }
            }
            idx += step;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected argument `{arg}` for `stress {subcommand}`"
            )));
        }
    }

    Ok(opts)
}

fn run_stress_run(args: &[String]) -> Result<String, HubError> {
    let opts = parse_stress_options("run", args, false, true)?;
    let seeds = resolve_seeds(opts.seeds, opts.seed_count, opts.base_seed, None)?;
    let workers = opts.workers.unwrap_or_else(default_worker_count);
    let config = StressMatrixConfig {
        scenario: opts
            .scenario
            .unwrap_or_else(|| String::from(DEFAULT_SYNTHETIC_SCENARIO)),
        seeds,
        ticks: opts.ticks.unwrap_or(DEFAULT_RUN_TICKS),
        tick_hz: opts.tick_hz.unwrap_or(DEFAULT_TICK_HZ),
        entity_count: opts.entity_count.unwrap_or(DEFAULT_ENTITY_COUNT),
        workers,
        checkpoint_interval_ticks: opts
            .checkpoint_interval
            .unwrap_or(DEFAULT_CHECKPOINT_INTERVAL),
        verify_determinism: opts.verify_determinism,
        omit_wall_clock: opts.omit_wall_clock,
        repro_dir: opts.repro_dir,
        crash_dir: opts.crash_dir,
        per_seed_timeout_secs: opts.per_seed_timeout_secs,
        runner_contract_version: opts
            .runner_contract_version
            .unwrap_or(RUNNER_CONTRACT_VERSION),
    };

    let (report, _) = execute_with_configured_runner(
        &config,
        opts.runner_cmd.as_deref(),
        "stress run",
        opts.json_output,
    )?;
    let rendered = if opts.json_output {
        report.to_json_string()
    } else {
        report.to_plain_text()
    };

    if let Some(out_path) = &opts.out_path {
        write_report_file(out_path, &rendered)?;
    }

    if !report.determinism_ok {
        let failed_seeds = report
            .seeds
            .iter()
            .filter(|s| !s.determinism_ok)
            .map(|s| s.seed)
            .collect();
        return Err(HubError::StressDeterminismFailed {
            report: rendered,
            failed_seeds,
        });
    }

    if report.has_seed_faults() {
        return Err(HubError::StressExecutionFailed {
            code: "SEED_FAULTS",
            report: rendered,
            is_io: false,
        });
    }

    if report.summary.failed_assertion_seeds > 0 {
        let violations = report
            .seeds
            .iter()
            .filter_map(|s| {
                s.assertion_failed
                    .as_ref()
                    .map(|msg| format!("seed {}: {msg}", s.seed))
            })
            .collect();
        return Err(HubError::StressThresholdFailed {
            report: rendered,
            violations,
        });
    }

    Ok(rendered)
}

fn run_stress_bench(args: &[String]) -> Result<String, HubError> {
    let opts = parse_stress_options("bench", args, false, false)?;
    let seeds = resolve_seeds(opts.seeds, opts.seed_count, opts.base_seed, None)?;
    let workers = opts.workers.unwrap_or_else(default_worker_count);
    let config = StressMatrixConfig {
        scenario: opts
            .scenario
            .unwrap_or_else(|| String::from(DEFAULT_SYNTHETIC_SCENARIO)),
        seeds,
        ticks: opts.ticks.unwrap_or(DEFAULT_BENCH_TICKS),
        tick_hz: opts.tick_hz.unwrap_or(DEFAULT_TICK_HZ),
        entity_count: opts.entity_count.unwrap_or(DEFAULT_ENTITY_COUNT),
        workers,
        checkpoint_interval_ticks: 0,
        verify_determinism: false,
        omit_wall_clock: opts.omit_wall_clock,
        repro_dir: None,
        crash_dir: None,
        per_seed_timeout_secs: opts.per_seed_timeout_secs,
        runner_contract_version: opts
            .runner_contract_version
            .unwrap_or(RUNNER_CONTRACT_VERSION),
    };

    let (matrix, _) = execute_with_configured_runner(
        &config,
        opts.runner_cmd.as_deref(),
        "stress bench",
        opts.json_output,
    )?;
    let bench = matrix.to_bench_report();
    let rendered = if opts.json_output {
        bench.to_json_string()
    } else {
        bench.to_plain_text()
    };

    if let Some(out_path) = &opts.out_path {
        write_report_file(out_path, &rendered)?;
    }

    Ok(rendered)
}

fn run_stress_check(args: &[String]) -> Result<String, HubError> {
    let opts = parse_stress_options("check", args, true, true)?;
    let Some(baseline_path) = opts.baseline_path else {
        return Err(HubError::InvalidArguments(String::from(
            "missing required `--baseline <file>` for `stress check`",
        )));
    };
    let baseline_display = normalize_display_path(&baseline_path);

    let raw_baseline = match fs::read_to_string(&baseline_path) {
        Ok(content) => content,
        Err(err) => {
            let message = err.to_string();
            return Err(format_stress_failure(
                "stress check",
                "IO_ERROR",
                EXIT_IO,
                &message,
                true,
                opts.json_output,
            ));
        }
    };

    let baseline = match StressBaseline::from_json_str(&raw_baseline) {
        Ok(parsed) => parsed,
        Err(message) => {
            return Err(format_stress_failure(
                "stress check",
                "INVALID_BASELINE",
                EXIT_STRESS_EXECUTION_FAILED,
                &message,
                false,
                opts.json_output,
            ));
        }
    };

    let baseline_seeds = if !baseline.seeds.is_empty() {
        Some(baseline.seeds.clone())
    } else if !baseline.expected_seed_hashes.is_empty() {
        Some(baseline.expected_seed_hashes.keys().copied().collect())
    } else {
        None
    };

    let seeds = resolve_seeds(opts.seeds, opts.seed_count, opts.base_seed, baseline_seeds)?;
    let workers = opts.workers.unwrap_or_else(default_worker_count);
    let config = StressMatrixConfig {
        scenario: opts
            .scenario
            .or_else(|| baseline.scenario.clone())
            .unwrap_or_else(|| String::from(DEFAULT_SYNTHETIC_SCENARIO)),
        seeds,
        ticks: opts.ticks.or(baseline.ticks).unwrap_or(DEFAULT_RUN_TICKS),
        tick_hz: opts.tick_hz.or(baseline.tick_hz).unwrap_or(DEFAULT_TICK_HZ),
        entity_count: opts
            .entity_count
            .or(baseline.entity_count)
            .unwrap_or(DEFAULT_ENTITY_COUNT),
        workers,
        checkpoint_interval_ticks: opts
            .checkpoint_interval
            .unwrap_or(DEFAULT_CHECKPOINT_INTERVAL),
        verify_determinism: opts.verify_determinism,
        omit_wall_clock: opts.omit_wall_clock,
        repro_dir: opts.repro_dir.clone(),
        crash_dir: opts.crash_dir,
        per_seed_timeout_secs: opts.per_seed_timeout_secs,
        runner_contract_version: opts
            .runner_contract_version
            .unwrap_or(RUNNER_CONTRACT_VERSION),
    };

    let (matrix_report, replays) = execute_with_configured_runner(
        &config,
        opts.runner_cmd.as_deref(),
        "stress check",
        opts.json_output,
    )?;

    let eval = baseline.evaluate(&matrix_report);
    let mut extra_dumped = Vec::new();
    if let Some(repro_dir) = &opts.repro_dir
        && !eval.mismatched_seeds.is_empty()
    {
        let replay_map: BTreeMap<u64, &unbound_engine_input::ReplayFile> = replays
            .iter()
            .map(|(seed, replay)| (*seed, replay))
            .collect();
        for &seed in &eval.mismatched_seeds {
            if let Some(replay) = replay_map.get(&seed) {
                extra_dumped.push(dump_replay_for_seed(
                    repro_dir,
                    seed,
                    "baseline_desync",
                    replay,
                )?);
            }
        }
    }

    let check_report =
        StressCheckReport::from_evaluation(baseline_display, matrix_report, eval, extra_dumped);
    let rendered = if opts.json_output {
        check_report.to_json_string()
    } else {
        check_report.to_plain_text()
    };

    if let Some(out_path) = &opts.out_path {
        write_report_file(out_path, &rendered)?;
    }

    if check_report.exit_code == EXIT_OK {
        if check_report.run.has_seed_faults() {
            Err(HubError::StressExecutionFailed {
                code: "SEED_FAULTS",
                report: rendered,
                is_io: false,
            })
        } else {
            Ok(rendered)
        }
    } else if check_report.exit_code == EXIT_STRESS_DETERMINISM_FAILED {
        let failed_seeds = check_report.dumped_replays.iter().map(|d| d.seed).collect();
        Err(HubError::StressDeterminismFailed {
            report: rendered,
            failed_seeds,
        })
    } else {
        Err(HubError::StressThresholdFailed {
            report: rendered,
            violations: check_report.threshold_violations,
        })
    }
}

fn execute_with_configured_runner(
    config: &StressMatrixConfig,
    runner_cmd: Option<&str>,
    command_name: &'static str,
    json_output: bool,
) -> Result<
    (
        StressMatrixReport,
        Vec<(u64, unbound_engine_input::ReplayFile)>,
    ),
    HubError,
> {
    let result = if let Some(cmd) = runner_cmd {
        let external = ExternalCommandRunner::parse_command_line(cmd)
            .map_err(HubError::InvalidArguments)?
            .with_contract_version(config.runner_contract_version);
        run_stress_matrix_with_runner(config, &external)
    } else {
        let builtin = SyntheticCoreRunner;
        run_stress_matrix_with_runner(config, &builtin)
    };

    match result {
        Ok(pair) => Ok(pair),
        Err(HubError::StressExecutionFailed {
            code,
            report,
            is_io,
        }) if json_output => {
            let exit_code = if is_io {
                EXIT_IO
            } else {
                EXIT_STRESS_EXECUTION_FAILED
            };
            Err(format_stress_failure(
                command_name,
                code,
                exit_code,
                &report,
                is_io,
                true,
            ))
        }
        Err(other) => Err(other),
    }
}

fn format_stress_failure(
    command: &'static str,
    code: &'static str,
    exit_code: u8,
    message: &str,
    is_io: bool,
    json_output: bool,
) -> HubError {
    let report = if json_output {
        JsonValue::object([
            ("command", JsonValue::string(command)),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(STRESS_REPORT_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string()
    } else {
        format!("{command}: status=failed code={code} exit_code={exit_code} message={message}")
    };

    HubError::StressExecutionFailed {
        code,
        report,
        is_io,
    }
}

fn write_report_file(path: &Path, content: &str) -> Result<(), HubError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| HubError::Io {
            path: normalize_display_path(parent),
            message: err.to_string(),
        })?;
    }
    fs::write(path, content).map_err(|err| HubError::Io {
        path: normalize_display_path(path),
        message: err.to_string(),
    })
}

fn default_worker_count() -> usize {
    std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .max(1)
}

fn resolve_seeds(
    explicit_seeds: Option<Vec<u64>>,
    seed_count: Option<usize>,
    base_seed: Option<u64>,
    baseline_seeds: Option<Vec<u64>>,
) -> Result<Vec<u64>, HubError> {
    if let Some(seeds) = explicit_seeds {
        if seed_count.is_some() || base_seed.is_some() {
            return Err(HubError::InvalidArguments(String::from(
                "cannot combine `--seeds`/`--seed-range` with `--seed-count` or `--base-seed`",
            )));
        }
        return Ok(seeds);
    }

    if seed_count.is_some() || base_seed.is_some() {
        let count = seed_count.unwrap_or(DEFAULT_SEED_COUNT);
        let start = base_seed.unwrap_or(DEFAULT_BASE_SEED);
        let mut out = Vec::with_capacity(count);
        for offset in 0..count {
            let Some(seed) = start.checked_add(offset as u64) else {
                return Err(HubError::InvalidArguments(String::from(
                    "seed range overflows u64",
                )));
            };
            out.push(seed);
        }
        return Ok(out);
    }

    if let Some(seeds) = baseline_seeds {
        return Ok(seeds);
    }

    Ok((DEFAULT_BASE_SEED..DEFAULT_BASE_SEED + (DEFAULT_SEED_COUNT as u64)).collect())
}

fn split_flag_value(args: &[String], idx: usize) -> Result<Option<(&str, &str, usize)>, HubError> {
    let arg = args[idx].as_str();
    if !arg.starts_with("--") {
        return Ok(None);
    }
    if let Some((flag, value)) = arg.split_once('=') {
        return Ok(Some((flag, value, 1)));
    }
    let Some(value) = args.get(idx + 1).map(String::as_str) else {
        return Err(HubError::InvalidArguments(format!(
            "missing value for `{arg}`"
        )));
    };
    Ok(Some((arg, value, 2)))
}

fn parse_seed_csv(raw: &str) -> Result<Vec<u64>, HubError> {
    let mut seeds = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        seeds.push(parse_seed_value(trimmed)?);
    }
    if seeds.is_empty() {
        return Err(HubError::InvalidArguments(String::from(
            "`--seeds` must contain at least one seed",
        )));
    }
    if seeds.len() > MAX_SEED_COUNT {
        return Err(HubError::InvalidArguments(format!(
            "`--seeds` count {} exceeds maximum {MAX_SEED_COUNT}",
            seeds.len()
        )));
    }
    Ok(seeds)
}

fn parse_seed_range(raw: &str) -> Result<Vec<u64>, HubError> {
    let (start_str, end_str, inclusive) = if let Some((a, b)) = raw.split_once("..=") {
        (a, b, true)
    } else if let Some((a, b)) = raw.split_once("..") {
        (a, b, false)
    } else {
        return Err(HubError::InvalidArguments(format!(
            "invalid `--seed-range` `{raw}` (expected `start..end` or `start..=end`)"
        )));
    };
    let start = parse_seed_value(start_str.trim())?;
    let end = parse_seed_value(end_str.trim())?;

    let count = if inclusive {
        if end < start {
            return Err(HubError::InvalidArguments(format!(
                "empty `--seed-range` `{raw}`"
            )));
        }
        end.saturating_sub(start).saturating_add(1)
    } else {
        if end <= start {
            return Err(HubError::InvalidArguments(format!(
                "empty `--seed-range` `{raw}`"
            )));
        }
        end.saturating_sub(start)
    };

    if count > MAX_SEED_COUNT as u64 {
        return Err(HubError::InvalidArguments(format!(
            "`--seed-range` spans {count} seeds, exceeding maximum {MAX_SEED_COUNT}"
        )));
    }

    let count_usize = usize::try_from(count).unwrap_or(MAX_SEED_COUNT);
    let mut out = Vec::with_capacity(count_usize);
    for offset in 0..count {
        out.push(start + offset);
    }
    Ok(out)
}

fn parse_seed_value(raw: &str) -> Result<u64, HubError> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
            .map_err(|_| HubError::InvalidArguments(format!("invalid hex seed `{raw}`")))
    } else {
        raw.parse::<u64>()
            .map_err(|_| HubError::InvalidArguments(format!("invalid integer seed `{raw}`")))
    }
}

fn parse_u64_flag(flag: &str, raw: &str) -> Result<u64, HubError> {
    raw.parse::<u64>().map_err(|_| {
        HubError::InvalidArguments(format!("invalid unsigned integer `{raw}` for `{flag}`"))
    })
}

fn parse_usize_flag(flag: &str, raw: &str) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        HubError::InvalidArguments(format!("invalid unsigned integer `{raw}` for `{flag}`"))
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use unbound_engine_core::{LayeredWorldHash, PerfPercentiles, blake3_hash};
    use unbound_engine_input::{ReplayHeader, ReplayRecorder, fold_blake3_to_u64};

    use super::{
        CollectedCrashBundle, DEFAULT_SYNTHETIC_SCENARIO, RUNNER_CONTRACT_VERSION,
        SeedExecutionContext, SeedExecutionStatus, StressBaseline, StressMatrixConfig,
        StressRunSpec, StressRunner, StressSeedExecution, StressSeedOutcome, SyntheticCoreRunner,
        parse_seed_range, run_stress_matrix_with_runner,
    };

    struct FlakyRunner {
        counter: AtomicU64,
    }

    impl StressRunner for FlakyRunner {
        fn name(&self) -> &str {
            "flaky-test-runner"
        }

        fn run_seed(&self, spec: &StressRunSpec) -> Result<StressSeedOutcome, String> {
            let call = self.counter.fetch_add(1, Ordering::Relaxed);
            let tag = if spec.seed == 7 {
                format!("flaky:{}:{call}", spec.seed)
            } else {
                format!("stable:{}", spec.seed)
            };
            let layered = LayeredWorldHash::from_layers(
                blake3_hash(tag.as_bytes()),
                blake3_hash(b"p"),
                blake3_hash(b"n"),
                blake3_hash(b"i"),
                blake3_hash(b"r"),
                blake3_hash(b"a"),
            );
            let replay = if spec.record_replay {
                let header = ReplayHeader::new_layered(
                    spec.seed,
                    "0.1.0",
                    &spec.scenario,
                    spec.tick_hz,
                    LayeredWorldHash::default(),
                    30,
                );
                Some(
                    ReplayRecorder::new(header)
                        .finish_layered(spec.ticks.saturating_sub(1), layered)
                        .expect("finish replay"),
                )
            } else {
                None
            };
            Ok(StressSeedOutcome {
                seed: spec.seed,
                survived_ticks: spec.ticks,
                total_ticks: spec.ticks,
                won: true,
                assertion_failed: None,
                final_layered_hash: layered,
                final_world_hash: fold_blake3_to_u64(&layered.world_hash),
                step_percentiles: PerfPercentiles::default(),
                wall_elapsed_us: 10,
                replay,
            })
        }
    }

    struct FaultInjectingRunner;

    impl StressRunner for FaultInjectingRunner {
        fn name(&self) -> &str {
            "fault-injecting-unit-runner"
        }

        fn run_seed(&self, spec: &StressRunSpec) -> Result<StressSeedOutcome, String> {
            let layered = LayeredWorldHash::from_layers(
                blake3_hash(format!("ok:{}", spec.seed).as_bytes()),
                blake3_hash(b"p"),
                blake3_hash(b"n"),
                blake3_hash(b"i"),
                blake3_hash(b"r"),
                blake3_hash(b"a"),
            );
            Ok(StressSeedOutcome {
                seed: spec.seed,
                survived_ticks: spec.ticks,
                total_ticks: spec.ticks,
                won: true,
                assertion_failed: None,
                final_layered_hash: layered,
                final_world_hash: fold_blake3_to_u64(&layered.world_hash),
                step_percentiles: PerfPercentiles::default(),
                wall_elapsed_us: 12,
                replay: None,
            })
        }

        fn run_seed_with_context(
            &self,
            spec: &StressRunSpec,
            _ctx: &SeedExecutionContext,
        ) -> Result<StressSeedExecution, String> {
            let mut exec = StressSeedExecution::from_outcome(self.run_seed(spec)?);
            if spec.seed == 2 {
                exec.status = SeedExecutionStatus::Crashed;
                exec.outcome.won = false;
                exec.outcome.survived_ticks = 15;
                exec.exit_code = Some(101);
                exec.failure_detail = Some(String::from("simulated panic"));
                exec.crash_bundles.push(CollectedCrashBundle {
                    path: String::from("crashes/seed_0000000000000002/crash-bundle/0001-tick-15"),
                    verified: true,
                    panic_summary: Some(String::from("simulated panic")),
                    last_tick: Some(15),
                    tail_replay_path: Some(String::from(
                        "crashes/seed_0000000000000002/crash-bundle/0001-tick-15/tail.replay",
                    )),
                    validation_error: None,
                });
            } else if spec.seed == 3 {
                exec.status = SeedExecutionStatus::TimedOut;
                exec.outcome.won = false;
                exec.outcome.survived_ticks = 0;
                exec.exit_code = None;
                exec.failure_detail = Some(String::from("timed out after 1s"));
            }
            Ok(exec)
        }
    }

    #[test]
    fn seed_range_parsing_supports_exclusive_and_inclusive() {
        assert_eq!(
            parse_seed_range("1..5").expect("exclusive"),
            vec![1, 2, 3, 4]
        );
        assert_eq!(
            parse_seed_range("1..=4").expect("inclusive"),
            vec![1, 2, 3, 4]
        );
        assert!(parse_seed_range("5..5").is_err());
        assert!(parse_seed_range("5..=4").is_err());
    }

    #[test]
    fn parallel_matrix_merge_is_ascending_and_byte_deterministic() {
        let config_a = StressMatrixConfig {
            scenario: String::from(DEFAULT_SYNTHETIC_SCENARIO),
            seeds: vec![9, 3, 1, 5, 3],
            ticks: 60,
            tick_hz: 60,
            entity_count: 16,
            workers: 4,
            checkpoint_interval_ticks: 30,
            verify_determinism: true,
            omit_wall_clock: true,
            repro_dir: None,
            crash_dir: None,
            per_seed_timeout_secs: None,
            runner_contract_version: RUNNER_CONTRACT_VERSION,
        };
        let config_b = StressMatrixConfig {
            workers: 1,
            seeds: vec![1, 5, 9, 3],
            ..config_a.clone()
        };

        let (rep_a, _) =
            run_stress_matrix_with_runner(&config_a, &SyntheticCoreRunner).expect("run a");
        let (rep_b, _) =
            run_stress_matrix_with_runner(&config_b, &SyntheticCoreRunner).expect("run b");

        let ordered_seeds: Vec<u64> = rep_a.seeds.iter().map(|s| s.seed).collect();
        assert_eq!(ordered_seeds, vec![1, 3, 5, 9]);
        assert!(rep_a.determinism_ok);
        assert_eq!(rep_a.matrix_hash, rep_b.matrix_hash);
        assert_eq!(rep_a.seeds.len(), rep_b.seeds.len());
        for (a, b) in rep_a.seeds.iter().zip(rep_b.seeds.iter()) {
            assert_eq!(a.seed, b.seed);
            assert_eq!(a.status, SeedExecutionStatus::Ok);
            assert_eq!(a.survived_ticks, b.survived_ticks);
            assert_eq!(a.won, b.won);
            assert_eq!(a.final_layered_world_hash, b.final_layered_world_hash);
        }

        let (rep_a2, _) =
            run_stress_matrix_with_runner(&config_a, &SyntheticCoreRunner).expect("run a2");
        assert_eq!(rep_a.to_json_string(), rep_a2.to_json_string());

        let baseline = StressBaseline::from_matrix_report(&rep_a);
        let roundtrip =
            StressBaseline::from_json_str(&baseline.to_json_string()).expect("roundtrip baseline");
        assert_eq!(baseline, roundtrip);
        assert!(roundtrip.evaluate(&rep_b).is_ok());
    }

    #[test]
    fn verify_determinism_catches_flaky_runner_and_flags_exact_seed() {
        let flaky = FlakyRunner {
            counter: AtomicU64::new(0),
        };
        let config = StressMatrixConfig {
            scenario: String::from("flaky-case"),
            seeds: vec![2, 7, 11],
            ticks: 20,
            tick_hz: 60,
            entity_count: 8,
            workers: 2,
            checkpoint_interval_ticks: 10,
            verify_determinism: true,
            omit_wall_clock: true,
            repro_dir: None,
            crash_dir: None,
            per_seed_timeout_secs: None,
            runner_contract_version: RUNNER_CONTRACT_VERSION,
        };
        let (report, _) = run_stress_matrix_with_runner(&config, &flaky).expect("flaky run");
        assert!(!report.determinism_ok);
        assert_eq!(report.summary.determinism_failures, 1);
        assert!(report.seeds[0].determinism_ok);
        assert_eq!(report.seeds[0].status, SeedExecutionStatus::Ok);
        assert!(!report.seeds[1].determinism_ok);
        assert_eq!(report.seeds[1].status, SeedExecutionStatus::Desynced);
        assert!(report.seeds[2].determinism_ok);
        assert_eq!(report.seeds[2].status, SeedExecutionStatus::Ok);
    }

    #[test]
    fn fault_isolation_completes_all_seeds_and_preserves_deterministic_report() {
        let config = StressMatrixConfig {
            scenario: String::from("fault-isolation-unit"),
            seeds: vec![4, 2, 1, 3],
            ticks: 40,
            tick_hz: 60,
            entity_count: 8,
            workers: 2,
            checkpoint_interval_ticks: 20,
            verify_determinism: true,
            omit_wall_clock: true,
            repro_dir: None,
            crash_dir: None,
            per_seed_timeout_secs: Some(5),
            runner_contract_version: RUNNER_CONTRACT_VERSION,
        };
        let (rep_a, _) =
            run_stress_matrix_with_runner(&config, &FaultInjectingRunner).expect("run a");
        let (rep_a2, _) = run_stress_matrix_with_runner(
            &StressMatrixConfig {
                seeds: vec![1, 2, 3, 4],
                ..config.clone()
            },
            &FaultInjectingRunner,
        )
        .expect("run a2");
        let (rep_b, _) = run_stress_matrix_with_runner(
            &StressMatrixConfig {
                workers: 1,
                seeds: vec![1, 2, 3, 4],
                ..config
            },
            &FaultInjectingRunner,
        )
        .expect("run b");

        assert_eq!(rep_a.seeds.len(), 4);
        assert_eq!(rep_a.seeds[0].status, SeedExecutionStatus::Ok);
        assert_eq!(rep_a.seeds[1].status, SeedExecutionStatus::Crashed);
        assert_eq!(rep_a.seeds[2].status, SeedExecutionStatus::TimedOut);
        assert_eq!(rep_a.seeds[3].status, SeedExecutionStatus::Ok);
        assert_eq!(rep_a.summary.crashed_seeds, 1);
        assert_eq!(rep_a.summary.timed_out_seeds, 1);
        assert_eq!(rep_a.summary.status_counts.get("ok"), Some(&2));
        assert_eq!(rep_a.summary.status_counts.get("crashed"), Some(&1));
        assert_eq!(rep_a.summary.status_counts.get("timed_out"), Some(&1));
        assert_eq!(rep_a.crash_bundles.len(), 1);
        assert!(rep_a.crash_bundles.contains_key(&2));
        assert_eq!(rep_a.matrix_hash, rep_b.matrix_hash);
        assert_eq!(rep_a.seeds, rep_b.seeds);
        assert_eq!(rep_a.crash_bundles, rep_b.crash_bundles);
        assert_eq!(rep_a.to_json_string(), rep_a2.to_json_string());
    }
}
