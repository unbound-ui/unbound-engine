use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use unbound_engine_core::{Blake3Hasher, PerfPercentiles, hash_to_hex};
use unbound_engine_input::ReplayFile;

use crate::doctor::normalize_display_path;
use crate::json::JsonValue;
use crate::stress::baseline::BaselineEvaluation;
use crate::stress::contract::{
    CollectedCrashBundle, RUNNER_CONTRACT_V1, RUNNER_CONTRACT_V2, SeedExecutionContext,
    SeedExecutionStatus, StressRunSpec, StressRunner, StressSeedExecution,
};
use crate::{EXIT_OK, EXIT_STRESS_DETERMINISM_FAILED, EXIT_STRESS_THRESHOLD_FAILED, HubError};

pub const STRESS_REPORT_JSON_SCHEMA_VERSION: u64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StressMatrixConfig {
    pub scenario: String,
    pub seeds: Vec<u64>,
    pub ticks: u64,
    pub tick_hz: u32,
    pub entity_count: usize,
    pub workers: usize,
    pub checkpoint_interval_ticks: u64,
    pub verify_determinism: bool,
    pub omit_wall_clock: bool,
    pub repro_dir: Option<PathBuf>,
    pub crash_dir: Option<PathBuf>,
    pub per_seed_timeout_secs: Option<u64>,
    pub runner_contract_version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpedReplayRecord {
    pub seed: u64,
    pub reason: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedRunRecord {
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
    pub crash_bundles: Vec<CollectedCrashBundle>,
    pub final_world_hash: u64,
    pub final_layered_world_hash: String,
    pub step_percentiles: PerfPercentiles,
    pub wall_elapsed_us: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StressSummary {
    pub total_seeds: usize,
    pub won_seeds: usize,
    pub win_rate_bps: u64,
    pub min_survived_ticks: u64,
    pub max_survived_ticks: u64,
    pub mean_survived_ticks: u64,
    pub failed_assertion_seeds: usize,
    pub determinism_failures: usize,
    pub crashed_seeds: usize,
    pub timed_out_seeds: usize,
    pub status_counts: BTreeMap<String, usize>,
    pub total_ticks_executed: u64,
    pub total_wall_elapsed_us: u64,
    pub ticks_per_second: u64,
    pub speedup_vs_realtime_x100: u64,
    pub step_percentiles: PerfPercentiles,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StressMatrixReport {
    pub scenario: String,
    pub runner: String,
    pub tick_hz: u32,
    pub ticks_per_seed: u64,
    pub entity_count: usize,
    pub workers: usize,
    pub omit_wall_clock: bool,
    pub determinism_verified: bool,
    pub determinism_ok: bool,
    pub matrix_hash: String,
    pub summary: StressSummary,
    pub dumped_replays: Vec<DumpedReplayRecord>,
    pub crash_bundles: BTreeMap<u64, Vec<CollectedCrashBundle>>,
    pub seeds: Vec<SeedRunRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StressBenchReport {
    pub scenario: String,
    pub runner: String,
    pub tick_hz: u32,
    pub ticks_per_seed: u64,
    pub seed_count: usize,
    pub entity_count: usize,
    pub workers: usize,
    pub omit_wall_clock: bool,
    pub total_ticks_executed: u64,
    pub matrix_hash: String,
    pub wall_elapsed_us: u64,
    pub ticks_per_second: u64,
    pub speedup_vs_realtime_x100: u64,
    pub step_percentiles: PerfPercentiles,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StressCheckReport {
    pub baseline_path: String,
    pub exit_code: u8,
    pub determinism_ok: bool,
    pub thresholds_ok: bool,
    pub determinism_mismatches: Vec<String>,
    pub threshold_violations: Vec<String>,
    pub dumped_replays: Vec<DumpedReplayRecord>,
    pub run: StressMatrixReport,
}

struct SeedExecutionArtifact {
    record: SeedRunRecord,
    final_world_hash_bytes: [u8; 32],
    replay: Option<ReplayFile>,
}

pub fn run_stress_matrix_with_runner(
    config: &StressMatrixConfig,
    runner: &dyn StressRunner,
) -> Result<(StressMatrixReport, Vec<(u64, ReplayFile)>), HubError> {
    let unique_seeds: Vec<u64> = config
        .seeds
        .iter()
        .copied()
        .collect::<BTreeSet<u64>>()
        .into_iter()
        .collect();
    if unique_seeds.is_empty() {
        return Err(HubError::InvalidArguments(String::from(
            "stress run requires at least one seed",
        )));
    }
    if config.ticks == 0 {
        return Err(HubError::InvalidArguments(String::from(
            "stress `--ticks` must be greater than 0",
        )));
    }
    if config.tick_hz == 0 {
        return Err(HubError::InvalidArguments(String::from(
            "stress `--tick-hz` must be greater than 0",
        )));
    }
    if config.entity_count == 0 {
        return Err(HubError::InvalidArguments(String::from(
            "stress `--entities` must be greater than 0",
        )));
    }
    if config.workers == 0 {
        return Err(HubError::InvalidArguments(String::from(
            "stress `--workers` must be greater than 0",
        )));
    }
    if config.per_seed_timeout_secs == Some(0) {
        return Err(HubError::InvalidArguments(String::from(
            "stress `--seed-timeout-secs` must be greater than 0",
        )));
    }
    if config.runner_contract_version != RUNNER_CONTRACT_V1
        && config.runner_contract_version != RUNNER_CONTRACT_V2
    {
        return Err(HubError::InvalidArguments(format!(
            "stress `--runner-contract-version` must be {RUNNER_CONTRACT_V1} or {RUNNER_CONTRACT_V2}, got {}",
            config.runner_contract_version
        )));
    }

    let effective_workers = config.workers.min(unique_seeds.len());
    let record_replay = config.repro_dir.is_some();
    let matrix_start = Instant::now();

    let next_index = AtomicUsize::new(0);
    let slots: Mutex<Vec<Option<Result<SeedExecutionArtifact, String>>>> =
        Mutex::new((0..unique_seeds.len()).map(|_| None).collect());

    std::thread::scope(|scope| {
        for _ in 0..effective_workers {
            let next_ref = &next_index;
            let slots_ref = &slots;
            let seeds_ref = &unique_seeds;
            scope.spawn(move || {
                loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    if idx >= seeds_ref.len() {
                        break;
                    }
                    let seed = seeds_ref[idx];
                    let res = execute_single_seed(seed, config, runner, record_replay);
                    if let Ok(mut guard) = slots_ref.lock() {
                        guard[idx] = Some(res);
                    }
                }
            });
        }
    });

    if let Some(repro_dir) = &config.repro_dir {
        let staging_dir = repro_dir.join(".staging");
        let _ = fs::remove_dir(&staging_dir);
    }

    let total_wall_elapsed_us =
        u64::try_from(matrix_start.elapsed().as_micros()).unwrap_or(u64::MAX);

    let collected = slots
        .into_inner()
        .map_err(|_| HubError::StressExecutionFailed {
            code: "WORKER_POISONED",
            report: String::from("stress worker pool lock poisoned"),
            is_io: false,
        })?;

    let mut seeds = Vec::with_capacity(unique_seeds.len());
    let mut replays_by_seed = Vec::new();
    let mut dumped_replays = Vec::new();
    let mut crash_bundles_by_seed: BTreeMap<u64, Vec<CollectedCrashBundle>> = BTreeMap::new();
    let mut matrix_hasher = Blake3Hasher::new();
    matrix_hasher.write_bytes(b"unbound-engine-hub:stress-matrix:v1");
    matrix_hasher.write_str(&config.scenario);
    matrix_hasher.write_u64(config.ticks);
    matrix_hasher.write_u32(config.tick_hz);

    let mut won_seeds = 0_usize;
    let mut failed_assertion_seeds = 0_usize;
    let mut determinism_failures = 0_usize;
    let mut crashed_seeds = 0_usize;
    let mut timed_out_seeds = 0_usize;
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
    let mut min_survived = u64::MAX;
    let mut max_survived = 0_u64;
    let mut sum_survived = 0_u128;
    let mut total_ticks_executed = 0_u64;

    let mut p50_samples = Vec::with_capacity(unique_seeds.len());
    let mut p95_samples = Vec::with_capacity(unique_seeds.len());
    let mut p99_samples = Vec::with_capacity(unique_seeds.len());
    let mut max_step_us = 0_u64;
    let mut total_step_samples = 0_usize;

    for (idx, maybe_res) in collected.into_iter().enumerate() {
        let seed = unique_seeds[idx];
        let mut artifact = match maybe_res {
            Some(Ok(art)) => art,
            Some(Err(message)) => {
                return Err(HubError::StressExecutionFailed {
                    code: "RUNNER_FAILED",
                    report: format!("stress runner failed on seed {seed}: {message}"),
                    is_io: false,
                });
            }
            None => {
                return Err(HubError::StressExecutionFailed {
                    code: "MISSING_SEED_RESULT",
                    report: format!("stress worker did not produce a result for seed {seed}"),
                    is_io: false,
                });
            }
        };

        matrix_hasher.write_u64(artifact.record.seed);
        matrix_hasher.write_bytes(&artifact.final_world_hash_bytes);

        if artifact.record.won {
            won_seeds += 1;
        }
        if artifact.record.assertion_failed.is_some() {
            failed_assertion_seeds += 1;
        }
        if !artifact.record.determinism_ok {
            determinism_failures += 1;
        }
        match artifact.record.status {
            SeedExecutionStatus::Crashed => crashed_seeds += 1,
            SeedExecutionStatus::TimedOut => timed_out_seeds += 1,
            SeedExecutionStatus::Ok
            | SeedExecutionStatus::AssertionFailed
            | SeedExecutionStatus::Desynced => {}
        }
        *status_counts
            .entry(String::from(artifact.record.status.as_str()))
            .or_insert(0) += 1;

        min_survived = min_survived.min(artifact.record.survived_ticks);
        max_survived = max_survived.max(artifact.record.survived_ticks);
        sum_survived += u128::from(artifact.record.survived_ticks);
        total_ticks_executed = total_ticks_executed.saturating_add(artifact.record.survived_ticks);

        p50_samples.push(artifact.record.step_percentiles.p50_us);
        p95_samples.push(artifact.record.step_percentiles.p95_us);
        p99_samples.push(artifact.record.step_percentiles.p99_us);
        max_step_us = max_step_us.max(artifact.record.step_percentiles.max_us);
        total_step_samples =
            total_step_samples.saturating_add(artifact.record.step_percentiles.sample_count);

        if let Some(dir) = &config.repro_dir {
            let reason = match artifact.record.status {
                SeedExecutionStatus::Desynced => Some("desync"),
                SeedExecutionStatus::Crashed => Some("crash"),
                SeedExecutionStatus::TimedOut => Some("timeout"),
                SeedExecutionStatus::AssertionFailed => Some("assertion"),
                SeedExecutionStatus::Ok => None,
            };
            if let (Some(reason), Some(replay)) = (reason, artifact.replay.as_ref()) {
                let dumped = dump_replay_for_seed(dir, seed, reason, replay)?;
                artifact.record.replay_path = Some(dumped.path.clone());
                dumped_replays.push(dumped);
            }
        }

        if !artifact.record.crash_bundles.is_empty() {
            crash_bundles_by_seed.insert(seed, artifact.record.crash_bundles.clone());
        }

        if let Some(replay) = artifact.replay {
            replays_by_seed.push((seed, replay));
        }
        seeds.push(artifact.record);
    }

    let total_seeds = seeds.len();
    let win_rate_bps = ((won_seeds as u128) * 10_000 / (total_seeds as u128)) as u64;
    let mean_survived_ticks = (sum_survived / (total_seeds as u128)) as u64;
    let (ticks_per_second, speedup_vs_realtime_x100) =
        compute_throughput_metrics(total_ticks_executed, total_wall_elapsed_us, config.tick_hz);

    p50_samples.sort_unstable();
    p95_samples.sort_unstable();
    p99_samples.sort_unstable();
    let step_percentiles = PerfPercentiles {
        sample_count: total_step_samples,
        p50_us: percentile_from_sorted(&p50_samples, 50),
        p95_us: percentile_from_sorted(&p95_samples, 95),
        p99_us: percentile_from_sorted(&p99_samples, 99),
        max_us: max_step_us,
    };

    let summary = StressSummary {
        total_seeds,
        won_seeds,
        win_rate_bps,
        min_survived_ticks: if total_seeds == 0 { 0 } else { min_survived },
        max_survived_ticks: max_survived,
        mean_survived_ticks,
        failed_assertion_seeds,
        determinism_failures,
        crashed_seeds,
        timed_out_seeds,
        status_counts,
        total_ticks_executed,
        total_wall_elapsed_us,
        ticks_per_second,
        speedup_vs_realtime_x100,
        step_percentiles,
    };

    let report = StressMatrixReport {
        scenario: config.scenario.clone(),
        runner: runner.name().to_owned(),
        tick_hz: config.tick_hz,
        ticks_per_seed: config.ticks,
        entity_count: config.entity_count,
        workers: effective_workers,
        omit_wall_clock: config.omit_wall_clock,
        determinism_verified: config.verify_determinism,
        determinism_ok: determinism_failures == 0,
        matrix_hash: hash_to_hex(&matrix_hasher.finalize()),
        summary,
        dumped_replays,
        crash_bundles: crash_bundles_by_seed,
        seeds,
    };

    Ok((report, replays_by_seed))
}

pub fn dump_replay_for_seed(
    dir: &Path,
    seed: u64,
    reason: &str,
    replay: &ReplayFile,
) -> Result<DumpedReplayRecord, HubError> {
    fs::create_dir_all(dir).map_err(|err| HubError::Io {
        path: normalize_display_path(dir),
        message: err.to_string(),
    })?;
    let file_name = format!("seed_{seed:016x}_{reason}.replay");
    let target = dir.join(file_name);
    let bytes = replay.to_bytes();
    fs::write(&target, bytes).map_err(|err| HubError::Io {
        path: normalize_display_path(&target),
        message: err.to_string(),
    })?;
    Ok(DumpedReplayRecord {
        seed,
        reason: reason.to_owned(),
        path: normalize_display_path(&target),
    })
}

fn execute_single_seed(
    seed: u64,
    config: &StressMatrixConfig,
    runner: &dyn StressRunner,
    record_replay: bool,
) -> Result<SeedExecutionArtifact, String> {
    let spec = StressRunSpec {
        seed,
        ticks: config.ticks,
        tick_hz: config.tick_hz,
        entity_count: config.entity_count,
        checkpoint_interval_ticks: config.checkpoint_interval_ticks,
        record_replay,
        scenario: config.scenario.clone(),
    };

    let staging_replay = if record_replay {
        config.repro_dir.as_ref().map(|dir| {
            dir.join(".staging")
                .join(format!("seed_{seed:016x}.replay"))
        })
    } else {
        None
    };

    let seed_crash_dir = if let Some(dir) = &config.crash_dir {
        Some(dir.join(format!("seed_{seed:016x}")))
    } else {
        config
            .repro_dir
            .as_ref()
            .map(|dir| dir.join("crashes").join(format!("seed_{seed:016x}")))
    };

    let ctx = SeedExecutionContext {
        replay_out: staging_replay.clone(),
        crash_dir: seed_crash_dir.clone(),
        timeout_secs: config.per_seed_timeout_secs,
        contract_version: Some(config.runner_contract_version),
    };

    let first: StressSeedExecution = runner.run_seed_with_context(&spec, &ctx)?;

    if let Some(staging_path) = &staging_replay {
        let _ = fs::remove_file(staging_path);
    }

    let mut status = first.status;
    let mut exit_code = first.exit_code;
    let mut signal = first.signal;
    let mut failure_detail = first.failure_detail;
    let mut crash_bundles = first.crash_bundles;

    let determinism_ok = if first.status.is_fault() {
        true
    } else if config.verify_determinism {
        let verify_spec = StressRunSpec {
            record_replay: false,
            ..spec
        };
        let verify_crash_dir = seed_crash_dir
            .as_ref()
            .map(|dir| dir.with_file_name(format!("seed_{seed:016x}_verify")));
        let verify_ctx = SeedExecutionContext {
            replay_out: None,
            crash_dir: verify_crash_dir.clone(),
            timeout_secs: config.per_seed_timeout_secs,
            contract_version: Some(config.runner_contract_version),
        };
        let second = runner.run_seed_with_context(&verify_spec, &verify_ctx)?;
        if let Some(dir) = &verify_crash_dir
            && second.crash_bundles.is_empty()
        {
            let _ = fs::remove_dir(dir);
        }
        if second.status.is_fault() {
            status = second.status;
            exit_code = second.exit_code;
            signal = second.signal;
            failure_detail = second.failure_detail;
            crash_bundles.extend(second.crash_bundles);
            true
        } else {
            let det = first.outcome.final_layered_hash == second.outcome.final_layered_hash
                && first.outcome.survived_ticks == second.outcome.survived_ticks
                && first.outcome.won == second.outcome.won
                && first.outcome.assertion_failed == second.outcome.assertion_failed;
            if !det {
                status = SeedExecutionStatus::Desynced;
            }
            det
        }
    } else {
        true
    };

    if let Some(dir) = &seed_crash_dir
        && crash_bundles.is_empty()
    {
        let _ = fs::remove_dir(dir);
    }

    let record = SeedRunRecord {
        seed: first.outcome.seed,
        status,
        survived_ticks: first.outcome.survived_ticks,
        total_ticks: first.outcome.total_ticks,
        won: first.outcome.won,
        assertion_failed: first.outcome.assertion_failed,
        determinism_ok,
        exit_code,
        signal,
        failure_detail,
        replay_path: None,
        crash_bundles,
        final_world_hash: first.outcome.final_world_hash,
        final_layered_world_hash: first.outcome.final_layered_hash.world_hash_hex(),
        step_percentiles: first.outcome.step_percentiles,
        wall_elapsed_us: first.outcome.wall_elapsed_us,
    };

    Ok(SeedExecutionArtifact {
        record,
        final_world_hash_bytes: first.outcome.final_layered_hash.world_hash,
        replay: first.outcome.replay,
    })
}

fn compute_throughput_metrics(total_ticks: u64, wall_elapsed_us: u64, tick_hz: u32) -> (u64, u64) {
    let effective_us = u128::from(wall_elapsed_us.max(1));
    let tps = (u128::from(total_ticks) * 1_000_000) / effective_us;
    let hz = u128::from(tick_hz.max(1));
    let speedup_x100 = (tps * 100) / hz;
    (
        u64::try_from(tps).unwrap_or(u64::MAX),
        u64::try_from(speedup_x100).unwrap_or(u64::MAX),
    )
}

fn percentile_from_sorted(sorted: &[u64], pct: usize) -> u64 {
    let count = sorted.len();
    if count == 0 {
        return 0;
    }
    let rank = ((count as u128) * (pct as u128)).div_ceil(100) as usize;
    let idx = rank.saturating_sub(1).min(count - 1);
    sorted[idx]
}

impl StressMatrixReport {
    #[must_use]
    pub const fn has_seed_faults(&self) -> bool {
        self.summary.crashed_seeds > 0 || self.summary.timed_out_seeds > 0
    }

    #[must_use]
    pub fn status_str(&self) -> &'static str {
        if !self.determinism_ok {
            "determinism_failed"
        } else if self.summary.crashed_seeds > 0 {
            "crashed"
        } else if self.summary.timed_out_seeds > 0 {
            "timed_out"
        } else if self.summary.failed_assertion_seeds > 0 {
            "assertion_failed"
        } else {
            "ok"
        }
    }

    #[must_use]
    pub fn to_bench_report(&self) -> StressBenchReport {
        StressBenchReport {
            scenario: self.scenario.clone(),
            runner: self.runner.clone(),
            tick_hz: self.tick_hz,
            ticks_per_seed: self.ticks_per_seed,
            seed_count: self.summary.total_seeds,
            entity_count: self.entity_count,
            workers: self.workers,
            omit_wall_clock: self.omit_wall_clock,
            total_ticks_executed: self.summary.total_ticks_executed,
            matrix_hash: self.matrix_hash.clone(),
            wall_elapsed_us: self.summary.total_wall_elapsed_us,
            ticks_per_second: self.summary.ticks_per_second,
            speedup_vs_realtime_x100: self.summary.speedup_vs_realtime_x100,
            step_percentiles: self.summary.step_percentiles,
        }
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = self.status_str();
        let win_pct_whole = self.summary.win_rate_bps / 100;
        let win_pct_frac = self.summary.win_rate_bps % 100;
        let mut lines = vec![
            format!(
                "stress run: status={status} scenario={} runner={} seeds={} ticks={} workers={} determinism_ok={}",
                self.scenario,
                self.runner,
                self.summary.total_seeds,
                self.ticks_per_seed,
                self.workers,
                self.determinism_ok
            ),
            format!(
                "win_rate: {win_pct_whole}.{win_pct_frac:02}% ({}/{}) mean_survived_ticks={} min={} max={}",
                self.summary.won_seeds,
                self.summary.total_seeds,
                self.summary.mean_survived_ticks,
                self.summary.min_survived_ticks,
                self.summary.max_survived_ticks
            ),
            format!("matrix_hash: {}", self.matrix_hash),
            format!(
                "failures: assertions={} determinism={} crashed={} timed_out={}",
                self.summary.failed_assertion_seeds,
                self.summary.determinism_failures,
                self.summary.crashed_seeds,
                self.summary.timed_out_seeds
            ),
        ];

        if self.omit_wall_clock {
            lines.push(String::from("timing: omitted (--omit-wall-clock)"));
        } else {
            let speed_whole = self.summary.speedup_vs_realtime_x100 / 100;
            let speed_frac = self.summary.speedup_vs_realtime_x100 % 100;
            lines.push(format!(
                "throughput: total_ticks={} wall_us={} tps={} speedup={speed_whole}.{speed_frac:02}x p50_us={} p95_us={} p99_us={} max_us={}",
                self.summary.total_ticks_executed,
                self.summary.total_wall_elapsed_us,
                self.summary.ticks_per_second,
                self.summary.step_percentiles.p50_us,
                self.summary.step_percentiles.p95_us,
                self.summary.step_percentiles.p99_us,
                self.summary.step_percentiles.max_us
            ));
        }

        for seed in &self.seeds {
            let assertion = seed.assertion_failed.as_deref().unwrap_or("none");
            lines.push(format!(
                "  - seed={} status={} won={} survived={}/{} det={} assertion={} crash_bundles={} hash={}..",
                seed.seed,
                seed.status.as_str(),
                seed.won,
                seed.survived_ticks,
                seed.total_ticks,
                seed.determinism_ok,
                assertion,
                seed.crash_bundles.len(),
                &seed.final_layered_world_hash[..16]
            ));
        }

        for dump in &self.dumped_replays {
            lines.push(format!(
                "repro_replay: seed={} reason={} path={}",
                dump.seed, dump.reason, dump.path
            ));
        }

        for (seed, bundles) in &self.crash_bundles {
            for bundle in bundles {
                lines.push(format!(
                    "crash_bundle: seed={} verified={} path={}",
                    seed, bundle.verified, bundle.path
                ));
            }
        }

        lines.join("\n")
    }

    #[must_use]
    pub(crate) fn to_json_value(&self) -> JsonValue {
        let status = self.status_str();
        let status_counts_json = JsonValue::object(
            self.summary
                .status_counts
                .iter()
                .map(|(k, v)| (k.clone(), JsonValue::usize(*v))),
        );

        let summary_json = JsonValue::object([
            (
                "crashed_seeds",
                JsonValue::usize(self.summary.crashed_seeds),
            ),
            (
                "determinism_failures",
                JsonValue::usize(self.summary.determinism_failures),
            ),
            (
                "failed_assertion_seeds",
                JsonValue::usize(self.summary.failed_assertion_seeds),
            ),
            (
                "max_step_us",
                optional_timing(self.omit_wall_clock, self.summary.step_percentiles.max_us),
            ),
            (
                "max_survived_ticks",
                JsonValue::U64(self.summary.max_survived_ticks),
            ),
            (
                "mean_survived_ticks",
                JsonValue::U64(self.summary.mean_survived_ticks),
            ),
            (
                "min_survived_ticks",
                JsonValue::U64(self.summary.min_survived_ticks),
            ),
            (
                "p50_step_us",
                optional_timing(self.omit_wall_clock, self.summary.step_percentiles.p50_us),
            ),
            (
                "p95_step_us",
                optional_timing(self.omit_wall_clock, self.summary.step_percentiles.p95_us),
            ),
            (
                "p99_step_us",
                optional_timing(self.omit_wall_clock, self.summary.step_percentiles.p99_us),
            ),
            (
                "speedup_vs_realtime_x100",
                optional_timing(self.omit_wall_clock, self.summary.speedup_vs_realtime_x100),
            ),
            ("status_counts", status_counts_json),
            (
                "ticks_per_second",
                optional_timing(self.omit_wall_clock, self.summary.ticks_per_second),
            ),
            (
                "timed_out_seeds",
                JsonValue::usize(self.summary.timed_out_seeds),
            ),
            ("total_seeds", JsonValue::usize(self.summary.total_seeds)),
            (
                "total_ticks_executed",
                JsonValue::U64(self.summary.total_ticks_executed),
            ),
            (
                "total_wall_elapsed_us",
                optional_timing(self.omit_wall_clock, self.summary.total_wall_elapsed_us),
            ),
            ("win_rate_bps", JsonValue::U64(self.summary.win_rate_bps)),
            ("won_seeds", JsonValue::usize(self.summary.won_seeds)),
        ]);

        let seeds_json = self
            .seeds
            .iter()
            .map(|entry| {
                let bundles_json = entry
                    .crash_bundles
                    .iter()
                    .map(crash_bundle_to_json)
                    .collect();
                JsonValue::object([
                    (
                        "assertion_failed",
                        entry
                            .assertion_failed
                            .as_ref()
                            .map_or(JsonValue::Null, JsonValue::string),
                    ),
                    ("crash_bundles", JsonValue::Array(bundles_json)),
                    ("determinism_ok", JsonValue::Bool(entry.determinism_ok)),
                    (
                        "exit_code",
                        entry
                            .exit_code
                            .map_or(JsonValue::Null, |code| JsonValue::I64(i64::from(code))),
                    ),
                    (
                        "failure_detail",
                        entry
                            .failure_detail
                            .as_ref()
                            .map_or(JsonValue::Null, JsonValue::string),
                    ),
                    (
                        "final_layered_world_hash",
                        JsonValue::string(&entry.final_layered_world_hash),
                    ),
                    (
                        "final_world_hash",
                        JsonValue::string(format!("0x{:016x}", entry.final_world_hash)),
                    ),
                    (
                        "p95_step_us",
                        optional_timing(self.omit_wall_clock, entry.step_percentiles.p95_us),
                    ),
                    (
                        "replay_path",
                        entry
                            .replay_path
                            .as_ref()
                            .map_or(JsonValue::Null, JsonValue::string),
                    ),
                    ("seed", JsonValue::U64(entry.seed)),
                    (
                        "signal",
                        entry
                            .signal
                            .map_or(JsonValue::Null, |sig| JsonValue::I64(i64::from(sig))),
                    ),
                    ("status", JsonValue::string(entry.status.as_str())),
                    ("survived_ticks", JsonValue::U64(entry.survived_ticks)),
                    ("total_ticks", JsonValue::U64(entry.total_ticks)),
                    (
                        "wall_elapsed_us",
                        optional_timing(self.omit_wall_clock, entry.wall_elapsed_us),
                    ),
                    ("won", JsonValue::Bool(entry.won)),
                ])
            })
            .collect();

        let dumped_json = dumped_replays_to_json(&self.dumped_replays);
        let crash_bundles_json =
            JsonValue::object(self.crash_bundles.iter().map(|(seed, list)| {
                (
                    seed.to_string(),
                    JsonValue::Array(list.iter().map(crash_bundle_to_json).collect()),
                )
            }));

        JsonValue::object([
            ("command", JsonValue::string("stress run")),
            ("crash_bundles", crash_bundles_json),
            ("determinism_ok", JsonValue::Bool(self.determinism_ok)),
            (
                "determinism_verified",
                JsonValue::Bool(self.determinism_verified),
            ),
            ("dumped_replays", JsonValue::Array(dumped_json)),
            ("entity_count", JsonValue::usize(self.entity_count)),
            ("matrix_hash", JsonValue::string(&self.matrix_hash)),
            ("omit_wall_clock", JsonValue::Bool(self.omit_wall_clock)),
            ("runner", JsonValue::string(&self.runner)),
            ("scenario", JsonValue::string(&self.scenario)),
            (
                "schema_version",
                JsonValue::U64(STRESS_REPORT_JSON_SCHEMA_VERSION),
            ),
            ("seeds", JsonValue::Array(seeds_json)),
            ("status", JsonValue::string(status)),
            ("summary", summary_json),
            ("tick_hz", JsonValue::U64(u64::from(self.tick_hz))),
            ("ticks_per_seed", JsonValue::U64(self.ticks_per_seed)),
            ("workers", JsonValue::usize(self.workers)),
        ])
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_pretty_string()
    }
}

impl StressBenchReport {
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut lines = vec![
            format!(
                "stress bench: status=ok scenario={} runner={} seeds={} ticks={} entities={} workers={}",
                self.scenario,
                self.runner,
                self.seed_count,
                self.ticks_per_seed,
                self.entity_count,
                self.workers
            ),
            format!("total_ticks_executed: {}", self.total_ticks_executed),
            format!("matrix_hash: {}", self.matrix_hash),
        ];
        if self.omit_wall_clock {
            lines.push(String::from("timing: omitted (--omit-wall-clock)"));
        } else {
            let speed_whole = self.speedup_vs_realtime_x100 / 100;
            let speed_frac = self.speedup_vs_realtime_x100 % 100;
            lines.push(format!(
                "wall_elapsed_us: {} ticks_per_second: {} speedup: {speed_whole}.{speed_frac:02}x",
                self.wall_elapsed_us, self.ticks_per_second
            ));
            lines.push(format!(
                "step_percentiles_us: p50={} p95={} p99={} max={}",
                self.step_percentiles.p50_us,
                self.step_percentiles.p95_us,
                self.step_percentiles.p99_us,
                self.step_percentiles.max_us
            ));
        }
        lines.join("\n")
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let step_json = if self.omit_wall_clock {
            JsonValue::Null
        } else {
            JsonValue::object([
                ("max_us", JsonValue::U64(self.step_percentiles.max_us)),
                ("p50_us", JsonValue::U64(self.step_percentiles.p50_us)),
                ("p95_us", JsonValue::U64(self.step_percentiles.p95_us)),
                ("p99_us", JsonValue::U64(self.step_percentiles.p99_us)),
                (
                    "sample_count",
                    JsonValue::usize(self.step_percentiles.sample_count),
                ),
            ])
        };

        JsonValue::object([
            ("command", JsonValue::string("stress bench")),
            ("entity_count", JsonValue::usize(self.entity_count)),
            ("matrix_hash", JsonValue::string(&self.matrix_hash)),
            ("omit_wall_clock", JsonValue::Bool(self.omit_wall_clock)),
            ("runner", JsonValue::string(&self.runner)),
            ("scenario", JsonValue::string(&self.scenario)),
            (
                "schema_version",
                JsonValue::U64(STRESS_REPORT_JSON_SCHEMA_VERSION),
            ),
            ("seed_count", JsonValue::usize(self.seed_count)),
            (
                "speedup_vs_realtime_x100",
                optional_timing(self.omit_wall_clock, self.speedup_vs_realtime_x100),
            ),
            ("status", JsonValue::string("ok")),
            ("step_percentiles", step_json),
            ("tick_hz", JsonValue::U64(u64::from(self.tick_hz))),
            ("ticks_per_seed", JsonValue::U64(self.ticks_per_seed)),
            (
                "ticks_per_second",
                optional_timing(self.omit_wall_clock, self.ticks_per_second),
            ),
            (
                "total_ticks_executed",
                JsonValue::U64(self.total_ticks_executed),
            ),
            (
                "wall_elapsed_us",
                optional_timing(self.omit_wall_clock, self.wall_elapsed_us),
            ),
            ("workers", JsonValue::usize(self.workers)),
        ])
        .to_pretty_string()
    }
}

impl StressCheckReport {
    #[must_use]
    pub fn from_evaluation(
        baseline_path: String,
        run: StressMatrixReport,
        eval: BaselineEvaluation,
        extra_dumped: Vec<DumpedReplayRecord>,
    ) -> Self {
        let mut dumped_replays = run.dumped_replays.clone();
        for item in extra_dumped {
            if !dumped_replays
                .iter()
                .any(|existing| existing.path == item.path)
            {
                dumped_replays.push(item);
            }
        }
        dumped_replays.sort_by(|a, b| (a.seed, a.path.as_str()).cmp(&(b.seed, b.path.as_str())));

        let determinism_ok = eval.is_determinism_ok();
        let thresholds_ok = eval.is_thresholds_ok();
        let exit_code = if !determinism_ok {
            EXIT_STRESS_DETERMINISM_FAILED
        } else if !thresholds_ok {
            EXIT_STRESS_THRESHOLD_FAILED
        } else {
            EXIT_OK
        };

        Self {
            baseline_path,
            exit_code,
            determinism_ok,
            thresholds_ok,
            determinism_mismatches: eval.determinism_mismatches,
            threshold_violations: eval.threshold_violations,
            dumped_replays,
            run,
        }
    }

    #[must_use]
    pub fn status_str(&self) -> &'static str {
        if !self.determinism_ok {
            "determinism_failed"
        } else if !self.thresholds_ok {
            "threshold_failed"
        } else {
            "ok"
        }
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut lines = vec![
            format!(
                "stress check: status={} exit_code={} baseline={} determinism_ok={} thresholds_ok={}",
                self.status_str(),
                self.exit_code,
                self.baseline_path,
                self.determinism_ok,
                self.thresholds_ok
            ),
            format!("matrix_hash: {}", self.run.matrix_hash),
        ];
        for mismatch in &self.determinism_mismatches {
            lines.push(format!("  - [determinism] {mismatch}"));
        }
        for violation in &self.threshold_violations {
            lines.push(format!("  - [threshold] {violation}"));
        }
        for dump in &self.dumped_replays {
            lines.push(format!(
                "repro_replay: seed={} reason={} path={}",
                dump.seed, dump.reason, dump.path
            ));
        }
        lines.join("\n")
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let det_json = self
            .determinism_mismatches
            .iter()
            .map(JsonValue::string)
            .collect();
        let thresh_json = self
            .threshold_violations
            .iter()
            .map(JsonValue::string)
            .collect();
        let dumped_json = dumped_replays_to_json(&self.dumped_replays);

        JsonValue::object([
            ("baseline_path", JsonValue::string(&self.baseline_path)),
            ("command", JsonValue::string("stress check")),
            ("determinism_mismatches", JsonValue::Array(det_json)),
            ("determinism_ok", JsonValue::Bool(self.determinism_ok)),
            ("dumped_replays", JsonValue::Array(dumped_json)),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code))),
            ("matrix_hash", JsonValue::string(&self.run.matrix_hash)),
            ("run", self.run.to_json_value()),
            (
                "schema_version",
                JsonValue::U64(STRESS_REPORT_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string(self.status_str())),
            ("threshold_violations", JsonValue::Array(thresh_json)),
            ("thresholds_ok", JsonValue::Bool(self.thresholds_ok)),
        ])
        .to_pretty_string()
    }
}

fn optional_timing(omit: bool, value: u64) -> JsonValue {
    if omit {
        JsonValue::Null
    } else {
        JsonValue::U64(value)
    }
}

fn dumped_replays_to_json(replays: &[DumpedReplayRecord]) -> Vec<JsonValue> {
    replays
        .iter()
        .map(|item| {
            JsonValue::object([
                ("path", JsonValue::string(&item.path)),
                ("reason", JsonValue::string(&item.reason)),
                ("seed", JsonValue::U64(item.seed)),
            ])
        })
        .collect()
}

fn crash_bundle_to_json(bundle: &CollectedCrashBundle) -> JsonValue {
    JsonValue::object([
        (
            "last_tick",
            bundle.last_tick.map_or(JsonValue::Null, JsonValue::U64),
        ),
        (
            "panic_summary",
            bundle
                .panic_summary
                .as_ref()
                .map_or(JsonValue::Null, JsonValue::string),
        ),
        ("path", JsonValue::string(&bundle.path)),
        (
            "tail_replay_path",
            bundle
                .tail_replay_path
                .as_ref()
                .map_or(JsonValue::Null, JsonValue::string),
        ),
        (
            "validation_error",
            bundle
                .validation_error
                .as_ref()
                .map_or(JsonValue::Null, JsonValue::string),
        ),
        ("verified", JsonValue::Bool(bundle.verified)),
    ])
}
