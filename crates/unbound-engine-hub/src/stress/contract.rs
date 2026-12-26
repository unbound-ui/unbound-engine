use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use unbound_engine_core::{LayeredWorldHash, PerfPercentiles, blake3_hash, hex_to_hash};
use unbound_engine_input::{ReplayFile, ReplayHeader, ReplayRecorder, fold_blake3_to_u64};

use crate::crash_inspect::{CRASH_DIAGNOSTIC_FILE_NAME, inspect_crash_bundle};
use crate::doctor::normalize_display_path;
use crate::json::ParsedJson;
use crate::replay_diff::MAX_REPLAY_FILE_BYTES;

pub const RUNNER_CONTRACT_V1: u64 = 1;
pub const RUNNER_CONTRACT_V2: u64 = 2;
pub const RUNNER_CONTRACT_VERSION: u64 = RUNNER_CONTRACT_V2;
pub const CRASH_BUNDLE_DIR_NAME: &str = "crash-bundle";

const MAX_FAILURE_STDERR_BYTES: usize = 512;
const TIMEOUT_POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SeedExecutionStatus {
    Ok,
    AssertionFailed,
    Desynced,
    Crashed,
    TimedOut,
}

impl SeedExecutionStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::AssertionFailed => "assertion_failed",
            Self::Desynced => "desynced",
            Self::Crashed => "crashed",
            Self::TimedOut => "timed_out",
        }
    }

    #[must_use]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ok)
    }

    #[must_use]
    pub const fn is_fault(self) -> bool {
        matches!(self, Self::Crashed | Self::TimedOut)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectedCrashBundle {
    pub path: String,
    pub verified: bool,
    pub panic_summary: Option<String>,
    pub last_tick: Option<u64>,
    pub tail_replay_path: Option<String>,
    pub validation_error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeedExecutionContext {
    pub replay_out: Option<PathBuf>,
    pub crash_dir: Option<PathBuf>,
    pub timeout_secs: Option<u64>,
    pub contract_version: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StressRunSpec {
    pub seed: u64,
    pub ticks: u64,
    pub tick_hz: u32,
    pub entity_count: usize,
    pub checkpoint_interval_ticks: u64,
    pub record_replay: bool,
    pub scenario: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StressSeedOutcome {
    pub seed: u64,
    pub survived_ticks: u64,
    pub total_ticks: u64,
    pub won: bool,
    pub assertion_failed: Option<String>,
    pub final_layered_hash: LayeredWorldHash,
    pub final_world_hash: u64,
    pub step_percentiles: PerfPercentiles,
    pub wall_elapsed_us: u64,
    pub replay: Option<ReplayFile>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StressSeedExecution {
    pub status: SeedExecutionStatus,
    pub outcome: StressSeedOutcome,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub failure_detail: Option<String>,
    pub replay_path: Option<String>,
    pub replay_verified: bool,
    pub crash_bundles: Vec<CollectedCrashBundle>,
}

impl StressSeedExecution {
    #[must_use]
    pub fn from_outcome(outcome: StressSeedOutcome) -> Self {
        let status = if outcome.assertion_failed.is_some() {
            SeedExecutionStatus::AssertionFailed
        } else {
            SeedExecutionStatus::Ok
        };
        let replay_verified = outcome.replay.is_some();
        Self {
            status,
            outcome,
            exit_code: Some(0),
            signal: None,
            failure_detail: None,
            replay_path: None,
            replay_verified,
            crash_bundles: Vec::new(),
        }
    }
}

pub trait StressRunner: Send + Sync {
    fn name(&self) -> &str;

    fn run_seed(&self, spec: &StressRunSpec) -> Result<StressSeedOutcome, String>;

    fn run_seed_with_context(
        &self,
        spec: &StressRunSpec,
        _ctx: &SeedExecutionContext,
    ) -> Result<StressSeedExecution, String> {
        self.run_seed(spec).map(StressSeedExecution::from_outcome)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalCommandRunner {
    pub program: String,
    pub extra_args: Vec<String>,
    pub contract_version: u64,
}

impl ExternalCommandRunner {
    pub fn parse_command_line(raw: &str) -> Result<Self, String> {
        let parts: Vec<String> = raw.split_whitespace().map(ToOwned::to_owned).collect();
        let Some((program, rest)) = parts.split_first() else {
            return Err(String::from("runner command must not be empty"));
        };
        Ok(Self {
            program: program.clone(),
            extra_args: rest.to_vec(),
            contract_version: RUNNER_CONTRACT_VERSION,
        })
    }

    #[must_use]
    pub fn with_contract_version(mut self, version: u64) -> Self {
        self.contract_version = version;
        self
    }
}

impl StressRunner for ExternalCommandRunner {
    fn name(&self) -> &str {
        &self.program
    }

    fn run_seed(&self, spec: &StressRunSpec) -> Result<StressSeedOutcome, String> {
        let execution = self.run_seed_with_context(spec, &SeedExecutionContext::default())?;
        if execution.status.is_fault() {
            return Err(execution.failure_detail.unwrap_or_else(|| {
                format!(
                    "external runner `{}` failed with status {}",
                    self.program,
                    execution.status.as_str()
                )
            }));
        }
        Ok(execution.outcome)
    }

    fn run_seed_with_context(
        &self,
        spec: &StressRunSpec,
        ctx: &SeedExecutionContext,
    ) -> Result<StressSeedExecution, String> {
        let effective_version = ctx.contract_version.unwrap_or(self.contract_version);
        if effective_version != RUNNER_CONTRACT_V1 && effective_version != RUNNER_CONTRACT_V2 {
            return Err(format!(
                "unsupported Runner Contract version {effective_version} (supported: {RUNNER_CONTRACT_V1}..={RUNNER_CONTRACT_V2})"
            ));
        }

        if effective_version >= RUNNER_CONTRACT_V2 {
            if let Some(replay_out) = &ctx.replay_out
                && let Some(parent) = replay_out.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|err| {
                    format!(
                        "failed to prepare replay output directory `{}`: {err}",
                        normalize_display_path(parent)
                    )
                })?;
            }
            if let Some(crash_dir) = &ctx.crash_dir {
                fs::create_dir_all(crash_dir).map_err(|err| {
                    format!(
                        "failed to prepare crash output directory `{}`: {err}",
                        normalize_display_path(crash_dir)
                    )
                })?;
            }
        }

        let mut command = Command::new(&self.program);
        command
            .args(&self.extra_args)
            .arg("--contract-version")
            .arg(effective_version.to_string())
            .arg("--scenario")
            .arg(&spec.scenario)
            .arg("--seed")
            .arg(spec.seed.to_string())
            .arg("--ticks")
            .arg(spec.ticks.to_string())
            .arg("--tick-hz")
            .arg(spec.tick_hz.to_string())
            .arg("--entities")
            .arg(spec.entity_count.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if effective_version >= RUNNER_CONTRACT_V2 {
            if let Some(replay_out) = &ctx.replay_out {
                command.arg("--replay-out").arg(replay_out);
            }
            if let Some(crash_dir) = &ctx.crash_dir {
                command.arg("--crash-dir").arg(crash_dir);
            }
        }

        let start = Instant::now();
        let mut child = command
            .spawn()
            .map_err(|err| format!("failed to spawn external runner `{}`: {err}", self.program))?;

        let stdout_handle = child.stdout.take().map(spawn_pipe_reader);
        let stderr_handle = child.stderr.take().map(spawn_pipe_reader);

        let (exit_status, timed_out) = wait_with_optional_timeout(
            &mut child,
            start,
            ctx.timeout_secs.map(Duration::from_secs),
        )
        .map_err(|err| {
            format!(
                "failed waiting for external runner `{}`: {err}",
                self.program
            )
        })?;

        let wall_elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let stdout_bytes = join_pipe_reader(stdout_handle);
        let stderr_bytes = join_pipe_reader(stderr_handle);
        let stderr_excerpt = truncate_stderr(&stderr_bytes);

        let crash_bundles = ctx
            .crash_dir
            .as_deref()
            .map(discover_and_verify_crash_bundles)
            .unwrap_or_default();

        let (loaded_replay, replay_path, replay_verified, replay_error) = match &ctx.replay_out {
            Some(path) if effective_version >= RUNNER_CONTRACT_V2 && path.is_file() => {
                match load_and_verify_replay_file(path) {
                    Ok(replay) => (Some(replay), Some(normalize_display_path(path)), true, None),
                    Err(err) => (None, Some(normalize_display_path(path)), false, Some(err)),
                }
            }
            _ => (None, None, false, None),
        };

        let exit_code = exit_status.code();
        let signal = exit_status_signal(&exit_status);

        if timed_out {
            let timeout_secs = ctx.timeout_secs.unwrap_or(0);
            let mut detail = format!(
                "external runner `{}` timed out after {timeout_secs}s",
                self.program
            );
            if !stderr_excerpt.is_empty() {
                detail.push_str(": ");
                detail.push_str(&stderr_excerpt);
            }
            if let Some(err) = replay_error {
                detail.push_str(" (replay verification failed: ");
                detail.push_str(&err);
                detail.push(')');
            }
            let outcome = build_fault_outcome(
                spec,
                SeedExecutionStatus::TimedOut,
                wall_elapsed_us,
                loaded_replay,
                &crash_bundles,
            );
            return Ok(StressSeedExecution {
                status: SeedExecutionStatus::TimedOut,
                outcome,
                exit_code,
                signal,
                failure_detail: Some(detail),
                replay_path,
                replay_verified,
                crash_bundles,
            });
        }

        if !exit_status.success() {
            let mut detail = if let Some(sig) = signal {
                format!(
                    "external runner `{}` terminated by signal {sig}",
                    self.program
                )
            } else if let Some(code) = exit_code {
                format!("external runner `{}` exited with code {code}", self.program)
            } else {
                format!("external runner `{}` terminated abnormally", self.program)
            };
            if !stderr_excerpt.is_empty() {
                detail.push_str(": ");
                detail.push_str(&stderr_excerpt);
            }
            if let Some(err) = replay_error {
                detail.push_str(" (replay verification failed: ");
                detail.push_str(&err);
                detail.push(')');
            }
            let outcome = build_fault_outcome(
                spec,
                SeedExecutionStatus::Crashed,
                wall_elapsed_us,
                loaded_replay,
                &crash_bundles,
            );
            return Ok(StressSeedExecution {
                status: SeedExecutionStatus::Crashed,
                outcome,
                exit_code,
                signal,
                failure_detail: Some(detail),
                replay_path,
                replay_verified,
                crash_bundles,
            });
        }

        let stdout = String::from_utf8(stdout_bytes)
            .map_err(|err| format!("external runner stdout is not valid UTF-8: {err}"))?;
        let mut outcome = parse_contract_outcome(stdout.trim(), spec, wall_elapsed_us)?;
        let mut final_replay_verified = outcome.replay.is_some();
        if let Some(real_replay) = loaded_replay {
            outcome.replay = Some(real_replay);
            final_replay_verified = true;
        }

        let status = if outcome.assertion_failed.is_some() {
            SeedExecutionStatus::AssertionFailed
        } else {
            SeedExecutionStatus::Ok
        };

        Ok(StressSeedExecution {
            status,
            outcome,
            exit_code,
            signal,
            failure_detail: replay_error,
            replay_path,
            replay_verified: final_replay_verified || replay_verified,
            crash_bundles,
        })
    }
}

pub fn parse_contract_v1_outcome(
    raw_json: &str,
    spec: &StressRunSpec,
    fallback_wall_us: u64,
) -> Result<StressSeedOutcome, String> {
    parse_contract_outcome(raw_json, spec, fallback_wall_us)
}

pub fn parse_contract_outcome(
    raw_json: &str,
    spec: &StressRunSpec,
    fallback_wall_us: u64,
) -> Result<StressSeedOutcome, String> {
    let parsed = ParsedJson::parse(raw_json)
        .map_err(|err| format!("invalid Runner Contract JSON output: {err}"))?;
    let map = parsed.as_object()?;

    let version = map
        .get("contract_version")
        .ok_or_else(|| String::from("Runner Contract missing `contract_version`"))?
        .as_u64()?;
    if version != RUNNER_CONTRACT_V1 && version != RUNNER_CONTRACT_V2 {
        return Err(format!(
            "unsupported Runner Contract version {version} (expected {RUNNER_CONTRACT_V1} or {RUNNER_CONTRACT_V2})"
        ));
    }

    let seed = map
        .get("seed")
        .ok_or_else(|| String::from("Runner Contract missing `seed`"))?
        .as_u64()?;
    if seed != spec.seed {
        return Err(format!(
            "Runner Contract seed mismatch: expected {}, got {seed}",
            spec.seed
        ));
    }

    let total_ticks = map
        .get("total_ticks")
        .map(ParsedJson::as_u64)
        .transpose()?
        .unwrap_or(spec.ticks);
    let survived_ticks = map
        .get("survived_ticks")
        .ok_or_else(|| String::from("Runner Contract missing `survived_ticks`"))?
        .as_u64()?
        .min(total_ticks);
    let won = map
        .get("won")
        .ok_or_else(|| String::from("Runner Contract missing `won`"))?
        .as_bool()?;

    let assertion_failed = match map.get("assertion_failed") {
        None | Some(ParsedJson::Null) => None,
        Some(val) => Some(val.as_str()?.to_owned()),
    };

    let final_layered_hash = if let Some(layered_val) = map.get("final_layered_hash") {
        parse_layered_hash_object(layered_val)?
    } else if let Some(hex_val) = map.get("final_world_hash_hex") {
        let digest = hex_to_hash(hex_val.as_str()?).ok_or_else(|| {
            String::from("Runner Contract `final_world_hash_hex` must be 64-char hex")
        })?;
        LayeredWorldHash::from_layers(
            digest,
            blake3_hash(b"external:physics"),
            blake3_hash(b"external:nav"),
            blake3_hash(b"external:input"),
            blake3_hash(b"external:rng_clock"),
            blake3_hash(b"external:animation"),
        )
    } else {
        return Err(String::from(
            "Runner Contract requires `final_layered_hash` or `final_world_hash_hex`",
        ));
    };

    let final_world_hash = fold_blake3_to_u64(&final_layered_hash.world_hash);
    let p50_us = map
        .get("p50_us")
        .map(ParsedJson::as_u64)
        .transpose()?
        .unwrap_or(0);
    let p95_us = map
        .get("p95_us")
        .map(ParsedJson::as_u64)
        .transpose()?
        .unwrap_or(p50_us);
    let p99_us = map
        .get("p99_us")
        .map(ParsedJson::as_u64)
        .transpose()?
        .unwrap_or(p95_us);
    let max_us = map
        .get("max_us")
        .map(ParsedJson::as_u64)
        .transpose()?
        .unwrap_or(p99_us);
    let wall_elapsed_us = map
        .get("wall_elapsed_us")
        .map(ParsedJson::as_u64)
        .transpose()?
        .unwrap_or(fallback_wall_us);

    let step_percentiles = PerfPercentiles {
        sample_count: usize::try_from(survived_ticks).unwrap_or(usize::MAX),
        p50_us,
        p95_us,
        p99_us,
        max_us,
    };

    let replay = if spec.record_replay {
        let initial = LayeredWorldHash::default();
        let header = ReplayHeader::new_layered(
            spec.seed,
            env!("CARGO_PKG_VERSION"),
            &spec.scenario,
            spec.tick_hz,
            initial,
            spec.checkpoint_interval_ticks,
        );
        let recorder = ReplayRecorder::new(header);
        let final_tick = survived_ticks.saturating_sub(1);
        recorder.finish_layered(final_tick, final_layered_hash).ok()
    } else {
        None
    };

    Ok(StressSeedOutcome {
        seed,
        survived_ticks,
        total_ticks,
        won,
        assertion_failed,
        final_layered_hash,
        final_world_hash,
        step_percentiles,
        wall_elapsed_us,
        replay,
    })
}

#[must_use]
pub fn discover_and_verify_crash_bundles(crash_dir: &Path) -> Vec<CollectedCrashBundle> {
    if !crash_dir.is_dir() {
        return Vec::new();
    }

    let mut candidate_dirs = BTreeSet::new();
    if crash_dir.join(CRASH_DIAGNOSTIC_FILE_NAME).is_file() {
        candidate_dirs.insert(crash_dir.to_path_buf());
    }

    let bundle_root = crash_dir.join(CRASH_BUNDLE_DIR_NAME);
    if bundle_root.is_dir()
        && let Ok(entries) = fs::read_dir(&bundle_root)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                candidate_dirs.insert(path);
            }
        }
    }

    if let Ok(entries) = fs::read_dir(crash_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir()
                && path.file_name().and_then(|n| n.to_str()) != Some(CRASH_BUNDLE_DIR_NAME)
                && path.join(CRASH_DIAGNOSTIC_FILE_NAME).is_file()
            {
                candidate_dirs.insert(path);
            }
        }
    }

    let mut bundles = Vec::with_capacity(candidate_dirs.len());
    for bundle_dir in candidate_dirs {
        let display_path = normalize_display_path(&bundle_dir);
        match inspect_crash_bundle(&bundle_dir, None) {
            Ok(report) => {
                let tail_path = bundle_dir.join(&report.diagnostic.tail_replay.path);
                bundles.push(CollectedCrashBundle {
                    path: display_path,
                    verified: true,
                    panic_summary: Some(report.diagnostic.panic_summary),
                    last_tick: Some(report.diagnostic.last_tick),
                    tail_replay_path: Some(normalize_display_path(&tail_path)),
                    validation_error: None,
                });
            }
            Err(err) => {
                bundles.push(CollectedCrashBundle {
                    path: display_path,
                    verified: false,
                    panic_summary: None,
                    last_tick: None,
                    tail_replay_path: None,
                    validation_error: Some(format!("{}: {}", err.code, err.message)),
                });
            }
        }
    }

    bundles
}

fn load_and_verify_replay_file(path: &Path) -> Result<ReplayFile, String> {
    let meta = fs::metadata(path).map_err(|err| {
        format!(
            "cannot read replay metadata `{}`: {err}",
            normalize_display_path(path)
        )
    })?;
    if meta.len() > MAX_REPLAY_FILE_BYTES {
        return Err(format!(
            "replay file `{}` exceeds maximum size ({} > {MAX_REPLAY_FILE_BYTES} bytes)",
            normalize_display_path(path),
            meta.len()
        ));
    }
    let bytes = fs::read(path).map_err(|err| {
        format!(
            "cannot read replay file `{}`: {err}",
            normalize_display_path(path)
        )
    })?;
    ReplayFile::from_bytes(&bytes).map_err(|err| {
        format!(
            "invalid replay binary `{}`: {err}",
            normalize_display_path(path)
        )
    })
}

fn build_fault_outcome(
    spec: &StressRunSpec,
    status: SeedExecutionStatus,
    wall_elapsed_us: u64,
    replay: Option<ReplayFile>,
    crash_bundles: &[CollectedCrashBundle],
) -> StressSeedOutcome {
    let layered = fault_layered_hash(status, spec.seed);
    let survived_ticks = crash_bundles
        .iter()
        .filter(|b| b.verified)
        .filter_map(|b| b.last_tick)
        .max()
        .unwrap_or(0)
        .min(spec.ticks);

    StressSeedOutcome {
        seed: spec.seed,
        survived_ticks,
        total_ticks: spec.ticks,
        won: false,
        assertion_failed: None,
        final_layered_hash: layered,
        final_world_hash: fold_blake3_to_u64(&layered.world_hash),
        step_percentiles: PerfPercentiles::default(),
        wall_elapsed_us,
        replay,
    }
}

fn fault_layered_hash(status: SeedExecutionStatus, seed: u64) -> LayeredWorldHash {
    let tag = format!("fault:{}:{seed}", status.as_str());
    LayeredWorldHash::from_layers(
        blake3_hash(tag.as_bytes()),
        blake3_hash(b"fault:physics"),
        blake3_hash(b"fault:nav"),
        blake3_hash(b"fault:input"),
        blake3_hash(b"fault:rng_clock"),
        blake3_hash(b"fault:animation"),
    )
}

fn spawn_pipe_reader<R: Read + Send + 'static>(mut reader: R) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = reader.read_to_end(&mut buf);
        buf
    })
}

fn join_pipe_reader(handle: Option<std::thread::JoinHandle<Vec<u8>>>) -> Vec<u8> {
    handle.and_then(|h| h.join().ok()).unwrap_or_default()
}

fn wait_with_optional_timeout(
    child: &mut std::process::Child,
    start: Instant,
    timeout: Option<Duration>,
) -> std::io::Result<(ExitStatus, bool)> {
    let Some(limit) = timeout else {
        let status = child.wait()?;
        return Ok((status, false));
    };

    loop {
        if let Some(status) = child.try_wait()? {
            return Ok((status, false));
        }
        if start.elapsed() >= limit {
            let _ = child.kill();
            let status = child.wait()?;
            return Ok((status, true));
        }
        std::thread::sleep(TIMEOUT_POLL_INTERVAL);
    }
}

#[cfg(unix)]
fn exit_status_signal(status: &ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    status.signal()
}

#[cfg(not(unix))]
fn exit_status_signal(_status: &ExitStatus) -> Option<i32> {
    None
}

fn truncate_stderr(bytes: &[u8]) -> String {
    let raw = String::from_utf8_lossy(bytes);
    let trimmed = raw.trim();
    if trimmed.len() <= MAX_FAILURE_STDERR_BYTES {
        return trimmed.to_owned();
    }
    let mut end = MAX_FAILURE_STDERR_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &trimmed[..end])
}

fn parse_layered_hash_object(value: &ParsedJson) -> Result<LayeredWorldHash, String> {
    let map = value.as_object()?;
    let read_layer = |key: &str| -> Result<[u8; 32], String> {
        let raw = map
            .get(key)
            .ok_or_else(|| format!("`final_layered_hash` missing `{key}`"))?
            .as_str()?;
        hex_to_hash(raw).ok_or_else(|| format!("`final_layered_hash.{key}` must be 64-char hex"))
    };
    Ok(LayeredWorldHash::from_layers(
        read_layer("ecs")?,
        read_layer("physics")?,
        read_layer("nav")?,
        read_layer("input")?,
        read_layer("rng_clock")?,
        read_layer("animation")?,
    ))
}
