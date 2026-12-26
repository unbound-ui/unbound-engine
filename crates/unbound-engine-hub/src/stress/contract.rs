use std::process::Command;
use std::time::Instant;

use unbound_engine_core::{LayeredWorldHash, PerfPercentiles, blake3_hash, hex_to_hash};
use unbound_engine_input::{ReplayFile, ReplayHeader, ReplayRecorder, fold_blake3_to_u64};

use crate::stress::json_parse::ParsedJson;

pub const RUNNER_CONTRACT_VERSION: u64 = 1;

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

pub trait StressRunner: Send + Sync {
    fn name(&self) -> &str;

    fn run_seed(&self, spec: &StressRunSpec) -> Result<StressSeedOutcome, String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalCommandRunner {
    pub program: String,
    pub extra_args: Vec<String>,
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
        })
    }
}

impl StressRunner for ExternalCommandRunner {
    fn name(&self) -> &str {
        &self.program
    }

    fn run_seed(&self, spec: &StressRunSpec) -> Result<StressSeedOutcome, String> {
        let start = Instant::now();
        let output = Command::new(&self.program)
            .args(&self.extra_args)
            .arg("--contract-version")
            .arg(RUNNER_CONTRACT_VERSION.to_string())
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
            .output()
            .map_err(|err| format!("failed to spawn external runner `{}`: {err}", self.program))?;

        let wall_elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "external runner `{}` exited with status {:?}: {}",
                self.program,
                output.status.code(),
                stderr.trim()
            ));
        }

        let stdout = String::from_utf8(output.stdout)
            .map_err(|err| format!("external runner stdout is not valid UTF-8: {err}"))?;
        parse_contract_v1_outcome(stdout.trim(), spec, wall_elapsed_us)
    }
}

pub fn parse_contract_v1_outcome(
    raw_json: &str,
    spec: &StressRunSpec,
    fallback_wall_us: u64,
) -> Result<StressSeedOutcome, String> {
    let parsed = ParsedJson::parse(raw_json)
        .map_err(|err| format!("invalid Runner Contract v1 JSON output: {err}"))?;
    let map = parsed.as_object()?;

    let version = map
        .get("contract_version")
        .ok_or_else(|| String::from("Runner Contract v1 missing `contract_version`"))?
        .as_u64()?;
    if version != RUNNER_CONTRACT_VERSION {
        return Err(format!(
            "unsupported Runner Contract version {version} (expected {RUNNER_CONTRACT_VERSION})"
        ));
    }

    let seed = map
        .get("seed")
        .ok_or_else(|| String::from("Runner Contract v1 missing `seed`"))?
        .as_u64()?;
    if seed != spec.seed {
        return Err(format!(
            "Runner Contract v1 seed mismatch: expected {}, got {seed}",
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
        .ok_or_else(|| String::from("Runner Contract v1 missing `survived_ticks`"))?
        .as_u64()?
        .min(total_ticks);
    let won = map
        .get("won")
        .ok_or_else(|| String::from("Runner Contract v1 missing `won`"))?
        .as_bool()?;

    let assertion_failed = match map.get("assertion_failed") {
        None | Some(ParsedJson::Null) => None,
        Some(val) => Some(val.as_str()?.to_owned()),
    };

    let final_layered_hash = if let Some(layered_val) = map.get("final_layered_hash") {
        parse_layered_hash_object(layered_val)?
    } else if let Some(hex_val) = map.get("final_world_hash_hex") {
        let digest = hex_to_hash(hex_val.as_str()?).ok_or_else(|| {
            String::from("Runner Contract v1 `final_world_hash_hex` must be 64-char hex")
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
            "Runner Contract v1 requires `final_layered_hash` or `final_world_hash_hex`",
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
