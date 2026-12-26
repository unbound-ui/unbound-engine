use std::collections::BTreeMap;

use unbound_engine_core::hex_to_hash;

use crate::json::JsonValue;
use crate::stress::json_parse::ParsedJson;
use crate::stress::runner::StressMatrixReport;

pub const STRESS_BASELINE_SCHEMA_VERSION: u64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StressBaseline {
    pub schema_version: u64,
    pub scenario: Option<String>,
    pub ticks: Option<u64>,
    pub tick_hz: Option<u32>,
    pub entity_count: Option<usize>,
    pub seeds: Vec<u64>,
    pub min_win_rate_bps: Option<u64>,
    pub max_win_rate_bps: Option<u64>,
    pub min_mean_survived_ticks: Option<u64>,
    pub max_p95_step_us: Option<u64>,
    pub min_ticks_per_second: Option<u64>,
    pub max_assertion_failures: u64,
    pub expected_matrix_hash: Option<String>,
    pub expected_seed_hashes: BTreeMap<u64, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineEvaluation {
    pub determinism_mismatches: Vec<String>,
    pub mismatched_seeds: Vec<u64>,
    pub threshold_violations: Vec<String>,
}

impl BaselineEvaluation {
    #[must_use]
    pub fn is_determinism_ok(&self) -> bool {
        self.determinism_mismatches.is_empty()
    }

    #[must_use]
    pub fn is_thresholds_ok(&self) -> bool {
        self.threshold_violations.is_empty()
    }

    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.is_determinism_ok() && self.is_thresholds_ok()
    }
}

impl StressBaseline {
    #[must_use]
    pub fn from_matrix_report(report: &StressMatrixReport) -> Self {
        let mut expected_seed_hashes = BTreeMap::new();
        let mut seeds = Vec::with_capacity(report.seeds.len());
        for entry in &report.seeds {
            seeds.push(entry.seed);
            expected_seed_hashes.insert(entry.seed, entry.final_layered_world_hash.clone());
        }
        Self {
            schema_version: STRESS_BASELINE_SCHEMA_VERSION,
            scenario: Some(report.scenario.clone()),
            ticks: Some(report.ticks_per_seed),
            tick_hz: Some(report.tick_hz),
            entity_count: Some(report.entity_count),
            seeds,
            min_win_rate_bps: Some(report.summary.win_rate_bps),
            max_win_rate_bps: Some(10_000),
            min_mean_survived_ticks: Some(report.summary.mean_survived_ticks),
            max_p95_step_us: None,
            min_ticks_per_second: None,
            max_assertion_failures: 0,
            expected_matrix_hash: Some(report.matrix_hash.clone()),
            expected_seed_hashes,
        }
    }

    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let parsed =
            ParsedJson::parse(raw).map_err(|err| format!("invalid stress baseline JSON: {err}"))?;
        let map = parsed.as_object()?;

        let schema_version = map
            .get("schema_version")
            .ok_or_else(|| String::from("baseline missing required `schema_version`"))?
            .as_u64()?;
        if schema_version != STRESS_BASELINE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported baseline schema_version {schema_version} (expected {STRESS_BASELINE_SCHEMA_VERSION})"
            ));
        }

        let scenario = match map.get("scenario") {
            None | Some(ParsedJson::Null) => None,
            Some(v) => Some(v.as_str()?.to_owned()),
        };
        let ticks = match map.get("ticks") {
            None | Some(ParsedJson::Null) => None,
            Some(v) => Some(v.as_u64()?),
        };
        let tick_hz = match map.get("tick_hz") {
            None | Some(ParsedJson::Null) => None,
            Some(v) => {
                let raw_hz = v.as_u64()?;
                let hz = u32::try_from(raw_hz)
                    .map_err(|_| format!("baseline `tick_hz` out of u32 range: {raw_hz}"))?;
                Some(hz)
            }
        };
        let entity_count = match map.get("entity_count") {
            None | Some(ParsedJson::Null) => None,
            Some(v) => {
                let raw_count = v.as_u64()?;
                let count = usize::try_from(raw_count).map_err(|_| {
                    format!("baseline `entity_count` out of usize range: {raw_count}")
                })?;
                Some(count)
            }
        };

        let mut seeds = Vec::new();
        if let Some(seeds_val) = map.get("seeds") {
            match seeds_val {
                ParsedJson::Null => {}
                ParsedJson::Array(items) => {
                    for item in items {
                        seeds.push(item.as_u64()?);
                    }
                }
                _ => return Err(String::from("baseline `seeds` must be an array of u64")),
            }
        }

        let min_win_rate_bps = read_opt_bps(map, "min_win_rate_bps")?;
        let max_win_rate_bps = read_opt_bps(map, "max_win_rate_bps")?;
        if let (Some(min_bps), Some(max_bps)) = (min_win_rate_bps, max_win_rate_bps)
            && min_bps > max_bps
        {
            return Err(format!(
                "baseline `min_win_rate_bps` ({min_bps}) exceeds `max_win_rate_bps` ({max_bps})"
            ));
        }

        let min_mean_survived_ticks = read_opt_u64(map, "min_mean_survived_ticks")?;
        let max_p95_step_us = read_opt_u64(map, "max_p95_step_us")?;
        let min_ticks_per_second = read_opt_u64(map, "min_ticks_per_second")?;
        let max_assertion_failures = read_opt_u64(map, "max_assertion_failures")?.unwrap_or(0);

        let expected_matrix_hash = match map.get("expected_matrix_hash") {
            None | Some(ParsedJson::Null) => None,
            Some(v) => {
                let text = v.as_str()?;
                if hex_to_hash(text).is_none() {
                    return Err(format!(
                        "baseline `expected_matrix_hash` must be a 64-char hex BLAKE3 digest, got `{text}`"
                    ));
                }
                Some(text.to_ascii_lowercase())
            }
        };

        let mut expected_seed_hashes = BTreeMap::new();
        if let Some(hashes_val) = map.get("expected_seed_hashes") {
            match hashes_val {
                ParsedJson::Null => {}
                ParsedJson::Object(entries) => {
                    for (raw_seed, val) in entries {
                        let seed = parse_seed_key(raw_seed)?;
                        let digest = val.as_str()?;
                        if hex_to_hash(digest).is_none() {
                            return Err(format!(
                                "baseline `expected_seed_hashes[{raw_seed}]` must be a 64-char hex BLAKE3 digest"
                            ));
                        }
                        expected_seed_hashes.insert(seed, digest.to_ascii_lowercase());
                    }
                }
                _ => {
                    return Err(String::from(
                        "baseline `expected_seed_hashes` must be a JSON object",
                    ));
                }
            }
        }

        for key in map.keys() {
            if !matches!(
                key.as_str(),
                "schema_version"
                    | "scenario"
                    | "ticks"
                    | "tick_hz"
                    | "entity_count"
                    | "seeds"
                    | "min_win_rate_bps"
                    | "max_win_rate_bps"
                    | "min_mean_survived_ticks"
                    | "max_p95_step_us"
                    | "min_ticks_per_second"
                    | "max_assertion_failures"
                    | "expected_matrix_hash"
                    | "expected_seed_hashes"
            ) {
                return Err(format!("unknown baseline field `{key}`"));
            }
        }

        Ok(Self {
            schema_version,
            scenario,
            ticks,
            tick_hz,
            entity_count,
            seeds,
            min_win_rate_bps,
            max_win_rate_bps,
            min_mean_survived_ticks,
            max_p95_step_us,
            min_ticks_per_second,
            max_assertion_failures,
            expected_matrix_hash,
            expected_seed_hashes,
        })
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let seeds_json = self.seeds.iter().copied().map(JsonValue::U64).collect();
        let expected_seed_hashes_json = JsonValue::object(
            self.expected_seed_hashes
                .iter()
                .map(|(seed, hash)| (seed.to_string(), JsonValue::string(hash))),
        );
        JsonValue::object([
            (
                "entity_count",
                self.entity_count.map_or(JsonValue::Null, JsonValue::usize),
            ),
            (
                "expected_matrix_hash",
                self.expected_matrix_hash
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            ("expected_seed_hashes", expected_seed_hashes_json),
            (
                "max_assertion_failures",
                JsonValue::U64(self.max_assertion_failures),
            ),
            (
                "max_p95_step_us",
                self.max_p95_step_us.map_or(JsonValue::Null, JsonValue::U64),
            ),
            (
                "max_win_rate_bps",
                self.max_win_rate_bps
                    .map_or(JsonValue::Null, JsonValue::U64),
            ),
            (
                "min_mean_survived_ticks",
                self.min_mean_survived_ticks
                    .map_or(JsonValue::Null, JsonValue::U64),
            ),
            (
                "min_ticks_per_second",
                self.min_ticks_per_second
                    .map_or(JsonValue::Null, JsonValue::U64),
            ),
            (
                "min_win_rate_bps",
                self.min_win_rate_bps
                    .map_or(JsonValue::Null, JsonValue::U64),
            ),
            (
                "scenario",
                self.scenario
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("seeds", JsonValue::Array(seeds_json)),
            (
                "tick_hz",
                self.tick_hz
                    .map_or(JsonValue::Null, |hz| JsonValue::U64(u64::from(hz))),
            ),
            ("ticks", self.ticks.map_or(JsonValue::Null, JsonValue::U64)),
        ])
        .to_pretty_string()
    }

    #[must_use]
    pub fn evaluate(&self, report: &StressMatrixReport) -> BaselineEvaluation {
        let mut determinism_mismatches = Vec::new();
        let mut mismatched_seeds = Vec::new();
        let mut threshold_violations = Vec::new();

        for entry in &report.seeds {
            if !entry.determinism_ok {
                mismatched_seeds.push(entry.seed);
                determinism_mismatches.push(format!(
                    "seed {} diverged across repeated deterministic execution",
                    entry.seed
                ));
            }
            if let Some(expected_hash) = self.expected_seed_hashes.get(&entry.seed)
                && entry.final_layered_world_hash != *expected_hash
            {
                if !mismatched_seeds.contains(&entry.seed) {
                    mismatched_seeds.push(entry.seed);
                }
                determinism_mismatches.push(format!(
                    "seed {} final_layered_world_hash mismatch: expected={expected_hash} actual={}",
                    entry.seed, entry.final_layered_world_hash
                ));
            }
        }

        for expected_seed in self.expected_seed_hashes.keys() {
            if !report
                .seeds
                .iter()
                .any(|entry| entry.seed == *expected_seed)
            {
                determinism_mismatches.push(format!(
                    "baseline expected seed {expected_seed} was not executed"
                ));
            }
        }

        if let Some(expected_matrix) = &self.expected_matrix_hash
            && report.matrix_hash != *expected_matrix
        {
            determinism_mismatches.push(format!(
                "matrix_hash mismatch: expected={expected_matrix} actual={}",
                report.matrix_hash
            ));
        }

        if let Some(min_bps) = self.min_win_rate_bps
            && report.summary.win_rate_bps < min_bps
        {
            threshold_violations.push(format!(
                "win_rate_bps {} is below min_win_rate_bps {min_bps}",
                report.summary.win_rate_bps
            ));
        }

        if let Some(max_bps) = self.max_win_rate_bps
            && report.summary.win_rate_bps > max_bps
        {
            threshold_violations.push(format!(
                "win_rate_bps {} exceeds max_win_rate_bps {max_bps}",
                report.summary.win_rate_bps
            ));
        }

        if let Some(min_survived) = self.min_mean_survived_ticks
            && report.summary.mean_survived_ticks < min_survived
        {
            threshold_violations.push(format!(
                "mean_survived_ticks {} is below min_mean_survived_ticks {min_survived}",
                report.summary.mean_survived_ticks
            ));
        }

        if let Some(max_p95) = self.max_p95_step_us
            && !report.omit_wall_clock
            && report.summary.step_percentiles.p95_us > max_p95
        {
            threshold_violations.push(format!(
                "p95_step_us {} exceeds max_p95_step_us {max_p95}",
                report.summary.step_percentiles.p95_us
            ));
        }

        if let Some(min_tps) = self.min_ticks_per_second
            && !report.omit_wall_clock
            && report.summary.ticks_per_second < min_tps
        {
            threshold_violations.push(format!(
                "ticks_per_second {} is below min_ticks_per_second {min_tps}",
                report.summary.ticks_per_second
            ));
        }

        let assertion_failures =
            u64::try_from(report.summary.failed_assertion_seeds).unwrap_or(u64::MAX);
        if assertion_failures > self.max_assertion_failures {
            threshold_violations.push(format!(
                "failed_assertion_seeds {assertion_failures} exceeds max_assertion_failures {}",
                self.max_assertion_failures
            ));
        }

        mismatched_seeds.sort_unstable();

        BaselineEvaluation {
            determinism_mismatches,
            mismatched_seeds,
            threshold_violations,
        }
    }
}

fn read_opt_u64(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<Option<u64>, String> {
    match map.get(key) {
        None | Some(ParsedJson::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some),
    }
}

fn read_opt_bps(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<Option<u64>, String> {
    let Some(val) = read_opt_u64(map, key)? else {
        return Ok(None);
    };
    if val > 10_000 {
        return Err(format!("baseline `{key}` must be in 0..=10000, got {val}"));
    }
    Ok(Some(val))
}

fn parse_seed_key(raw: &str) -> Result<u64, String> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid hex seed key `{raw}` in baseline"))
    } else {
        raw.parse::<u64>()
            .map_err(|_| format!("invalid integer seed key `{raw}` in baseline"))
    }
}
