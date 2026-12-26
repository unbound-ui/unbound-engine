use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::ParsedJson;
use crate::stress::StressBaseline;

pub const QA_FARM_MANIFEST_SCHEMA_VERSION: u64 = 1;
pub const MAX_QA_FARM_MANIFEST_BYTES: usize = 1024 * 1024;
pub const MAX_SCENARIO_SEED_COUNT: usize = 4096;
pub const DEFAULT_QA_FARM_TICK_HZ: u32 = 60;
pub const DEFAULT_QA_FARM_CHECKPOINT_INTERVAL: u64 = 60;
pub const DEFAULT_QA_FARM_ENTITIES: usize = 64;
pub const DEFAULT_MAX_REPRO_ARTIFACTS_PER_SCENARIO: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShardSpec {
    pub index: usize,
    pub total: usize,
}

impl ShardSpec {
    #[must_use]
    pub const fn single() -> Self {
        Self { index: 0, total: 1 }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let Some((lhs, rhs)) = trimmed.split_once('/') else {
            return Err(format!(
                "invalid shard spec `{raw}` (expected `<index>/<total>` with 0 <= index < total)"
            ));
        };
        if rhs.contains('/') {
            return Err(format!(
                "invalid shard spec `{raw}` (expected `<index>/<total>` with a single `/`)"
            ));
        }
        let index = lhs
            .trim()
            .parse::<usize>()
            .map_err(|_| format!("invalid shard index `{lhs}` in `{raw}`"))?;
        let total = rhs
            .trim()
            .parse::<usize>()
            .map_err(|_| format!("invalid shard total `{rhs}` in `{raw}`"))?;
        Self::new(index, total)
    }

    pub fn new(index: usize, total: usize) -> Result<Self, String> {
        if total == 0 {
            return Err(String::from("shard total must be greater than 0"));
        }
        if index >= total {
            return Err(format!(
                "shard index {index} out of bounds for total {total} (expected 0 <= index < total)"
            ));
        }
        Ok(Self { index, total })
    }

    #[must_use]
    pub const fn contains_task_index(self, task_index: usize) -> bool {
        task_index % self.total == self.index
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScenarioMatrixEntry {
    pub name: String,
    pub runner_cmd: Option<String>,
    pub runner_extra_args: Vec<String>,
    pub seed_range: Option<(u64, u64)>,
    pub seeds: Vec<u64>,
    pub ticks: u64,
    pub tick_hz: Option<u32>,
    pub checkpoint_interval: Option<u64>,
    pub entities: usize,
    pub verify_determinism: bool,
    pub baseline_path: Option<String>,
    pub baseline_replay_dir: Option<String>,
}

impl ScenarioMatrixEntry {
    pub fn expanded_seeds(&self) -> Result<Vec<u64>, String> {
        let mut set = BTreeSet::new();
        if let Some((start, end)) = self.seed_range {
            if start >= end {
                return Err(format!(
                    "scenario `{}` has invalid seed_range ({start}, {end}): start must be < end",
                    self.name
                ));
            }
            let span = end.saturating_sub(start);
            if span > MAX_SCENARIO_SEED_COUNT as u64 {
                return Err(format!(
                    "scenario `{}` seed_range spans {span} seeds, exceeding limit {MAX_SCENARIO_SEED_COUNT}",
                    self.name
                ));
            }
            for seed in start..end {
                set.insert(seed);
            }
        }
        for &seed in &self.seeds {
            set.insert(seed);
            if set.len() > MAX_SCENARIO_SEED_COUNT {
                return Err(format!(
                    "scenario `{}` exceeds maximum seed count {MAX_SCENARIO_SEED_COUNT}",
                    self.name
                ));
            }
        }
        if set.is_empty() {
            return Err(format!(
                "scenario `{}` must define at least one seed via `seed_range` or `seeds`",
                self.name
            ));
        }
        Ok(set.into_iter().collect())
    }

    #[must_use]
    pub fn effective_tick_hz(&self, default_tick_hz: u32) -> u32 {
        self.tick_hz.unwrap_or(default_tick_hz)
    }

    #[must_use]
    pub fn effective_checkpoint_interval(&self, default_interval: u64) -> u64 {
        self.checkpoint_interval.unwrap_or(default_interval)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QaFarmManifest {
    pub schema_version: u64,
    pub farm_id: String,
    pub default_tick_hz: u32,
    pub default_checkpoint_interval: u64,
    pub per_seed_timeout_secs: Option<u64>,
    pub max_repro_artifacts_per_scenario: usize,
    pub scenarios: Vec<ScenarioMatrixEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QaFarmTask {
    pub task_index: usize,
    pub scenario: String,
    pub seed: u64,
}

impl QaFarmManifest {
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let meta = fs::metadata(path).map_err(|err| {
            format!(
                "cannot read QA farm manifest `{}`: {err}",
                normalize_display_path(path)
            )
        })?;
        if meta.len() as usize > MAX_QA_FARM_MANIFEST_BYTES {
            return Err(format!(
                "QA farm manifest `{}` exceeds maximum size of {MAX_QA_FARM_MANIFEST_BYTES} bytes",
                normalize_display_path(path)
            ));
        }
        let raw = fs::read_to_string(path).map_err(|err| {
            format!(
                "failed to read QA farm manifest `{}`: {err}",
                normalize_display_path(path)
            )
        })?;
        let manifest = Self::parse_str(&raw)?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        manifest.validate_paths(base_dir)?;
        Ok(manifest)
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(String::from("QA farm manifest is empty"));
        }
        let manifest = if trimmed.starts_with('{') {
            parse_json_manifest(trimmed)?
        } else {
            parse_ron_manifest(trimmed)?
        };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != QA_FARM_MANIFEST_SCHEMA_VERSION {
            return Err(format!(
                "unsupported QA farm manifest schema_version {} (expected {QA_FARM_MANIFEST_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        validate_safe_identifier("farm_id", &self.farm_id)?;
        if self.default_tick_hz == 0 {
            return Err(String::from(
                "manifest `default_tick_hz` must be greater than 0",
            ));
        }
        if self.default_checkpoint_interval == 0 {
            return Err(String::from(
                "manifest `default_checkpoint_interval` must be greater than 0",
            ));
        }
        if self.per_seed_timeout_secs == Some(0) {
            return Err(String::from(
                "manifest `per_seed_timeout_secs` must be greater than 0 when set",
            ));
        }
        if self.max_repro_artifacts_per_scenario == 0 {
            return Err(String::from(
                "manifest `max_repro_artifacts_per_scenario` must be greater than 0",
            ));
        }
        if self.scenarios.is_empty() {
            return Err(String::from(
                "manifest `scenarios` must contain at least one scenario",
            ));
        }

        let mut seen_names = BTreeSet::new();
        for scenario in &self.scenarios {
            validate_safe_identifier("scenario.name", &scenario.name)?;
            if !seen_names.insert(scenario.name.as_str()) {
                return Err(format!(
                    "duplicate scenario name `{}` in QA farm manifest",
                    scenario.name
                ));
            }
            if scenario.ticks == 0 {
                return Err(format!(
                    "scenario `{}` `ticks` must be greater than 0",
                    scenario.name
                ));
            }
            if scenario.tick_hz == Some(0) {
                return Err(format!(
                    "scenario `{}` `tick_hz` must be greater than 0",
                    scenario.name
                ));
            }
            if scenario.checkpoint_interval == Some(0) {
                return Err(format!(
                    "scenario `{}` `checkpoint_interval` must be greater than 0",
                    scenario.name
                ));
            }
            if scenario.entities == 0 {
                return Err(format!(
                    "scenario `{}` `entities` must be greater than 0",
                    scenario.name
                ));
            }
            if let Some(cmd) = &scenario.runner_cmd
                && cmd.trim().is_empty()
            {
                return Err(format!(
                    "scenario `{}` `runner_cmd` must not be empty when specified",
                    scenario.name
                ));
            }
            let _ = scenario.expanded_seeds()?;
        }
        Ok(())
    }

    pub fn validate_paths(&self, manifest_dir: &Path) -> Result<(), String> {
        for scenario in &self.scenarios {
            if let Some(baseline_rel) = &scenario.baseline_path {
                let resolved = resolve_manifest_path(manifest_dir, baseline_rel);
                let raw = fs::read_to_string(&resolved).map_err(|err| {
                    format!(
                        "scenario `{}` missing or unreadable baseline_path `{}`: {err}",
                        scenario.name,
                        normalize_display_path(&resolved)
                    )
                })?;
                let _ = StressBaseline::from_json_str(&raw).map_err(|err| {
                    format!(
                        "scenario `{}` invalid baseline `{}`: {err}",
                        scenario.name,
                        normalize_display_path(&resolved)
                    )
                })?;
            }
            if let Some(replay_dir_rel) = &scenario.baseline_replay_dir {
                let resolved = resolve_manifest_path(manifest_dir, replay_dir_rel);
                let meta = fs::metadata(&resolved).map_err(|err| {
                    format!(
                        "scenario `{}` missing or unreadable baseline_replay_dir `{}`: {err}",
                        scenario.name,
                        normalize_display_path(&resolved)
                    )
                })?;
                if !meta.is_dir() {
                    return Err(format!(
                        "scenario `{}` baseline_replay_dir `{}` is not a directory",
                        scenario.name,
                        normalize_display_path(&resolved)
                    ));
                }
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn ordered_scenarios(&self) -> BTreeMap<String, ScenarioMatrixEntry> {
        let mut map = BTreeMap::new();
        for entry in &self.scenarios {
            map.insert(entry.name.clone(), entry.clone());
        }
        map
    }

    pub fn expand_tasks(&self) -> Result<Vec<QaFarmTask>, String> {
        let ordered = self.ordered_scenarios();
        let mut tasks = Vec::new();
        for (name, entry) in ordered {
            for seed in entry.expanded_seeds()? {
                let task_index = tasks.len();
                tasks.push(QaFarmTask {
                    task_index,
                    scenario: name.clone(),
                    seed,
                });
            }
        }
        Ok(tasks)
    }

    pub fn shard_tasks(&self, shard: ShardSpec) -> Result<BTreeMap<String, Vec<u64>>, String> {
        let tasks = self.expand_tasks()?;
        let mut by_scenario: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        for task in tasks {
            if shard.contains_task_index(task.task_index) {
                by_scenario
                    .entry(task.scenario)
                    .or_default()
                    .push(task.seed);
            }
        }
        Ok(by_scenario)
    }

    pub fn manifest_blake3(&self) -> Result<String, String> {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(b"unbound-engine-hub:qa-farm-manifest:v1");
        hasher.write_u64(self.schema_version);
        hasher.write_str(&self.farm_id);
        hasher.write_u32(self.default_tick_hz);
        hasher.write_u64(self.default_checkpoint_interval);
        hasher.write_u64(self.per_seed_timeout_secs.unwrap_or(0));
        hasher.write_u64(self.max_repro_artifacts_per_scenario as u64);

        let ordered = self.ordered_scenarios();
        hasher.write_u64(ordered.len() as u64);
        for (name, entry) in ordered {
            hasher.write_str(&name);
            hasher.write_str(entry.runner_cmd.as_deref().unwrap_or("builtin:synthetic"));
            hasher.write_u64(entry.runner_extra_args.len() as u64);
            for arg in &entry.runner_extra_args {
                hasher.write_str(arg);
            }
            hasher.write_u64(entry.ticks);
            hasher.write_u32(entry.effective_tick_hz(self.default_tick_hz));
            hasher.write_u64(entry.effective_checkpoint_interval(self.default_checkpoint_interval));
            hasher.write_u64(entry.entities as u64);
            hasher.write_bytes(&[u8::from(entry.verify_determinism)]);
            hasher.write_str(entry.baseline_path.as_deref().unwrap_or(""));
            hasher.write_str(entry.baseline_replay_dir.as_deref().unwrap_or(""));
            let seeds = entry.expanded_seeds()?;
            hasher.write_u64(seeds.len() as u64);
            for seed in seeds {
                hasher.write_u64(seed);
            }
        }
        Ok(hash_to_hex(&hasher.finalize()))
    }
}

#[must_use]
pub fn resolve_manifest_path(manifest_dir: &Path, raw: &str) -> PathBuf {
    let candidate = Path::new(raw);
    if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        manifest_dir.join(candidate)
    }
}

fn validate_safe_identifier(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("`{field}` must not be empty"));
    }
    if value.len() > 128 {
        return Err(format!("`{field}` exceeds 128 characters"));
    }
    if value == "." || value == ".." || value.contains("..") {
        return Err(format!("`{field}` must not contain path traversal (`..`)"));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!(
            "`{field}` contains unsupported characters: `{value}` (allowed: ASCII letters, digits, `_`, `-`, `.`)"
        ));
    }
    Ok(())
}

fn parse_json_manifest(raw: &str) -> Result<QaFarmManifest, String> {
    let parsed =
        ParsedJson::parse(raw).map_err(|err| format!("invalid QA farm manifest JSON: {err}"))?;
    let map = parsed.as_object()?;
    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "schema_version"
                | "farm_id"
                | "default_tick_hz"
                | "default_checkpoint_interval"
                | "per_seed_timeout_secs"
                | "max_repro_artifacts_per_scenario"
                | "scenarios"
        ) {
            return Err(format!("unknown QA farm manifest field `{key}`"));
        }
    }

    let schema_version = map
        .get("schema_version")
        .ok_or_else(|| String::from("manifest missing required `schema_version`"))?
        .as_u64()?;
    let farm_id = map
        .get("farm_id")
        .ok_or_else(|| String::from("manifest missing required `farm_id`"))?
        .as_str()?
        .to_owned();
    let default_tick_hz = match map.get("default_tick_hz") {
        None | Some(ParsedJson::Null) => DEFAULT_QA_FARM_TICK_HZ,
        Some(v) => u32::try_from(v.as_u64()?)
            .map_err(|_| String::from("manifest `default_tick_hz` out of u32 range"))?,
    };
    let default_checkpoint_interval = match map.get("default_checkpoint_interval") {
        None | Some(ParsedJson::Null) => DEFAULT_QA_FARM_CHECKPOINT_INTERVAL,
        Some(v) => v.as_u64()?,
    };
    let per_seed_timeout_secs = match map.get("per_seed_timeout_secs") {
        None | Some(ParsedJson::Null) => None,
        Some(v) => Some(v.as_u64()?),
    };
    let max_repro_artifacts_per_scenario = match map.get("max_repro_artifacts_per_scenario") {
        None | Some(ParsedJson::Null) => DEFAULT_MAX_REPRO_ARTIFACTS_PER_SCENARIO,
        Some(v) => usize::try_from(v.as_u64()?).map_err(|_| {
            String::from("manifest `max_repro_artifacts_per_scenario` out of usize range")
        })?,
    };
    let scenarios_arr = map
        .get("scenarios")
        .ok_or_else(|| String::from("manifest missing required `scenarios`"))?
        .as_array()?;
    let mut scenarios = Vec::with_capacity(scenarios_arr.len());
    for item in scenarios_arr {
        scenarios.push(parse_json_scenario(item)?);
    }

    Ok(QaFarmManifest {
        schema_version,
        farm_id,
        default_tick_hz,
        default_checkpoint_interval,
        per_seed_timeout_secs,
        max_repro_artifacts_per_scenario,
        scenarios,
    })
}

fn parse_json_scenario(value: &ParsedJson) -> Result<ScenarioMatrixEntry, String> {
    let map = value.as_object()?;
    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "name"
                | "runner_cmd"
                | "runner_extra_args"
                | "seed_range"
                | "seeds"
                | "ticks"
                | "tick_hz"
                | "checkpoint_interval"
                | "entities"
                | "verify_determinism"
                | "baseline_path"
                | "baseline_replay_dir"
        ) {
            return Err(format!("unknown scenario field `{key}`"));
        }
    }

    let name = map
        .get("name")
        .ok_or_else(|| String::from("scenario missing required `name`"))?
        .as_str()?
        .to_owned();
    let runner_cmd = match map.get("runner_cmd") {
        None | Some(ParsedJson::Null) => None,
        Some(v) => Some(v.as_str()?.to_owned()),
    };
    let mut runner_extra_args = Vec::new();
    if let Some(arr) = map.get("runner_extra_args")
        && !matches!(arr, ParsedJson::Null)
    {
        for arg in arr.as_array()? {
            runner_extra_args.push(arg.as_str()?.to_owned());
        }
    }
    let seed_range = match map.get("seed_range") {
        None | Some(ParsedJson::Null) => None,
        Some(ParsedJson::Array(items)) if items.len() == 2 => {
            Some((items[0].as_u64()?, items[1].as_u64()?))
        }
        Some(_) => {
            return Err(format!(
                "scenario `{name}` `seed_range` must be a 2-element array `[start, end]`"
            ));
        }
    };
    let mut seeds = Vec::new();
    if let Some(arr) = map.get("seeds")
        && !matches!(arr, ParsedJson::Null)
    {
        for s in arr.as_array()? {
            seeds.push(s.as_u64()?);
        }
    }
    let ticks = map
        .get("ticks")
        .ok_or_else(|| format!("scenario `{name}` missing required `ticks`"))?
        .as_u64()?;
    let tick_hz = match map.get("tick_hz") {
        None | Some(ParsedJson::Null) => None,
        Some(v) => Some(
            u32::try_from(v.as_u64()?)
                .map_err(|_| format!("scenario `{name}` `tick_hz` out of u32 range"))?,
        ),
    };
    let checkpoint_interval = match map.get("checkpoint_interval") {
        None | Some(ParsedJson::Null) => None,
        Some(v) => Some(v.as_u64()?),
    };
    let entities = match map.get("entities") {
        None | Some(ParsedJson::Null) => DEFAULT_QA_FARM_ENTITIES,
        Some(v) => usize::try_from(v.as_u64()?)
            .map_err(|_| format!("scenario `{name}` `entities` out of usize range"))?,
    };
    let verify_determinism = match map.get("verify_determinism") {
        None | Some(ParsedJson::Null) => false,
        Some(v) => v.as_bool()?,
    };
    let baseline_path = match map.get("baseline_path") {
        None | Some(ParsedJson::Null) => None,
        Some(v) => Some(v.as_str()?.to_owned()),
    };
    let baseline_replay_dir = match map.get("baseline_replay_dir") {
        None | Some(ParsedJson::Null) => None,
        Some(v) => Some(v.as_str()?.to_owned()),
    };

    Ok(ScenarioMatrixEntry {
        name,
        runner_cmd,
        runner_extra_args,
        seed_range,
        seeds,
        ticks,
        tick_hz,
        checkpoint_interval,
        entities,
        verify_determinism,
        baseline_path,
        baseline_replay_dir,
    })
}

#[derive(Debug, Clone)]
enum RonValue {
    None,
    Some(Box<RonValue>),
    Bool(bool),
    U64(u64),
    String(String),
    Tuple(Vec<RonValue>),
    List(Vec<RonValue>),
    Struct(BTreeMap<String, RonValue>),
}

impl RonValue {
    fn as_struct(&self) -> Result<&BTreeMap<String, RonValue>, String> {
        match self {
            Self::Struct(map) => Ok(map),
            _ => Err(String::from("expected RON struct")),
        }
    }

    fn as_u64(&self) -> Result<u64, String> {
        match self {
            Self::U64(v) => Ok(*v),
            _ => Err(String::from("expected unsigned integer")),
        }
    }

    fn as_bool(&self) -> Result<bool, String> {
        match self {
            Self::Bool(v) => Ok(*v),
            _ => Err(String::from("expected boolean")),
        }
    }

    fn as_str(&self) -> Result<&str, String> {
        match self {
            Self::String(v) => Ok(v.as_str()),
            _ => Err(String::from("expected string")),
        }
    }

    fn as_list(&self) -> Result<&[RonValue], String> {
        match self {
            Self::List(items) => Ok(items.as_slice()),
            _ => Err(String::from("expected list `[...]`")),
        }
    }

    fn unwrap_option(&self) -> Option<&RonValue> {
        match self {
            Self::None => None,
            Self::Some(inner) => Some(inner.as_ref()),
            other => Some(other),
        }
    }
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while let Some(&b) = self.bytes.get(self.pos) {
                if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.bytes.get(self.pos..self.pos + 2) == Some(b"//") {
                self.pos += 2;
                while let Some(&b) = self.bytes.get(self.pos) {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            if self.bytes.get(self.pos..self.pos + 2) == Some(b"/*") {
                self.pos += 2;
                let mut closed = false;
                while self.pos + 1 < self.bytes.len() {
                    if &self.bytes[self.pos..self.pos + 2] == b"*/" {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    return Err(String::from("unterminated block comment in RON manifest"));
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<RonValue, String> {
        self.skip_ws_and_comments()?;
        self.depth += 1;
        if self.depth > 32 {
            return Err(String::from("RON manifest exceeds maximum nesting depth"));
        }
        let result = self.parse_value_inner();
        self.depth -= 1;
        result
    }

    fn parse_value_inner(&mut self) -> Result<RonValue, String> {
        let Some(b) = self.peek() else {
            return Err(String::from("unexpected EOF in RON manifest"));
        };
        match b {
            b'"' => self.parse_string().map(RonValue::String),
            b'[' => self.parse_list(),
            b'(' => self.parse_paren_expr(),
            b'0'..=b'9' => self.parse_u64().map(RonValue::U64),
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let ident = self.parse_ident()?;
                self.skip_ws_and_comments()?;
                match ident.as_str() {
                    "true" => Ok(RonValue::Bool(true)),
                    "false" => Ok(RonValue::Bool(false)),
                    "None" => Ok(RonValue::None),
                    "Some" => {
                        if self.peek() != Some(b'(') {
                            return Err(String::from("expected `(` after `Some`"));
                        }
                        self.pos += 1;
                        let inner = self.parse_value()?;
                        self.skip_ws_and_comments()?;
                        if self.peek() == Some(b',') {
                            self.pos += 1;
                            self.skip_ws_and_comments()?;
                        }
                        if self.peek() != Some(b')') {
                            return Err(String::from("expected `)` closing `Some(...)`"));
                        }
                        self.pos += 1;
                        Ok(RonValue::Some(Box::new(inner)))
                    }
                    _ => {
                        if self.peek() == Some(b'(') {
                            self.parse_struct_body()
                        } else {
                            Err(format!(
                                "unexpected bare identifier `{ident}` in RON manifest"
                            ))
                        }
                    }
                }
            }
            other => Err(format!(
                "unexpected byte `{}` at offset {} in RON manifest",
                other as char, self.pos
            )),
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected identifier at offset {}", self.pos));
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid UTF-8 in identifier"))?;
        Ok(text.to_owned())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(String::from("unterminated string escape in RON manifest"));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'0' => out.push('\0'),
                        other => {
                            return Err(format!(
                                "unsupported string escape `\\{}` in RON manifest",
                                other as char
                            ));
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    while let Some(&next) = self.bytes.get(self.pos) {
                        if next == b'"' || next == b'\\' {
                            break;
                        }
                        self.pos += 1;
                    }
                    let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| String::from("invalid UTF-8 in RON string"))?;
                    out.push_str(slice);
                }
            }
        }
        Err(String::from("unterminated string literal in RON manifest"))
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let start = self.pos;
        let mut digits = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                digits.push(b as char);
                self.pos += 1;
            } else if b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if digits.is_empty() {
            return Err(format!("expected unsigned integer at offset {start}"));
        }
        digits
            .parse::<u64>()
            .map_err(|_| format!("invalid u64 literal `{digits}`"))
    }

    fn parse_list(&mut self) -> Result<RonValue, String> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(RonValue::List(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(RonValue::List(items));
                }
                _ => return Err(String::from("expected `,` or `]` in RON list")),
            }
        }
    }

    fn parse_paren_expr(&mut self) -> Result<RonValue, String> {
        let saved = self.pos;
        self.pos += 1;
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b')') {
            self.pos += 1;
            return Ok(RonValue::Tuple(Vec::new()));
        }
        let looks_like_struct = if let Some(b) = self.peek()
            && (b.is_ascii_alphabetic() || b == b'_')
        {
            let probe_start = self.pos;
            while let Some(&ch) = self.bytes.get(self.pos) {
                if ch.is_ascii_alphanumeric() || ch == b'_' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            let _ = self.skip_ws_and_comments();
            let is_colon = self.peek() == Some(b':');
            self.pos = probe_start;
            is_colon
        } else {
            false
        };
        self.pos = saved;
        if looks_like_struct {
            return self.parse_struct_body();
        }
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(RonValue::Tuple(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b')') => {
                    self.pos += 1;
                    return Ok(RonValue::Tuple(items));
                }
                _ => return Err(String::from("expected `,` or `)` in RON tuple")),
            }
        }
    }

    fn parse_struct_body(&mut self) -> Result<RonValue, String> {
        if self.peek() != Some(b'(') {
            return Err(String::from("expected `(` starting RON struct"));
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(RonValue::Struct(map));
            }
            let field = self.parse_ident()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` after field `{field}` in RON struct"));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if map.insert(field.clone(), val).is_some() {
                return Err(format!("duplicate field `{field}` in RON struct"));
            }
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b')') => {
                    self.pos += 1;
                    return Ok(RonValue::Struct(map));
                }
                _ => {
                    return Err(format!(
                        "expected `,` or `)` after field `{field}` in RON struct"
                    ));
                }
            }
        }
    }
}

fn parse_ron_manifest(raw: &str) -> Result<QaFarmManifest, String> {
    let mut parser = RonParser::new(raw);
    let root = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.bytes.len() {
        return Err(format!(
            "trailing tokens at offset {} in RON manifest",
            parser.pos
        ));
    }
    let map = root.as_struct()?;
    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "schema_version"
                | "farm_id"
                | "default_tick_hz"
                | "default_checkpoint_interval"
                | "per_seed_timeout_secs"
                | "max_repro_artifacts_per_scenario"
                | "scenarios"
        ) {
            return Err(format!("unknown QA farm manifest field `{key}`"));
        }
    }

    let schema_version = map
        .get("schema_version")
        .ok_or_else(|| String::from("manifest missing required `schema_version`"))?
        .as_u64()?;
    let farm_id = map
        .get("farm_id")
        .ok_or_else(|| String::from("manifest missing required `farm_id`"))?
        .as_str()?
        .to_owned();
    let default_tick_hz = match map.get("default_tick_hz").and_then(RonValue::unwrap_option) {
        None => DEFAULT_QA_FARM_TICK_HZ,
        Some(v) => u32::try_from(v.as_u64()?)
            .map_err(|_| String::from("manifest `default_tick_hz` out of u32 range"))?,
    };
    let default_checkpoint_interval = match map
        .get("default_checkpoint_interval")
        .and_then(RonValue::unwrap_option)
    {
        None => DEFAULT_QA_FARM_CHECKPOINT_INTERVAL,
        Some(v) => v.as_u64()?,
    };
    let per_seed_timeout_secs = match map
        .get("per_seed_timeout_secs")
        .and_then(RonValue::unwrap_option)
    {
        None => None,
        Some(v) => Some(v.as_u64()?),
    };
    let max_repro_artifacts_per_scenario = match map
        .get("max_repro_artifacts_per_scenario")
        .and_then(RonValue::unwrap_option)
    {
        None => DEFAULT_MAX_REPRO_ARTIFACTS_PER_SCENARIO,
        Some(v) => usize::try_from(v.as_u64()?).map_err(|_| {
            String::from("manifest `max_repro_artifacts_per_scenario` out of usize range")
        })?,
    };

    let scenarios_list = map
        .get("scenarios")
        .ok_or_else(|| String::from("manifest missing required `scenarios`"))?
        .as_list()?;
    let mut scenarios = Vec::with_capacity(scenarios_list.len());
    for item in scenarios_list {
        scenarios.push(parse_ron_scenario(item)?);
    }

    Ok(QaFarmManifest {
        schema_version,
        farm_id,
        default_tick_hz,
        default_checkpoint_interval,
        per_seed_timeout_secs,
        max_repro_artifacts_per_scenario,
        scenarios,
    })
}

fn parse_ron_scenario(value: &RonValue) -> Result<ScenarioMatrixEntry, String> {
    let map = value.as_struct()?;
    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "name"
                | "runner_cmd"
                | "runner_extra_args"
                | "seed_range"
                | "seeds"
                | "ticks"
                | "tick_hz"
                | "checkpoint_interval"
                | "entities"
                | "verify_determinism"
                | "baseline_path"
                | "baseline_replay_dir"
        ) {
            return Err(format!("unknown scenario field `{key}`"));
        }
    }

    let name = map
        .get("name")
        .ok_or_else(|| String::from("scenario missing required `name`"))?
        .as_str()?
        .to_owned();
    let runner_cmd = match map.get("runner_cmd").and_then(RonValue::unwrap_option) {
        None => None,
        Some(v) => Some(v.as_str()?.to_owned()),
    };
    let mut runner_extra_args = Vec::new();
    if let Some(list) = map
        .get("runner_extra_args")
        .and_then(RonValue::unwrap_option)
    {
        for arg in list.as_list()? {
            runner_extra_args.push(arg.as_str()?.to_owned());
        }
    }
    let seed_range = match map.get("seed_range").and_then(RonValue::unwrap_option) {
        None => None,
        Some(RonValue::Tuple(items)) if items.len() == 2 => {
            Some((items[0].as_u64()?, items[1].as_u64()?))
        }
        Some(_) => {
            return Err(format!(
                "scenario `{name}` `seed_range` must be a 2-tuple `(start, end)`"
            ));
        }
    };
    let mut seeds = Vec::new();
    if let Some(list) = map.get("seeds").and_then(RonValue::unwrap_option) {
        for s in list.as_list()? {
            seeds.push(s.as_u64()?);
        }
    }
    let ticks = map
        .get("ticks")
        .ok_or_else(|| format!("scenario `{name}` missing required `ticks`"))?
        .as_u64()?;
    let tick_hz = match map.get("tick_hz").and_then(RonValue::unwrap_option) {
        None => None,
        Some(v) => Some(
            u32::try_from(v.as_u64()?)
                .map_err(|_| format!("scenario `{name}` `tick_hz` out of u32 range"))?,
        ),
    };
    let checkpoint_interval = match map
        .get("checkpoint_interval")
        .and_then(RonValue::unwrap_option)
    {
        None => None,
        Some(v) => Some(v.as_u64()?),
    };
    let entities = match map.get("entities").and_then(RonValue::unwrap_option) {
        None => DEFAULT_QA_FARM_ENTITIES,
        Some(v) => usize::try_from(v.as_u64()?)
            .map_err(|_| format!("scenario `{name}` `entities` out of usize range"))?,
    };
    let verify_determinism = match map
        .get("verify_determinism")
        .and_then(RonValue::unwrap_option)
    {
        None => false,
        Some(v) => v.as_bool()?,
    };
    let baseline_path = match map.get("baseline_path").and_then(RonValue::unwrap_option) {
        None => None,
        Some(v) => Some(v.as_str()?.to_owned()),
    };
    let baseline_replay_dir = match map
        .get("baseline_replay_dir")
        .and_then(RonValue::unwrap_option)
    {
        None => None,
        Some(v) => Some(v.as_str()?.to_owned()),
    };

    Ok(ScenarioMatrixEntry {
        name,
        runner_cmd,
        runner_extra_args,
        seed_range,
        seeds,
        ticks,
        tick_hz,
        checkpoint_interval,
        entities,
        verify_determinism,
        baseline_path,
        baseline_replay_dir,
    })
}
