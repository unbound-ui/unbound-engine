use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_assets::{
    MAX_MOD_MANIFEST_BYTES, MOD_MANIFEST_FILE_NAME, ModId, ModLoadOrderConstraint, ModLoadPlan,
    ModLoadPlanEntry, ModManifest, ModResolveDiagnostic, ModResolveInput, ModResolveOptions,
    ModResolveReport, ModSemVer, resolve_mod_plan,
};

use crate::doctor::normalize_display_path;
use crate::json::JsonValue;
use crate::{
    EXIT_IO, EXIT_MOD_RESOLVE_ERROR, EXIT_MOD_RESOLVE_FAILED, EXIT_MOD_RESOLVE_WARNING, EXIT_OK,
    HubError,
};

pub const MOD_RESOLVE_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const MAX_MOD_RESOLVE_INPUTS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModResolveOutputFormat {
    #[default]
    Text,
    Json,
}

impl ModResolveOutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "invalid output format `{other}` (expected `json` or `text`)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModResolveCliOptions {
    pub mod_paths: Vec<PathBuf>,
    pub mods_dirs: Vec<PathBuf>,
    pub resolve: ModResolveOptions,
    pub priorities: BTreeMap<ModId, i32>,
    pub order_constraints: BTreeMap<ModId, Vec<ModLoadOrderConstraint>>,
    pub format: ModResolveOutputFormat,
    pub out_path: Option<PathBuf>,
    pub fail_on_error: bool,
    pub fail_on_warning: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModResolveCliReport {
    pub schema_version: u64,
    pub input_count: usize,
    pub report: ModResolveReport,
    pub fail_on_error: bool,
    pub fail_on_warning: bool,
}

impl ModResolveCliReport {
    #[must_use]
    pub fn is_resolvable(&self) -> bool {
        self.report.is_ok()
    }

    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.report.has_errors()
    }

    #[must_use]
    pub fn has_warnings(&self) -> bool {
        self.report.warning_count() > 0
    }

    #[must_use]
    pub fn gate_failure(&self) -> Option<(u8, &'static str)> {
        if self.fail_on_error && !self.report.is_ok() {
            return Some((EXIT_MOD_RESOLVE_ERROR, "MOD_RESOLVE_ERRORS_DETECTED"));
        }
        if self.fail_on_warning && self.report.warning_count() > 0 {
            return Some((EXIT_MOD_RESOLVE_WARNING, "MOD_RESOLVE_WARNINGS_DETECTED"));
        }
        None
    }

    #[must_use]
    pub fn gate_passed(&self) -> bool {
        self.gate_failure().is_none()
    }

    #[must_use]
    pub fn exit_code(&self) -> u8 {
        self.gate_failure().map_or(EXIT_OK, |(code, _)| code)
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.gate_passed() { "ok" } else { "failed" };
        let entry_count = self.report.plan.as_ref().map_or(0, ModLoadPlan::len);
        let plan_digest = self
            .report
            .plan
            .as_ref()
            .map_or_else(|| String::from("<none>"), ModLoadPlan::plan_digest_hex);
        let report_digest = self.report.report_digest_hex();

        let mut out =
            String::with_capacity(256 + entry_count * 96 + self.report.diagnostics.len() * 120);
        let _ = write!(
            out,
            "mod-resolve: status={status} resolvable={} exit_code={} inputs={} entries={} errors={} warnings={} cycles={} plan_digest_blake3={plan_digest} report_digest_blake3={report_digest}",
            self.is_resolvable(),
            self.exit_code(),
            self.input_count,
            entry_count,
            self.report.error_count(),
            self.report.warning_count(),
            self.report.cycles.len(),
        );

        if let Some(plan) = &self.report.plan {
            let order: Vec<&str> = plan.entries.iter().map(|e| e.id.as_str()).collect();
            let _ = write!(
                out,
                "\nload_order: {}",
                if order.is_empty() {
                    String::from("(empty)")
                } else {
                    order.join(" -> ")
                }
            );
            let _ = write!(
                out,
                "\nedges: hard={} soft_applied={} soft_dropped={}",
                plan.applied_hard_edges, plan.applied_soft_edges, plan.dropped_soft_edges
            );
            for entry in &plan.entries {
                let deps: Vec<&str> = entry.depends_on.iter().map(ModId::as_str).collect();
                let after: Vec<&str> = entry.ordered_after.iter().map(ModId::as_str).collect();
                let _ = write!(
                    out,
                    "\n  [{}] {}@{} priority={} depends_on=[{}] ordered_after=[{}]",
                    entry.index,
                    entry.id,
                    entry.version,
                    entry.priority,
                    deps.join(","),
                    after.join(","),
                );
            }
        }

        for (idx, cycle) in self.report.cycles.iter().enumerate() {
            let nodes: Vec<&str> = cycle.iter().map(ModId::as_str).collect();
            let _ = write!(out, "\n  ! cycle[{idx}]: {}", nodes.join(" -> "));
        }

        for diag in &self.report.diagnostics {
            let _ = write!(
                out,
                "\n  - diag[{}:{}]:",
                diag.severity.as_str(),
                diag.code.as_str()
            );
            if let Some(mod_id) = &diag.mod_id {
                let _ = write!(out, " mod={mod_id}");
            }
            if let Some(related) = &diag.related_mod_id {
                let _ = write!(out, " related={related}");
            }
            let _ = write!(out, " message={}", diag.message);
        }

        out
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let status = if self.gate_passed() { "ok" } else { "failed" };
        let load_order: Vec<JsonValue> = self
            .report
            .load_order()
            .into_iter()
            .map(|id| JsonValue::string(id.as_str()))
            .collect();
        let diagnostics: Vec<JsonValue> = self
            .report
            .diagnostics
            .iter()
            .map(diagnostic_to_json_value)
            .collect();
        let cycles: Vec<JsonValue> = self
            .report
            .cycles
            .iter()
            .map(|cycle| {
                JsonValue::Array(
                    cycle
                        .iter()
                        .map(|id| JsonValue::string(id.as_str()))
                        .collect(),
                )
            })
            .collect();
        let plan_json = match &self.report.plan {
            Some(plan) => plan_to_json_value(plan),
            None => JsonValue::Null,
        };
        let plan_digest = match &self.report.plan {
            Some(plan) => JsonValue::string(plan.plan_digest_hex()),
            None => JsonValue::Null,
        };

        JsonValue::object([
            ("command", JsonValue::string("mod-resolve")),
            ("cycle_count", JsonValue::usize(self.report.cycles.len())),
            ("cycles", JsonValue::Array(cycles)),
            (
                "diagnostic_count",
                JsonValue::usize(self.report.diagnostics.len()),
            ),
            ("diagnostics", JsonValue::Array(diagnostics)),
            ("error_count", JsonValue::usize(self.report.error_count())),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            ("fail_on_error", JsonValue::Bool(self.fail_on_error)),
            ("fail_on_warning", JsonValue::Bool(self.fail_on_warning)),
            ("input_count", JsonValue::usize(self.input_count)),
            ("load_order", JsonValue::Array(load_order)),
            ("plan", plan_json),
            ("plan_digest_blake3", plan_digest),
            (
                "report_digest_blake3",
                JsonValue::string(self.report.report_digest_hex()),
            ),
            ("resolvable", JsonValue::Bool(self.is_resolvable())),
            (
                "resolver_schema_version",
                JsonValue::U64(u64::from(self.report.schema_version)),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string(status)),
            (
                "warning_count",
                JsonValue::usize(self.report.warning_count()),
            ),
        ])
        .to_pretty_string()
    }

    #[must_use]
    pub fn render(&self, format: ModResolveOutputFormat) -> String {
        match format {
            ModResolveOutputFormat::Text => self.to_plain_text(),
            ModResolveOutputFormat::Json => self.to_json_string(),
        }
    }
}

#[must_use]
pub fn mod_resolve_usage_text() -> String {
    [
        "usage: unbound-engine-hub mod-resolve [--mod <mod_dir_or_manifest>]... [--manifest <mod.ron>]... [--mods-dir <dir>]... [--engine-version <semver>] [--game-id <id>] [--game-version <semver>] [--max-active-mods <usize>] [--priority <mod_id>=<i32>]... [--hard-before <mod_id>:<target_id>]... [--hard-after <mod_id>:<target_id>]... [--soft-before <mod_id>:<target_id>]... [--soft-after <mod_id>:<target_id>]... [--format json|text] [--json] [--out <path>] [--fail-on-error] [--fail-on-warning]",
        "",
        "Resolves mod dependency constraints and emits a deterministic topological load plan and diagnostic report.",
    ]
    .join("\n")
}

pub fn resolve_mod_paths_cli(
    options: &ModResolveCliOptions,
) -> Result<ModResolveCliReport, HubError> {
    let mut resolved_paths: Vec<PathBuf> = options.mod_paths.clone();

    for dir in &options.mods_dirs {
        let mut discovered = discover_mods_in_dir(dir, options.format)?;
        resolved_paths.append(&mut discovered);
    }

    if resolved_paths.len() > MAX_MOD_RESOLVE_INPUTS {
        return Err(format_resolve_failure(
            options.format,
            EXIT_MOD_RESOLVE_FAILED,
            "MOD_RESOLVE_INPUT_LIMIT_EXCEEDED",
            &format!(
                "mod input count {} exceeds safety limit {MAX_MOD_RESOLVE_INPUTS}",
                resolved_paths.len()
            ),
            false,
        ));
    }

    let mut inputs: Vec<ModResolveInput> = Vec::with_capacity(resolved_paths.len());
    for path in &resolved_paths {
        let manifest = load_mod_manifest_for_cli(path, options.format)?;
        let mod_id = manifest.id.clone();
        let mut input = ModResolveInput::from_manifest(manifest);
        if let Some(&priority) = options.priorities.get(&mod_id) {
            input = input.with_priority(priority);
        }
        if let Some(constraints) = options.order_constraints.get(&mod_id) {
            for constraint in constraints {
                input = input.with_order_constraint(constraint.clone());
            }
        }
        inputs.push(input);
    }

    let report = resolve_mod_plan(&inputs, &options.resolve);
    Ok(ModResolveCliReport {
        schema_version: MOD_RESOLVE_CLI_JSON_SCHEMA_VERSION,
        input_count: inputs.len(),
        report,
        fail_on_error: options.fail_on_error,
        fail_on_warning: options.fail_on_warning,
    })
}

pub(crate) fn run_mod_resolve(args: &[String]) -> Result<String, HubError> {
    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "-h" | "--help"))
    {
        return Ok(mod_resolve_usage_text());
    }

    let mut options = ModResolveCliOptions::default();
    let mut format: Option<ModResolveOutputFormat> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--mod" || arg == "--manifest" {
            let value = require_flag_value(args, idx, arg)?;
            options.mod_paths.push(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg
            .strip_prefix("--mod=")
            .or_else(|| arg.strip_prefix("--manifest="))
        {
            options.mod_paths.push(PathBuf::from(value));
            idx += 1;
        } else if arg == "--mods-dir" {
            let value = require_flag_value(args, idx, "--mods-dir")?;
            options.mods_dirs.push(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--mods-dir=") {
            options.mods_dirs.push(PathBuf::from(value));
            idx += 1;
        } else if arg == "--engine-version" {
            let value = require_flag_value(args, idx, "--engine-version")?;
            options.resolve.engine_version = Some(parse_semver_flag("--engine-version", value)?);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--engine-version=") {
            options.resolve.engine_version = Some(parse_semver_flag("--engine-version", value)?);
            idx += 1;
        } else if arg == "--game-id" {
            let value = require_flag_value(args, idx, "--game-id")?;
            options.resolve.game_id = Some(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--game-id=") {
            options.resolve.game_id = Some(value.to_owned());
            idx += 1;
        } else if arg == "--game-version" {
            let value = require_flag_value(args, idx, "--game-version")?;
            options.resolve.game_version = Some(parse_semver_flag("--game-version", value)?);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--game-version=") {
            options.resolve.game_version = Some(parse_semver_flag("--game-version", value)?);
            idx += 1;
        } else if arg == "--max-active-mods" {
            let value = require_flag_value(args, idx, "--max-active-mods")?;
            options.resolve.max_active_mods = parse_usize_flag("--max-active-mods", value)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--max-active-mods=") {
            options.resolve.max_active_mods = parse_usize_flag("--max-active-mods", value)?;
            idx += 1;
        } else if arg == "--priority" {
            let value = require_flag_value(args, idx, "--priority")?;
            let (mod_id, priority) = parse_priority_flag(value)?;
            options.priorities.insert(mod_id, priority);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--priority=") {
            let (mod_id, priority) = parse_priority_flag(value)?;
            options.priorities.insert(mod_id, priority);
            idx += 1;
        } else if arg == "--hard-before" {
            let value = require_flag_value(args, idx, "--hard-before")?;
            let (owner, target) = parse_order_pair_flag("--hard-before", value)?;
            options
                .order_constraints
                .entry(owner)
                .or_default()
                .push(ModLoadOrderConstraint::hard_before(target));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--hard-before=") {
            let (owner, target) = parse_order_pair_flag("--hard-before", value)?;
            options
                .order_constraints
                .entry(owner)
                .or_default()
                .push(ModLoadOrderConstraint::hard_before(target));
            idx += 1;
        } else if arg == "--hard-after" {
            let value = require_flag_value(args, idx, "--hard-after")?;
            let (owner, target) = parse_order_pair_flag("--hard-after", value)?;
            options
                .order_constraints
                .entry(owner)
                .or_default()
                .push(ModLoadOrderConstraint::hard_after(target));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--hard-after=") {
            let (owner, target) = parse_order_pair_flag("--hard-after", value)?;
            options
                .order_constraints
                .entry(owner)
                .or_default()
                .push(ModLoadOrderConstraint::hard_after(target));
            idx += 1;
        } else if arg == "--soft-before" {
            let value = require_flag_value(args, idx, "--soft-before")?;
            let (owner, target) = parse_order_pair_flag("--soft-before", value)?;
            options
                .order_constraints
                .entry(owner)
                .or_default()
                .push(ModLoadOrderConstraint::soft_before(target));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--soft-before=") {
            let (owner, target) = parse_order_pair_flag("--soft-before", value)?;
            options
                .order_constraints
                .entry(owner)
                .or_default()
                .push(ModLoadOrderConstraint::soft_before(target));
            idx += 1;
        } else if arg == "--soft-after" {
            let value = require_flag_value(args, idx, "--soft-after")?;
            let (owner, target) = parse_order_pair_flag("--soft-after", value)?;
            options
                .order_constraints
                .entry(owner)
                .or_default()
                .push(ModLoadOrderConstraint::soft_after(target));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--soft-after=") {
            let (owner, target) = parse_order_pair_flag("--soft-after", value)?;
            options
                .order_constraints
                .entry(owner)
                .or_default()
                .push(ModLoadOrderConstraint::soft_after(target));
            idx += 1;
        } else if arg == "--format" {
            let value = require_flag_value(args, idx, "--format")?;
            let parsed =
                ModResolveOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            set_output_format(&mut format, parsed)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            let parsed =
                ModResolveOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            set_output_format(&mut format, parsed)?;
            idx += 1;
        } else if arg == "--json" {
            set_output_format(&mut format, ModResolveOutputFormat::Json)?;
            idx += 1;
        } else if arg == "--out" {
            let value = require_flag_value(args, idx, "--out")?;
            options.out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            options.out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--fail-on-error" {
            options.fail_on_error = true;
            idx += 1;
        } else if arg == "--fail-on-warning" {
            options.fail_on_warning = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `mod-resolve`\n\n{}",
                mod_resolve_usage_text()
            )));
        } else {
            options.mod_paths.push(PathBuf::from(arg));
            idx += 1;
        }
    }

    if options.mod_paths.is_empty() && options.mods_dirs.is_empty() {
        return Err(HubError::InvalidArguments(mod_resolve_usage_text()));
    }

    for path in &options.mod_paths {
        validate_path_arg(path, "mod")?;
    }
    for dir in &options.mods_dirs {
        validate_path_arg(dir, "mods-dir")?;
    }
    if let Some(out) = &options.out_path {
        validate_path_arg(out, "out")?;
    }

    options.format = format.unwrap_or(ModResolveOutputFormat::Text);
    let cli_report = resolve_mod_paths_cli(&options)?;
    let rendered = cli_report.render(options.format);

    if let Some(out_file) = &options.out_path {
        write_deterministic_lf_file(out_file, &rendered, options.format)?;
    }

    if let Some((exit_code, code)) = cli_report.gate_failure() {
        return if exit_code == EXIT_MOD_RESOLVE_ERROR {
            Err(HubError::ModResolveError {
                code,
                report: rendered,
            })
        } else {
            Err(HubError::ModResolveWarning {
                code,
                report: rendered,
            })
        };
    }

    Ok(rendered)
}

fn discover_mods_in_dir(
    dir: &Path,
    format: ModResolveOutputFormat,
) -> Result<Vec<PathBuf>, HubError> {
    let display = normalize_display_path(dir);
    let read_dir = fs::read_dir(dir).map_err(|err| {
        format_resolve_failure(
            format,
            EXIT_IO,
            "MOD_RESOLVE_IO_ERROR",
            &format!("failed to scan mods directory `{display}`: {err}"),
            true,
        )
    })?;

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry_res in read_dir {
        let entry = entry_res.map_err(|err| {
            format_resolve_failure(
                format,
                EXIT_IO,
                "MOD_RESOLVE_IO_ERROR",
                &format!("failed to read entry in mods directory `{display}`: {err}"),
                true,
            )
        })?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if path.join(MOD_MANIFEST_FILE_NAME).is_file() {
                entries.push((name, path));
            }
        } else if path.is_file() && path.extension().is_some_and(|ext| ext == "ron") {
            entries.push((name, path));
        }
    }

    entries.sort_by(|lhs, rhs| lhs.0.cmp(&rhs.0));
    Ok(entries.into_iter().map(|(_, path)| path).collect())
}

fn load_mod_manifest_for_cli(
    path: &Path,
    format: ModResolveOutputFormat,
) -> Result<ModManifest, HubError> {
    let display = normalize_display_path(path);
    let metadata = fs::metadata(path).map_err(|err| {
        format_resolve_failure(
            format,
            EXIT_IO,
            "MOD_RESOLVE_IO_ERROR",
            &format!("failed to stat mod input `{display}`: {err}"),
            true,
        )
    })?;

    if metadata.is_dir() {
        let manifest_path = path.join(MOD_MANIFEST_FILE_NAME);
        if !manifest_path.exists() {
            return Err(format_resolve_failure(
                format,
                EXIT_IO,
                "MOD_RESOLVE_IO_ERROR",
                &format!("mod directory `{display}` is missing `{MOD_MANIFEST_FILE_NAME}`"),
                true,
            ));
        }
        let (manifest, _) = ModManifest::load_from_dir(path).map_err(|err| {
            let is_io = matches!(err, unbound_engine_assets::AssetError::Io { .. });
            format_resolve_failure(
                format,
                if is_io {
                    EXIT_IO
                } else {
                    EXIT_MOD_RESOLVE_FAILED
                },
                if is_io {
                    "MOD_RESOLVE_IO_ERROR"
                } else {
                    "MOD_RESOLVE_MANIFEST_PARSE_FAILED"
                },
                &format!("failed to load mod manifest from `{display}`: {err}"),
                is_io,
            )
        })?;
        return Ok(manifest);
    }

    if !metadata.is_file() {
        return Err(format_resolve_failure(
            format,
            EXIT_MOD_RESOLVE_FAILED,
            "MOD_RESOLVE_INVALID_INPUT",
            &format!("mod input `{display}` must be a directory or manifest file"),
            false,
        ));
    }

    if metadata.len() > MAX_MOD_MANIFEST_BYTES as u64 {
        return Err(format_resolve_failure(
            format,
            EXIT_MOD_RESOLVE_FAILED,
            "MOD_RESOLVE_MANIFEST_TOO_LARGE",
            &format!(
                "mod manifest `{display}` exceeds maximum size of {MAX_MOD_MANIFEST_BYTES} bytes"
            ),
            false,
        ));
    }

    let raw_bytes = fs::read(path).map_err(|err| {
        format_resolve_failure(
            format,
            EXIT_IO,
            "MOD_RESOLVE_IO_ERROR",
            &format!("failed to read mod manifest `{display}`: {err}"),
            true,
        )
    })?;
    let raw_text = String::from_utf8(raw_bytes).map_err(|err| {
        format_resolve_failure(
            format,
            EXIT_MOD_RESOLVE_FAILED,
            "MOD_RESOLVE_MANIFEST_PARSE_FAILED",
            &format!("mod manifest `{display}` is not valid UTF-8: {err}"),
            false,
        )
    })?;
    ModManifest::from_ron_str(&raw_text).map_err(|err| {
        format_resolve_failure(
            format,
            EXIT_MOD_RESOLVE_FAILED,
            "MOD_RESOLVE_MANIFEST_PARSE_FAILED",
            &format!("failed to parse mod manifest `{display}`: {err}"),
            false,
        )
    })
}

fn plan_to_json_value(plan: &ModLoadPlan) -> JsonValue {
    let entries: Vec<JsonValue> = plan.entries.iter().map(plan_entry_to_json_value).collect();
    JsonValue::object([
        (
            "applied_hard_edges",
            JsonValue::usize(plan.applied_hard_edges),
        ),
        (
            "applied_soft_edges",
            JsonValue::usize(plan.applied_soft_edges),
        ),
        (
            "dropped_soft_edges",
            JsonValue::usize(plan.dropped_soft_edges),
        ),
        ("entries", JsonValue::Array(entries)),
        (
            "plan_digest_blake3",
            JsonValue::string(plan.plan_digest_hex()),
        ),
        (
            "schema_version",
            JsonValue::U64(u64::from(plan.schema_version)),
        ),
    ])
}

fn plan_entry_to_json_value(entry: &ModLoadPlanEntry) -> JsonValue {
    let depends_on: Vec<JsonValue> = entry
        .depends_on
        .iter()
        .map(|id| JsonValue::string(id.as_str()))
        .collect();
    let ordered_after: Vec<JsonValue> = entry
        .ordered_after
        .iter()
        .map(|id| JsonValue::string(id.as_str()))
        .collect();
    JsonValue::object([
        ("depends_on", JsonValue::Array(depends_on)),
        ("id", JsonValue::string(entry.id.as_str())),
        ("index", JsonValue::usize(entry.index)),
        ("ordered_after", JsonValue::Array(ordered_after)),
        ("priority", JsonValue::I64(i64::from(entry.priority))),
        ("version", JsonValue::string(entry.version.to_string())),
    ])
}

fn diagnostic_to_json_value(diag: &ModResolveDiagnostic) -> JsonValue {
    let cycle_path: Vec<JsonValue> = diag
        .cycle_path
        .iter()
        .map(|id| JsonValue::string(id.as_str()))
        .collect();
    JsonValue::object([
        ("code", JsonValue::string(diag.code.as_str())),
        ("cycle_path", JsonValue::Array(cycle_path)),
        ("message", JsonValue::string(&diag.message)),
        (
            "mod_id",
            match &diag.mod_id {
                Some(id) => JsonValue::string(id.as_str()),
                None => JsonValue::Null,
            },
        ),
        (
            "related_mod_id",
            match &diag.related_mod_id {
                Some(id) => JsonValue::string(id.as_str()),
                None => JsonValue::Null,
            },
        ),
        ("severity", JsonValue::string(diag.severity.as_str())),
    ])
}

fn write_deterministic_lf_file(
    path: &Path,
    rendered: &str,
    format: ModResolveOutputFormat,
) -> Result<(), HubError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            format_resolve_failure(
                format,
                EXIT_IO,
                "MOD_RESOLVE_OUT_IO_ERROR",
                &format!(
                    "failed to create output directory `{}`: {err}",
                    normalize_display_path(parent)
                ),
                true,
            )
        })?;
    }
    let normalized = rendered.replace("\r\n", "\n");
    let mut payload = String::with_capacity(normalized.len() + 1);
    payload.push_str(&normalized);
    if !payload.ends_with('\n') {
        payload.push('\n');
    }
    fs::write(path, payload.as_bytes()).map_err(|err| {
        format_resolve_failure(
            format,
            EXIT_IO,
            "MOD_RESOLVE_OUT_IO_ERROR",
            &format!(
                "failed to write output file `{}`: {err}",
                normalize_display_path(path)
            ),
            true,
        )
    })
}

fn format_resolve_failure(
    format: ModResolveOutputFormat,
    exit_code: u8,
    code: &'static str,
    message: &str,
    is_io: bool,
) -> HubError {
    let report = match format {
        ModResolveOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string("mod-resolve")),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(MOD_RESOLVE_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        ModResolveOutputFormat::Text => {
            format!(
                "mod-resolve: status=failed error_code={code} exit_code={exit_code}\nerror: {message}"
            )
        }
    };
    HubError::ModResolveFailed {
        code,
        report,
        is_io,
    }
}

fn require_flag_value<'a>(
    args: &'a [String],
    idx: usize,
    flag: &str,
) -> Result<&'a str, HubError> {
    args.get(idx + 1)
        .map(String::as_str)
        .ok_or_else(|| HubError::InvalidArguments(format!("missing value for `{flag}`")))
}

fn set_output_format(
    slot: &mut Option<ModResolveOutputFormat>,
    new_format: ModResolveOutputFormat,
) -> Result<(), HubError> {
    if let Some(existing) = *slot
        && existing != new_format
    {
        return Err(HubError::InvalidArguments(format!(
            "conflicting output format flags: `{}` and `{}`",
            existing.as_str(),
            new_format.as_str()
        )));
    }
    *slot = Some(new_format);
    Ok(())
}

fn parse_semver_flag(flag: &str, raw: &str) -> Result<ModSemVer, HubError> {
    ModSemVer::parse(raw)
        .map_err(|err| HubError::InvalidArguments(format!("invalid `{flag}` `{raw}`: {err}")))
}

fn parse_usize_flag(flag: &str, raw: &str) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        HubError::InvalidArguments(format!(
            "invalid `{flag}` `{raw}`: expected non-negative integer"
        ))
    })
}

fn parse_priority_flag(raw: &str) -> Result<(ModId, i32), HubError> {
    let Some((id_raw, prio_raw)) = raw.split_once('=') else {
        return Err(HubError::InvalidArguments(format!(
            "invalid `--priority` `{raw}`: expected `<mod_id>=<i32>`"
        )));
    };
    let mod_id = ModId::parse(id_raw)
        .map_err(|err| HubError::InvalidArguments(format!("invalid `--priority` mod id: {err}")))?;
    let priority = prio_raw.parse::<i32>().map_err(|_| {
        HubError::InvalidArguments(format!(
            "invalid `--priority` value `{prio_raw}`: expected signed 32-bit integer"
        ))
    })?;
    Ok((mod_id, priority))
}

fn parse_order_pair_flag(flag: &str, raw: &str) -> Result<(ModId, ModId), HubError> {
    let Some((owner_raw, target_raw)) = raw.split_once(':') else {
        return Err(HubError::InvalidArguments(format!(
            "invalid `{flag}` `{raw}`: expected `<mod_id>:<target_id>`"
        )));
    };
    let owner = ModId::parse(owner_raw)
        .map_err(|err| HubError::InvalidArguments(format!("invalid `{flag}` owner: {err}")))?;
    let target = ModId::parse(target_raw)
        .map_err(|err| HubError::InvalidArguments(format!("invalid `{flag}` target: {err}")))?;
    Ok((owner, target))
}

fn validate_path_arg(path: &Path, label: &str) -> Result<(), HubError> {
    if path.as_os_str().is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "`{label}` path must not be empty"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::{AtomicU64, Ordering};

    use unbound_engine_assets::{
        MOD_MANIFEST_SCHEMA_VERSION, ModDependency, ModIntegrityAlgorithm, ModIntegrityManifest,
        ModLoadOrder, ModResolveDiagnosticCode,
    };

    use super::*;
    use crate::json::ParsedJson;

    static UNIT_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct UnitTempDir {
        path: PathBuf,
    }

    impl UnitTempDir {
        fn new(prefix: &str) -> Self {
            let seq = UNIT_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path =
                std::env::temp_dir().join(format!("unbound_mod_resolve_ut_{prefix}_{pid}_{seq}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create unit temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for UnitTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn write_mod_dir(
        root: &Path,
        dir_name: &str,
        id: &str,
        version: (u32, u32, u32),
        deps: &[(&str, &str, bool, ModLoadOrder)],
        conflicts: &[&str],
    ) -> PathBuf {
        let mut dependencies = BTreeMap::new();
        for &(dep_id, req, optional, order) in deps {
            dependencies.insert(
                ModId::parse(dep_id).expect("valid dep id"),
                ModDependency {
                    version_req: req.to_owned(),
                    optional,
                    order,
                },
            );
        }
        let conflict_set: BTreeSet<ModId> = conflicts
            .iter()
            .map(|c| ModId::parse(*c).expect("valid conflict id"))
            .collect();
        let manifest = ModManifest {
            schema_version: MOD_MANIFEST_SCHEMA_VERSION,
            id: ModId::parse(id).expect("valid mod id"),
            name: format!("Mod {id}"),
            version: ModSemVer::new(version.0, version.1, version.2),
            engine_compat: String::from("^0.1.0"),
            game_compat: None,
            dependencies,
            conflicts: conflict_set,
            capabilities: BTreeSet::new(),
            entry_scripts: Vec::new(),
            integrity: ModIntegrityManifest {
                algorithm: ModIntegrityAlgorithm::Sha256,
                files: BTreeMap::new(),
                bundle_sha256: None,
            },
        };
        let mod_dir = root.join(dir_name);
        fs::create_dir_all(&mod_dir).expect("create mod dir");
        let ron = manifest.to_ron_pretty().expect("serialize mod manifest");
        fs::write(mod_dir.join(MOD_MANIFEST_FILE_NAME), ron).expect("write mod.ron");
        mod_dir
    }

    #[test]
    fn unit_healthy_topology_resolves_deterministically_across_input_order() {
        let temp = UnitTempDir::new("healthy_order");
        let core_dir = write_mod_dir(temp.path(), "core", "core.lib", (1, 0, 0), &[], &[]);
        let mid_dir = write_mod_dir(
            temp.path(),
            "mid",
            "game.mid",
            (1, 2, 0),
            &[("core.lib", "^1.0.0", false, ModLoadOrder::LoadAfter)],
            &[],
        );
        let top_dir = write_mod_dir(
            temp.path(),
            "top",
            "ui.top",
            (0, 5, 0),
            &[("game.mid", ">=1.0.0", false, ModLoadOrder::LoadAfter)],
            &[],
        );

        let opts_a = ModResolveCliOptions {
            mod_paths: vec![core_dir.clone(), mid_dir.clone(), top_dir.clone()],
            fail_on_error: true,
            ..ModResolveCliOptions::default()
        };
        let opts_b = ModResolveCliOptions {
            mod_paths: vec![top_dir, core_dir, mid_dir],
            fail_on_error: true,
            ..ModResolveCliOptions::default()
        };

        let report_a = resolve_mod_paths_cli(&opts_a).expect("resolve order A");
        let report_b = resolve_mod_paths_cli(&opts_b).expect("resolve order B");

        assert!(report_a.is_resolvable());
        assert!(report_a.gate_passed());
        assert_eq!(report_a.exit_code(), EXIT_OK);
        assert_eq!(report_a.to_json_string(), report_b.to_json_string());
        assert_eq!(report_a.to_plain_text(), report_b.to_plain_text());

        let parsed = ParsedJson::parse(&report_a.to_json_string()).expect("valid JSON");
        let obj = parsed.as_object().expect("root object");
        let order: Vec<&str> = obj["load_order"]
            .as_array()
            .expect("load_order array")
            .iter()
            .map(|v| v.as_str().expect("string mod id"))
            .collect();
        assert_eq!(order, vec!["core.lib", "game.mid", "ui.top"]);
    }

    #[test]
    fn unit_soft_constraint_warning_triggers_fail_on_warning_gate() {
        let temp = UnitTempDir::new("soft_warn");
        let a_dir = write_mod_dir(temp.path(), "a", "mod.a", (1, 0, 0), &[], &[]);
        let b_dir = write_mod_dir(
            temp.path(),
            "b",
            "mod.b",
            (1, 0, 0),
            &[("mod.a", "^1.0.0", false, ModLoadOrder::LoadAfter)],
            &[],
        );

        let mut constraints = BTreeMap::new();
        constraints.insert(
            ModId::parse("mod.b").expect("mod.b"),
            vec![ModLoadOrderConstraint::soft_before(
                ModId::parse("mod.a").expect("mod.a"),
            )],
        );

        let opts = ModResolveCliOptions {
            mod_paths: vec![a_dir, b_dir],
            order_constraints: constraints,
            fail_on_error: true,
            fail_on_warning: true,
            ..ModResolveCliOptions::default()
        };

        let report = resolve_mod_paths_cli(&opts).expect("resolve with soft warning");
        assert!(report.is_resolvable());
        assert!(report.has_warnings());
        assert!(!report.gate_passed());
        assert_eq!(report.exit_code(), EXIT_MOD_RESOLVE_WARNING);
        assert_eq!(
            report.report.diagnostics[0].code,
            ModResolveDiagnosticCode::SoftOrderConstraintDropped
        );
    }

    #[test]
    fn unit_output_format_conflict_rejected() {
        let err = run_mod_resolve(&[
            String::from("--mod"),
            String::from("nonexistent"),
            String::from("--format"),
            String::from("text"),
            String::from("--json"),
        ])
        .expect_err("conflicting format flags must fail");
        assert!(matches!(err, HubError::InvalidArguments(_)));
    }
}
