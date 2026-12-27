use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_assets::{
    BaseI18nCatalog, DEFAULT_FALLBACK_LOCALE, I18nAuditDiagnostic, I18nDiagnosticKind,
    I18nEntrySource, I18nLayerOrigin, I18nMergeOptions, I18nOverrideConflict,
    MOD_MANIFEST_FILE_NAME, MergedI18nEntry, ModI18nOverlay, ModI18nOverlaySnapshot, ModId,
    ModManifest, merge_mod_i18n_overlays,
};

use crate::doctor::normalize_display_path;
use crate::i18n_cli::parse_rfc4180_csv;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_IO, EXIT_MOD_I18N_CONFLICT, EXIT_MOD_I18N_FAILED, EXIT_MOD_I18N_MISSING,
    EXIT_MOD_I18N_PLACEHOLDER_MISMATCH, EXIT_OK, HubError,
};

pub const MOD_I18N_AUDIT_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const MAX_MOD_I18N_OVERLAY_INPUTS: usize = 256;
pub const MAX_MOD_I18N_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModI18nOutputFormat {
    #[default]
    Text,
    Json,
}

impl ModI18nOutputFormat {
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
pub struct ModI18nAuditCliOptions {
    pub base_path: PathBuf,
    pub mod_paths: Vec<PathBuf>,
    pub default_locale_override: Option<String>,
    pub priorities: BTreeMap<ModId, i32>,
    pub merge: I18nMergeOptions,
    pub format: ModI18nOutputFormat,
    pub out_path: Option<PathBuf>,
    pub fail_on_conflict: bool,
    pub fail_on_placeholder_mismatch: bool,
    pub fail_on_missing: bool,
    pub fail_on_error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nAuditCliReport {
    pub schema_version: u64,
    pub mod_count: usize,
    pub snapshot: ModI18nOverlaySnapshot,
    pub fail_on_conflict: bool,
    pub fail_on_placeholder_mismatch: bool,
    pub fail_on_missing: bool,
    pub fail_on_error: bool,
}

impl ModI18nAuditCliReport {
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.snapshot.entries.values().map(BTreeMap::len).sum()
    }

    #[must_use]
    pub fn locale_count(&self) -> usize {
        self.snapshot.entries.len()
    }

    #[must_use]
    pub fn conflict_count(&self) -> usize {
        self.snapshot.conflicts.len()
    }

    #[must_use]
    pub fn same_priority_conflict_count(&self) -> usize {
        self.count_diagnostics_of(I18nDiagnosticKind::SamePriorityModConflict)
    }

    #[must_use]
    pub fn placeholder_mismatch_count(&self) -> usize {
        self.count_diagnostics_of(I18nDiagnosticKind::PlaceholderMismatch)
    }

    #[must_use]
    pub fn malformed_placeholder_count(&self) -> usize {
        self.count_diagnostics_of(I18nDiagnosticKind::MalformedPlaceholder)
    }

    #[must_use]
    pub fn empty_translation_count(&self) -> usize {
        self.count_diagnostics_of(I18nDiagnosticKind::EmptyTranslation)
    }

    #[must_use]
    pub fn missing_required_key_count(&self) -> usize {
        self.count_diagnostics_of(I18nDiagnosticKind::MissingRequiredKey)
    }

    fn count_diagnostics_of(&self, kind: I18nDiagnosticKind) -> usize {
        self.snapshot
            .diagnostics
            .iter()
            .filter(|diag| diag.kind == kind)
            .count()
    }

    #[must_use]
    pub fn has_placeholder_issues(&self) -> bool {
        self.placeholder_mismatch_count() > 0 || self.malformed_placeholder_count() > 0
    }

    #[must_use]
    pub fn has_missing_or_empty(&self) -> bool {
        self.missing_required_key_count() > 0 || self.empty_translation_count() > 0
    }

    #[must_use]
    pub fn has_conflicts(&self) -> bool {
        self.snapshot.has_conflicts()
    }

    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.snapshot.has_errors()
    }

    #[must_use]
    pub fn gate_failure(&self) -> Option<(u8, &'static str)> {
        if self.fail_on_placeholder_mismatch && self.has_placeholder_issues() {
            return Some((
                EXIT_MOD_I18N_PLACEHOLDER_MISMATCH,
                "MOD_I18N_PLACEHOLDER_MISMATCH",
            ));
        }
        if self.fail_on_missing && self.has_missing_or_empty() {
            return Some((EXIT_MOD_I18N_MISSING, "MOD_I18N_MISSING_OR_EMPTY"));
        }
        if self.fail_on_conflict && self.has_conflicts() {
            return Some((EXIT_MOD_I18N_CONFLICT, "MOD_I18N_OVERRIDE_CONFLICT"));
        }
        if self.fail_on_error && self.has_errors() {
            if self.has_placeholder_issues() {
                return Some((
                    EXIT_MOD_I18N_PLACEHOLDER_MISMATCH,
                    "MOD_I18N_PLACEHOLDER_MISMATCH",
                ));
            }
            if self.has_missing_or_empty() {
                return Some((EXIT_MOD_I18N_MISSING, "MOD_I18N_MISSING_OR_EMPTY"));
            }
            return Some((EXIT_MOD_I18N_FAILED, "MOD_I18N_ERRORS_DETECTED"));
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
        let digest = self.snapshot.snapshot_digest_hex();
        let mut out = String::with_capacity(
            256 + self.snapshot.conflicts.len() * 96 + self.snapshot.diagnostics.len() * 128,
        );
        let _ = write!(
            out,
            "mod-i18n-audit: status={status} exit_code={} default_locale={} mods={} locales={} entries={} conflicts={} errors={} warnings={} blocked={} snapshot_digest_blake3={digest}",
            self.exit_code(),
            self.snapshot.default_locale,
            self.mod_count,
            self.locale_count(),
            self.entry_count(),
            self.conflict_count(),
            self.snapshot.error_count,
            self.snapshot.warning_count,
            self.snapshot.blocked_override_count,
        );

        let layers: Vec<String> = self
            .snapshot
            .applied_layers
            .iter()
            .map(format_layer_origin)
            .collect();
        let _ = write!(out, "\nlayers: {}", layers.join(", "));

        for conflict in &self.snapshot.conflicts {
            let contenders: Vec<String> = conflict
                .contending_mods
                .iter()
                .map(format_layer_origin)
                .collect();
            let same_priority: Vec<&str> = conflict
                .same_priority_contenders
                .iter()
                .map(ModId::as_str)
                .collect();
            let _ = write!(
                out,
                "\n  ! conflict[{}/{}]: winner={} contenders=[{}] same_priority=[{}]",
                conflict.locale,
                conflict.key,
                format_layer_origin(&conflict.winner),
                contenders.join(","),
                same_priority.join(","),
            );
        }

        for diag in &self.snapshot.diagnostics {
            let source = diag
                .source
                .as_ref()
                .map_or_else(|| String::from("none"), format_layer_origin);
            let _ = write!(
                out,
                "\n  - diag[{}:{}]: locale={} key={} source={} blocked={} message={}",
                diag.severity.as_str(),
                diag.kind.as_str(),
                diag.locale,
                diag.key,
                source,
                diag.blocked,
                diag.message,
            );
        }

        out
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let status = if self.gate_passed() { "ok" } else { "failed" };
        let applied_layers: Vec<JsonValue> = self
            .snapshot
            .applied_layers
            .iter()
            .map(layer_origin_to_json)
            .collect();
        let conflicts: Vec<JsonValue> = self
            .snapshot
            .conflicts
            .iter()
            .map(conflict_to_json)
            .collect();
        let diagnostics: Vec<JsonValue> = self
            .snapshot
            .diagnostics
            .iter()
            .map(diagnostic_to_json)
            .collect();

        let entries_obj = JsonValue::object(self.snapshot.entries.iter().map(|(locale, map)| {
            let keys_obj = JsonValue::object(
                map.iter()
                    .map(|(key, entry)| (key.clone(), merged_entry_to_json(entry))),
            );
            (locale.clone(), keys_obj)
        }));

        let fallback_chains_obj =
            JsonValue::object(self.snapshot.fallback_chains.iter().map(|(locale, chain)| {
                let chain_arr = JsonValue::Array(
                    chain.iter().map(|tag| JsonValue::string(tag)).collect(),
                );
                (locale.clone(), chain_arr)
            }));

        JsonValue::object([
            ("applied_layers", JsonValue::Array(applied_layers)),
            (
                "blocked_override_count",
                JsonValue::usize(self.snapshot.blocked_override_count),
            ),
            ("command", JsonValue::string("mod-i18n-audit")),
            ("conflict_count", JsonValue::usize(self.conflict_count())),
            ("conflicts", JsonValue::Array(conflicts)),
            (
                "default_locale",
                JsonValue::string(&self.snapshot.default_locale),
            ),
            (
                "diagnostic_count",
                JsonValue::usize(self.snapshot.diagnostics.len()),
            ),
            ("diagnostics", JsonValue::Array(diagnostics)),
            (
                "empty_translation_count",
                JsonValue::usize(self.empty_translation_count()),
            ),
            ("entries", entries_obj),
            ("entry_count", JsonValue::usize(self.entry_count())),
            ("error_count", JsonValue::usize(self.snapshot.error_count)),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            ("fail_on_conflict", JsonValue::Bool(self.fail_on_conflict)),
            ("fail_on_error", JsonValue::Bool(self.fail_on_error)),
            ("fail_on_missing", JsonValue::Bool(self.fail_on_missing)),
            (
                "fail_on_placeholder_mismatch",
                JsonValue::Bool(self.fail_on_placeholder_mismatch),
            ),
            ("fallback_chains", fallback_chains_obj),
            ("has_conflicts", JsonValue::Bool(self.has_conflicts())),
            ("has_errors", JsonValue::Bool(self.has_errors())),
            ("locale_count", JsonValue::usize(self.locale_count())),
            (
                "malformed_placeholder_count",
                JsonValue::usize(self.malformed_placeholder_count()),
            ),
            (
                "missing_required_key_count",
                JsonValue::usize(self.missing_required_key_count()),
            ),
            ("mod_count", JsonValue::usize(self.mod_count)),
            (
                "placeholder_mismatch_count",
                JsonValue::usize(self.placeholder_mismatch_count()),
            ),
            (
                "same_priority_conflict_count",
                JsonValue::usize(self.same_priority_conflict_count()),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            (
                "snapshot_digest_blake3",
                JsonValue::string(self.snapshot.snapshot_digest_hex()),
            ),
            (
                "snapshot_schema_version",
                JsonValue::U64(u64::from(self.snapshot.schema_version)),
            ),
            ("status", JsonValue::string(status)),
            (
                "warning_count",
                JsonValue::usize(self.snapshot.warning_count),
            ),
        ])
        .to_pretty_string()
    }

    #[must_use]
    pub fn render(&self, format: ModI18nOutputFormat) -> String {
        match format {
            ModI18nOutputFormat::Text => self.to_plain_text(),
            ModI18nOutputFormat::Json => self.to_json_string(),
        }
    }
}

#[must_use]
pub fn mod_i18n_audit_usage_text() -> String {
    [
        "usage: unbound-engine-hub mod-i18n-audit --base <catalog_json_or_dir> [--mod <overlay_json_or_mod_dir>]... [--default-locale <tag>] [--require-key <key>]... [--priority <mod_id>=<i32>]... [--allow-placeholder-mismatch] [--allow-malformed-placeholders] [--allow-empty-translations] [--format json|text] [--json] [--out <path>] [--fail-on-conflict] [--fail-on-placeholder-mismatch] [--fail-on-missing] [--fail-on-error]",
        "",
        "Merges a base localization catalog with multi-mod i18n overlays and audits override conflicts, placeholder sets, and missing/empty translations deterministically.",
    ]
    .join("\n")
}

pub fn audit_mod_i18n_cli(
    options: &ModI18nAuditCliOptions,
) -> Result<ModI18nAuditCliReport, HubError> {
    if options.mod_paths.len() > MAX_MOD_I18N_OVERLAY_INPUTS {
        return Err(format_mod_i18n_failure(
            options.format,
            EXIT_MOD_I18N_FAILED,
            "MOD_I18N_INPUT_LIMIT_EXCEEDED",
            &format!(
                "mod overlay count {} exceeds safety limit {MAX_MOD_I18N_OVERLAY_INPUTS}",
                options.mod_paths.len()
            ),
            false,
        ));
    }

    let mut base = load_base_catalog(&options.base_path, options.format)?;
    if let Some(locale_override) = &options.default_locale_override {
        base.default_locale.clone_from(locale_override);
    }

    let mut overlays = Vec::with_capacity(options.mod_paths.len());
    for mod_path in &options.mod_paths {
        let mut overlay = load_mod_overlay(mod_path, options.format)?;
        if let Some(&priority_override) = options.priorities.get(&overlay.mod_id) {
            overlay.priority = priority_override;
        }
        overlays.push(overlay);
    }

    let snapshot = merge_mod_i18n_overlays(&base, &overlays, &options.merge).map_err(|err| {
        format_mod_i18n_failure(
            options.format,
            EXIT_MOD_I18N_FAILED,
            "MOD_I18N_MERGE_FAILED",
            &err.to_string(),
            false,
        )
    })?;

    Ok(ModI18nAuditCliReport {
        schema_version: MOD_I18N_AUDIT_CLI_JSON_SCHEMA_VERSION,
        mod_count: overlays.len(),
        snapshot,
        fail_on_conflict: options.fail_on_conflict,
        fail_on_placeholder_mismatch: options.fail_on_placeholder_mismatch,
        fail_on_missing: options.fail_on_missing,
        fail_on_error: options.fail_on_error,
    })
}

pub(crate) fn run_mod_i18n_audit(args: &[String]) -> Result<String, HubError> {
    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "-h" | "--help"))
    {
        return Ok(mod_i18n_audit_usage_text());
    }

    let mut base_path: Option<PathBuf> = None;
    let mut options = ModI18nAuditCliOptions::default();
    let mut format: Option<ModI18nOutputFormat> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--base" {
            let value = require_flag_value(args, idx, "--base")?;
            base_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--base=") {
            base_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--mod" {
            let value = require_flag_value(args, idx, "--mod")?;
            options.mod_paths.push(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--mod=") {
            options.mod_paths.push(PathBuf::from(value));
            idx += 1;
        } else if arg == "--default-locale" {
            let value = require_flag_value(args, idx, "--default-locale")?;
            options.default_locale_override = Some(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--default-locale=") {
            options.default_locale_override = Some(value.to_owned());
            idx += 1;
        } else if arg == "--require-key" {
            let value = require_flag_value(args, idx, "--require-key")?;
            options.merge.required_keys.insert(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--require-key=") {
            options.merge.required_keys.insert(value.to_owned());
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
        } else if arg == "--allow-placeholder-mismatch" {
            options.merge.reject_placeholder_mismatch = false;
            idx += 1;
        } else if arg == "--allow-malformed-placeholders" {
            options.merge.reject_malformed_placeholders = false;
            idx += 1;
        } else if arg == "--allow-empty-translations" {
            options.merge.reject_empty_translations = false;
            idx += 1;
        } else if arg == "--format" {
            let value = require_flag_value(args, idx, "--format")?;
            let parsed =
                ModI18nOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            set_output_format(&mut format, parsed)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            let parsed =
                ModI18nOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            set_output_format(&mut format, parsed)?;
            idx += 1;
        } else if arg == "--json" {
            set_output_format(&mut format, ModI18nOutputFormat::Json)?;
            idx += 1;
        } else if arg == "--out" {
            let value = require_flag_value(args, idx, "--out")?;
            options.out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            options.out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--fail-on-conflict" {
            options.fail_on_conflict = true;
            idx += 1;
        } else if arg == "--fail-on-placeholder-mismatch" {
            options.fail_on_placeholder_mismatch = true;
            idx += 1;
        } else if arg == "--fail-on-missing" {
            options.fail_on_missing = true;
            idx += 1;
        } else if arg == "--fail-on-error" {
            options.fail_on_error = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `mod-i18n-audit`\n\n{}",
                mod_i18n_audit_usage_text()
            )));
        } else if base_path.is_none() {
            base_path = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `mod-i18n-audit`\n\n{}",
                mod_i18n_audit_usage_text()
            )));
        }
    }

    let Some(base) = base_path else {
        return Err(HubError::InvalidArguments(mod_i18n_audit_usage_text()));
    };
    validate_path_arg(&base, "base")?;
    for mod_path in &options.mod_paths {
        validate_path_arg(mod_path, "mod")?;
    }
    if let Some(out) = &options.out_path {
        validate_path_arg(out, "out")?;
    }

    options.base_path = base;
    options.format = format.unwrap_or(ModI18nOutputFormat::Text);

    let cli_report = audit_mod_i18n_cli(&options)?;
    let rendered = cli_report.render(options.format);

    if let Some(out_file) = &options.out_path {
        write_deterministic_lf_file(out_file, &rendered, options.format)?;
    }

    if let Some((exit_code, code)) = cli_report.gate_failure() {
        return match exit_code {
            EXIT_MOD_I18N_PLACEHOLDER_MISMATCH => Err(HubError::ModI18nPlaceholderMismatch {
                code,
                report: rendered,
            }),
            EXIT_MOD_I18N_MISSING => Err(HubError::ModI18nMissing {
                code,
                report: rendered,
            }),
            EXIT_MOD_I18N_CONFLICT => Err(HubError::ModI18nConflict {
                code,
                report: rendered,
            }),
            _ => Err(HubError::ModI18nFailed {
                code,
                report: rendered,
                is_io: false,
            }),
        };
    }

    Ok(rendered)
}

fn load_base_catalog(
    path: &Path,
    format: ModI18nOutputFormat,
) -> Result<BaseI18nCatalog, HubError> {
    let display = normalize_display_path(path);
    let metadata = fs::metadata(path).map_err(|err| {
        format_mod_i18n_failure(
            format,
            EXIT_IO,
            "MOD_I18N_IO_ERROR",
            &format!("failed to stat base i18n input `{display}`: {err}"),
            true,
        )
    })?;

    if metadata.is_file() {
        let parsed = read_and_parse_json_file(path, format)?;
        return parse_base_catalog_json(&parsed, &display, format);
    }

    if !metadata.is_dir() {
        return Err(format_mod_i18n_failure(
            format,
            EXIT_MOD_I18N_FAILED,
            "MOD_I18N_INVALID_INPUT",
            &format!("base i18n input `{display}` must be a JSON file or directory"),
            false,
        ));
    }

    let locales = load_locales_from_dir(path, format)?;
    Ok(BaseI18nCatalog {
        default_locale: String::from(DEFAULT_FALLBACK_LOCALE),
        locales,
        required_keys: BTreeSet::new(),
    })
}

fn load_mod_overlay(path: &Path, format: ModI18nOutputFormat) -> Result<ModI18nOverlay, HubError> {
    let display = normalize_display_path(path);
    let metadata = fs::metadata(path).map_err(|err| {
        format_mod_i18n_failure(
            format,
            EXIT_IO,
            "MOD_I18N_IO_ERROR",
            &format!("failed to stat mod i18n input `{display}`: {err}"),
            true,
        )
    })?;

    if metadata.is_file() {
        let parsed = read_and_parse_json_file(path, format)?;
        return parse_mod_overlay_json(&parsed, None, &display, format);
    }

    if !metadata.is_dir() {
        return Err(format_mod_i18n_failure(
            format,
            EXIT_MOD_I18N_FAILED,
            "MOD_I18N_INVALID_INPUT",
            &format!("mod i18n input `{display}` must be a JSON file or mod directory"),
            false,
        ));
    }

    let manifest_mod_id = if path.join(MOD_MANIFEST_FILE_NAME).is_file() {
        let (manifest, _) = ModManifest::load_from_dir(path).map_err(|err| {
            let is_io = matches!(err, unbound_engine_assets::AssetError::Io { .. });
            format_mod_i18n_failure(
                format,
                if is_io { EXIT_IO } else { EXIT_MOD_I18N_FAILED },
                if is_io {
                    "MOD_I18N_IO_ERROR"
                } else {
                    "MOD_I18N_MANIFEST_PARSE_FAILED"
                },
                &format!("failed to load mod manifest from `{display}`: {err}"),
                is_io,
            )
        })?;
        Some(manifest.id)
    } else {
        None
    };

    let overlay_json_path = path.join("i18n.json");
    if overlay_json_path.is_file() {
        let parsed = read_and_parse_json_file(&overlay_json_path, format)?;
        return parse_mod_overlay_json(
            &parsed,
            manifest_mod_id,
            &normalize_display_path(&overlay_json_path),
            format,
        );
    }

    let Some(mod_id) = manifest_mod_id else {
        return Err(format_mod_i18n_failure(
            format,
            EXIT_MOD_I18N_FAILED,
            "MOD_I18N_INVALID_INPUT",
            &format!(
                "mod directory `{display}` must contain `{MOD_MANIFEST_FILE_NAME}` or `i18n.json`"
            ),
            false,
        ));
    };

    let locale_dir = if path.join("i18n").is_dir() {
        path.join("i18n")
    } else if path.join("locales").is_dir() {
        path.join("locales")
    } else {
        return Err(format_mod_i18n_failure(
            format,
            EXIT_MOD_I18N_FAILED,
            "MOD_I18N_INVALID_INPUT",
            &format!(
                "mod directory `{display}` has no `i18n.json`, `i18n/`, or `locales/` directory"
            ),
            false,
        ));
    };

    let locales = load_locales_from_dir(&locale_dir, format)?;
    Ok(ModI18nOverlay {
        mod_id,
        priority: 0,
        locales,
    })
}

fn load_locales_from_dir(
    dir: &Path,
    format: ModI18nOutputFormat,
) -> Result<BTreeMap<String, BTreeMap<String, String>>, HubError> {
    let display = normalize_display_path(dir);
    let read_dir = fs::read_dir(dir).map_err(|err| {
        format_mod_i18n_failure(
            format,
            EXIT_IO,
            "MOD_I18N_IO_ERROR",
            &format!("failed to scan locale directory `{display}`: {err}"),
            true,
        )
    })?;

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for entry_res in read_dir {
        let entry = entry_res.map_err(|err| {
            format_mod_i18n_failure(
                format,
                EXIT_IO,
                "MOD_I18N_IO_ERROR",
                &format!("failed to read entry in locale directory `{display}`: {err}"),
                true,
            )
        })?;
        let path = entry.path();
        if path.is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            files.push((name, path));
        }
    }
    files.sort_by(|lhs, rhs| lhs.0.cmp(&rhs.0));

    let mut locales: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for (_, file_path) in files {
        let Some(ext) = file_path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        let Some(stem) = file_path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let file_display = normalize_display_path(&file_path);
        match ext {
            "json" => {
                let parsed = read_and_parse_json_file(&file_path, format)?;
                let obj = parsed.as_object().map_err(|err| {
                    format_mod_i18n_failure(
                        format,
                        EXIT_MOD_I18N_FAILED,
                        "MOD_I18N_JSON_PARSE_FAILED",
                        &format!("locale file `{file_display}` must be a JSON object: {err}"),
                        false,
                    )
                })?;
                if let Some(nested_locales) = obj.get("locales") {
                    let parsed_map = parse_locales_map(nested_locales, &file_display, format)?;
                    for (loc, entries) in parsed_map {
                        locales.entry(loc).or_default().extend(entries);
                    }
                } else {
                    let entries = parse_string_map(obj, &file_display, format)?;
                    locales.entry(stem.to_owned()).or_default().extend(entries);
                }
            }
            "csv" => {
                let text = read_utf8_file(&file_path, format)?;
                let rows = parse_rfc4180_csv(&text).map_err(|err| {
                    format_mod_i18n_failure(
                        format,
                        EXIT_MOD_I18N_FAILED,
                        "MOD_I18N_CSV_PARSE_FAILED",
                        &format!("failed to parse CSV `{file_display}`: {err}"),
                        false,
                    )
                })?;
                let entries = parse_csv_entries(&rows, &file_display, format)?;
                locales.entry(stem.to_owned()).or_default().extend(entries);
            }
            _ => {}
        }
    }

    Ok(locales)
}

fn parse_csv_entries(
    rows: &[Vec<String>],
    display: &str,
    format: ModI18nOutputFormat,
) -> Result<BTreeMap<String, String>, HubError> {
    let mut entries = BTreeMap::new();
    for (idx, row) in rows.iter().enumerate() {
        if row.is_empty() || (row.len() == 1 && row[0].trim().is_empty()) {
            continue;
        }
        if row.len() < 2 {
            return Err(format_mod_i18n_failure(
                format,
                EXIT_MOD_I18N_FAILED,
                "MOD_I18N_CSV_PARSE_FAILED",
                &format!("CSV `{display}` row {} must have at least 2 columns", idx + 1),
                false,
            ));
        }
        if idx == 0
            && row[0].trim().eq_ignore_ascii_case("key")
            && (row[1].trim().eq_ignore_ascii_case("value")
                || row[1].trim().eq_ignore_ascii_case("text"))
        {
            continue;
        }
        entries.insert(row[0].clone(), row[1].clone());
    }
    Ok(entries)
}

fn parse_base_catalog_json(
    parsed: &ParsedJson,
    display: &str,
    format: ModI18nOutputFormat,
) -> Result<BaseI18nCatalog, HubError> {
    let obj = parsed.as_object().map_err(|err| {
        format_mod_i18n_failure(
            format,
            EXIT_MOD_I18N_FAILED,
            "MOD_I18N_JSON_PARSE_FAILED",
            &format!("base catalog `{display}` must be a JSON object: {err}"),
            false,
        )
    })?;

    let default_locale = match obj.get("default_locale") {
        Some(val) => val
            .as_str()
            .map_err(|err| {
                format_mod_i18n_failure(
                    format,
                    EXIT_MOD_I18N_FAILED,
                    "MOD_I18N_JSON_PARSE_FAILED",
                    &format!("`default_locale` in `{display}` must be a string: {err}"),
                    false,
                )
            })?
            .to_owned(),
        None => String::from(DEFAULT_FALLBACK_LOCALE),
    };

    let locales_val = obj.get("locales").ok_or_else(|| {
        format_mod_i18n_failure(
            format,
            EXIT_MOD_I18N_FAILED,
            "MOD_I18N_JSON_PARSE_FAILED",
            &format!("base catalog `{display}` is missing required field `locales`"),
            false,
        )
    })?;
    let locales = parse_locales_map(locales_val, display, format)?;

    let mut required_keys = BTreeSet::new();
    if let Some(req_val) = obj.get("required_keys") {
        let items = req_val.as_array().map_err(|err| {
            format_mod_i18n_failure(
                format,
                EXIT_MOD_I18N_FAILED,
                "MOD_I18N_JSON_PARSE_FAILED",
                &format!("`required_keys` in `{display}` must be an array: {err}"),
                false,
            )
        })?;
        for item in items {
            let key = item.as_str().map_err(|err| {
                format_mod_i18n_failure(
                    format,
                    EXIT_MOD_I18N_FAILED,
                    "MOD_I18N_JSON_PARSE_FAILED",
                    &format!("`required_keys` element in `{display}` must be a string: {err}"),
                    false,
                )
            })?;
            required_keys.insert(key.to_owned());
        }
    }

    Ok(BaseI18nCatalog {
        default_locale,
        locales,
        required_keys,
    })
}

fn parse_mod_overlay_json(
    parsed: &ParsedJson,
    fallback_mod_id: Option<ModId>,
    display: &str,
    format: ModI18nOutputFormat,
) -> Result<ModI18nOverlay, HubError> {
    let obj = parsed.as_object().map_err(|err| {
        format_mod_i18n_failure(
            format,
            EXIT_MOD_I18N_FAILED,
            "MOD_I18N_JSON_PARSE_FAILED",
            &format!("mod overlay `{display}` must be a JSON object: {err}"),
            false,
        )
    })?;

    let mod_id = match obj.get("mod_id") {
        Some(val) => {
            let raw = val.as_str().map_err(|err| {
                format_mod_i18n_failure(
                    format,
                    EXIT_MOD_I18N_FAILED,
                    "MOD_I18N_JSON_PARSE_FAILED",
                    &format!("`mod_id` in `{display}` must be a string: {err}"),
                    false,
                )
            })?;
            ModId::parse(raw).map_err(|err| {
                format_mod_i18n_failure(
                    format,
                    EXIT_MOD_I18N_FAILED,
                    "MOD_I18N_INVALID_MOD_ID",
                    &format!("invalid `mod_id` `{raw}` in `{display}`: {err}"),
                    false,
                )
            })?
        }
        None => fallback_mod_id.ok_or_else(|| {
            format_mod_i18n_failure(
                format,
                EXIT_MOD_I18N_FAILED,
                "MOD_I18N_JSON_PARSE_FAILED",
                &format!("mod overlay `{display}` is missing required field `mod_id`"),
                false,
            )
        })?,
    };

    let priority = match obj.get("priority") {
        Some(val) => {
            let raw = val.as_i64().map_err(|err| {
                format_mod_i18n_failure(
                    format,
                    EXIT_MOD_I18N_FAILED,
                    "MOD_I18N_JSON_PARSE_FAILED",
                    &format!("`priority` in `{display}` must be an integer: {err}"),
                    false,
                )
            })?;
            i32::try_from(raw).map_err(|_| {
                format_mod_i18n_failure(
                    format,
                    EXIT_MOD_I18N_FAILED,
                    "MOD_I18N_JSON_PARSE_FAILED",
                    &format!("`priority` {raw} in `{display}` is out of i32 range"),
                    false,
                )
            })?
        }
        None => 0,
    };

    let locales_val = obj.get("locales").ok_or_else(|| {
        format_mod_i18n_failure(
            format,
            EXIT_MOD_I18N_FAILED,
            "MOD_I18N_JSON_PARSE_FAILED",
            &format!("mod overlay `{display}` is missing required field `locales`"),
            false,
        )
    })?;
    let locales = parse_locales_map(locales_val, display, format)?;

    Ok(ModI18nOverlay {
        mod_id,
        priority,
        locales,
    })
}

fn parse_locales_map(
    value: &ParsedJson,
    display: &str,
    format: ModI18nOutputFormat,
) -> Result<BTreeMap<String, BTreeMap<String, String>>, HubError> {
    let locales_obj = value.as_object().map_err(|err| {
        format_mod_i18n_failure(
            format,
            EXIT_MOD_I18N_FAILED,
            "MOD_I18N_JSON_PARSE_FAILED",
            &format!("`locales` in `{display}` must be a JSON object: {err}"),
            false,
        )
    })?;

    let mut out = BTreeMap::new();
    for (locale, entries_val) in locales_obj {
        let entries_obj = entries_val.as_object().map_err(|err| {
            format_mod_i18n_failure(
                format,
                EXIT_MOD_I18N_FAILED,
                "MOD_I18N_JSON_PARSE_FAILED",
                &format!("locale `{locale}` in `{display}` must be a JSON object: {err}"),
                false,
            )
        })?;
        let entries = parse_string_map(entries_obj, display, format)?;
        out.insert(locale.clone(), entries);
    }
    Ok(out)
}

fn parse_string_map(
    obj: &BTreeMap<String, ParsedJson>,
    display: &str,
    format: ModI18nOutputFormat,
) -> Result<BTreeMap<String, String>, HubError> {
    let mut out = BTreeMap::new();
    for (key, val) in obj {
        let text = val.as_str().map_err(|err| {
            format_mod_i18n_failure(
                format,
                EXIT_MOD_I18N_FAILED,
                "MOD_I18N_JSON_PARSE_FAILED",
                &format!("translation value for `{key}` in `{display}` must be a string: {err}"),
                false,
            )
        })?;
        out.insert(key.clone(), text.to_owned());
    }
    Ok(out)
}

fn read_utf8_file(path: &Path, format: ModI18nOutputFormat) -> Result<String, HubError> {
    let display = normalize_display_path(path);
    let metadata = fs::metadata(path).map_err(|err| {
        format_mod_i18n_failure(
            format,
            EXIT_IO,
            "MOD_I18N_IO_ERROR",
            &format!("failed to stat `{display}`: {err}"),
            true,
        )
    })?;
    if metadata.len() > MAX_MOD_I18N_FILE_BYTES {
        return Err(format_mod_i18n_failure(
            format,
            EXIT_MOD_I18N_FAILED,
            "MOD_I18N_FILE_TOO_LARGE",
            &format!("file `{display}` exceeds maximum size of {MAX_MOD_I18N_FILE_BYTES} bytes"),
            false,
        ));
    }
    let bytes = fs::read(path).map_err(|err| {
        format_mod_i18n_failure(
            format,
            EXIT_IO,
            "MOD_I18N_IO_ERROR",
            &format!("failed to read `{display}`: {err}"),
            true,
        )
    })?;
    String::from_utf8(bytes).map_err(|err| {
        format_mod_i18n_failure(
            format,
            EXIT_MOD_I18N_FAILED,
            "MOD_I18N_INVALID_UTF8",
            &format!("file `{display}` is not valid UTF-8: {err}"),
            false,
        )
    })
}

fn read_and_parse_json_file(
    path: &Path,
    format: ModI18nOutputFormat,
) -> Result<ParsedJson, HubError> {
    let text = read_utf8_file(path, format)?;
    ParsedJson::parse(&text).map_err(|err| {
        format_mod_i18n_failure(
            format,
            EXIT_MOD_I18N_FAILED,
            "MOD_I18N_JSON_PARSE_FAILED",
            &format!(
                "failed to parse JSON `{}`: {err}",
                normalize_display_path(path)
            ),
            false,
        )
    })
}

fn format_layer_origin(origin: &I18nLayerOrigin) -> String {
    match origin {
        I18nLayerOrigin::Base => String::from("base"),
        I18nLayerOrigin::Mod { mod_id, priority } => format!("mod:{mod_id}({priority})"),
    }
}

fn layer_origin_to_json(origin: &I18nLayerOrigin) -> JsonValue {
    match origin {
        I18nLayerOrigin::Base => JsonValue::object([("kind", JsonValue::string("base"))]),
        I18nLayerOrigin::Mod { mod_id, priority } => JsonValue::object([
            ("kind", JsonValue::string("mod")),
            ("mod_id", JsonValue::string(mod_id.as_str())),
            ("priority", JsonValue::I64(i64::from(*priority))),
        ]),
    }
}

fn entry_source_to_json(source: &I18nEntrySource) -> JsonValue {
    JsonValue::object([
        ("origin", layer_origin_to_json(&source.origin)),
        (
            "placeholders",
            JsonValue::Array(
                source
                    .placeholders
                    .iter()
                    .map(|p| JsonValue::string(p))
                    .collect(),
            ),
        ),
        ("value", JsonValue::string(&source.value)),
    ])
}

fn merged_entry_to_json(entry: &MergedI18nEntry) -> JsonValue {
    JsonValue::object([
        ("owner", layer_origin_to_json(&entry.owner)),
        (
            "placeholders",
            JsonValue::Array(
                entry
                    .placeholders
                    .iter()
                    .map(|p| JsonValue::string(p))
                    .collect(),
            ),
        ),
        (
            "shadowed_sources",
            JsonValue::Array(
                entry
                    .shadowed_sources
                    .iter()
                    .map(entry_source_to_json)
                    .collect(),
            ),
        ),
        ("value", JsonValue::string(&entry.value)),
    ])
}

fn conflict_to_json(conflict: &I18nOverrideConflict) -> JsonValue {
    JsonValue::object([
        (
            "contending_mods",
            JsonValue::Array(
                conflict
                    .contending_mods
                    .iter()
                    .map(layer_origin_to_json)
                    .collect(),
            ),
        ),
        ("key", JsonValue::string(&conflict.key)),
        ("locale", JsonValue::string(&conflict.locale)),
        (
            "same_priority_contenders",
            JsonValue::Array(
                conflict
                    .same_priority_contenders
                    .iter()
                    .map(|id| JsonValue::string(id.as_str()))
                    .collect(),
            ),
        ),
        ("winner", layer_origin_to_json(&conflict.winner)),
    ])
}

fn diagnostic_to_json(diag: &I18nAuditDiagnostic) -> JsonValue {
    JsonValue::object([
        (
            "actual_placeholders",
            JsonValue::Array(
                diag.actual_placeholders
                    .iter()
                    .map(|p| JsonValue::string(p))
                    .collect(),
            ),
        ),
        ("blocked", JsonValue::Bool(diag.blocked)),
        (
            "expected_placeholders",
            JsonValue::Array(
                diag.expected_placeholders
                    .iter()
                    .map(|p| JsonValue::string(p))
                    .collect(),
            ),
        ),
        ("key", JsonValue::string(&diag.key)),
        ("kind", JsonValue::string(diag.kind.as_str())),
        ("locale", JsonValue::string(&diag.locale)),
        ("message", JsonValue::string(&diag.message)),
        ("severity", JsonValue::string(diag.severity.as_str())),
        (
            "source",
            match &diag.source {
                Some(origin) => layer_origin_to_json(origin),
                None => JsonValue::Null,
            },
        ),
    ])
}

fn write_deterministic_lf_file(
    path: &Path,
    rendered: &str,
    format: ModI18nOutputFormat,
) -> Result<(), HubError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            format_mod_i18n_failure(
                format,
                EXIT_IO,
                "MOD_I18N_OUT_IO_ERROR",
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
        format_mod_i18n_failure(
            format,
            EXIT_IO,
            "MOD_I18N_OUT_IO_ERROR",
            &format!(
                "failed to write output file `{}`: {err}",
                normalize_display_path(path)
            ),
            true,
        )
    })
}

fn format_mod_i18n_failure(
    format: ModI18nOutputFormat,
    exit_code: u8,
    code: &'static str,
    message: &str,
    is_io: bool,
) -> HubError {
    let report = match format {
        ModI18nOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string("mod-i18n-audit")),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(MOD_I18N_AUDIT_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        ModI18nOutputFormat::Text => {
            format!(
                "mod-i18n-audit: status=failed error_code={code} exit_code={exit_code}\nerror: {message}"
            )
        }
    };
    HubError::ModI18nFailed {
        code,
        report,
        is_io,
    }
}

fn require_flag_value<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, HubError> {
    args.get(idx + 1)
        .map(String::as_str)
        .ok_or_else(|| HubError::InvalidArguments(format!("missing value for `{flag}`")))
}

fn set_output_format(
    slot: &mut Option<ModI18nOutputFormat>,
    new_format: ModI18nOutputFormat,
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

fn parse_priority_flag(raw: &str) -> Result<(ModId, i32), HubError> {
    let Some((raw_id, raw_priority)) = raw.split_once('=') else {
        return Err(HubError::InvalidArguments(format!(
            "invalid `--priority` value `{raw}` (expected `<mod_id>=<i32>`)"
        )));
    };
    let mod_id = ModId::parse(raw_id.trim()).map_err(|err| {
        HubError::InvalidArguments(format!(
            "invalid mod id `{raw_id}` in `--priority`: {err}"
        ))
    })?;
    let priority = raw_priority.trim().parse::<i32>().map_err(|_| {
        HubError::InvalidArguments(format!(
            "invalid priority `{raw_priority}` in `--priority` (expected signed 32-bit integer)"
        ))
    })?;
    Ok((mod_id, priority))
}

fn validate_path_arg(path: &Path, label: &str) -> Result<(), HubError> {
    if path.as_os_str().is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "{label} path must not be empty"
        )));
    }
    if path.to_string_lossy().contains('\0') {
        return Err(HubError::InvalidArguments(format!(
            "{label} path must not contain NUL bytes"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static UNIT_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(prefix: &str) -> PathBuf {
        let seq = UNIT_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "unbound_hub_mod_i18n_unit_{prefix}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create unit temp dir");
        dir
    }

    #[test]
    fn clean_merge_passes_all_gates_and_has_blake3_digest() {
        let dir = temp_dir("clean");
        let base_file = dir.join("base.json");
        let mod_a = dir.join("mod_a.json");

        fs::write(
            &base_file,
            r#"{
  "default_locale": "en",
  "required_keys": ["ui.play", "ui.greet"],
  "locales": {
    "en": {
      "ui.play": "Play",
      "ui.greet": "Hello {player}"
    }
  }
}"#,
        )
        .expect("write base");
        fs::write(
            &mod_a,
            r#"{
  "mod_id": "mod.alpha",
  "priority": 10,
  "locales": {
    "en": {
      "ui.greet": "Welcome, {player}!"
    },
    "zh-CN": {
      "ui.play": "开始游戏",
      "ui.greet": "欢迎，{player}！"
    }
  }
}"#,
        )
        .expect("write mod_a");

        let options = ModI18nAuditCliOptions {
            base_path: base_file,
            mod_paths: vec![mod_a],
            fail_on_conflict: true,
            fail_on_placeholder_mismatch: true,
            fail_on_missing: true,
            fail_on_error: true,
            ..ModI18nAuditCliOptions::default()
        };

        let report = audit_mod_i18n_cli(&options).expect("clean merge should succeed");
        assert!(report.gate_passed());
        assert_eq!(report.exit_code(), EXIT_OK);
        assert_eq!(report.mod_count, 1);
        assert_eq!(report.conflict_count(), 0);
        assert_eq!(report.snapshot.error_count, 0);
        assert_eq!(report.snapshot.snapshot_digest_hex().len(), 64);

        let parsed = ParsedJson::parse(&report.to_json_string()).expect("valid JSON");
        let obj = parsed.as_object().expect("root object");
        assert_eq!(obj["command"].as_str().unwrap(), "mod-i18n-audit");
        assert_eq!(obj["status"].as_str().unwrap(), "ok");
        assert_eq!(obj["exit_code"].as_u64().unwrap(), 0);
        assert_eq!(
            obj["snapshot_digest_blake3"].as_str().unwrap(),
            report.snapshot.snapshot_digest_hex()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn placeholder_mismatch_and_conflict_and_missing_gates_map_to_expected_exit_codes() {
        let dir = temp_dir("gates");
        let base_file = dir.join("base.json");
        let mod_a = dir.join("mod_a.json");
        let mod_b = dir.join("mod_b.json");

        fs::write(
            &base_file,
            r#"{
  "default_locale": "en",
  "required_keys": ["ui.play", "ui.missing_key"],
  "locales": {
    "en": {
      "ui.play": "Play {mode}"
    }
  }
}"#,
        )
        .expect("write base");
        fs::write(
            &mod_a,
            r#"{
  "mod_id": "mod.alpha",
  "priority": 10,
  "locales": {
    "en": {
      "ui.play": "Start {mode}"
    }
  }
}"#,
        )
        .expect("write mod_a");
        fs::write(
            &mod_b,
            r#"{
  "mod_id": "mod.beta",
  "priority": 20,
  "locales": {
    "en": {
      "ui.play": "Launch {wrong_var}"
    }
  }
}"#,
        )
        .expect("write mod_b");

        let mut options = ModI18nAuditCliOptions {
            base_path: base_file,
            mod_paths: vec![mod_a, mod_b],
            fail_on_placeholder_mismatch: true,
            ..ModI18nAuditCliOptions::default()
        };
        let r1 = audit_mod_i18n_cli(&options).expect("merge succeeds");
        assert_eq!(r1.exit_code(), EXIT_MOD_I18N_PLACEHOLDER_MISMATCH);
        assert_eq!(r1.placeholder_mismatch_count(), 1);
        assert_eq!(r1.missing_required_key_count(), 1);
        assert_eq!(r1.conflict_count(), 1);

        options.fail_on_placeholder_mismatch = false;
        options.fail_on_missing = true;
        let r2 = audit_mod_i18n_cli(&options).expect("merge succeeds");
        assert_eq!(r2.exit_code(), EXIT_MOD_I18N_MISSING);

        options.fail_on_missing = false;
        options.fail_on_conflict = true;
        let r3 = audit_mod_i18n_cli(&options).expect("merge succeeds");
        assert_eq!(r3.exit_code(), EXIT_MOD_I18N_CONFLICT);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mod_argument_order_invariance_produces_identical_json_and_text() {
        let dir = temp_dir("order");
        let base_file = dir.join("base.json");
        let mod_a = dir.join("mod_a.json");
        let mod_b = dir.join("mod_b.json");

        fs::write(
            &base_file,
            r#"{
  "default_locale": "en",
  "locales": {
    "en": {
      "ui.title": "Title",
      "ui.greet": "Hello {name}"
    }
  }
}"#,
        )
        .expect("write base");
        fs::write(
            &mod_a,
            r#"{
  "mod_id": "mod.alpha",
  "priority": 10,
  "locales": {
    "en": {
      "ui.title": "Alpha Title"
    }
  }
}"#,
        )
        .expect("write mod_a");
        fs::write(
            &mod_b,
            r#"{
  "mod_id": "mod.beta",
  "priority": 20,
  "locales": {
    "en": {
      "ui.title": "Beta Title"
    }
  }
}"#,
        )
        .expect("write mod_b");

        let opts_ab = ModI18nAuditCliOptions {
            base_path: base_file.clone(),
            mod_paths: vec![mod_a.clone(), mod_b.clone()],
            ..ModI18nAuditCliOptions::default()
        };
        let opts_ba = ModI18nAuditCliOptions {
            base_path: base_file,
            mod_paths: vec![mod_b, mod_a],
            ..ModI18nAuditCliOptions::default()
        };

        let report_ab = audit_mod_i18n_cli(&opts_ab).expect("merge ab");
        let report_ba = audit_mod_i18n_cli(&opts_ba).expect("merge ba");
        assert_eq!(
            report_ab.snapshot.snapshot_digest_blake3,
            report_ba.snapshot.snapshot_digest_blake3
        );
        assert_eq!(report_ab.to_json_string(), report_ba.to_json_string());
        assert_eq!(report_ab.to_plain_text(), report_ba.to_plain_text());

        let _ = fs::remove_dir_all(&dir);
    }
}
