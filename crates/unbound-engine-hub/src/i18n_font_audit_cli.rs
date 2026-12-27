use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_assets::{
    CodepointRange, FontAssetDescriptor, FontAuditOptions, FontCoverageAuditReport,
    FontFallbackError, FontFallbackRegistry, FontMatchSource, FontRole, FontScript,
    I18N_FONT_FALLBACK_SCHEMA_VERSION, MAX_FONT_FALLBACK_CONFIG_BYTES, ResolvedFontChain,
    TofuSeverity, UnicodeRangeSet, normalize_locale_tag,
};
use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::i18n_delta_patch_cli::parse_loc_ron_str;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_I18N_FONT_AUDIT_CRITICAL, EXIT_I18N_FONT_AUDIT_FAILED, EXIT_I18N_FONT_AUDIT_WARNING,
    EXIT_IO, EXIT_OK, HubError,
};

pub const I18N_FONT_AUDIT_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const I18N_FONT_RESOLVE_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const I18N_FONT_AUDIT_BUNDLE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:i18n-font-audit-bundle:v1\0";
pub const I18N_FONT_RESOLVE_BUNDLE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:i18n-font-resolve-bundle:v1\0";
pub const MAX_I18N_FONT_AUDIT_INPUT_FILES: usize = 256;
pub const MAX_I18N_FONT_AUDIT_FILE_BYTES: u64 = 16 * 1024 * 1024;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum I18nFontAuditOutputFormat {
    #[default]
    Text,
    Json,
    Ron,
}

impl I18nFontAuditOutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "ron" => Ok(Self::Ron),
            other => Err(format!(
                "invalid output format `{other}` (expected `text`, `json`, or `ron`)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct I18nFontAuditCliOptions {
    pub registry_path: PathBuf,
    pub input_paths: Vec<PathBuf>,
    pub locales: BTreeSet<String>,
    pub audit_options: FontAuditOptions,
    pub format: I18nFontAuditOutputFormat,
    pub out_path: Option<PathBuf>,
    pub fail_on_warning: bool,
    pub strict: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct I18nFontResolveCliOptions {
    pub registry_path: PathBuf,
    pub locales: BTreeSet<String>,
    pub format: I18nFontAuditOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontAuditCliReport {
    pub schema_version: u64,
    pub registry_digest_blake3: [u8; 32],
    pub bundle_digest_blake3: [u8; 32],
    pub overall_severity: TofuSeverity,
    pub total_keys_audited: usize,
    pub total_affected_keys: usize,
    pub total_glyph_occurrences: u64,
    pub total_covered_glyph_occurrences: u64,
    pub total_missing_glyph_occurrences: u64,
    pub total_fallback_glyph_occurrences: u64,
    pub fail_on_warning: bool,
    pub strict: bool,
    pub reports: BTreeMap<String, FontCoverageAuditReport>,
}

impl I18nFontAuditCliReport {
    #[must_use]
    pub fn registry_digest_hex(&self) -> String {
        hash_to_hex(&self.registry_digest_blake3)
    }

    #[must_use]
    pub fn bundle_digest_hex(&self) -> String {
        hash_to_hex(&self.bundle_digest_blake3)
    }

    #[must_use]
    pub fn gate_failure(&self) -> Option<(u8, &'static str)> {
        match self.overall_severity {
            TofuSeverity::Critical => Some((
                EXIT_I18N_FONT_AUDIT_CRITICAL,
                "FONT_AUDIT_CRITICAL_MISSING_GLYPHS",
            )),
            TofuSeverity::Warning if self.fail_on_warning || self.strict => Some((
                EXIT_I18N_FONT_AUDIT_WARNING,
                "FONT_AUDIT_WARNING_MISSING_GLYPHS",
            )),
            TofuSeverity::Info if self.strict => Some((
                EXIT_I18N_FONT_AUDIT_WARNING,
                "FONT_AUDIT_STRICT_FALLBACK_USED",
            )),
            _ => None,
        }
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
        let mut out = String::with_capacity(256 + self.reports.len() * 192);
        let _ = write!(
            out,
            "i18n-font-audit: status={status} exit_code={} severity={} locales={} keys={} affected_keys={} glyphs={} covered={} missing={} fallback={} registry_digest_blake3={} bundle_digest_blake3={}",
            self.exit_code(),
            self.overall_severity.as_str(),
            self.reports.len(),
            self.total_keys_audited,
            self.total_affected_keys,
            self.total_glyph_occurrences,
            self.total_covered_glyph_occurrences,
            self.total_missing_glyph_occurrences,
            self.total_fallback_glyph_occurrences,
            self.registry_digest_hex(),
            self.bundle_digest_hex(),
        );
        for (locale, report) in &self.reports {
            let chain_ids = report.resolved_chain.font_ids().join(" -> ");
            let _ = write!(
                out,
                "\n  - locale={locale} script={} rtl={} severity={} coverage_bps={} keys={} missing={} fallback={} chain=[{chain_ids}] report_digest_blake3={}",
                report.resolved_chain.inferred_script.as_iso15924(),
                report.resolved_chain.is_rtl,
                report.severity.as_str(),
                report.coverage_bps,
                report.total_keys_audited,
                report.missing_glyph_occurrences,
                report.fallback_glyph_occurrences,
                report.report_digest_hex(),
            );
            for missing in &report.missing_glyphs {
                let _ = write!(
                    out,
                    "\n      ! missing={} script={} count={} affected_keys={} samples=[{}]",
                    missing.codepoint_hex,
                    missing.script.as_iso15924(),
                    missing.occurrence_count,
                    missing.affected_key_count,
                    missing.sample_keys.join(","),
                );
            }
        }
        out
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let status = if self.gate_passed() { "ok" } else { "failed" };
        let error_code = self
            .gate_failure()
            .map_or(JsonValue::Null, |(_, code)| JsonValue::string(code));
        let reports_json: Vec<JsonValue> = self
            .reports
            .values()
            .map(font_coverage_report_to_json)
            .collect();

        JsonValue::object([
            (
                "bundle_digest_blake3",
                JsonValue::string(self.bundle_digest_hex()),
            ),
            ("command", JsonValue::string("i18n-font-audit")),
            ("error_code", error_code),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            ("fail_on_warning", JsonValue::Bool(self.fail_on_warning)),
            ("locale_count", JsonValue::usize(self.reports.len())),
            (
                "overall_severity",
                JsonValue::string(self.overall_severity.as_str()),
            ),
            (
                "registry_digest_blake3",
                JsonValue::string(self.registry_digest_hex()),
            ),
            ("reports", JsonValue::Array(reports_json)),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string(status)),
            ("strict", JsonValue::Bool(self.strict)),
            (
                "total_affected_keys",
                JsonValue::usize(self.total_affected_keys),
            ),
            (
                "total_covered_glyph_occurrences",
                JsonValue::U64(self.total_covered_glyph_occurrences),
            ),
            (
                "total_fallback_glyph_occurrences",
                JsonValue::U64(self.total_fallback_glyph_occurrences),
            ),
            (
                "total_glyph_occurrences",
                JsonValue::U64(self.total_glyph_occurrences),
            ),
            (
                "total_keys_audited",
                JsonValue::usize(self.total_keys_audited),
            ),
            (
                "total_missing_glyph_occurrences",
                JsonValue::U64(self.total_missing_glyph_occurrences),
            ),
        ])
        .to_pretty_string()
    }

    pub fn to_canonical_ron(&self) -> Result<String, HubError> {
        if self.reports.len() == 1
            && let Some(report) = self.reports.values().next()
        {
            return report.to_canonical_ron().map_err(|err| {
                font_audit_error(
                    "i18n-font-audit",
                    I18nFontAuditOutputFormat::Ron,
                    false,
                    "FONT_AUDIT_RON_SERIALIZE_FAILED",
                    format!("failed to serialize font audit report to RON: {err}"),
                )
            });
        }

        let mut out = String::with_capacity(256 + self.reports.len() * 512);
        let _ = writeln!(out, "I18nFontAuditBundle(");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(
            out,
            "    registry_digest_blake3: \"{}\",",
            self.registry_digest_hex()
        );
        let _ = writeln!(
            out,
            "    bundle_digest_blake3: \"{}\",",
            self.bundle_digest_hex()
        );
        let _ = writeln!(out, "    overall_severity: {:?},", self.overall_severity);
        let _ = writeln!(out, "    reports: {{");
        for (locale, report) in &self.reports {
            let report_ron = report.to_canonical_ron().map_err(|err| {
                font_audit_error(
                    "i18n-font-audit",
                    I18nFontAuditOutputFormat::Ron,
                    false,
                    "FONT_AUDIT_RON_SERIALIZE_FAILED",
                    format!("failed to serialize font audit report for `{locale}` to RON: {err}"),
                )
            })?;
            let _ = writeln!(out, "        \"{}\":", escape_ron_str(locale));
            for line in report_ron.trim_end_matches('\n').lines() {
                let _ = writeln!(out, "            {line}");
            }
            if let Some(last) = out.pop()
                && last == '\n'
            {
                out.push_str(",\n");
            }
        }
        let _ = writeln!(out, "    }},");
        let _ = writeln!(out, ")");
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontResolveCliReport {
    pub schema_version: u64,
    pub registry_digest_blake3: [u8; 32],
    pub resolve_digest_blake3: [u8; 32],
    pub chains: BTreeMap<String, ResolvedFontChain>,
}

impl I18nFontResolveCliReport {
    #[must_use]
    pub fn registry_digest_hex(&self) -> String {
        hash_to_hex(&self.registry_digest_blake3)
    }

    #[must_use]
    pub fn resolve_digest_hex(&self) -> String {
        hash_to_hex(&self.resolve_digest_blake3)
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut out = String::with_capacity(192 + self.chains.len() * 128);
        let _ = write!(
            out,
            "i18n-font-audit resolve: status=ok exit_code={EXIT_OK} locales={} registry_digest_blake3={} resolve_digest_blake3={}",
            self.chains.len(),
            self.registry_digest_hex(),
            self.resolve_digest_hex(),
        );
        for (locale, chain) in &self.chains {
            let chain_ids = chain.font_ids().join(" -> ");
            let _ = write!(
                out,
                "\n  - locale={locale} script={} rtl={} fallback_locales=[{}] fonts=[{chain_ids}]",
                chain.inferred_script.as_iso15924(),
                chain.is_rtl,
                chain.locale_fallback_chain.join(","),
            );
        }
        out
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let chains_json: Vec<JsonValue> =
            self.chains.values().map(resolved_chain_to_json).collect();
        JsonValue::object([
            ("chains", JsonValue::Array(chains_json)),
            ("command", JsonValue::string("i18n-font-audit resolve")),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("locale_count", JsonValue::usize(self.chains.len())),
            (
                "registry_digest_blake3",
                JsonValue::string(self.registry_digest_hex()),
            ),
            (
                "resolve_digest_blake3",
                JsonValue::string(self.resolve_digest_hex()),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string("ok")),
        ])
        .to_pretty_string()
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(256 + self.chains.len() * 256);
        let _ = writeln!(out, "I18nFontResolveReport(");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(
            out,
            "    registry_digest_blake3: \"{}\",",
            self.registry_digest_hex()
        );
        let _ = writeln!(
            out,
            "    resolve_digest_blake3: \"{}\",",
            self.resolve_digest_hex()
        );
        let _ = writeln!(out, "    chains: [");
        for chain in self.chains.values() {
            let _ = writeln!(out, "        ResolvedFontChain(");
            let _ = writeln!(
                out,
                "            requested_locale: \"{}\",",
                escape_ron_str(&chain.requested_locale)
            );
            let _ = writeln!(
                out,
                "            normalized_locale: \"{}\",",
                escape_ron_str(&chain.normalized_locale)
            );
            let _ = writeln!(
                out,
                "            inferred_script: {:?},",
                chain.inferred_script
            );
            let _ = writeln!(out, "            is_rtl: {},", chain.is_rtl);
            let _ = writeln!(out, "            locale_fallback_chain: [");
            for loc in &chain.locale_fallback_chain {
                let _ = writeln!(out, "                \"{}\",", escape_ron_str(loc));
            }
            let _ = writeln!(out, "            ],");
            let _ = writeln!(out, "            entries: [");
            for entry in &chain.entries {
                let _ = writeln!(out, "                ResolvedFontEntry(");
                let _ = writeln!(
                    out,
                    "                    priority_rank: {},",
                    entry.priority_rank
                );
                let _ = writeln!(
                    out,
                    "                    font_id: \"{}\",",
                    escape_ron_str(&entry.font_id)
                );
                let _ = writeln!(
                    out,
                    "                    asset_path: \"{}\",",
                    escape_ron_str(&entry.asset_path)
                );
                let _ = writeln!(out, "                    role: {:?},", entry.role);
                let _ = writeln!(
                    out,
                    "                    source: {},",
                    format_match_source_ron(&entry.source)
                );
                let _ = writeln!(out, "                ),");
            }
            let _ = writeln!(out, "            ],");
            let _ = writeln!(out, "        ),");
        }
        let _ = writeln!(out, "    ],");
        let _ = writeln!(out, ")");
        out
    }
}

#[must_use]
pub fn i18n_font_audit_usage_text() -> String {
    [
        "USAGE:",
        "  unbound-engine-hub i18n-font-audit [audit] --registry <config.ron|json> --input <loc_file_or_dir>... [--locale <tag>]... [--strip-placeholders] [--include-whitespace] [--critical-missing-ratio-bps <u32>] [--critical-key-prefix <prefix>]... [--max-sample-keys <usize>] [--format text|json|ron] [--json] [--ron] [--out <path>] [--fail-on-warning] [--strict]",
        "  unbound-engine-hub i18n-font-audit resolve --registry <config.ron|json> [--locale <tag>]... [--format text|json|ron] [--json] [--ron] [--out <path>]",
    ]
    .join("\n")
}

pub(crate) fn run_i18n_font_audit_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(HubError::InvalidArguments(format!(
            "missing arguments for `i18n-font-audit`\n\n{}",
            i18n_font_audit_usage_text()
        )));
    };
    match first {
        "audit" => run_audit_cmd(&args[1..]),
        "resolve" => run_resolve_cmd(&args[1..]),
        "help" | "--help" | "-h" => Ok(i18n_font_audit_usage_text()),
        other if other.starts_with('-') => run_audit_cmd(args),
        other => Err(HubError::InvalidArguments(format!(
            "unknown `i18n-font-audit` subcommand `{other}`\n\n{}",
            i18n_font_audit_usage_text()
        ))),
    }
}

fn run_audit_cmd(args: &[String]) -> Result<String, HubError> {
    let mut options = I18nFontAuditCliOptions::default();
    let mut registry_set = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(i18n_font_audit_usage_text());
        } else if arg == "--registry" || arg == "--config" {
            let value = next_flag_value(args, idx, arg)?;
            options.registry_path = PathBuf::from(value);
            registry_set = true;
            idx += 2;
        } else if let Some(value) = arg
            .strip_prefix("--registry=")
            .or_else(|| arg.strip_prefix("--config="))
        {
            options.registry_path = PathBuf::from(value);
            registry_set = true;
            idx += 1;
        } else if arg == "--input" {
            let value = next_flag_value(args, idx, arg)?;
            options.input_paths.push(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--input=") {
            options.input_paths.push(PathBuf::from(value));
            idx += 1;
        } else if arg == "--locale" {
            let value = next_flag_value(args, idx, arg)?;
            options.locales.insert(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--locale=") {
            options.locales.insert(value.to_owned());
            idx += 1;
        } else if arg == "--format" {
            let value = next_flag_value(args, idx, arg)?;
            options.format =
                I18nFontAuditOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            options.format =
                I18nFontAuditOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--json" {
            options.format = I18nFontAuditOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            options.format = I18nFontAuditOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let value = next_flag_value(args, idx, arg)?;
            options.out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            options.out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--strip-placeholders" {
            options.audit_options.strip_named_placeholders = true;
            idx += 1;
        } else if arg == "--include-whitespace" {
            options.audit_options.ignore_whitespace_and_control = false;
            idx += 1;
        } else if arg == "--critical-missing-ratio-bps" {
            let value = next_flag_value(args, idx, arg)?;
            let parsed = parse_bps_flag(value, arg)?;
            options.audit_options.critical_missing_ratio_bps = parsed;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--critical-missing-ratio-bps=") {
            let parsed = parse_bps_flag(value, "--critical-missing-ratio-bps")?;
            options.audit_options.critical_missing_ratio_bps = parsed;
            idx += 1;
        } else if arg == "--critical-key-prefix" {
            let value = next_flag_value(args, idx, arg)?;
            options
                .audit_options
                .critical_key_prefixes
                .insert(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--critical-key-prefix=") {
            options
                .audit_options
                .critical_key_prefixes
                .insert(value.to_owned());
            idx += 1;
        } else if arg == "--max-sample-keys" {
            let value = next_flag_value(args, idx, arg)?;
            let parsed = value.parse::<usize>().map_err(|_| {
                HubError::InvalidArguments(format!(
                    "invalid `--max-sample-keys` value `{value}` (expected non-negative integer)"
                ))
            })?;
            options.audit_options.max_sample_keys_per_codepoint = parsed;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--max-sample-keys=") {
            let parsed = value.parse::<usize>().map_err(|_| {
                HubError::InvalidArguments(format!(
                    "invalid `--max-sample-keys` value `{value}` (expected non-negative integer)"
                ))
            })?;
            options.audit_options.max_sample_keys_per_codepoint = parsed;
            idx += 1;
        } else if arg == "--fail-on-warning" || arg == "--fail-on-warnings" {
            options.fail_on_warning = true;
            idx += 1;
        } else if arg == "--strict" {
            options.strict = true;
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unknown argument `{arg}` for `i18n-font-audit`\n\n{}",
                i18n_font_audit_usage_text()
            )));
        }
    }

    if !registry_set || options.registry_path.as_os_str().is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--registry <config.ron|json>`\n\n{}",
            i18n_font_audit_usage_text()
        )));
    }
    if options.input_paths.is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--input <loc_file_or_dir>`\n\n{}",
            i18n_font_audit_usage_text()
        )));
    }

    let report = audit_i18n_font_cli(&options)?;
    let rendered = render_audit_report(&report, options.format)?;

    if let Some(out_path) = &options.out_path {
        let out_payload = render_audit_out_payload(&report, options.format, out_path)?;
        atomic_write_normalized_lf(
            out_path,
            ".i18n_font_audit_",
            &out_payload,
            "i18n-font-audit",
            options.format,
        )?;
    }

    if let Some((exit_code, code)) = report.gate_failure() {
        return match exit_code {
            EXIT_I18N_FONT_AUDIT_CRITICAL => Err(HubError::I18nFontAuditCritical {
                code,
                report: rendered,
            }),
            _ => Err(HubError::I18nFontAuditWarning {
                code,
                report: rendered,
            }),
        };
    }

    Ok(rendered)
}

fn run_resolve_cmd(args: &[String]) -> Result<String, HubError> {
    let mut options = I18nFontResolveCliOptions::default();
    let mut registry_set = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(i18n_font_audit_usage_text());
        } else if arg == "--registry" || arg == "--config" {
            let value = next_flag_value(args, idx, arg)?;
            options.registry_path = PathBuf::from(value);
            registry_set = true;
            idx += 2;
        } else if let Some(value) = arg
            .strip_prefix("--registry=")
            .or_else(|| arg.strip_prefix("--config="))
        {
            options.registry_path = PathBuf::from(value);
            registry_set = true;
            idx += 1;
        } else if arg == "--locale" {
            let value = next_flag_value(args, idx, arg)?;
            options.locales.insert(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--locale=") {
            options.locales.insert(value.to_owned());
            idx += 1;
        } else if arg == "--format" {
            let value = next_flag_value(args, idx, arg)?;
            options.format =
                I18nFontAuditOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            options.format =
                I18nFontAuditOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--json" {
            options.format = I18nFontAuditOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            options.format = I18nFontAuditOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let value = next_flag_value(args, idx, arg)?;
            options.out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            options.out_path = Some(PathBuf::from(value));
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unknown argument `{arg}` for `i18n-font-audit resolve`\n\n{}",
                i18n_font_audit_usage_text()
            )));
        }
    }

    if !registry_set || options.registry_path.as_os_str().is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--registry <config.ron|json>`\n\n{}",
            i18n_font_audit_usage_text()
        )));
    }

    let report = resolve_i18n_font_cli(&options)?;
    let rendered = match options.format {
        I18nFontAuditOutputFormat::Text => report.to_plain_text(),
        I18nFontAuditOutputFormat::Json => report.to_deterministic_json(),
        I18nFontAuditOutputFormat::Ron => report.to_canonical_ron(),
    };

    if let Some(out_path) = &options.out_path {
        let out_payload = match options.format {
            I18nFontAuditOutputFormat::Json => report.to_deterministic_json(),
            I18nFontAuditOutputFormat::Ron => report.to_canonical_ron(),
            I18nFontAuditOutputFormat::Text => {
                if path_has_extension(out_path, "ron") {
                    report.to_canonical_ron()
                } else {
                    report.to_deterministic_json()
                }
            }
        };
        atomic_write_normalized_lf(
            out_path,
            ".i18n_font_resolve_",
            &out_payload,
            "i18n-font-audit resolve",
            options.format,
        )?;
    }

    Ok(rendered)
}

pub fn parse_font_registry_str(
    raw: &str,
    path_hint: Option<&Path>,
) -> Result<FontFallbackRegistry, HubError> {
    parse_font_registry_internal(
        raw,
        path_hint,
        "i18n-font-audit",
        I18nFontAuditOutputFormat::Text,
    )
}

pub fn audit_i18n_font_cli(
    options: &I18nFontAuditCliOptions,
) -> Result<I18nFontAuditCliReport, HubError> {
    let command = "i18n-font-audit";
    let registry_raw = read_utf8_file_limited(
        &options.registry_path,
        MAX_FONT_FALLBACK_CONFIG_BYTES as u64,
        command,
        options.format,
    )?;
    let registry = parse_font_registry_internal(
        &registry_raw,
        Some(&options.registry_path),
        command,
        options.format,
    )?;

    let mut normalized_requested_locales = BTreeSet::new();
    for raw_loc in &options.locales {
        let normalized = normalize_locale_tag(raw_loc).map_err(|err| {
            font_audit_error(
                command,
                options.format,
                false,
                "FONT_AUDIT_INVALID_LOCALE",
                format!("invalid `--locale` value `{raw_loc}`: {err}"),
            )
        })?;
        normalized_requested_locales.insert(normalized);
    }

    let resolved_files = collect_input_files(&options.input_paths, command, options.format)?;
    let corpus = load_localization_corpus(
        &resolved_files,
        &normalized_requested_locales,
        &registry.default_locale,
        command,
        options.format,
    )?;

    let target_locales: Vec<String> = if normalized_requested_locales.is_empty() {
        corpus.keys().cloned().collect()
    } else {
        for loc in &normalized_requested_locales {
            if !corpus.contains_key(loc) {
                return Err(font_audit_error(
                    command,
                    options.format,
                    false,
                    "FONT_AUDIT_LOCALE_NOT_FOUND",
                    format!("requested locale `{loc}` was not found in any localization input"),
                ));
            }
        }
        normalized_requested_locales.into_iter().collect()
    };

    if target_locales.is_empty() {
        return Err(font_audit_error(
            command,
            options.format,
            false,
            "FONT_AUDIT_EMPTY_INPUT",
            String::from("no localization entries found to audit"),
        ));
    }

    let mut reports: BTreeMap<String, FontCoverageAuditReport> = BTreeMap::new();
    let mut overall_severity = TofuSeverity::None;
    let mut total_keys_audited = 0usize;
    let mut total_affected_keys = 0usize;
    let mut total_glyph_occurrences = 0u64;
    let mut total_covered_glyph_occurrences = 0u64;
    let mut total_missing_glyph_occurrences = 0u64;
    let mut total_fallback_glyph_occurrences = 0u64;

    for locale in target_locales {
        let entries = corpus.get(&locale).cloned().unwrap_or_default();
        let report = registry
            .audit_entries(&locale, entries, &options.audit_options)
            .map_err(|err| {
                font_audit_error(
                    command,
                    options.format,
                    false,
                    classify_font_fallback_error(&err),
                    format!("font coverage audit failed for locale `{locale}`: {err}"),
                )
            })?;
        if report.severity > overall_severity {
            overall_severity = report.severity;
        }
        total_keys_audited += report.total_keys_audited;
        total_affected_keys += report.affected_key_count;
        total_glyph_occurrences += report.total_glyph_occurrences;
        total_covered_glyph_occurrences += report.covered_glyph_occurrences;
        total_missing_glyph_occurrences += report.missing_glyph_occurrences;
        total_fallback_glyph_occurrences += report.fallback_glyph_occurrences;
        reports.insert(locale, report);
    }

    let bundle_digest_blake3 =
        compute_audit_bundle_digest(&registry.config_digest_blake3, &reports);

    Ok(I18nFontAuditCliReport {
        schema_version: I18N_FONT_AUDIT_CLI_JSON_SCHEMA_VERSION,
        registry_digest_blake3: registry.config_digest_blake3,
        bundle_digest_blake3,
        overall_severity,
        total_keys_audited,
        total_affected_keys,
        total_glyph_occurrences,
        total_covered_glyph_occurrences,
        total_missing_glyph_occurrences,
        total_fallback_glyph_occurrences,
        fail_on_warning: options.fail_on_warning,
        strict: options.strict,
        reports,
    })
}

pub fn resolve_i18n_font_cli(
    options: &I18nFontResolveCliOptions,
) -> Result<I18nFontResolveCliReport, HubError> {
    let command = "i18n-font-audit resolve";
    let registry_raw = read_utf8_file_limited(
        &options.registry_path,
        MAX_FONT_FALLBACK_CONFIG_BYTES as u64,
        command,
        options.format,
    )?;
    let registry = parse_font_registry_internal(
        &registry_raw,
        Some(&options.registry_path),
        command,
        options.format,
    )?;

    let mut normalized_locales = BTreeSet::new();
    if options.locales.is_empty() {
        normalized_locales.insert(registry.default_locale.clone());
    } else {
        for raw_loc in &options.locales {
            let normalized = normalize_locale_tag(raw_loc).map_err(|err| {
                font_audit_error(
                    command,
                    options.format,
                    false,
                    "FONT_AUDIT_INVALID_LOCALE",
                    format!("invalid `--locale` value `{raw_loc}`: {err}"),
                )
            })?;
            normalized_locales.insert(normalized);
        }
    }

    let mut chains = BTreeMap::new();
    for locale in normalized_locales {
        let chain = registry.resolve_chain(&locale).map_err(|err| {
            font_audit_error(
                command,
                options.format,
                false,
                classify_font_fallback_error(&err),
                format!("failed to resolve font chain for locale `{locale}`: {err}"),
            )
        })?;
        chains.insert(locale, chain);
    }

    let resolve_digest_blake3 =
        compute_resolve_bundle_digest(&registry.config_digest_blake3, &chains);

    Ok(I18nFontResolveCliReport {
        schema_version: I18N_FONT_RESOLVE_CLI_JSON_SCHEMA_VERSION,
        registry_digest_blake3: registry.config_digest_blake3,
        resolve_digest_blake3,
        chains,
    })
}

fn render_audit_report(
    report: &I18nFontAuditCliReport,
    format: I18nFontAuditOutputFormat,
) -> Result<String, HubError> {
    match format {
        I18nFontAuditOutputFormat::Text => Ok(report.to_plain_text()),
        I18nFontAuditOutputFormat::Json => Ok(report.to_deterministic_json()),
        I18nFontAuditOutputFormat::Ron => report.to_canonical_ron(),
    }
}

fn render_audit_out_payload(
    report: &I18nFontAuditCliReport,
    format: I18nFontAuditOutputFormat,
    out_path: &Path,
) -> Result<String, HubError> {
    match format {
        I18nFontAuditOutputFormat::Json => Ok(report.to_deterministic_json()),
        I18nFontAuditOutputFormat::Ron => report.to_canonical_ron(),
        I18nFontAuditOutputFormat::Text => {
            if path_has_extension(out_path, "ron") {
                report.to_canonical_ron()
            } else {
                Ok(report.to_deterministic_json())
            }
        }
    }
}

fn parse_font_registry_internal(
    raw: &str,
    path_hint: Option<&Path>,
    command: &str,
    format: I18nFontAuditOutputFormat,
) -> Result<FontFallbackRegistry, HubError> {
    let normalized = normalize_lf(raw);
    let trimmed = normalized.trim_start();
    let is_json =
        path_hint.is_some_and(|p| path_has_extension(p, "json")) || trimmed.starts_with('{');

    if is_json {
        parse_font_registry_json(&normalized, command, format)
    } else {
        FontFallbackRegistry::from_ron_str(&normalized).map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                classify_font_fallback_error(&err),
                format!("failed to load font fallback registry RON: {err}"),
            )
        })
    }
}

fn parse_font_registry_json(
    normalized: &str,
    command: &str,
    format: I18nFontAuditOutputFormat,
) -> Result<FontFallbackRegistry, HubError> {
    if normalized.len() > MAX_FONT_FALLBACK_CONFIG_BYTES {
        return Err(font_audit_error(
            command,
            format,
            false,
            "FONT_REGISTRY_SIZE_LIMIT_EXCEEDED",
            format!(
                "font fallback registry JSON size {} exceeds max {} bytes",
                normalized.len(),
                MAX_FONT_FALLBACK_CONFIG_BYTES
            ),
        ));
    }

    let parsed = ParsedJson::parse(normalized).map_err(|err| {
        font_audit_error(
            command,
            format,
            false,
            "FONT_REGISTRY_JSON_INVALID",
            format!("invalid font fallback registry JSON: {err}"),
        )
    })?;
    let root = parsed.as_object().map_err(|err| {
        font_audit_error(
            command,
            format,
            false,
            "FONT_REGISTRY_JSON_INVALID",
            format!("font fallback registry JSON root must be an object: {err}"),
        )
    })?;

    if let Some(sv_val) = root.get("schema_version") {
        let sv = sv_val.as_u64().map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                "FONT_REGISTRY_SCHEMA_INVALID",
                format!("invalid `schema_version`: {err}"),
            )
        })?;
        if sv != u64::from(I18N_FONT_FALLBACK_SCHEMA_VERSION) {
            return Err(font_audit_error(
                command,
                format,
                false,
                "FONT_REGISTRY_SCHEMA_UNSUPPORTED",
                format!(
                    "unsupported font fallback registry schema_version {sv} (expected {I18N_FONT_FALLBACK_SCHEMA_VERSION})"
                ),
            ));
        }
    }

    let mut builder = FontFallbackRegistry::builder();
    if let Some(default_locale_val) = root.get("default_locale") {
        let default_locale = default_locale_val.as_str().map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                "FONT_REGISTRY_JSON_INVALID",
                format!("invalid `default_locale`: {err}"),
            )
        })?;
        builder = builder.with_default_locale(default_locale);
    }

    let fonts_val = root.get("fonts").ok_or_else(|| {
        font_audit_error(
            command,
            format,
            false,
            "FONT_REGISTRY_JSON_INVALID",
            String::from("missing required `fonts` field in font fallback registry JSON"),
        )
    })?;
    let fonts_arr = fonts_val.as_array().map_err(|err| {
        font_audit_error(
            command,
            format,
            false,
            "FONT_REGISTRY_JSON_INVALID",
            format!("`fonts` must be a JSON array: {err}"),
        )
    })?;

    for item in fonts_arr {
        let desc = parse_font_descriptor_json(item, command, format)?;
        builder = builder.add_font(desc);
    }

    if let Some(rules_val) = root.get("locale_rules") {
        let rules_obj = rules_val.as_object().map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                "FONT_REGISTRY_JSON_INVALID",
                format!("`locale_rules` must be a JSON object: {err}"),
            )
        })?;
        for (locale, ids_val) in rules_obj {
            let ids = parse_string_array_json(ids_val, "locale_rules", command, format)?;
            builder = builder.add_locale_rule(locale.as_str(), ids);
        }
    }

    if let Some(script_val) = root.get("script_fallbacks") {
        let script_obj = script_val.as_object().map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                "FONT_REGISTRY_JSON_INVALID",
                format!("`script_fallbacks` must be a JSON object: {err}"),
            )
        })?;
        for (script_raw, ids_val) in script_obj {
            let script = FontScript::from_iso15924(script_raw).map_err(|err| {
                font_audit_error(
                    command,
                    format,
                    false,
                    classify_font_fallback_error(&err),
                    format!("invalid script key `{script_raw}` in `script_fallbacks`: {err}"),
                )
            })?;
            let ids = parse_string_array_json(ids_val, "script_fallbacks", command, format)?;
            builder = builder.add_script_fallback(script, ids);
        }
    }

    if let Some(global_val) = root.get("global_fallbacks") {
        let ids = parse_string_array_json(global_val, "global_fallbacks", command, format)?;
        builder = builder.set_global_fallbacks(ids);
    }

    let registry = builder.build().map_err(|err| {
        font_audit_error(
            command,
            format,
            false,
            classify_font_fallback_error(&err),
            format!("invalid font fallback registry: {err}"),
        )
    })?;

    if let Some(expected_digest_val) = root.get("config_digest_blake3") {
        let expected_hex = expected_digest_val.as_str().map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                "FONT_REGISTRY_DIGEST_MISMATCH",
                format!("invalid `config_digest_blake3`: {err}"),
            )
        })?;
        let actual_hex = registry.config_digest_hex();
        if expected_hex != actual_hex {
            return Err(font_audit_error(
                command,
                format,
                false,
                "FONT_REGISTRY_DIGEST_MISMATCH",
                format!(
                    "font fallback registry digest mismatch: expected {expected_hex}, computed {actual_hex}"
                ),
            ));
        }
    }

    Ok(registry)
}

fn parse_font_descriptor_json(
    value: &ParsedJson,
    command: &str,
    format: I18nFontAuditOutputFormat,
) -> Result<FontAssetDescriptor, HubError> {
    let obj = value.as_object().map_err(|err| {
        font_audit_error(
            command,
            format,
            false,
            "FONT_REGISTRY_JSON_INVALID",
            format!("font entry must be a JSON object: {err}"),
        )
    })?;

    let font_id = require_json_str(obj, "font_id", command, format)?;
    let asset_path = require_json_str(obj, "asset_path", command, format)?;
    let family_name = require_json_str(obj, "family_name", command, format)?;
    let role_raw = require_json_str(obj, "role", command, format)?;
    let role = parse_font_role(role_raw).map_err(|msg| {
        font_audit_error(command, format, false, "FONT_REGISTRY_JSON_INVALID", msg)
    })?;

    let ranges_val = obj.get("coverage_ranges").ok_or_else(|| {
        font_audit_error(
            command,
            format,
            false,
            "FONT_REGISTRY_JSON_INVALID",
            format!("font `{font_id}` missing required `coverage_ranges`"),
        )
    })?;
    let ranges_arr = ranges_val.as_array().map_err(|err| {
        font_audit_error(
            command,
            format,
            false,
            "FONT_REGISTRY_JSON_INVALID",
            format!("font `{font_id}` `coverage_ranges` must be an array: {err}"),
        )
    })?;
    let mut parsed_ranges = Vec::with_capacity(ranges_arr.len());
    for range_val in ranges_arr {
        let range_obj = range_val.as_object().map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                "FONT_REGISTRY_JSON_INVALID",
                format!("coverage range for `{font_id}` must be an object: {err}"),
            )
        })?;
        let start = require_json_u32(range_obj, "start", command, format)?;
        let end = require_json_u32(range_obj, "end", command, format)?;
        let range = CodepointRange::new(start, end).map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                classify_font_fallback_error(&err),
                format!("invalid coverage range for `{font_id}`: {err}"),
            )
        })?;
        parsed_ranges.push(range);
    }
    let coverage = UnicodeRangeSet::from_ranges(parsed_ranges).map_err(|err| {
        font_audit_error(
            command,
            format,
            false,
            classify_font_fallback_error(&err),
            format!("invalid coverage set for `{font_id}`: {err}"),
        )
    })?;

    let mut desc = FontAssetDescriptor::new(font_id, asset_path, family_name, role, coverage)
        .map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                classify_font_fallback_error(&err),
                format!("invalid font descriptor `{font_id}`: {err}"),
            )
        })?;

    if let Some(weight_val) = obj.get("weight") {
        let weight_u64 = weight_val.as_u64().map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                "FONT_REGISTRY_JSON_INVALID",
                format!("invalid `weight` for `{font_id}`: {err}"),
            )
        })?;
        let weight = u16::try_from(weight_u64).map_err(|_| {
            font_audit_error(
                command,
                format,
                false,
                "FONT_REGISTRY_JSON_INVALID",
                format!("`weight` {weight_u64} out of u16 range for `{font_id}`"),
            )
        })?;
        desc = desc.with_weight(weight);
    }

    if let Some(italic_val) = obj.get("italic") {
        let italic = italic_val.as_bool().map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                "FONT_REGISTRY_JSON_INVALID",
                format!("invalid `italic` for `{font_id}`: {err}"),
            )
        })?;
        desc = desc.with_italic(italic);
    }

    if let Some(scripts_val) = obj.get("scripts") {
        let script_strs = parse_string_array_json(scripts_val, "scripts", command, format)?;
        for s in script_strs {
            let script = FontScript::from_iso15924(&s).map_err(|err| {
                font_audit_error(
                    command,
                    format,
                    false,
                    classify_font_fallback_error(&err),
                    format!("invalid script `{s}` for `{font_id}`: {err}"),
                )
            })?;
            desc = desc.with_script(script);
        }
    }

    if let Some(locales_val) = obj.get("locales") {
        let locale_strs = parse_string_array_json(locales_val, "locales", command, format)?;
        for loc in locale_strs {
            desc = desc.with_locale(&loc).map_err(|err| {
                font_audit_error(
                    command,
                    format,
                    false,
                    classify_font_fallback_error(&err),
                    format!("invalid locale `{loc}` for `{font_id}`: {err}"),
                )
            })?;
        }
    }

    if let Some(digest_val) = obj.get("content_blake3")
        && !matches!(digest_val, ParsedJson::Null)
    {
        let digest_hex = digest_val.as_str().map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                "FONT_REGISTRY_JSON_INVALID",
                format!("invalid `content_blake3` for `{font_id}`: {err}"),
            )
        })?;
        let bytes = decode_hex32(digest_hex).map_err(|msg| {
            font_audit_error(
                command,
                format,
                false,
                "FONT_REGISTRY_JSON_INVALID",
                format!("invalid `content_blake3` for `{font_id}`: {msg}"),
            )
        })?;
        desc = desc.with_content_blake3(bytes);
    }

    Ok(desc)
}

fn parse_font_role(raw: &str) -> Result<FontRole, String> {
    match raw {
        "primary" | "Primary" => Ok(FontRole::Primary),
        "script_fallback" | "ScriptFallback" => Ok(FontRole::ScriptFallback),
        "symbol_fallback" | "SymbolFallback" => Ok(FontRole::SymbolFallback),
        "last_resort" | "LastResort" => Ok(FontRole::LastResort),
        other => Err(format!(
            "invalid font role `{other}` (expected `primary`, `script_fallback`, `symbol_fallback`, or `last_resort`)"
        )),
    }
}

fn collect_input_files(
    inputs: &[PathBuf],
    command: &str,
    format: I18nFontAuditOutputFormat,
) -> Result<Vec<PathBuf>, HubError> {
    let mut collected = Vec::new();
    for path in inputs {
        let meta = fs::metadata(path).map_err(|err| {
            font_audit_error(
                command,
                format,
                true,
                "FONT_AUDIT_INPUT_IO_ERROR",
                format!("cannot access `{}`: {err}", normalize_display_path(path)),
            )
        })?;
        if meta.is_file() {
            collected.push(path.clone());
        } else if meta.is_dir() {
            collect_dir_files_recursive(path, &mut collected, command, format)?;
        } else {
            return Err(font_audit_error(
                command,
                format,
                false,
                "FONT_AUDIT_INVALID_INPUT",
                format!(
                    "input path `{}` is neither a regular file nor a directory",
                    normalize_display_path(path)
                ),
            ));
        }
        if collected.len() > MAX_I18N_FONT_AUDIT_INPUT_FILES {
            return Err(font_audit_error(
                command,
                format,
                false,
                "FONT_AUDIT_TOO_MANY_INPUTS",
                format!(
                    "too many localization input files (maximum supported is {MAX_I18N_FONT_AUDIT_INPUT_FILES})"
                ),
            ));
        }
    }
    Ok(collected)
}

fn collect_dir_files_recursive(
    dir: &Path,
    out: &mut Vec<PathBuf>,
    command: &str,
    format: I18nFontAuditOutputFormat,
) -> Result<(), HubError> {
    let read_dir = fs::read_dir(dir).map_err(|err| {
        font_audit_error(
            command,
            format,
            true,
            "FONT_AUDIT_INPUT_IO_ERROR",
            format!(
                "cannot read directory `{}`: {err}",
                normalize_display_path(dir)
            ),
        )
    })?;
    let mut entries = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|err| {
            font_audit_error(
                command,
                format,
                true,
                "FONT_AUDIT_INPUT_IO_ERROR",
                format!(
                    "failed reading directory entry in `{}`: {err}",
                    normalize_display_path(dir)
                ),
            )
        })?;
        entries.push(entry.path());
    }
    entries.sort_by_key(|p| normalize_display_path(p));

    for path in entries {
        if path.is_dir() {
            collect_dir_files_recursive(&path, out, command, format)?;
        } else if path.is_file()
            && (path_has_extension(&path, "ron") || path_has_extension(&path, "json"))
        {
            out.push(path);
            if out.len() > MAX_I18N_FONT_AUDIT_INPUT_FILES {
                return Err(font_audit_error(
                    command,
                    format,
                    false,
                    "FONT_AUDIT_TOO_MANY_INPUTS",
                    format!(
                        "too many localization input files (maximum supported is {MAX_I18N_FONT_AUDIT_INPUT_FILES})"
                    ),
                ));
            }
        }
    }
    Ok(())
}

type ParsedLocaleEntries = BTreeMap<String, BTreeMap<String, String>>;

fn load_localization_corpus(
    files: &[PathBuf],
    requested_locales: &BTreeSet<String>,
    default_locale: &str,
    command: &str,
    format: I18nFontAuditOutputFormat,
) -> Result<ParsedLocaleEntries, HubError> {
    // Load and hash each normalized input so merge order is invariant to CLI argument order.
    let mut loaded_files: Vec<([u8; 32], String, ParsedLocaleEntries)> =
        Vec::with_capacity(files.len());

    for path in files {
        let raw = read_utf8_file_limited(path, MAX_I18N_FONT_AUDIT_FILE_BYTES, command, format)?;
        let normalized = normalize_lf(&raw);
        let content_hash = raw_blake3(normalized.as_bytes());
        let parsed = parse_localization_input(
            &normalized,
            path,
            requested_locales,
            default_locale,
            command,
            format,
        )?;
        loaded_files.push((content_hash, normalize_display_path(path), parsed));
    }

    loaded_files.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));

    let mut merged: ParsedLocaleEntries = BTreeMap::new();
    for (_, _, locale_map) in loaded_files {
        for (locale, entries) in locale_map {
            let target = merged.entry(locale).or_default();
            for (key, value) in entries {
                target.insert(key, value);
            }
        }
    }
    Ok(merged)
}

fn parse_localization_input(
    normalized: &str,
    path: &Path,
    requested_locales: &BTreeSet<String>,
    default_locale: &str,
    command: &str,
    format: I18nFontAuditOutputFormat,
) -> Result<ParsedLocaleEntries, HubError> {
    let trimmed = normalized.trim_start();
    let is_json = path_has_extension(path, "json") || trimmed.starts_with('{');

    if !is_json {
        let display_path = normalize_display_path(path);
        let bundle = parse_loc_ron_str(normalized, &display_path).map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                "FONT_AUDIT_LOC_RON_INVALID",
                format!(
                    "failed to parse localization RON `{}`: {err}",
                    normalize_display_path(path)
                ),
            )
        })?;
        let locale = normalize_locale_tag(&bundle.locale).map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                "FONT_AUDIT_INVALID_LOCALE",
                format!(
                    "invalid locale `{}` in `{}`: {err}",
                    bundle.locale,
                    normalize_display_path(path)
                ),
            )
        })?;
        let mut entries = BTreeMap::new();
        for (key, entry) in bundle.entries {
            entries.insert(key.clone(), entry.text);
            for (form, plural_text) in entry.plurals {
                entries.insert(format!("{key}#plural.{form}"), plural_text);
            }
            for (variant, variant_text) in entry.variants {
                entries.insert(format!("{key}#variant.{variant}"), variant_text);
            }
        }
        let mut out = BTreeMap::new();
        out.insert(locale, entries);
        return Ok(out);
    }

    let parsed = ParsedJson::parse(normalized).map_err(|err| {
        font_audit_error(
            command,
            format,
            false,
            "FONT_AUDIT_LOC_JSON_INVALID",
            format!(
                "invalid localization JSON `{}`: {err}",
                normalize_display_path(path)
            ),
        )
    })?;
    let root = parsed.as_object().map_err(|err| {
        font_audit_error(
            command,
            format,
            false,
            "FONT_AUDIT_LOC_JSON_INVALID",
            format!(
                "localization JSON root in `{}` must be an object: {err}",
                normalize_display_path(path)
            ),
        )
    })?;

    // Case 1: single-locale bundle { "locale": "...", "entries": { ... } }
    if let (Some(locale_val), Some(entries_val)) = (root.get("locale"), root.get("entries")) {
        let raw_locale = locale_val.as_str().map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                "FONT_AUDIT_LOC_JSON_INVALID",
                format!(
                    "invalid `locale` in `{}`: {err}",
                    normalize_display_path(path)
                ),
            )
        })?;
        let locale = normalize_locale_tag(raw_locale).map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                "FONT_AUDIT_INVALID_LOCALE",
                format!(
                    "invalid locale `{raw_locale}` in `{}`: {err}",
                    normalize_display_path(path)
                ),
            )
        })?;
        let entries = parse_json_entry_map(entries_val, path, command, format)?;
        let mut out = BTreeMap::new();
        out.insert(locale, entries);
        return Ok(out);
    }

    // Case 2: multi-locale bundle { "locales": { "<loc>": { ... } } }
    if let Some(locales_val) = root.get("locales") {
        return parse_json_multi_locale_map(locales_val, path, command, format);
    }

    // Case 3: overlay-snapshot style { "entries": { "<loc>": { "<key>": ... } } }
    if let Some(entries_val) = root.get("entries") {
        return parse_json_multi_locale_map(entries_val, path, command, format);
    }

    // Case 4: flat key -> string map
    let mut flat_entries = BTreeMap::new();
    for (key, val) in root {
        let text = val.as_str().map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                "FONT_AUDIT_LOC_JSON_INVALID",
                format!(
                    "flat localization JSON `{}` key `{key}` must be a string: {err}",
                    normalize_display_path(path)
                ),
            )
        })?;
        flat_entries.insert(key.clone(), text.to_owned());
    }

    let mut out = BTreeMap::new();
    if requested_locales.is_empty() {
        out.insert(default_locale.to_owned(), flat_entries);
    } else {
        for loc in requested_locales {
            out.insert(loc.clone(), flat_entries.clone());
        }
    }
    Ok(out)
}

fn parse_json_multi_locale_map(
    value: &ParsedJson,
    path: &Path,
    command: &str,
    format: I18nFontAuditOutputFormat,
) -> Result<ParsedLocaleEntries, HubError> {
    let map = value.as_object().map_err(|err| {
        font_audit_error(
            command,
            format,
            false,
            "FONT_AUDIT_LOC_JSON_INVALID",
            format!(
                "multi-locale table in `{}` must be a JSON object: {err}",
                normalize_display_path(path)
            ),
        )
    })?;
    let mut out = BTreeMap::new();
    for (raw_locale, entries_val) in map {
        let locale = normalize_locale_tag(raw_locale).map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                "FONT_AUDIT_INVALID_LOCALE",
                format!(
                    "invalid locale `{raw_locale}` in `{}`: {err}",
                    normalize_display_path(path)
                ),
            )
        })?;
        let entries = parse_json_entry_map(entries_val, path, command, format)?;
        out.insert(locale, entries);
    }
    Ok(out)
}

fn parse_json_entry_map(
    value: &ParsedJson,
    path: &Path,
    command: &str,
    format: I18nFontAuditOutputFormat,
) -> Result<BTreeMap<String, String>, HubError> {
    let map = value.as_object().map_err(|err| {
        font_audit_error(
            command,
            format,
            false,
            "FONT_AUDIT_LOC_JSON_INVALID",
            format!(
                "localization entries in `{}` must be a JSON object: {err}",
                normalize_display_path(path)
            ),
        )
    })?;
    let mut entries = BTreeMap::new();
    for (key, item) in map {
        match item {
            ParsedJson::String(text) => {
                entries.insert(key.clone(), text.clone());
            }
            ParsedJson::Object(entry_obj) => {
                let text_val = entry_obj
                    .get("text")
                    .or_else(|| entry_obj.get("value"))
                    .ok_or_else(|| {
                        font_audit_error(
                            command,
                            format,
                            false,
                            "FONT_AUDIT_LOC_JSON_INVALID",
                            format!(
                                "entry `{key}` in `{}` missing `text` or `value` field",
                                normalize_display_path(path)
                            ),
                        )
                    })?;
                let text = text_val.as_str().map_err(|err| {
                    font_audit_error(
                        command,
                        format,
                        false,
                        "FONT_AUDIT_LOC_JSON_INVALID",
                        format!(
                            "entry `{key}` text in `{}` must be a string: {err}",
                            normalize_display_path(path)
                        ),
                    )
                })?;
                entries.insert(key.clone(), text.to_owned());

                if let Some(plurals_val) = entry_obj.get("plurals") {
                    let plurals = plurals_val.as_object().map_err(|err| {
                        font_audit_error(
                            command,
                            format,
                            false,
                            "FONT_AUDIT_LOC_JSON_INVALID",
                            format!(
                                "entry `{key}` `plurals` in `{}` must be an object: {err}",
                                normalize_display_path(path)
                            ),
                        )
                    })?;
                    for (form, p_val) in plurals {
                        let p_text = p_val.as_str().map_err(|err| {
                            font_audit_error(
                                command,
                                format,
                                false,
                                "FONT_AUDIT_LOC_JSON_INVALID",
                                format!(
                                    "plural `{form}` of `{key}` in `{}` must be a string: {err}",
                                    normalize_display_path(path)
                                ),
                            )
                        })?;
                        entries.insert(format!("{key}#plural.{form}"), p_text.to_owned());
                    }
                }

                if let Some(variants_val) = entry_obj.get("variants") {
                    let variants = variants_val.as_object().map_err(|err| {
                        font_audit_error(
                            command,
                            format,
                            false,
                            "FONT_AUDIT_LOC_JSON_INVALID",
                            format!(
                                "entry `{key}` `variants` in `{}` must be an object: {err}",
                                normalize_display_path(path)
                            ),
                        )
                    })?;
                    for (variant, v_val) in variants {
                        let v_text = v_val.as_str().map_err(|err| {
                            font_audit_error(
                                command,
                                format,
                                false,
                                "FONT_AUDIT_LOC_JSON_INVALID",
                                format!(
                                    "variant `{variant}` of `{key}` in `{}` must be a string: {err}",
                                    normalize_display_path(path)
                                ),
                            )
                        })?;
                        entries.insert(format!("{key}#variant.{variant}"), v_text.to_owned());
                    }
                }
            }
            _ => {
                return Err(font_audit_error(
                    command,
                    format,
                    false,
                    "FONT_AUDIT_LOC_JSON_INVALID",
                    format!(
                        "entry `{key}` in `{}` must be a string or object",
                        normalize_display_path(path)
                    ),
                ));
            }
        }
    }
    Ok(entries)
}

fn font_coverage_report_to_json(report: &FontCoverageAuditReport) -> JsonValue {
    let hit_stats = report
        .font_hit_stats
        .iter()
        .map(|stat| {
            JsonValue::object([
                ("font_id", JsonValue::string(&stat.font_id)),
                ("hit_occurrences", JsonValue::U64(stat.hit_occurrences)),
                ("priority_rank", JsonValue::usize(stat.priority_rank)),
                ("source", match_source_to_json(&stat.source)),
                (
                    "unique_codepoints",
                    JsonValue::usize(stat.unique_codepoints),
                ),
            ])
        })
        .collect();

    let missing_glyphs = report
        .missing_glyphs
        .iter()
        .map(|rec| {
            JsonValue::object([
                (
                    "affected_key_count",
                    JsonValue::usize(rec.affected_key_count),
                ),
                ("codepoint", JsonValue::U64(u64::from(rec.codepoint))),
                ("codepoint_hex", JsonValue::string(&rec.codepoint_hex)),
                ("occurrence_count", JsonValue::U64(rec.occurrence_count)),
                (
                    "sample_keys",
                    JsonValue::Array(rec.sample_keys.iter().map(JsonValue::string).collect()),
                ),
                ("script", JsonValue::string(rec.script.as_iso15924())),
            ])
        })
        .collect();

    let affected_keys = report
        .affected_keys
        .iter()
        .map(|item| {
            JsonValue::object([
                ("key", JsonValue::string(&item.key)),
                (
                    "missing_codepoints",
                    JsonValue::Array(
                        item.missing_codepoints
                            .iter()
                            .map(|&cp| JsonValue::U64(u64::from(cp)))
                            .collect(),
                    ),
                ),
                ("missing_glyphs", JsonValue::U64(item.missing_glyphs)),
                ("severity", JsonValue::string(item.severity.as_str())),
                ("total_glyphs", JsonValue::U64(item.total_glyphs)),
            ])
        })
        .collect();

    JsonValue::object([
        (
            "affected_key_count",
            JsonValue::usize(report.affected_key_count),
        ),
        ("affected_keys", JsonValue::Array(affected_keys)),
        (
            "coverage_bps",
            JsonValue::U64(u64::from(report.coverage_bps)),
        ),
        (
            "covered_glyph_occurrences",
            JsonValue::U64(report.covered_glyph_occurrences),
        ),
        (
            "fallback_glyph_occurrences",
            JsonValue::U64(report.fallback_glyph_occurrences),
        ),
        ("font_hit_stats", JsonValue::Array(hit_stats)),
        (
            "missing_glyph_occurrences",
            JsonValue::U64(report.missing_glyph_occurrences),
        ),
        ("missing_glyphs", JsonValue::Array(missing_glyphs)),
        (
            "registry_digest_blake3",
            JsonValue::string(hash_to_hex(&report.registry_digest_blake3)),
        ),
        (
            "report_digest_blake3",
            JsonValue::string(report.report_digest_hex()),
        ),
        (
            "resolved_chain",
            resolved_chain_to_json(&report.resolved_chain),
        ),
        (
            "schema_version",
            JsonValue::U64(u64::from(report.schema_version)),
        ),
        ("severity", JsonValue::string(report.severity.as_str())),
        (
            "total_glyph_occurrences",
            JsonValue::U64(report.total_glyph_occurrences),
        ),
        (
            "total_keys_audited",
            JsonValue::usize(report.total_keys_audited),
        ),
        (
            "unique_codepoints_audited",
            JsonValue::usize(report.unique_codepoints_audited),
        ),
        (
            "unique_missing_codepoints",
            JsonValue::usize(report.unique_missing_codepoints),
        ),
    ])
}

fn resolved_chain_to_json(chain: &ResolvedFontChain) -> JsonValue {
    let entries = chain
        .entries
        .iter()
        .map(|entry| {
            JsonValue::object([
                ("asset_path", JsonValue::string(&entry.asset_path)),
                ("font_id", JsonValue::string(&entry.font_id)),
                ("priority_rank", JsonValue::usize(entry.priority_rank)),
                ("role", JsonValue::string(entry.role.as_str())),
                ("source", match_source_to_json(&entry.source)),
            ])
        })
        .collect();

    JsonValue::object([
        ("entries", JsonValue::Array(entries)),
        (
            "inferred_script",
            JsonValue::string(chain.inferred_script.as_iso15924()),
        ),
        ("is_rtl", JsonValue::Bool(chain.is_rtl)),
        (
            "locale_fallback_chain",
            JsonValue::Array(
                chain
                    .locale_fallback_chain
                    .iter()
                    .map(JsonValue::string)
                    .collect(),
            ),
        ),
        (
            "normalized_locale",
            JsonValue::string(&chain.normalized_locale),
        ),
        (
            "requested_locale",
            JsonValue::string(&chain.requested_locale),
        ),
    ])
}

fn match_source_to_json(source: &FontMatchSource) -> JsonValue {
    let detail = match source {
        FontMatchSource::LocaleExact { locale }
        | FontMatchSource::LocaleFallback { locale }
        | FontMatchSource::LocaleDeclared { locale } => JsonValue::string(locale),
        FontMatchSource::ScriptFallback { script } | FontMatchSource::ScriptDeclared { script } => {
            JsonValue::string(script.as_iso15924())
        }
        FontMatchSource::GlobalFallback => JsonValue::Null,
    };
    JsonValue::object([
        ("detail", detail),
        ("kind", JsonValue::string(source.kind_str())),
    ])
}

fn format_match_source_ron(source: &FontMatchSource) -> String {
    match source {
        FontMatchSource::LocaleExact { locale } => {
            format!("LocaleExact(locale: \"{}\")", escape_ron_str(locale))
        }
        FontMatchSource::LocaleFallback { locale } => {
            format!("LocaleFallback(locale: \"{}\")", escape_ron_str(locale))
        }
        FontMatchSource::ScriptFallback { script } => {
            format!("ScriptFallback(script: {script:?})")
        }
        FontMatchSource::LocaleDeclared { locale } => {
            format!("LocaleDeclared(locale: \"{}\")", escape_ron_str(locale))
        }
        FontMatchSource::ScriptDeclared { script } => {
            format!("ScriptDeclared(script: {script:?})")
        }
        FontMatchSource::GlobalFallback => String::from("GlobalFallback"),
    }
}

fn compute_audit_bundle_digest(
    registry_digest: &[u8; 32],
    reports: &BTreeMap<String, FontCoverageAuditReport>,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_FONT_AUDIT_BUNDLE_DIGEST_DOMAIN);
    hasher.write_bytes(registry_digest);
    hasher.write_u64(reports.len() as u64);
    for (locale, report) in reports {
        hasher.write_u64(locale.len() as u64);
        hasher.write_bytes(locale.as_bytes());
        hasher.write_bytes(&report.report_digest_blake3);
    }
    hasher.finalize()
}

fn compute_resolve_bundle_digest(
    registry_digest: &[u8; 32],
    chains: &BTreeMap<String, ResolvedFontChain>,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_FONT_RESOLVE_BUNDLE_DIGEST_DOMAIN);
    hasher.write_bytes(registry_digest);
    hasher.write_u64(chains.len() as u64);
    for (locale, chain) in chains {
        hasher.write_u64(locale.len() as u64);
        hasher.write_bytes(locale.as_bytes());
        hasher.write_u64(chain.entries.len() as u64);
        for entry in &chain.entries {
            hasher.write_u64(entry.font_id.len() as u64);
            hasher.write_bytes(entry.font_id.as_bytes());
            hasher.write_u64(entry.asset_path.len() as u64);
            hasher.write_bytes(entry.asset_path.as_bytes());
        }
    }
    hasher.finalize()
}

fn classify_font_fallback_error(err: &FontFallbackError) -> &'static str {
    match err {
        FontFallbackError::SelfDigestMismatch { .. } => "FONT_REGISTRY_DIGEST_MISMATCH",
        FontFallbackError::UnsupportedSchemaVersion { .. } => "FONT_REGISTRY_SCHEMA_UNSUPPORTED",
        FontFallbackError::SizeLimitExceeded { .. } => "FONT_REGISTRY_SIZE_LIMIT_EXCEEDED",
        FontFallbackError::Deserialize { .. } => "FONT_REGISTRY_RON_INVALID",
        FontFallbackError::NonCanonicalOrder { .. } => "FONT_REGISTRY_NON_CANONICAL",
        FontFallbackError::InvalidLocale { .. } => "FONT_AUDIT_INVALID_LOCALE",
        FontFallbackError::InvalidKey { .. } => "FONT_AUDIT_INVALID_KEY",
        FontFallbackError::UnknownFontReference { .. } => "FONT_REGISTRY_UNKNOWN_FONT",
        FontFallbackError::InvalidFontId { .. }
        | FontFallbackError::DuplicateFontId { .. }
        | FontFallbackError::InvalidAssetPath { .. }
        | FontFallbackError::InvalidCodepointRange { .. }
        | FontFallbackError::InvalidScriptTag { .. } => "FONT_REGISTRY_INVALID",
    }
}

fn font_audit_error(
    command: &str,
    format: I18nFontAuditOutputFormat,
    is_io: bool,
    code: &'static str,
    message: String,
) -> HubError {
    let exit_code = if is_io {
        EXIT_IO
    } else {
        EXIT_I18N_FONT_AUDIT_FAILED
    };
    let report = match format {
        I18nFontAuditOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string(command)),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(&message)),
            (
                "schema_version",
                JsonValue::U64(I18N_FONT_AUDIT_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        I18nFontAuditOutputFormat::Text | I18nFontAuditOutputFormat::Ron => {
            format!(
                "{command}: status=failed error_code={code} exit_code={exit_code} message={message}"
            )
        }
    };
    HubError::I18nFontAuditFailed {
        code,
        report,
        is_io,
    }
}

fn read_utf8_file_limited(
    path: &Path,
    max_bytes: u64,
    command: &str,
    format: I18nFontAuditOutputFormat,
) -> Result<String, HubError> {
    let meta = fs::metadata(path).map_err(|err| {
        font_audit_error(
            command,
            format,
            true,
            "FONT_AUDIT_IO_ERROR",
            format!("cannot read `{}`: {err}", normalize_display_path(path)),
        )
    })?;
    if meta.len() > max_bytes {
        return Err(font_audit_error(
            command,
            format,
            false,
            "FONT_AUDIT_FILE_TOO_LARGE",
            format!(
                "file `{}` size {} bytes exceeds maximum {} bytes",
                normalize_display_path(path),
                meta.len(),
                max_bytes
            ),
        ));
    }
    let bytes = fs::read(path).map_err(|err| {
        font_audit_error(
            command,
            format,
            true,
            "FONT_AUDIT_IO_ERROR",
            format!("failed reading `{}`: {err}", normalize_display_path(path)),
        )
    })?;
    String::from_utf8(bytes).map_err(|err| {
        font_audit_error(
            command,
            format,
            false,
            "FONT_AUDIT_INVALID_UTF8",
            format!(
                "invalid UTF-8 in `{}` at byte {}: {}",
                normalize_display_path(path),
                err.utf8_error().valid_up_to(),
                err.utf8_error()
            ),
        )
    })
}

fn atomic_write_normalized_lf(
    path: &Path,
    prefix: &str,
    content: &str,
    command: &str,
    format: I18nFontAuditOutputFormat,
) -> Result<(), HubError> {
    let mut normalized = normalize_lf(content);
    if !normalized.ends_with('\n') {
        normalized.push('\n');
    }
    let bytes = normalized.as_bytes();
    let expected_digest = raw_blake3(bytes);

    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|err| {
        font_audit_error(
            command,
            format,
            true,
            "FONT_AUDIT_IO_ERROR",
            format!(
                "failed creating parent directory `{}`: {err}",
                normalize_display_path(parent)
            ),
        )
    })?;

    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!("{prefix}{pid}-{seq}.tmp"));

    let write_res = (|| -> Result<(), HubError> {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|err| {
                font_audit_error(
                    command,
                    format,
                    true,
                    "FONT_AUDIT_IO_ERROR",
                    format!(
                        "failed creating temp file `{}`: {err}",
                        normalize_display_path(&tmp_path)
                    ),
                )
            })?;
        file.write_all(bytes).map_err(|err| {
            font_audit_error(
                command,
                format,
                true,
                "FONT_AUDIT_IO_ERROR",
                format!(
                    "failed writing temp file `{}`: {err}",
                    normalize_display_path(&tmp_path)
                ),
            )
        })?;
        file.flush().map_err(|err| {
            font_audit_error(
                command,
                format,
                true,
                "FONT_AUDIT_IO_ERROR",
                format!(
                    "failed flushing temp file `{}`: {err}",
                    normalize_display_path(&tmp_path)
                ),
            )
        })?;
        file.sync_all().map_err(|err| {
            font_audit_error(
                command,
                format,
                true,
                "FONT_AUDIT_IO_ERROR",
                format!(
                    "failed syncing temp file `{}`: {err}",
                    normalize_display_path(&tmp_path)
                ),
            )
        })?;

        file.seek(SeekFrom::Start(0)).map_err(|err| {
            font_audit_error(
                command,
                format,
                true,
                "FONT_AUDIT_IO_ERROR",
                format!(
                    "failed seeking temp file `{}`: {err}",
                    normalize_display_path(&tmp_path)
                ),
            )
        })?;
        let mut verify_buf = Vec::with_capacity(bytes.len());
        file.read_to_end(&mut verify_buf).map_err(|err| {
            font_audit_error(
                command,
                format,
                true,
                "FONT_AUDIT_IO_ERROR",
                format!(
                    "failed reading back temp file `{}`: {err}",
                    normalize_display_path(&tmp_path)
                ),
            )
        })?;
        if raw_blake3(&verify_buf) != expected_digest {
            return Err(font_audit_error(
                command,
                format,
                true,
                "FONT_AUDIT_IO_VERIFY_FAILED",
                format!(
                    "atomic write digest verification failed for `{}`",
                    normalize_display_path(path)
                ),
            ));
        }
        drop(file);

        fs::rename(&tmp_path, path).map_err(|err| {
            font_audit_error(
                command,
                format,
                true,
                "FONT_AUDIT_IO_ERROR",
                format!(
                    "failed renaming temp file into `{}`: {err}",
                    normalize_display_path(path)
                ),
            )
        })
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn next_flag_value<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, HubError> {
    args.get(idx + 1)
        .map(String::as_str)
        .ok_or_else(|| HubError::InvalidArguments(format!("missing value for `{flag}`")))
}

fn parse_bps_flag(raw: &str, flag: &str) -> Result<u32, HubError> {
    let parsed = raw.parse::<u32>().map_err(|_| {
        HubError::InvalidArguments(format!(
            "invalid `{flag}` value `{raw}` (expected integer 0..=10000)"
        ))
    })?;
    if parsed > 10_000 {
        return Err(HubError::InvalidArguments(format!(
            "`{flag}` value {parsed} exceeds maximum 10000 bps"
        )));
    }
    Ok(parsed)
}

fn require_json_str<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    key: &str,
    command: &str,
    format: I18nFontAuditOutputFormat,
) -> Result<&'a str, HubError> {
    let val = obj.get(key).ok_or_else(|| {
        font_audit_error(
            command,
            format,
            false,
            "FONT_REGISTRY_JSON_INVALID",
            format!("missing required string field `{key}`"),
        )
    })?;
    val.as_str().map_err(|err| {
        font_audit_error(
            command,
            format,
            false,
            "FONT_REGISTRY_JSON_INVALID",
            format!("field `{key}` must be a string: {err}"),
        )
    })
}

fn require_json_u32(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
    command: &str,
    format: I18nFontAuditOutputFormat,
) -> Result<u32, HubError> {
    let val = obj.get(key).ok_or_else(|| {
        font_audit_error(
            command,
            format,
            false,
            "FONT_REGISTRY_JSON_INVALID",
            format!("missing required integer field `{key}`"),
        )
    })?;
    let num = val.as_u64().map_err(|err| {
        font_audit_error(
            command,
            format,
            false,
            "FONT_REGISTRY_JSON_INVALID",
            format!("field `{key}` must be an unsigned integer: {err}"),
        )
    })?;
    u32::try_from(num).map_err(|_| {
        font_audit_error(
            command,
            format,
            false,
            "FONT_REGISTRY_JSON_INVALID",
            format!("field `{key}` value {num} exceeds u32::MAX"),
        )
    })
}

fn parse_string_array_json(
    value: &ParsedJson,
    field: &str,
    command: &str,
    format: I18nFontAuditOutputFormat,
) -> Result<Vec<String>, HubError> {
    let arr = value.as_array().map_err(|err| {
        font_audit_error(
            command,
            format,
            false,
            "FONT_REGISTRY_JSON_INVALID",
            format!("field `{field}` must be a JSON array: {err}"),
        )
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().map_err(|err| {
            font_audit_error(
                command,
                format,
                false,
                "FONT_REGISTRY_JSON_INVALID",
                format!("element of `{field}` must be a string: {err}"),
            )
        })?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn decode_hex32(raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 {
        return Err(format!(
            "expected 64-character lowercase hex digest, got {} bytes",
            raw.len()
        ));
    }
    let bytes = raw.as_bytes();
    let mut out = [0_u8; 32];
    for idx in 0..32 {
        let hi = decode_lower_hex_nibble(bytes[idx * 2])?;
        let lo = decode_lower_hex_nibble(bytes[idx * 2 + 1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_lower_hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(format!(
            "invalid lowercase hex character `{}`",
            byte as char
        )),
    }
}

fn normalize_lf(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    out
}

fn escape_ron_str(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn path_has_extension(path: &Path, expected: &str) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case(expected))
}

fn raw_blake3(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(bytes);
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_registry() -> FontFallbackRegistry {
        let latin = FontAssetDescriptor::new(
            "font.latin.regular",
            "fonts/inter-regular.ttf",
            "Inter",
            FontRole::Primary,
            UnicodeRangeSet::latin_extended(),
        )
        .expect("latin descriptor")
        .with_script(FontScript::Latin)
        .with_locale("en")
        .expect("locale en");

        let cjk = FontAssetDescriptor::new(
            "font.cjk.hans",
            "fonts/noto-sans-sc.otf",
            "Noto Sans SC",
            FontRole::ScriptFallback,
            UnicodeRangeSet::cjk_unified(),
        )
        .expect("cjk descriptor")
        .with_script(FontScript::HanSimplified);

        let arabic = FontAssetDescriptor::new(
            "font.rtl.arabic",
            "fonts/noto-sans-arabic.ttf",
            "Noto Sans Arabic",
            FontRole::ScriptFallback,
            UnicodeRangeSet::arabic_rtl(),
        )
        .expect("arabic descriptor")
        .with_script(FontScript::Arabic);

        let symbols = FontAssetDescriptor::new(
            "font.symbols.ui",
            "fonts/ui-symbols.ttf",
            "UI Symbols",
            FontRole::SymbolFallback,
            UnicodeRangeSet::common_symbols(),
        )
        .expect("symbols descriptor")
        .with_script(FontScript::Symbols);

        FontFallbackRegistry::builder()
            .with_default_locale("en-US")
            .add_fonts([latin, cjk, arabic, symbols])
            .add_locale_rule("en-US", ["font.latin.regular"])
            .add_locale_rule("zh-CN", ["font.cjk.hans", "font.latin.regular"])
            .add_locale_rule("ar-SA", ["font.rtl.arabic", "font.latin.regular"])
            .set_global_fallbacks(["font.symbols.ui"])
            .build()
            .expect("build sample registry")
    }

    #[test]
    fn registry_json_roundtrip_and_tampered_digest_rejection() {
        let registry = sample_registry();
        let json = registry.to_deterministic_json(true);
        let parsed = parse_font_registry_str(&json, Some(Path::new("fonts.json")))
            .expect("parse registry JSON");
        assert_eq!(parsed, registry);

        let tampered = json.replace(
            &registry.config_digest_hex(),
            "0000000000000000000000000000000000000000000000000000000000000000",
        );
        let err = parse_font_registry_str(&tampered, Some(Path::new("fonts.json")))
            .expect_err("tampered registry digest must fail");
        assert_eq!(err.exit_code(), EXIT_I18N_FONT_AUDIT_FAILED);
        assert!(matches!(
            err,
            HubError::I18nFontAuditFailed {
                code: "FONT_REGISTRY_DIGEST_MISMATCH",
                is_io: false,
                ..
            }
        ));
    }

    #[test]
    fn registry_ron_roundtrip_and_crlf_invariance() {
        let registry = sample_registry();
        let ron_lf = registry.to_canonical_ron().expect("serialize registry RON");
        let ron_crlf = ron_lf.replace('\n', "\r\n");

        let parsed_lf =
            parse_font_registry_str(&ron_lf, Some(Path::new("fonts.ron"))).expect("parse LF RON");
        let parsed_crlf = parse_font_registry_str(&ron_crlf, Some(Path::new("fonts.ron")))
            .expect("parse CRLF RON");
        assert_eq!(parsed_lf, registry);
        assert_eq!(parsed_crlf, registry);
    }

    #[test]
    fn gate_evaluation_distinguishes_none_info_warning_and_critical() {
        let registry = sample_registry();
        let clean_report = registry
            .audit_text("en-US", "ui.play", "Play", &FontAuditOptions::default())
            .expect("clean audit");
        assert_eq!(clean_report.severity, TofuSeverity::None);

        let info_report = registry
            .audit_text(
                "zh-CN",
                "ui.title",
                "你好 World",
                &FontAuditOptions::default(),
            )
            .expect("info audit");
        assert_eq!(info_report.severity, TofuSeverity::Info);

        let warn_opts = FontAuditOptions {
            critical_missing_ratio_bps: 5_000,
            ..FontAuditOptions::default()
        };
        let warn_report = registry
            .audit_text(
                "en-US",
                "ui.note",
                "Hello world with one missing glyph 龍",
                &warn_opts,
            )
            .expect("warning audit");
        assert_eq!(warn_report.severity, TofuSeverity::Warning);

        let crit_report = registry
            .audit_text("en-US", "ui.bad", "龍鳳", &FontAuditOptions::default())
            .expect("critical audit");
        assert_eq!(crit_report.severity, TofuSeverity::Critical);

        let make_cli = |severity, fail_on_warning, strict| I18nFontAuditCliReport {
            schema_version: I18N_FONT_AUDIT_CLI_JSON_SCHEMA_VERSION,
            registry_digest_blake3: registry.config_digest_blake3,
            bundle_digest_blake3: [0_u8; 32],
            overall_severity: severity,
            total_keys_audited: 1,
            total_affected_keys: usize::from(severity >= TofuSeverity::Warning),
            total_glyph_occurrences: 10,
            total_covered_glyph_occurrences: 10,
            total_missing_glyph_occurrences: 0,
            total_fallback_glyph_occurrences: 0,
            fail_on_warning,
            strict,
            reports: BTreeMap::new(),
        };

        assert_eq!(
            make_cli(TofuSeverity::None, false, true).exit_code(),
            EXIT_OK
        );
        assert_eq!(
            make_cli(TofuSeverity::Info, true, false).exit_code(),
            EXIT_OK
        );
        assert_eq!(
            make_cli(TofuSeverity::Info, false, true).exit_code(),
            EXIT_I18N_FONT_AUDIT_WARNING
        );
        assert_eq!(
            make_cli(TofuSeverity::Warning, false, false).exit_code(),
            EXIT_OK
        );
        assert_eq!(
            make_cli(TofuSeverity::Warning, true, false).exit_code(),
            EXIT_I18N_FONT_AUDIT_WARNING
        );
        assert_eq!(
            make_cli(TofuSeverity::Critical, false, false).exit_code(),
            EXIT_I18N_FONT_AUDIT_CRITICAL
        );
    }
}
