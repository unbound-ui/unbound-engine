use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_assets::{
    AssetVariantAuditFinding, AssetVariantAuditOptions, AssetVariantEntry, AssetVariantKind,
    AssetVariantLayerConflict, AssetVariantPolicy, AssetVariantResolution, DEFAULT_FALLBACK_LOCALE,
    I18N_ASSET_VARIANT_SCHEMA_VERSION, I18nAssetVariantAuditReport, I18nAssetVariantCatalog,
    I18nAssetVariantError, I18nAssetVariantResolver, LocaleVariantCoverage,
    MAX_ASSET_VARIANT_CATALOG_BYTES, MountLayerOrigin, MountLayerTier, normalize_locale_tag,
    validate_variant_virtual_path,
};
use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_I18N_VARIANT_AUDIT_CONFLICT, EXIT_I18N_VARIANT_AUDIT_COVERAGE,
    EXIT_I18N_VARIANT_AUDIT_FAILED, EXIT_IO, EXIT_OK, HubError,
};

pub const I18N_VARIANT_AUDIT_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const I18N_VARIANT_RESOLVE_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const I18N_VARIANT_AUDIT_BUNDLE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:i18n-variant-audit-bundle:v1\0";
pub const I18N_VARIANT_RESOLVE_BUNDLE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:i18n-variant-resolve-bundle:v1\0";
pub const MAX_I18N_VARIANT_AUDIT_CATALOG_FILES: usize = 128;
pub const MAX_I18N_VARIANT_AUDIT_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_I18N_VARIANT_AUDIT_RON_DEPTH: usize = 32;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum I18nVariantAuditOutputFormat {
    #[default]
    Text,
    Json,
    Ron,
}

impl I18nVariantAuditOutputFormat {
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
pub struct I18nVariantAuditConfig {
    pub default_locale: Option<String>,
    pub target_locales: Vec<String>,
    pub fallback_chains: BTreeMap<String, Vec<String>>,
    pub policy: Option<AssetVariantPolicy>,
    pub required_kinds: BTreeSet<AssetVariantKind>,
    pub treat_default_fallback_as_error: Option<bool>,
    pub fail_on_warning: Option<bool>,
    pub strict: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct I18nVariantAuditCliOptions {
    pub catalog_paths: Vec<PathBuf>,
    pub config_path: Option<PathBuf>,
    pub default_locale: Option<String>,
    pub locales: BTreeSet<String>,
    pub fallback_chains: BTreeMap<String, Vec<String>>,
    pub policy: Option<AssetVariantPolicy>,
    pub required_kinds: BTreeSet<AssetVariantKind>,
    pub treat_default_fallback_as_error: bool,
    pub fail_on_warning: bool,
    pub strict: bool,
    pub format: I18nVariantAuditOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantResolveCliOptions {
    pub catalog_paths: Vec<PathBuf>,
    pub default_locale: Option<String>,
    pub asset_paths: Vec<String>,
    pub locales: BTreeSet<String>,
    pub fallback_chain: Vec<String>,
    pub policy: AssetVariantPolicy,
    pub format: I18nVariantAuditOutputFormat,
    pub out_path: Option<PathBuf>,
}

impl Default for I18nVariantResolveCliOptions {
    fn default() -> Self {
        Self {
            catalog_paths: Vec::new(),
            default_locale: None,
            asset_paths: Vec::new(),
            locales: BTreeSet::new(),
            fallback_chain: Vec::new(),
            policy: AssetVariantPolicy::AllowFallback,
            format: I18nVariantAuditOutputFormat::Text,
            out_path: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomFallbackChainAssetOutcome {
    pub logical_path: String,
    pub matched_locale: Option<String>,
    pub variant_path: Option<String>,
    pub used_fallback: bool,
    pub fallback_depth: Option<usize>,
    pub hit_default_locale: bool,
    pub missing: bool,
    pub origin_mount_id: Option<String>,
    pub override_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomFallbackChainAuditReport {
    pub primary_locale: String,
    pub fallback_chain: Vec<String>,
    pub total_assets: usize,
    pub exact_hits: usize,
    pub regional_fallbacks: usize,
    pub default_fallbacks: usize,
    pub missing_count: usize,
    pub outcomes: Vec<CustomFallbackChainAssetOutcome>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantAuditCliReport {
    pub schema_version: u64,
    pub catalog_digest_blake3: [u8; 32],
    pub report_digest_blake3: [u8; 32],
    pub bundle_digest_blake3: [u8; 32],
    pub policy: AssetVariantPolicy,
    pub treat_default_fallback_as_error: bool,
    pub fail_on_warning: bool,
    pub strict: bool,
    pub total_exact_hits: usize,
    pub total_regional_fallbacks: usize,
    pub total_default_fallbacks: usize,
    pub total_missing_count: usize,
    pub same_priority_conflicts: Vec<AssetVariantLayerConflict>,
    pub custom_fallback_chains: BTreeMap<String, CustomFallbackChainAuditReport>,
    pub audit_report: I18nAssetVariantAuditReport,
}

impl I18nVariantAuditCliReport {
    #[must_use]
    pub fn catalog_digest_hex(&self) -> String {
        hash_to_hex(&self.catalog_digest_blake3)
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        hash_to_hex(&self.report_digest_blake3)
    }

    #[must_use]
    pub fn bundle_digest_hex(&self) -> String {
        hash_to_hex(&self.bundle_digest_blake3)
    }

    #[must_use]
    pub fn gate_failure(&self) -> Option<(u8, &'static str)> {
        if self.audit_report.same_priority_conflict_count > 0 {
            return Some((
                EXIT_I18N_VARIANT_AUDIT_CONFLICT,
                "VARIANT_AUDIT_SAME_PRIORITY_CONFLICT",
            ));
        }

        let custom_missing: usize = self
            .custom_fallback_chains
            .values()
            .map(|c| c.missing_count)
            .sum();
        let custom_default_fallbacks: usize = self
            .custom_fallback_chains
            .values()
            .map(|c| c.default_fallbacks)
            .sum();
        let custom_regional_fallbacks: usize = self
            .custom_fallback_chains
            .values()
            .map(|c| c.regional_fallbacks)
            .sum();

        if self.total_missing_count > 0 || custom_missing > 0 {
            return Some((
                EXIT_I18N_VARIANT_AUDIT_COVERAGE,
                "VARIANT_AUDIT_MISSING_VARIANT",
            ));
        }

        let default_fallback_triggered = (self.total_default_fallbacks > 0
            || custom_default_fallbacks > 0)
            && (self.treat_default_fallback_as_error || self.fail_on_warning || self.strict);
        if default_fallback_triggered {
            return Some((
                EXIT_I18N_VARIANT_AUDIT_COVERAGE,
                "VARIANT_AUDIT_DEFAULT_FALLBACK_BLOCKED",
            ));
        }

        if (self.fail_on_warning || self.strict) && self.audit_report.orphan_asset_count > 0 {
            return Some((
                EXIT_I18N_VARIANT_AUDIT_COVERAGE,
                "VARIANT_AUDIT_WARNING_ORPHAN_VARIANT",
            ));
        }

        if (self.fail_on_warning || self.strict)
            && self.audit_report.severity_summary.warning_count > 0
        {
            return Some((
                EXIT_I18N_VARIANT_AUDIT_COVERAGE,
                "VARIANT_AUDIT_WARNING_BLOCKED",
            ));
        }

        if self.strict && (self.total_regional_fallbacks > 0 || custom_regional_fallbacks > 0) {
            return Some((
                EXIT_I18N_VARIANT_AUDIT_COVERAGE,
                "VARIANT_AUDIT_STRICT_FALLBACK_USED",
            ));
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
        let mut out = String::with_capacity(
            256 + self.audit_report.locale_coverage.len() * 128
                + self.audit_report.findings.len() * 96,
        );
        let _ = write!(
            out,
            "i18n-variant-audit: status={status} exit_code={} policy={} default_locale={} locales={} registered_assets={} orphans={} conflicts={} exact={} regional_fallback={} default_fallback={} missing={} errors={} warnings={} catalog_digest_blake3={} report_digest_blake3={} bundle_digest_blake3={}",
            self.exit_code(),
            self.policy.as_str(),
            self.audit_report.default_locale,
            self.audit_report.audited_locales.len(),
            self.audit_report.registered_asset_count,
            self.audit_report.orphan_asset_count,
            self.audit_report.same_priority_conflict_count,
            self.total_exact_hits,
            self.total_regional_fallbacks,
            self.total_default_fallbacks,
            self.total_missing_count,
            self.audit_report.severity_summary.error_count,
            self.audit_report.severity_summary.warning_count,
            self.catalog_digest_hex(),
            self.report_digest_hex(),
            self.bundle_digest_hex(),
        );
        for cov in self.audit_report.locale_coverage.values() {
            let _ = write!(
                out,
                "\n  - locale={} total={} exact={} regional_fallback={} default_fallback={} missing={}",
                cov.locale_tag,
                cov.total_assets,
                cov.exact_hits,
                cov.regional_fallbacks,
                cov.default_fallbacks,
                cov.missing_count,
            );
        }
        for chain in self.custom_fallback_chains.values() {
            let _ = write!(
                out,
                "\n  - custom_chain={} chain=[{}] total={} exact={} regional_fallback={} default_fallback={} missing={}",
                chain.primary_locale,
                chain.fallback_chain.join(" -> "),
                chain.total_assets,
                chain.exact_hits,
                chain.regional_fallbacks,
                chain.default_fallbacks,
                chain.missing_count,
            );
        }
        for conflict in &self.same_priority_conflicts {
            let _ = write!(
                out,
                "\n  ! conflict asset={} locale={} winner={} contenders=[{}]",
                conflict.logical_path,
                conflict.locale_tag,
                conflict.winner.mount_id,
                conflict.same_priority_contenders.join(","),
            );
        }
        for finding in &self.audit_report.findings {
            let loc = finding.locale_tag.as_deref().unwrap_or("-");
            let _ = write!(
                out,
                "\n  ! [{}] {} asset={} locale={} detail={}",
                finding.severity.as_str(),
                finding.kind.as_str(),
                finding.logical_path,
                loc,
                finding.detail,
            );
        }
        out
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let status = if self.gate_passed() { "ok" } else { "failed" };
        let error_code = self
            .gate_failure()
            .map_or(JsonValue::Null, |(_, code)| JsonValue::string(code));
        let audited_locales: Vec<JsonValue> = self
            .audit_report
            .audited_locales
            .iter()
            .map(JsonValue::string)
            .collect();
        let locale_coverage: Vec<JsonValue> = self
            .audit_report
            .locale_coverage
            .values()
            .map(locale_coverage_to_json)
            .collect();
        let conflicts: Vec<JsonValue> = self
            .same_priority_conflicts
            .iter()
            .map(layer_conflict_to_json)
            .collect();
        let findings: Vec<JsonValue> = self
            .audit_report
            .findings
            .iter()
            .map(audit_finding_to_json)
            .collect();
        let custom_chains: Vec<JsonValue> = self
            .custom_fallback_chains
            .values()
            .map(custom_chain_report_to_json)
            .collect();

        JsonValue::object([
            ("audited_locales", JsonValue::Array(audited_locales)),
            (
                "bundle_digest_blake3",
                JsonValue::string(self.bundle_digest_hex()),
            ),
            (
                "catalog_digest_blake3",
                JsonValue::string(self.catalog_digest_hex()),
            ),
            ("command", JsonValue::string("i18n-variant-audit")),
            ("custom_fallback_chains", JsonValue::Array(custom_chains)),
            (
                "default_locale",
                JsonValue::string(&self.audit_report.default_locale),
            ),
            ("error_code", error_code),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            ("fail_on_warning", JsonValue::Bool(self.fail_on_warning)),
            ("findings", JsonValue::Array(findings)),
            ("locale_coverage", JsonValue::Array(locale_coverage)),
            (
                "orphan_asset_count",
                JsonValue::usize(self.audit_report.orphan_asset_count),
            ),
            ("policy", JsonValue::string(self.policy.as_str())),
            (
                "registered_asset_count",
                JsonValue::usize(self.audit_report.registered_asset_count),
            ),
            (
                "report_digest_blake3",
                JsonValue::string(self.report_digest_hex()),
            ),
            (
                "same_priority_conflict_count",
                JsonValue::usize(self.audit_report.same_priority_conflict_count),
            ),
            ("same_priority_conflicts", JsonValue::Array(conflicts)),
            ("schema_version", JsonValue::U64(self.schema_version)),
            (
                "severity_summary",
                JsonValue::object([
                    (
                        "error_count",
                        JsonValue::usize(self.audit_report.severity_summary.error_count),
                    ),
                    (
                        "info_count",
                        JsonValue::usize(self.audit_report.severity_summary.info_count),
                    ),
                    (
                        "warning_count",
                        JsonValue::usize(self.audit_report.severity_summary.warning_count),
                    ),
                ]),
            ),
            ("status", JsonValue::string(status)),
            ("strict", JsonValue::Bool(self.strict)),
            (
                "total_default_fallbacks",
                JsonValue::usize(self.total_default_fallbacks),
            ),
            ("total_exact_hits", JsonValue::usize(self.total_exact_hits)),
            (
                "total_missing_count",
                JsonValue::usize(self.total_missing_count),
            ),
            (
                "total_regional_fallbacks",
                JsonValue::usize(self.total_regional_fallbacks),
            ),
            (
                "treat_default_fallback_as_error",
                JsonValue::Bool(self.treat_default_fallback_as_error),
            ),
        ])
        .to_pretty_string()
    }

    pub fn to_canonical_ron(&self) -> Result<String, HubError> {
        self.audit_report.to_canonical_ron().map_err(|err| {
            variant_audit_error(
                "i18n-variant-audit",
                I18nVariantAuditOutputFormat::Ron,
                false,
                "VARIANT_AUDIT_RON_SERIALIZE_FAILED",
                format!("failed to serialize variant audit report to RON: {err}"),
            )
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantResolveEntry {
    pub logical_path: String,
    pub requested_locale: String,
    pub resolution: Option<AssetVariantResolution>,
    pub missing_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantResolveCliReport {
    pub schema_version: u64,
    pub catalog_digest_blake3: [u8; 32],
    pub resolve_digest_blake3: [u8; 32],
    pub policy: AssetVariantPolicy,
    pub entries: Vec<I18nVariantResolveEntry>,
    pub missing_count: usize,
}

impl I18nVariantResolveCliReport {
    #[must_use]
    pub fn catalog_digest_hex(&self) -> String {
        hash_to_hex(&self.catalog_digest_blake3)
    }

    #[must_use]
    pub fn resolve_digest_hex(&self) -> String {
        hash_to_hex(&self.resolve_digest_blake3)
    }

    #[must_use]
    pub const fn gate_passed(&self) -> bool {
        self.missing_count == 0
    }

    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        if self.missing_count == 0 {
            EXIT_OK
        } else {
            EXIT_I18N_VARIANT_AUDIT_COVERAGE
        }
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.gate_passed() { "ok" } else { "failed" };
        let mut out = String::with_capacity(192 + self.entries.len() * 128);
        let _ = write!(
            out,
            "i18n-variant-audit resolve: status={status} exit_code={} policy={} entries={} missing={} catalog_digest_blake3={} resolve_digest_blake3={}",
            self.exit_code(),
            self.policy.as_str(),
            self.entries.len(),
            self.missing_count,
            self.catalog_digest_hex(),
            self.resolve_digest_hex(),
        );
        for entry in &self.entries {
            if let Some(res) = &entry.resolution {
                let _ = write!(
                    out,
                    "\n  - asset={} requested={} matched={} variant={} fallback={} depth={} default_hit={} mount={} overrides={}",
                    entry.logical_path,
                    entry.requested_locale,
                    res.matched_locale,
                    res.variant_path,
                    res.used_fallback,
                    res.fallback_depth,
                    res.hit_default_locale,
                    res.origin.mount_id,
                    res.override_count,
                );
            } else {
                let reason = entry.missing_reason.as_deref().unwrap_or("not found");
                let _ = write!(
                    out,
                    "\n  ! asset={} requested={} missing={reason}",
                    entry.logical_path, entry.requested_locale,
                );
            }
        }
        out
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let status = if self.gate_passed() { "ok" } else { "failed" };
        let error_code = if self.gate_passed() {
            JsonValue::Null
        } else {
            JsonValue::string("VARIANT_RESOLVE_MISSING_VARIANT")
        };
        let entries_json: Vec<JsonValue> = self
            .entries
            .iter()
            .map(resolve_entry_to_json)
            .collect();
        JsonValue::object([
            (
                "catalog_digest_blake3",
                JsonValue::string(self.catalog_digest_hex()),
            ),
            ("command", JsonValue::string("i18n-variant-audit resolve")),
            ("entries", JsonValue::Array(entries_json)),
            ("entry_count", JsonValue::usize(self.entries.len())),
            ("error_code", error_code),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            ("missing_count", JsonValue::usize(self.missing_count)),
            ("policy", JsonValue::string(self.policy.as_str())),
            (
                "resolve_digest_blake3",
                JsonValue::string(self.resolve_digest_hex()),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string(status)),
        ])
        .to_pretty_string()
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(256 + self.entries.len() * 256);
        let _ = writeln!(out, "I18nVariantResolveReport(");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(
            out,
            "    catalog_digest_blake3: \"{}\",",
            self.catalog_digest_hex()
        );
        let _ = writeln!(
            out,
            "    resolve_digest_blake3: \"{}\",",
            self.resolve_digest_hex()
        );
        let _ = writeln!(out, "    policy: {:?},", self.policy);
        let _ = writeln!(out, "    missing_count: {},", self.missing_count);
        let _ = writeln!(out, "    entries: [");
        for entry in &self.entries {
            let _ = writeln!(out, "        I18nVariantResolveEntry(");
            let _ = writeln!(
                out,
                "            logical_path: \"{}\",",
                escape_ron_str(&entry.logical_path)
            );
            let _ = writeln!(
                out,
                "            requested_locale: \"{}\",",
                escape_ron_str(&entry.requested_locale)
            );
            if let Some(res) = &entry.resolution {
                let _ = writeln!(
                    out,
                    "            matched_locale: Some(\"{}\"),",
                    escape_ron_str(&res.matched_locale)
                );
                let _ = writeln!(
                    out,
                    "            variant_path: Some(\"{}\"),",
                    escape_ron_str(&res.variant_path)
                );
                let _ = writeln!(out, "            used_fallback: {},", res.used_fallback);
                let _ = writeln!(out, "            fallback_depth: {},", res.fallback_depth);
                let _ = writeln!(
                    out,
                    "            hit_default_locale: {},",
                    res.hit_default_locale
                );
                let _ = writeln!(
                    out,
                    "            mount_id: Some(\"{}\"),",
                    escape_ron_str(&res.origin.mount_id)
                );
                let _ = writeln!(out, "            override_count: {},", res.override_count);
                let _ = writeln!(
                    out,
                    "            resolution_digest_blake3: Some(\"{}\"),",
                    res.resolution_digest_hex()
                );
            } else {
                let _ = writeln!(out, "            matched_locale: None,");
                let _ = writeln!(out, "            variant_path: None,");
                let _ = writeln!(out, "            used_fallback: false,");
                let _ = writeln!(out, "            fallback_depth: 0,");
                let _ = writeln!(out, "            hit_default_locale: false,");
                let _ = writeln!(out, "            mount_id: None,");
                let _ = writeln!(out, "            override_count: 0,");
                let _ = writeln!(out, "            resolution_digest_blake3: None,");
            }
            let _ = writeln!(out, "        ),");
        }
        let _ = writeln!(out, "    ],");
        let _ = writeln!(out, ")");
        out
    }
}

#[must_use]
pub fn i18n_variant_audit_usage_text() -> String {
    [
        "USAGE:",
        "  unbound-engine-hub i18n-variant-audit [audit] --catalog <catalog.ron|json>... [--config <config.ron|json>] [--default-locale <tag>] [--locale <tag>]... [--fallback-chain <l1,l2,...>]... [--policy allow-fallback|require-exact|require-language] [--require-kind <texture|audio|layout|narrative|subtitle>]... [--fail-on-default-fallback] [--fail-on-warning] [--strict] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-variant-audit resolve --catalog <catalog.ron|json>... --asset <logical_path>... [--default-locale <tag>] [--locale <tag>]... [--fallback-chain <l1,l2,...>] [--policy allow-fallback|require-exact|require-language] [--format text|json|ron] [--json] [--ron] [--out <path>]",
    ]
    .join("\n")
}

pub(crate) fn run_i18n_variant_audit_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(HubError::InvalidArguments(format!(
            "missing arguments for `i18n-variant-audit`\n\n{}",
            i18n_variant_audit_usage_text()
        )));
    };
    match first {
        "audit" => run_audit_cmd(&args[1..]),
        "resolve" => run_resolve_cmd(&args[1..]),
        "help" | "--help" | "-h" => Ok(i18n_variant_audit_usage_text()),
        other if other.starts_with('-') => run_audit_cmd(args),
        other => Err(HubError::InvalidArguments(format!(
            "unknown `i18n-variant-audit` subcommand `{other}`\n\n{}",
            i18n_variant_audit_usage_text()
        ))),
    }
}

fn run_audit_cmd(args: &[String]) -> Result<String, HubError> {
    let mut options = I18nVariantAuditCliOptions::default();
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(i18n_variant_audit_usage_text());
        } else if arg == "--catalog" || arg == "--manifest" {
            let value = next_flag_value(args, idx, arg)?;
            options.catalog_paths.push(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg
            .strip_prefix("--catalog=")
            .or_else(|| arg.strip_prefix("--manifest="))
        {
            options.catalog_paths.push(PathBuf::from(value));
            idx += 1;
        } else if arg == "--config" {
            let value = next_flag_value(args, idx, arg)?;
            options.config_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--config=") {
            options.config_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--default-locale" {
            let value = next_flag_value(args, idx, arg)?;
            options.default_locale = Some(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--default-locale=") {
            options.default_locale = Some(value.to_owned());
            idx += 1;
        } else if arg == "--locale" {
            let value = next_flag_value(args, idx, arg)?;
            options.locales.insert(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--locale=") {
            options.locales.insert(value.to_owned());
            idx += 1;
        } else if arg == "--fallback-chain" {
            let value = next_flag_value(args, idx, arg)?;
            insert_cli_fallback_chain(&mut options.fallback_chains, value)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--fallback-chain=") {
            insert_cli_fallback_chain(&mut options.fallback_chains, value)?;
            idx += 1;
        } else if arg == "--policy" {
            let value = next_flag_value(args, idx, arg)?;
            let policy = parse_policy_str(value).map_err(HubError::InvalidArguments)?;
            options.policy = Some(policy);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--policy=") {
            let policy = parse_policy_str(value).map_err(HubError::InvalidArguments)?;
            options.policy = Some(policy);
            idx += 1;
        } else if arg == "--require-kind" {
            let value = next_flag_value(args, idx, arg)?;
            let kind = parse_variant_kind_str(value).map_err(HubError::InvalidArguments)?;
            options.required_kinds.insert(kind);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--require-kind=") {
            let kind = parse_variant_kind_str(value).map_err(HubError::InvalidArguments)?;
            options.required_kinds.insert(kind);
            idx += 1;
        } else if arg == "--fail-on-default-fallback" {
            options.treat_default_fallback_as_error = true;
            idx += 1;
        } else if arg == "--fail-on-warning" || arg == "--fail-on-warnings" {
            options.fail_on_warning = true;
            idx += 1;
        } else if arg == "--strict" {
            options.strict = true;
            idx += 1;
        } else if arg == "--format" {
            let value = next_flag_value(args, idx, arg)?;
            options.format =
                I18nVariantAuditOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            options.format =
                I18nVariantAuditOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--json" {
            options.format = I18nVariantAuditOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            options.format = I18nVariantAuditOutputFormat::Ron;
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
                "unknown argument `{arg}` for `i18n-variant-audit`\n\n{}",
                i18n_variant_audit_usage_text()
            )));
        }
    }

    if options.catalog_paths.is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--catalog <catalog.ron|json>`\n\n{}",
            i18n_variant_audit_usage_text()
        )));
    }

    let report = audit_i18n_variant_cli(&options)?;
    let rendered = render_audit_report(&report, options.format)?;

    if let Some(out_path) = &options.out_path {
        let out_payload = render_audit_out_payload(&report, options.format, out_path)?;
        atomic_write_normalized_lf(
            out_path,
            ".i18n_variant_audit_",
            &out_payload,
            "i18n-variant-audit",
            options.format,
        )?;
    }

    if let Some((exit_code, code)) = report.gate_failure() {
        return match exit_code {
            EXIT_I18N_VARIANT_AUDIT_CONFLICT => Err(HubError::I18nVariantAuditConflict {
                code,
                report: rendered,
            }),
            _ => Err(HubError::I18nVariantAuditCoverage {
                code,
                report: rendered,
            }),
        };
    }

    Ok(rendered)
}

fn run_resolve_cmd(args: &[String]) -> Result<String, HubError> {
    let mut options = I18nVariantResolveCliOptions::default();
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(i18n_variant_audit_usage_text());
        } else if arg == "--catalog" || arg == "--manifest" {
            let value = next_flag_value(args, idx, arg)?;
            options.catalog_paths.push(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg
            .strip_prefix("--catalog=")
            .or_else(|| arg.strip_prefix("--manifest="))
        {
            options.catalog_paths.push(PathBuf::from(value));
            idx += 1;
        } else if arg == "--default-locale" {
            let value = next_flag_value(args, idx, arg)?;
            options.default_locale = Some(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--default-locale=") {
            options.default_locale = Some(value.to_owned());
            idx += 1;
        } else if arg == "--asset" {
            let value = next_flag_value(args, idx, arg)?;
            options.asset_paths.push(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--asset=") {
            options.asset_paths.push(value.to_owned());
            idx += 1;
        } else if arg == "--locale" {
            let value = next_flag_value(args, idx, arg)?;
            options.locales.insert(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--locale=") {
            options.locales.insert(value.to_owned());
            idx += 1;
        } else if arg == "--fallback-chain" {
            let value = next_flag_value(args, idx, arg)?;
            options.fallback_chain = parse_csv_locales(value)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--fallback-chain=") {
            options.fallback_chain = parse_csv_locales(value)?;
            idx += 1;
        } else if arg == "--policy" {
            let value = next_flag_value(args, idx, arg)?;
            options.policy = parse_policy_str(value).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--policy=") {
            options.policy = parse_policy_str(value).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--format" {
            let value = next_flag_value(args, idx, arg)?;
            options.format =
                I18nVariantAuditOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            options.format =
                I18nVariantAuditOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--json" {
            options.format = I18nVariantAuditOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            options.format = I18nVariantAuditOutputFormat::Ron;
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
                "unknown argument `{arg}` for `i18n-variant-audit resolve`\n\n{}",
                i18n_variant_audit_usage_text()
            )));
        }
    }

    if options.catalog_paths.is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--catalog <catalog.ron|json>`\n\n{}",
            i18n_variant_audit_usage_text()
        )));
    }
    if options.asset_paths.is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--asset <logical_path>`\n\n{}",
            i18n_variant_audit_usage_text()
        )));
    }

    let report = resolve_i18n_variant_cli(&options)?;
    let rendered = match options.format {
        I18nVariantAuditOutputFormat::Text => report.to_plain_text(),
        I18nVariantAuditOutputFormat::Json => report.to_deterministic_json(),
        I18nVariantAuditOutputFormat::Ron => report.to_canonical_ron(),
    };

    if let Some(out_path) = &options.out_path {
        let out_payload = match options.format {
            I18nVariantAuditOutputFormat::Json => report.to_deterministic_json(),
            I18nVariantAuditOutputFormat::Ron => report.to_canonical_ron(),
            I18nVariantAuditOutputFormat::Text => {
                if path_has_extension(out_path, "ron") {
                    report.to_canonical_ron()
                } else {
                    report.to_deterministic_json()
                }
            }
        };
        atomic_write_normalized_lf(
            out_path,
            ".i18n_variant_resolve_",
            &out_payload,
            "i18n-variant-audit resolve",
            options.format,
        )?;
    }

    if !report.gate_passed() {
        return Err(HubError::I18nVariantAuditCoverage {
            code: "VARIANT_RESOLVE_MISSING_VARIANT",
            report: rendered,
        });
    }

    Ok(rendered)
}

pub fn parse_variant_catalog_str(
    raw: &str,
    path_hint: Option<&Path>,
) -> Result<I18nAssetVariantCatalog, HubError> {
    let parsed = parse_catalog_input_internal(
        raw,
        path_hint,
        "i18n-variant-audit",
        I18nVariantAuditOutputFormat::Text,
    )?;
    match parsed {
        ParsedCatalogSource::Sealed(catalog) => Ok(catalog),
        ParsedCatalogSource::Authoring(manifest) => build_catalog_from_sources(
            vec![ParsedCatalogSource::Authoring(manifest)],
            None,
            "i18n-variant-audit",
            I18nVariantAuditOutputFormat::Text,
        ),
    }
}

pub fn parse_variant_audit_config_str(
    raw: &str,
    path_hint: Option<&Path>,
) -> Result<I18nVariantAuditConfig, HubError> {
    parse_config_internal(
        raw,
        path_hint,
        "i18n-variant-audit",
        I18nVariantAuditOutputFormat::Text,
    )
}

pub fn audit_i18n_variant_cli(
    options: &I18nVariantAuditCliOptions,
) -> Result<I18nVariantAuditCliReport, HubError> {
    let command = "i18n-variant-audit";
    let config = if let Some(config_path) = &options.config_path {
        let raw = read_utf8_file_limited(
            config_path,
            MAX_I18N_VARIANT_AUDIT_FILE_BYTES,
            command,
            options.format,
        )?;
        Some(parse_config_internal(
            &raw,
            Some(config_path),
            command,
            options.format,
        )?)
    } else {
        None
    };

    let effective_default_locale = options
        .default_locale
        .as_deref()
        .or_else(|| config.as_ref().and_then(|c| c.default_locale.as_deref()));

    let catalog = load_and_merge_catalogs(
        &options.catalog_paths,
        effective_default_locale,
        command,
        options.format,
    )?;

    let effective_policy = options
        .policy
        .or_else(|| config.as_ref().and_then(|c| c.policy))
        .unwrap_or(AssetVariantPolicy::AllowFallback);
    let treat_default_fallback_as_error = options.treat_default_fallback_as_error
        || config
            .as_ref()
            .and_then(|c| c.treat_default_fallback_as_error)
            .unwrap_or(false);
    let fail_on_warning = options.fail_on_warning
        || config
            .as_ref()
            .and_then(|c| c.fail_on_warning)
            .unwrap_or(false);
    let strict = options.strict || config.as_ref().and_then(|c| c.strict).unwrap_or(false);

    let mut target_locales_set = BTreeSet::new();
    if let Some(cfg) = &config {
        for loc in &cfg.target_locales {
            target_locales_set.insert(normalize_cli_locale(loc, command, options.format)?);
        }
    }
    for loc in &options.locales {
        target_locales_set.insert(normalize_cli_locale(loc, command, options.format)?);
    }

    let mut required_kinds = BTreeSet::new();
    if let Some(cfg) = &config {
        required_kinds.extend(cfg.required_kinds.iter().copied());
    }
    required_kinds.extend(options.required_kinds.iter().copied());

    let mut merged_chains: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(cfg) = &config {
        for (primary, chain) in &cfg.fallback_chains {
            let norm_primary = normalize_cli_locale(primary, command, options.format)?;
            let norm_chain = normalize_chain(chain, command, options.format)?;
            merged_chains.insert(norm_primary, norm_chain);
        }
    }
    for (primary, chain) in &options.fallback_chains {
        let norm_primary = normalize_cli_locale(primary, command, options.format)?;
        let norm_chain = normalize_chain(chain, command, options.format)?;
        merged_chains.insert(norm_primary, norm_chain);
    }

    let audit_options = AssetVariantAuditOptions {
        target_locales: target_locales_set.into_iter().collect(),
        policy: effective_policy,
        required_kinds: required_kinds.clone(),
        treat_default_fallback_as_error,
    };

    let resolver = I18nAssetVariantResolver::new(&catalog);
    let audit_report = resolver
        .audit(&audit_options)
        .map_err(|err| map_variant_error(err, command, options.format))?;

    let assets_to_audit: BTreeMap<String, AssetVariantKind> =
        if catalog.registered_assets.is_empty() {
            let mut inferred = BTreeMap::new();
            for (path, locales) in &catalog.variants {
                if let Some(first_slot) = locales.values().next() {
                    inferred.insert(path.clone(), first_slot.active.kind);
                }
            }
            inferred
        } else {
            catalog.registered_assets.clone()
        };

    let mut custom_fallback_chains = BTreeMap::new();
    for (primary_locale, chain) in merged_chains {
        let chain_refs: Vec<&str> = chain.iter().map(String::as_str).collect();
        let mut total_assets = 0usize;
        let mut exact_hits = 0usize;
        let mut regional_fallbacks = 0usize;
        let mut default_fallbacks = 0usize;
        let mut missing_count = 0usize;
        let mut outcomes = Vec::new();

        for (logical_path, kind) in &assets_to_audit {
            if !required_kinds.is_empty() && !required_kinds.contains(kind) {
                continue;
            }
            total_assets += 1;
            match resolver.resolve(logical_path, &chain_refs, effective_policy) {
                Ok(res) => {
                    if !res.used_fallback {
                        exact_hits += 1;
                    } else if res.hit_default_locale && primary_locale != catalog.default_locale {
                        default_fallbacks += 1;
                    } else {
                        regional_fallbacks += 1;
                    }
                    outcomes.push(CustomFallbackChainAssetOutcome {
                        logical_path: logical_path.clone(),
                        matched_locale: Some(res.matched_locale),
                        variant_path: Some(res.variant_path),
                        used_fallback: res.used_fallback,
                        fallback_depth: Some(res.fallback_depth),
                        hit_default_locale: res.hit_default_locale,
                        missing: false,
                        origin_mount_id: Some(res.origin.mount_id),
                        override_count: res.override_count,
                    });
                }
                Err(_) => {
                    missing_count += 1;
                    outcomes.push(CustomFallbackChainAssetOutcome {
                        logical_path: logical_path.clone(),
                        matched_locale: None,
                        variant_path: None,
                        used_fallback: false,
                        fallback_depth: None,
                        hit_default_locale: false,
                        missing: true,
                        origin_mount_id: None,
                        override_count: 0,
                    });
                }
            }
        }

        custom_fallback_chains.insert(
            primary_locale.clone(),
            CustomFallbackChainAuditReport {
                primary_locale,
                fallback_chain: chain,
                total_assets,
                exact_hits,
                regional_fallbacks,
                default_fallbacks,
                missing_count,
                outcomes,
            },
        );
    }

    let mut total_exact_hits = 0usize;
    let mut total_regional_fallbacks = 0usize;
    let mut total_default_fallbacks = 0usize;
    let mut total_missing_count = 0usize;
    for cov in audit_report.locale_coverage.values() {
        total_exact_hits += cov.exact_hits;
        total_regional_fallbacks += cov.regional_fallbacks;
        total_default_fallbacks += cov.default_fallbacks;
        total_missing_count += cov.missing_count;
    }

    let same_priority_conflicts: Vec<AssetVariantLayerConflict> = catalog
        .same_priority_conflicts()
        .into_iter()
        .cloned()
        .collect();

    let bundle_digest_blake3 = compute_audit_bundle_digest(
        &catalog.catalog_digest_blake3,
        &audit_report.report_digest_blake3,
        &custom_fallback_chains,
    );

    Ok(I18nVariantAuditCliReport {
        schema_version: I18N_VARIANT_AUDIT_CLI_JSON_SCHEMA_VERSION,
        catalog_digest_blake3: catalog.catalog_digest_blake3,
        report_digest_blake3: audit_report.report_digest_blake3,
        bundle_digest_blake3,
        policy: effective_policy,
        treat_default_fallback_as_error,
        fail_on_warning,
        strict,
        total_exact_hits,
        total_regional_fallbacks,
        total_default_fallbacks,
        total_missing_count,
        same_priority_conflicts,
        custom_fallback_chains,
        audit_report,
    })
}

pub fn resolve_i18n_variant_cli(
    options: &I18nVariantResolveCliOptions,
) -> Result<I18nVariantResolveCliReport, HubError> {
    let command = "i18n-variant-audit resolve";
    let catalog = load_and_merge_catalogs(
        &options.catalog_paths,
        options.default_locale.as_deref(),
        command,
        options.format,
    )?;

    let mut normalized_assets = BTreeSet::new();
    for raw_asset in &options.asset_paths {
        let normalized = validate_variant_virtual_path(raw_asset)
            .map_err(|err| map_variant_error(err, command, options.format))?;
        normalized_assets.insert(normalized);
    }

    let resolver = I18nAssetVariantResolver::new(&catalog);
    let mut entries = Vec::new();
    let mut missing_count = 0usize;

    if !options.fallback_chain.is_empty() {
        let norm_chain = normalize_chain(&options.fallback_chain, command, options.format)?;
        let chain_refs: Vec<&str> = norm_chain.iter().map(String::as_str).collect();
        let primary = norm_chain[0].clone();
        for asset in &normalized_assets {
            match resolver.resolve(asset, &chain_refs, options.policy) {
                Ok(res) => entries.push(I18nVariantResolveEntry {
                    logical_path: asset.clone(),
                    requested_locale: primary.clone(),
                    resolution: Some(res),
                    missing_reason: None,
                }),
                Err(err) => {
                    missing_count += 1;
                    entries.push(I18nVariantResolveEntry {
                        logical_path: asset.clone(),
                        requested_locale: primary.clone(),
                        resolution: None,
                        missing_reason: Some(err.to_string()),
                    });
                }
            }
        }
    } else {
        let mut target_locales = BTreeSet::new();
        for raw_loc in &options.locales {
            target_locales.insert(normalize_cli_locale(raw_loc, command, options.format)?);
        }
        if target_locales.is_empty() {
            target_locales.insert(catalog.default_locale.clone());
        }
        for locale in &target_locales {
            for asset in &normalized_assets {
                match resolver.resolve_for_locale(asset, locale, options.policy) {
                    Ok(res) => entries.push(I18nVariantResolveEntry {
                        logical_path: asset.clone(),
                        requested_locale: locale.clone(),
                        resolution: Some(res),
                        missing_reason: None,
                    }),
                    Err(err) => {
                        missing_count += 1;
                        entries.push(I18nVariantResolveEntry {
                            logical_path: asset.clone(),
                            requested_locale: locale.clone(),
                            resolution: None,
                            missing_reason: Some(err.to_string()),
                        });
                    }
                }
            }
        }
    }

    let resolve_digest_blake3 =
        compute_resolve_bundle_digest(&catalog.catalog_digest_blake3, &entries);

    Ok(I18nVariantResolveCliReport {
        schema_version: I18N_VARIANT_RESOLVE_CLI_JSON_SCHEMA_VERSION,
        catalog_digest_blake3: catalog.catalog_digest_blake3,
        resolve_digest_blake3,
        policy: options.policy,
        entries,
        missing_count,
    })
}

enum ParsedCatalogSource {
    Sealed(I18nAssetVariantCatalog),
    Authoring(AuthoringCatalogManifest),
}

struct AuthoringCatalogManifest {
    default_locale: Option<String>,
    registered_assets: BTreeMap<String, AssetVariantKind>,
    entries: Vec<AssetVariantEntry>,
}

fn load_and_merge_catalogs(
    paths: &[PathBuf],
    cli_default_locale: Option<&str>,
    command: &str,
    format: I18nVariantAuditOutputFormat,
) -> Result<I18nAssetVariantCatalog, HubError> {
    if paths.len() > MAX_I18N_VARIANT_AUDIT_CATALOG_FILES {
        return Err(variant_audit_error(
            command,
            format,
            false,
            "VARIANT_AUDIT_TOO_MANY_CATALOGS",
            format!(
                "too many catalog files ({}, maximum supported is {MAX_I18N_VARIANT_AUDIT_CATALOG_FILES})",
                paths.len()
            ),
        ));
    }

    let mut sources = Vec::with_capacity(paths.len());
    for path in paths {
        let raw = read_utf8_file_limited(
            path,
            MAX_ASSET_VARIANT_CATALOG_BYTES as u64,
            command,
            format,
        )?;
        let source = parse_catalog_input_internal(&raw, Some(path), command, format)?;
        sources.push(source);
    }

    if sources.len() == 1
        && cli_default_locale.is_none()
        && let Some(ParsedCatalogSource::Sealed(catalog)) = sources.pop()
    {
        return Ok(catalog);
    }

    build_catalog_from_sources(sources, cli_default_locale, command, format)
}

fn build_catalog_from_sources(
    sources: Vec<ParsedCatalogSource>,
    cli_default_locale: Option<&str>,
    command: &str,
    format: I18nVariantAuditOutputFormat,
) -> Result<I18nAssetVariantCatalog, HubError> {
    let mut chosen_default: Option<String> = None;
    if let Some(raw_default) = cli_default_locale {
        chosen_default = Some(normalize_cli_locale(raw_default, command, format)?);
    }

    let mut registered_assets: Vec<(String, AssetVariantKind)> = Vec::new();
    let mut entries: Vec<AssetVariantEntry> = Vec::new();

    for source in sources {
        match source {
            ParsedCatalogSource::Sealed(catalog) => {
                if cli_default_locale.is_none() {
                    if let Some(existing) = &chosen_default {
                        if existing != &catalog.default_locale {
                            return Err(variant_audit_error(
                                command,
                                format,
                                false,
                                "VARIANT_CATALOG_DEFAULT_LOCALE_CONFLICT",
                                format!(
                                    "conflicting default_locale across catalogs: `{existing}` vs `{}` (pass `--default-locale` to disambiguate)",
                                    catalog.default_locale
                                ),
                            ));
                        }
                    } else {
                        chosen_default = Some(catalog.default_locale.clone());
                    }
                }
                for (path, kind) in catalog.registered_assets {
                    registered_assets.push((path, kind));
                }
                for (_, locales) in catalog.variants {
                    for (_, slot) in locales {
                        let logical_path = slot.active.logical_path.clone();
                        let kind = slot.active.kind;
                        let locale_tag = slot.active.locale_tag.clone();
                        entries.push(slot.active);
                        for shadowed in slot.override_chain {
                            entries.push(AssetVariantEntry {
                                logical_path: logical_path.clone(),
                                kind,
                                locale_tag: locale_tag.clone(),
                                variant_path: shadowed.variant_path,
                                origin: shadowed.origin,
                                blake3_hex: shadowed.blake3_hex,
                                byte_size: shadowed.byte_size,
                            });
                        }
                    }
                }
            }
            ParsedCatalogSource::Authoring(manifest) => {
                if cli_default_locale.is_none()
                    && let Some(raw_loc) = manifest.default_locale
                {
                    let norm_loc = normalize_cli_locale(&raw_loc, command, format)?;
                    if let Some(existing) = &chosen_default {
                        if existing != &norm_loc {
                            return Err(variant_audit_error(
                                command,
                                format,
                                false,
                                "VARIANT_CATALOG_DEFAULT_LOCALE_CONFLICT",
                                format!(
                                    "conflicting default_locale across catalogs: `{existing}` vs `{norm_loc}` (pass `--default-locale` to disambiguate)"
                                ),
                            ));
                        }
                    } else {
                        chosen_default = Some(norm_loc);
                    }
                }
                for (path, kind) in manifest.registered_assets {
                    registered_assets.push((path, kind));
                }
                entries.extend(manifest.entries);
            }
        }
    }

    registered_assets.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    entries.sort_by(|a, b| {
        a.logical_path
            .cmp(&b.logical_path)
            .then_with(|| a.locale_tag.cmp(&b.locale_tag))
            .then_with(|| a.origin.mount_id.cmp(&b.origin.mount_id))
            .then_with(|| a.variant_path.cmp(&b.variant_path))
    });

    let mut builder = I18nAssetVariantCatalog::builder().with_default_locale(
        chosen_default.unwrap_or_else(|| String::from(DEFAULT_FALLBACK_LOCALE)),
    );
    for (path, kind) in registered_assets {
        builder = builder.register_logical_asset(path, kind);
    }
    builder = builder.add_variants(entries);

    builder
        .build()
        .map_err(|err| map_variant_error(err, command, format))
}

fn parse_catalog_input_internal(
    raw: &str,
    path_hint: Option<&Path>,
    command: &str,
    format: I18nVariantAuditOutputFormat,
) -> Result<ParsedCatalogSource, HubError> {
    let normalized = normalize_lf(raw);
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        return Err(variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_EMPTY",
            format!("variant catalog `{}` is empty", display_hint(path_hint)),
        ));
    }

    let is_json = trimmed.starts_with('{')
        || path_hint.is_some_and(|p| path_has_extension(p, "json"));

    if is_json {
        let parsed = ParsedJson::parse(trimmed).map_err(|err| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CATALOG_JSON_INVALID",
                format!(
                    "failed to parse variant catalog JSON `{}`: {err}",
                    display_hint(path_hint)
                ),
            )
        })?;
        let obj = parsed.as_object().map_err(|err| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CATALOG_JSON_INVALID",
                format!(
                    "variant catalog JSON `{}` root must be an object: {err}",
                    display_hint(path_hint)
                ),
            )
        })?;
        if obj.contains_key("catalog_digest_blake3") || obj.contains_key("variants") {
            let catalog = I18nAssetVariantCatalog::from_json_str(trimmed)
                .map_err(|err| map_variant_error(err, command, format))?;
            return Ok(ParsedCatalogSource::Sealed(catalog));
        }
        let manifest = parse_authoring_manifest_json(obj, path_hint, command, format)?;
        return Ok(ParsedCatalogSource::Authoring(manifest));
    }

    // RON input: try canonical sealed catalog first if it contains catalog_digest_blake3 or variants.
    if trimmed.contains("catalog_digest_blake3") || trimmed.contains("variants:") {
        let catalog = I18nAssetVariantCatalog::from_ron_str(trimmed)
            .map_err(|err| map_variant_error(err, command, format))?;
        return Ok(ParsedCatalogSource::Sealed(catalog));
    }

    let parsed = parse_ron_to_json(trimmed).map_err(|err| {
        variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_RON_INVALID",
            format!(
                "failed to parse variant catalog RON `{}`: {err}",
                display_hint(path_hint)
            ),
        )
    })?;
    let obj = parsed.as_object().map_err(|err| {
        variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_RON_INVALID",
            format!(
                "variant catalog RON `{}` root must be a struct/map: {err}",
                display_hint(path_hint)
            ),
        )
    })?;
    let manifest = parse_authoring_manifest_json(obj, path_hint, command, format)?;
    Ok(ParsedCatalogSource::Authoring(manifest))
}

fn parse_authoring_manifest_json(
    obj: &BTreeMap<String, ParsedJson>,
    path_hint: Option<&Path>,
    command: &str,
    format: I18nVariantAuditOutputFormat,
) -> Result<AuthoringCatalogManifest, HubError> {
    if let Some(sv_val) = obj.get("schema_version") {
        let sv = sv_val.as_u64().map_err(|err| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CATALOG_SCHEMA_UNSUPPORTED",
                format!(
                    "invalid `schema_version` in `{}`: {err}",
                    display_hint(path_hint)
                ),
            )
        })?;
        if sv != u64::from(I18N_ASSET_VARIANT_SCHEMA_VERSION) {
            return Err(variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CATALOG_SCHEMA_UNSUPPORTED",
                format!(
                    "unsupported variant catalog schema_version {sv} in `{}` (expected {I18N_ASSET_VARIANT_SCHEMA_VERSION})",
                    display_hint(path_hint)
                ),
            ));
        }
    }

    let default_locale = match obj.get("default_locale") {
        Some(val) if !matches!(val, ParsedJson::Null) => Some(
            val.as_str()
                .map_err(|err| {
                    variant_audit_error(
                        command,
                        format,
                        false,
                        "VARIANT_CATALOG_INVALID",
                        format!(
                            "invalid `default_locale` in `{}`: {err}",
                            display_hint(path_hint)
                        ),
                    )
                })?
                .to_owned(),
        ),
        _ => None,
    };

    let mut registered_assets = BTreeMap::new();
    if let Some(reg_val) = obj.get("registered_assets") {
        let reg_obj = reg_val.as_object().map_err(|err| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CATALOG_INVALID",
                format!(
                    "`registered_assets` in `{}` must be an object/map: {err}",
                    display_hint(path_hint)
                ),
            )
        })?;
        for (raw_path, kind_val) in reg_obj {
            let kind_str = kind_val.as_str().map_err(|err| {
                variant_audit_error(
                    command,
                    format,
                    false,
                    "VARIANT_CATALOG_INVALID",
                    format!(
                        "registered asset `{raw_path}` kind in `{}` must be a string: {err}",
                        display_hint(path_hint)
                    ),
                )
            })?;
            let kind = parse_variant_kind_str(kind_str).map_err(|msg| {
                variant_audit_error(command, format, false, "VARIANT_CATALOG_INVALID", msg)
            })?;
            // Validate path early so illegal/reserved paths trigger the conflict exit code.
            let norm_path = validate_variant_virtual_path(raw_path)
                .map_err(|err| map_variant_error(err, command, format))?;
            registered_assets.insert(norm_path, kind);
        }
    }

    let mut entries = Vec::new();
    if let Some(entries_val) = obj.get("entries") {
        let arr = entries_val.as_array().map_err(|err| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CATALOG_INVALID",
                format!(
                    "`entries` in `{}` must be an array: {err}",
                    display_hint(path_hint)
                ),
            )
        })?;
        for item in arr {
            entries.push(parse_variant_entry_json(item, path_hint, command, format)?);
        }
    } else if registered_assets.is_empty() {
        return Err(variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_INVALID",
            format!(
                "variant catalog `{}` must contain `entries` or `registered_assets`",
                display_hint(path_hint)
            ),
        ));
    }

    Ok(AuthoringCatalogManifest {
        default_locale,
        registered_assets,
        entries,
    })
}

fn parse_variant_entry_json(
    value: &ParsedJson,
    path_hint: Option<&Path>,
    command: &str,
    format: I18nVariantAuditOutputFormat,
) -> Result<AssetVariantEntry, HubError> {
    let obj = value.as_object().map_err(|err| {
        variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_INVALID",
            format!(
                "variant entry in `{}` must be an object: {err}",
                display_hint(path_hint)
            ),
        )
    })?;

    let logical_path = require_json_str(obj, "logical_path", path_hint, command, format)?;
    let kind_raw = require_json_str(obj, "kind", path_hint, command, format)?;
    let kind = parse_variant_kind_str(kind_raw).map_err(|msg| {
        variant_audit_error(command, format, false, "VARIANT_CATALOG_INVALID", msg)
    })?;
    let locale_tag = require_json_str(obj, "locale_tag", path_hint, command, format)?;
    let variant_path = require_json_str(obj, "variant_path", path_hint, command, format)?;
    let origin_val = obj.get("origin").ok_or_else(|| {
        variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_INVALID",
            format!(
                "variant entry `{logical_path}` in `{}` missing `origin`",
                display_hint(path_hint)
            ),
        )
    })?;
    let origin = parse_mount_origin_json(origin_val, path_hint, command, format)?;
    let blake3_hex = require_json_str(obj, "blake3_hex", path_hint, command, format)?;
    let byte_size = obj
        .get("byte_size")
        .ok_or_else(|| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CATALOG_INVALID",
                format!(
                    "variant entry `{logical_path}` in `{}` missing `byte_size`",
                    display_hint(path_hint)
                ),
            )
        })?
        .as_u64()
        .map_err(|err| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CATALOG_INVALID",
                format!(
                    "invalid `byte_size` for `{logical_path}` in `{}`: {err}",
                    display_hint(path_hint)
                ),
            )
        })?;

    AssetVariantEntry::new(
        logical_path,
        kind,
        locale_tag,
        variant_path,
        origin,
        blake3_hex,
        byte_size,
    )
    .map_err(|err| map_variant_error(err, command, format))
}

fn parse_mount_origin_json(
    value: &ParsedJson,
    path_hint: Option<&Path>,
    command: &str,
    format: I18nVariantAuditOutputFormat,
) -> Result<MountLayerOrigin, HubError> {
    let obj = value.as_object().map_err(|err| {
        variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_INVALID",
            format!(
                "`origin` in `{}` must be an object: {err}",
                display_hint(path_hint)
            ),
        )
    })?;
    let mount_id = require_json_str(obj, "mount_id", path_hint, command, format)?.to_owned();
    let tier_val = obj.get("tier").ok_or_else(|| {
        variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_INVALID",
            format!(
                "`origin` for `{mount_id}` in `{}` missing `tier`",
                display_hint(path_hint)
            ),
        )
    })?;
    let tier = parse_mount_tier_json(tier_val, path_hint, command, format)?;
    let priority = match obj.get("priority") {
        Some(v) => parse_json_i32(v, "origin.priority", path_hint, command, format)?,
        None => 0,
    };
    Ok(MountLayerOrigin {
        mount_id,
        tier,
        priority,
    })
}

fn parse_mount_tier_json(
    value: &ParsedJson,
    path_hint: Option<&Path>,
    command: &str,
    format: I18nVariantAuditOutputFormat,
) -> Result<MountLayerTier, HubError> {
    if let Ok(s) = value.as_str() {
        return match s {
            "Base" | "base" => Ok(MountLayerTier::Base),
            other => Err(variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CATALOG_INVALID",
                format!(
                    "invalid string tier `{other}` in `{}` (expected `Base` or object with `kind` and `priority`)",
                    display_hint(path_hint)
                ),
            )),
        };
    }

    let obj = value.as_object().map_err(|err| {
        variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_INVALID",
            format!(
                "`origin.tier` in `{}` must be `Base` or an object: {err}",
                display_hint(path_hint)
            ),
        )
    })?;
    let kind = require_json_str(obj, "kind", path_hint, command, format)?;
    match kind {
        "Base" | "base" => Ok(MountLayerTier::Base),
        "Dlc" | "dlc" => {
            let p = obj
                .get("priority")
                .map(|v| parse_json_i32(v, "tier.priority", path_hint, command, format))
                .transpose()?
                .unwrap_or(0);
            Ok(MountLayerTier::Dlc(p))
        }
        "Mod" | "mod" => {
            let p = obj
                .get("priority")
                .map(|v| parse_json_i32(v, "tier.priority", path_hint, command, format))
                .transpose()?
                .unwrap_or(0);
            Ok(MountLayerTier::Mod(p))
        }
        "Patch" | "patch" => {
            let p = obj
                .get("priority")
                .map(|v| parse_json_i32(v, "tier.priority", path_hint, command, format))
                .transpose()?
                .unwrap_or(0);
            Ok(MountLayerTier::Patch(p))
        }
        other => Err(variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_INVALID",
            format!(
                "unknown MountLayerTier `{other}` in `{}`",
                display_hint(path_hint)
            ),
        )),
    }
}

fn parse_config_internal(
    raw: &str,
    path_hint: Option<&Path>,
    command: &str,
    format: I18nVariantAuditOutputFormat,
) -> Result<I18nVariantAuditConfig, HubError> {
    let normalized = normalize_lf(raw);
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        return Err(variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CONFIG_EMPTY",
            format!("audit config `{}` is empty", display_hint(path_hint)),
        ));
    }

    let is_json = trimmed.starts_with('{')
        || path_hint.is_some_and(|p| path_has_extension(p, "json"));
    let parsed = if is_json {
        ParsedJson::parse(trimmed).map_err(|err| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CONFIG_INVALID",
                format!(
                    "failed to parse audit config JSON `{}`: {err}",
                    display_hint(path_hint)
                ),
            )
        })?
    } else {
        parse_ron_to_json(trimmed).map_err(|err| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CONFIG_INVALID",
                format!(
                    "failed to parse audit config RON `{}`: {err}",
                    display_hint(path_hint)
                ),
            )
        })?
    };

    let obj = parsed.as_object().map_err(|err| {
        variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CONFIG_INVALID",
            format!(
                "audit config `{}` root must be an object/struct: {err}",
                display_hint(path_hint)
            ),
        )
    })?;

    let mut cfg = I18nVariantAuditConfig::default();

    if let Some(val) = obj.get("default_locale")
        && !matches!(val, ParsedJson::Null)
    {
        let raw_loc = val.as_str().map_err(|err| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CONFIG_INVALID",
                format!(
                    "invalid `default_locale` in `{}`: {err}",
                    display_hint(path_hint)
                ),
            )
        })?;
        cfg.default_locale = Some(normalize_cli_locale(raw_loc, command, format)?);
    }

    if let Some(val) = obj.get("target_locales") {
        let arr = val.as_array().map_err(|err| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CONFIG_INVALID",
                format!(
                    "`target_locales` in `{}` must be an array: {err}",
                    display_hint(path_hint)
                ),
            )
        })?;
        for item in arr {
            let raw_loc = item.as_str().map_err(|err| {
                variant_audit_error(
                    command,
                    format,
                    false,
                    "VARIANT_CONFIG_INVALID",
                    format!(
                        "`target_locales` entry in `{}` must be a string: {err}",
                        display_hint(path_hint)
                    ),
                )
            })?;
            cfg.target_locales
                .push(normalize_cli_locale(raw_loc, command, format)?);
        }
    }

    if let Some(val) = obj.get("fallback_chains") {
        let map = val.as_object().map_err(|err| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CONFIG_INVALID",
                format!(
                    "`fallback_chains` in `{}` must be a map/object: {err}",
                    display_hint(path_hint)
                ),
            )
        })?;
        for (raw_primary, chain_val) in map {
            let primary = normalize_cli_locale(raw_primary, command, format)?;
            let arr = chain_val.as_array().map_err(|err| {
                variant_audit_error(
                    command,
                    format,
                    false,
                    "VARIANT_CONFIG_INVALID",
                    format!(
                        "`fallback_chains[{raw_primary}]` in `{}` must be an array: {err}",
                        display_hint(path_hint)
                    ),
                )
            })?;
            let mut raw_chain = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().map_err(|err| {
                    variant_audit_error(
                        command,
                        format,
                        false,
                        "VARIANT_CONFIG_INVALID",
                        format!(
                            "`fallback_chains[{raw_primary}]` entry in `{}` must be a string: {err}",
                            display_hint(path_hint)
                        ),
                    )
                })?;
                raw_chain.push(s.to_owned());
            }
            let norm_chain = normalize_chain(&raw_chain, command, format)?;
            cfg.fallback_chains.insert(primary, norm_chain);
        }
    }

    if let Some(val) = obj.get("policy")
        && !matches!(val, ParsedJson::Null)
    {
        let raw_policy = val.as_str().map_err(|err| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CONFIG_INVALID",
                format!("invalid `policy` in `{}`: {err}", display_hint(path_hint)),
            )
        })?;
        cfg.policy = Some(parse_policy_str(raw_policy).map_err(|msg| {
            variant_audit_error(command, format, false, "VARIANT_CONFIG_INVALID", msg)
        })?);
    }

    if let Some(val) = obj.get("required_kinds") {
        let arr = val.as_array().map_err(|err| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CONFIG_INVALID",
                format!(
                    "`required_kinds` in `{}` must be an array: {err}",
                    display_hint(path_hint)
                ),
            )
        })?;
        for item in arr {
            let raw_kind = item.as_str().map_err(|err| {
                variant_audit_error(
                    command,
                    format,
                    false,
                    "VARIANT_CONFIG_INVALID",
                    format!(
                        "`required_kinds` entry in `{}` must be a string: {err}",
                        display_hint(path_hint)
                    ),
                )
            })?;
            let kind = parse_variant_kind_str(raw_kind).map_err(|msg| {
                variant_audit_error(command, format, false, "VARIANT_CONFIG_INVALID", msg)
            })?;
            cfg.required_kinds.insert(kind);
        }
    }

    if let Some(val) = obj.get("treat_default_fallback_as_error")
        && !matches!(val, ParsedJson::Null)
    {
        cfg.treat_default_fallback_as_error = Some(val.as_bool().map_err(|err| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CONFIG_INVALID",
                format!(
                    "invalid `treat_default_fallback_as_error` in `{}`: {err}",
                    display_hint(path_hint)
                ),
            )
        })?);
    }

    if let Some(val) = obj.get("fail_on_warning")
        && !matches!(val, ParsedJson::Null)
    {
        cfg.fail_on_warning = Some(val.as_bool().map_err(|err| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CONFIG_INVALID",
                format!(
                    "invalid `fail_on_warning` in `{}`: {err}",
                    display_hint(path_hint)
                ),
            )
        })?);
    }

    if let Some(val) = obj.get("strict")
        && !matches!(val, ParsedJson::Null)
    {
        cfg.strict = Some(val.as_bool().map_err(|err| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CONFIG_INVALID",
                format!("invalid `strict` in `{}`: {err}", display_hint(path_hint)),
            )
        })?);
    }

    Ok(cfg)
}

fn render_audit_report(
    report: &I18nVariantAuditCliReport,
    format: I18nVariantAuditOutputFormat,
) -> Result<String, HubError> {
    match format {
        I18nVariantAuditOutputFormat::Text => Ok(report.to_plain_text()),
        I18nVariantAuditOutputFormat::Json => Ok(report.to_deterministic_json()),
        I18nVariantAuditOutputFormat::Ron => report.to_canonical_ron(),
    }
}

fn render_audit_out_payload(
    report: &I18nVariantAuditCliReport,
    format: I18nVariantAuditOutputFormat,
    out_path: &Path,
) -> Result<String, HubError> {
    match format {
        I18nVariantAuditOutputFormat::Json => Ok(report.to_deterministic_json()),
        I18nVariantAuditOutputFormat::Ron => report.to_canonical_ron(),
        I18nVariantAuditOutputFormat::Text => {
            if path_has_extension(out_path, "ron") {
                report.to_canonical_ron()
            } else {
                Ok(report.to_deterministic_json())
            }
        }
    }
}

fn locale_coverage_to_json(cov: &LocaleVariantCoverage) -> JsonValue {
    JsonValue::object([
        ("default_fallbacks", JsonValue::usize(cov.default_fallbacks)),
        ("exact_hits", JsonValue::usize(cov.exact_hits)),
        ("locale_tag", JsonValue::string(&cov.locale_tag)),
        ("missing_count", JsonValue::usize(cov.missing_count)),
        (
            "regional_fallbacks",
            JsonValue::usize(cov.regional_fallbacks),
        ),
        ("total_assets", JsonValue::usize(cov.total_assets)),
    ])
}

fn layer_conflict_to_json(conflict: &AssetVariantLayerConflict) -> JsonValue {
    let contenders: Vec<JsonValue> = conflict
        .same_priority_contenders
        .iter()
        .map(JsonValue::string)
        .collect();
    JsonValue::object([
        ("locale_tag", JsonValue::string(&conflict.locale_tag)),
        ("logical_path", JsonValue::string(&conflict.logical_path)),
        ("same_priority_contenders", JsonValue::Array(contenders)),
        ("winner", mount_origin_to_json(&conflict.winner)),
    ])
}

fn mount_origin_to_json(origin: &MountLayerOrigin) -> JsonValue {
    let tier = match origin.tier {
        MountLayerTier::Base => JsonValue::object([
            ("kind", JsonValue::string("Base")),
            ("priority", JsonValue::Null),
        ]),
        MountLayerTier::Dlc(p) => JsonValue::object([
            ("kind", JsonValue::string("Dlc")),
            ("priority", JsonValue::I64(i64::from(p))),
        ]),
        MountLayerTier::Mod(p) => JsonValue::object([
            ("kind", JsonValue::string("Mod")),
            ("priority", JsonValue::I64(i64::from(p))),
        ]),
        MountLayerTier::Patch(p) => JsonValue::object([
            ("kind", JsonValue::string("Patch")),
            ("priority", JsonValue::I64(i64::from(p))),
        ]),
    };
    JsonValue::object([
        ("mount_id", JsonValue::string(&origin.mount_id)),
        ("priority", JsonValue::I64(i64::from(origin.priority))),
        ("tier", tier),
    ])
}

fn audit_finding_to_json(finding: &AssetVariantAuditFinding) -> JsonValue {
    JsonValue::object([
        ("detail", JsonValue::string(&finding.detail)),
        ("kind", JsonValue::string(finding.kind.as_str())),
        (
            "locale_tag",
            finding
                .locale_tag
                .as_deref()
                .map_or(JsonValue::Null, JsonValue::string),
        ),
        ("logical_path", JsonValue::string(&finding.logical_path)),
        ("severity", JsonValue::string(finding.severity.as_str())),
    ])
}

fn custom_chain_report_to_json(report: &CustomFallbackChainAuditReport) -> JsonValue {
    let chain: Vec<JsonValue> = report
        .fallback_chain
        .iter()
        .map(JsonValue::string)
        .collect();
    let outcomes: Vec<JsonValue> = report
        .outcomes
        .iter()
        .map(|o| {
            JsonValue::object([
                (
                    "fallback_depth",
                    o.fallback_depth.map_or(JsonValue::Null, JsonValue::usize),
                ),
                ("hit_default_locale", JsonValue::Bool(o.hit_default_locale)),
                ("logical_path", JsonValue::string(&o.logical_path)),
                (
                    "matched_locale",
                    o.matched_locale
                        .as_deref()
                        .map_or(JsonValue::Null, JsonValue::string),
                ),
                ("missing", JsonValue::Bool(o.missing)),
                (
                    "origin_mount_id",
                    o.origin_mount_id
                        .as_deref()
                        .map_or(JsonValue::Null, JsonValue::string),
                ),
                ("override_count", JsonValue::usize(o.override_count)),
                ("used_fallback", JsonValue::Bool(o.used_fallback)),
                (
                    "variant_path",
                    o.variant_path
                        .as_deref()
                        .map_or(JsonValue::Null, JsonValue::string),
                ),
            ])
        })
        .collect();
    JsonValue::object([
        (
            "default_fallbacks",
            JsonValue::usize(report.default_fallbacks),
        ),
        ("exact_hits", JsonValue::usize(report.exact_hits)),
        ("fallback_chain", JsonValue::Array(chain)),
        ("missing_count", JsonValue::usize(report.missing_count)),
        ("outcomes", JsonValue::Array(outcomes)),
        ("primary_locale", JsonValue::string(&report.primary_locale)),
        (
            "regional_fallbacks",
            JsonValue::usize(report.regional_fallbacks),
        ),
        ("total_assets", JsonValue::usize(report.total_assets)),
    ])
}

fn resolve_entry_to_json(entry: &I18nVariantResolveEntry) -> JsonValue {
    if let Some(res) = &entry.resolution {
        let req_chain: Vec<JsonValue> = res
            .requested_chain
            .iter()
            .map(JsonValue::string)
            .collect();
        JsonValue::object([
            ("blake3_hex", JsonValue::string(&res.blake3_hex)),
            ("byte_size", JsonValue::U64(res.byte_size)),
            ("fallback_depth", JsonValue::usize(res.fallback_depth)),
            ("hit_default_locale", JsonValue::Bool(res.hit_default_locale)),
            ("kind", JsonValue::string(res.kind.as_str())),
            ("logical_path", JsonValue::string(&entry.logical_path)),
            ("matched_locale", JsonValue::string(&res.matched_locale)),
            ("missing", JsonValue::Bool(false)),
            ("missing_reason", JsonValue::Null),
            ("origin", mount_origin_to_json(&res.origin)),
            ("override_count", JsonValue::usize(res.override_count)),
            ("requested_chain", JsonValue::Array(req_chain)),
            (
                "requested_locale",
                JsonValue::string(&entry.requested_locale),
            ),
            (
                "resolution_digest_blake3",
                JsonValue::string(res.resolution_digest_hex()),
            ),
            ("used_fallback", JsonValue::Bool(res.used_fallback)),
            ("variant_path", JsonValue::string(&res.variant_path)),
        ])
    } else {
        JsonValue::object([
            ("logical_path", JsonValue::string(&entry.logical_path)),
            ("matched_locale", JsonValue::Null),
            ("missing", JsonValue::Bool(true)),
            (
                "missing_reason",
                entry
                    .missing_reason
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "requested_locale",
                JsonValue::string(&entry.requested_locale),
            ),
            ("variant_path", JsonValue::Null),
        ])
    }
}

fn compute_audit_bundle_digest(
    catalog_digest: &[u8; 32],
    report_digest: &[u8; 32],
    custom_chains: &BTreeMap<String, CustomFallbackChainAuditReport>,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_VARIANT_AUDIT_BUNDLE_DIGEST_DOMAIN);
    hasher.write_bytes(catalog_digest);
    hasher.write_bytes(report_digest);
    hasher.write_u64(custom_chains.len() as u64);
    for (primary, chain) in custom_chains {
        hasher.write_u64(primary.len() as u64);
        hasher.write_bytes(primary.as_bytes());
        hasher.write_u64(chain.fallback_chain.len() as u64);
        for loc in &chain.fallback_chain {
            hasher.write_u64(loc.len() as u64);
            hasher.write_bytes(loc.as_bytes());
        }
        hasher.write_u64(chain.total_assets as u64);
        hasher.write_u64(chain.exact_hits as u64);
        hasher.write_u64(chain.regional_fallbacks as u64);
        hasher.write_u64(chain.default_fallbacks as u64);
        hasher.write_u64(chain.missing_count as u64);
    }
    hasher.finalize()
}

fn compute_resolve_bundle_digest(
    catalog_digest: &[u8; 32],
    entries: &[I18nVariantResolveEntry],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_VARIANT_RESOLVE_BUNDLE_DIGEST_DOMAIN);
    hasher.write_bytes(catalog_digest);
    hasher.write_u64(entries.len() as u64);
    for entry in entries {
        hasher.write_u64(entry.logical_path.len() as u64);
        hasher.write_bytes(entry.logical_path.as_bytes());
        hasher.write_u64(entry.requested_locale.len() as u64);
        hasher.write_bytes(entry.requested_locale.as_bytes());
        if let Some(res) = &entry.resolution {
            hasher.write_bytes(&[1]);
            hasher.write_bytes(&res.resolution_digest_blake3);
        } else {
            hasher.write_bytes(&[0]);
        }
    }
    hasher.finalize()
}

fn map_variant_error(
    err: I18nAssetVariantError,
    command: &str,
    format: I18nVariantAuditOutputFormat,
) -> HubError {
    match &err {
        I18nAssetVariantError::InvalidVirtualPath { .. } => variant_conflict_error(
            command,
            format,
            "VARIANT_AUDIT_INVALID_VIRTUAL_PATH",
            err.to_string(),
        ),
        I18nAssetVariantError::ReservedPath { .. } => variant_conflict_error(
            command,
            format,
            "VARIANT_AUDIT_RESERVED_PATH",
            err.to_string(),
        ),
        I18nAssetVariantError::InvalidLocale { .. } => variant_audit_error(
            command,
            format,
            false,
            "VARIANT_AUDIT_INVALID_LOCALE",
            err.to_string(),
        ),
        I18nAssetVariantError::InvalidMountId { .. } => variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_INVALID_MOUNT_ID",
            err.to_string(),
        ),
        I18nAssetVariantError::InvalidDigestHex { .. } => variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_INVALID_DIGEST",
            err.to_string(),
        ),
        I18nAssetVariantError::DuplicateVariantEntry { .. } => variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_DUPLICATE_ENTRY",
            err.to_string(),
        ),
        I18nAssetVariantError::KindMismatch { .. } => variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_KIND_MISMATCH",
            err.to_string(),
        ),
        I18nAssetVariantError::EmptyFallbackChain => variant_audit_error(
            command,
            format,
            false,
            "VARIANT_AUDIT_EMPTY_FALLBACK_CHAIN",
            err.to_string(),
        ),
        I18nAssetVariantError::VariantNotFound { .. } => HubError::I18nVariantAuditCoverage {
            code: "VARIANT_AUDIT_MISSING_VARIANT",
            report: format_error_payload(
                command,
                format,
                EXIT_I18N_VARIANT_AUDIT_COVERAGE,
                "VARIANT_AUDIT_MISSING_VARIANT",
                &err.to_string(),
            ),
        },
        I18nAssetVariantError::UnsupportedSchemaVersion { .. } => variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_SCHEMA_UNSUPPORTED",
            err.to_string(),
        ),
        I18nAssetVariantError::SizeLimitExceeded { .. } => variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_SIZE_LIMIT_EXCEEDED",
            err.to_string(),
        ),
        I18nAssetVariantError::Deserialize { .. } => variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_DESERIALIZE_FAILED",
            err.to_string(),
        ),
        I18nAssetVariantError::SelfDigestMismatch { .. } => variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_DIGEST_MISMATCH",
            err.to_string(),
        ),
        I18nAssetVariantError::NonCanonicalOrder { .. } => variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_NON_CANONICAL",
            err.to_string(),
        ),
    }
}

fn variant_conflict_error(
    command: &str,
    format: I18nVariantAuditOutputFormat,
    code: &'static str,
    message: String,
) -> HubError {
    HubError::I18nVariantAuditConflict {
        code,
        report: format_error_payload(
            command,
            format,
            EXIT_I18N_VARIANT_AUDIT_CONFLICT,
            code,
            &message,
        ),
    }
}

fn variant_audit_error(
    command: &str,
    format: I18nVariantAuditOutputFormat,
    is_io: bool,
    code: &'static str,
    message: String,
) -> HubError {
    let exit_code = if is_io {
        EXIT_IO
    } else {
        EXIT_I18N_VARIANT_AUDIT_FAILED
    };
    HubError::I18nVariantAuditFailed {
        code,
        report: format_error_payload(command, format, exit_code, code, &message),
        is_io,
    }
}

fn format_error_payload(
    command: &str,
    format: I18nVariantAuditOutputFormat,
    exit_code: u8,
    code: &'static str,
    message: &str,
) -> String {
    match format {
        I18nVariantAuditOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string(command)),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(I18N_VARIANT_AUDIT_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        I18nVariantAuditOutputFormat::Text | I18nVariantAuditOutputFormat::Ron => {
            format!(
                "{command}: status=failed error_code={code} exit_code={exit_code} message={message}"
            )
        }
    }
}

fn next_flag_value<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, HubError> {
    args.get(idx + 1).map(String::as_str).ok_or_else(|| {
        HubError::InvalidArguments(format!(
            "missing value for `{flag}`\n\n{}",
            i18n_variant_audit_usage_text()
        ))
    })
}

fn parse_policy_str(raw: &str) -> Result<AssetVariantPolicy, String> {
    match raw {
        "allow-fallback" | "allow_fallback" | "AllowFallback" => {
            Ok(AssetVariantPolicy::AllowFallback)
        }
        "require-exact" | "require_exact" | "require-exact-locale" | "RequireExactLocale" => {
            Ok(AssetVariantPolicy::RequireExactLocale)
        }
        "require-language"
        | "require_language"
        | "require-language-match"
        | "RequireLanguageMatch" => Ok(AssetVariantPolicy::RequireLanguageMatch),
        other => Err(format!(
            "invalid policy `{other}` (expected `allow-fallback`, `require-exact`, or `require-language`)"
        )),
    }
}

fn parse_variant_kind_str(raw: &str) -> Result<AssetVariantKind, String> {
    match raw {
        "texture" | "Texture" => Ok(AssetVariantKind::Texture),
        "audio" | "Audio" => Ok(AssetVariantKind::Audio),
        "layout" | "Layout" => Ok(AssetVariantKind::Layout),
        "narrative" | "Narrative" => Ok(AssetVariantKind::Narrative),
        "subtitle" | "Subtitle" => Ok(AssetVariantKind::Subtitle),
        other => Err(format!(
            "invalid asset variant kind `{other}` (expected `texture`, `audio`, `layout`, `narrative`, or `subtitle`)"
        )),
    }
}

fn parse_csv_locales(raw: &str) -> Result<Vec<String>, HubError> {
    let parts: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if parts.is_empty() {
        return Err(HubError::InvalidArguments(String::from(
            "`--fallback-chain` must contain at least one locale tag",
        )));
    }
    Ok(parts)
}

fn insert_cli_fallback_chain(
    chains: &mut BTreeMap<String, Vec<String>>,
    raw: &str,
) -> Result<(), HubError> {
    let parts = parse_csv_locales(raw)?;
    let primary = parts[0].clone();
    chains.insert(primary, parts);
    Ok(())
}

fn normalize_cli_locale(
    raw: &str,
    command: &str,
    format: I18nVariantAuditOutputFormat,
) -> Result<String, HubError> {
    normalize_locale_tag(raw).map_err(|err| {
        variant_audit_error(
            command,
            format,
            false,
            "VARIANT_AUDIT_INVALID_LOCALE",
            format!("invalid locale tag `{raw}`: {err}"),
        )
    })
}

fn normalize_chain(
    chain: &[String],
    command: &str,
    format: I18nVariantAuditOutputFormat,
) -> Result<Vec<String>, HubError> {
    if chain.is_empty() {
        return Err(variant_audit_error(
            command,
            format,
            false,
            "VARIANT_AUDIT_EMPTY_FALLBACK_CHAIN",
            String::from("fallback chain must contain at least one locale"),
        ));
    }
    let mut normalized = Vec::with_capacity(chain.len());
    for raw in chain {
        let loc = normalize_cli_locale(raw, command, format)?;
        if !normalized.contains(&loc) {
            normalized.push(loc);
        }
    }
    Ok(normalized)
}

fn require_json_str<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    key: &str,
    path_hint: Option<&Path>,
    command: &str,
    format: I18nVariantAuditOutputFormat,
) -> Result<&'a str, HubError> {
    obj.get(key)
        .ok_or_else(|| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CATALOG_INVALID",
                format!("missing required field `{key}` in `{}`", display_hint(path_hint)),
            )
        })?
        .as_str()
        .map_err(|err| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CATALOG_INVALID",
                format!(
                    "field `{key}` in `{}` must be a string: {err}",
                    display_hint(path_hint)
                ),
            )
        })
}

fn parse_json_i32(
    val: &ParsedJson,
    field: &str,
    path_hint: Option<&Path>,
    command: &str,
    format: I18nVariantAuditOutputFormat,
) -> Result<i32, HubError> {
    match val {
        ParsedJson::U64(n) => i32::try_from(*n).map_err(|_| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CATALOG_INVALID",
                format!(
                    "`{field}` value {n} out of i32 range in `{}`",
                    display_hint(path_hint)
                ),
            )
        }),
        ParsedJson::I64(n) => i32::try_from(*n).map_err(|_| {
            variant_audit_error(
                command,
                format,
                false,
                "VARIANT_CATALOG_INVALID",
                format!(
                    "`{field}` value {n} out of i32 range in `{}`",
                    display_hint(path_hint)
                ),
            )
        }),
        other => Err(variant_audit_error(
            command,
            format,
            false,
            "VARIANT_CATALOG_INVALID",
            format!(
                "`{field}` in `{}` must be an integer, found {other:?}",
                display_hint(path_hint)
            ),
        )),
    }
}

fn display_hint(path_hint: Option<&Path>) -> String {
    path_hint.map_or_else(|| String::from("<inline>"), normalize_display_path)
}

fn path_has_extension(path: &Path, expected: &str) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case(expected))
}

fn normalize_lf(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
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

fn escape_ron_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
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

fn read_utf8_file_limited(
    path: &Path,
    max_bytes: u64,
    command: &str,
    format: I18nVariantAuditOutputFormat,
) -> Result<String, HubError> {
    let meta = fs::metadata(path).map_err(|err| {
        variant_audit_error(
            command,
            format,
            true,
            "VARIANT_AUDIT_IO_ERROR",
            format!("cannot read `{}`: {err}", normalize_display_path(path)),
        )
    })?;
    if meta.len() > max_bytes {
        return Err(variant_audit_error(
            command,
            format,
            false,
            "VARIANT_AUDIT_FILE_TOO_LARGE",
            format!(
                "file `{}` size {} bytes exceeds maximum {} bytes",
                normalize_display_path(path),
                meta.len(),
                max_bytes
            ),
        ));
    }
    let bytes = fs::read(path).map_err(|err| {
        variant_audit_error(
            command,
            format,
            true,
            "VARIANT_AUDIT_IO_ERROR",
            format!("failed reading `{}`: {err}", normalize_display_path(path)),
        )
    })?;
    String::from_utf8(bytes).map_err(|err| {
        variant_audit_error(
            command,
            format,
            false,
            "VARIANT_AUDIT_INVALID_UTF8",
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
    format: I18nVariantAuditOutputFormat,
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
        variant_audit_error(
            command,
            format,
            true,
            "VARIANT_AUDIT_IO_ERROR",
            format!(
                "failed creating parent directory `{}`: {err}",
                normalize_display_path(parent)
            ),
        )
    })?;

    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!("{prefix}{pid}-{seq}.tmp"));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        file.seek(SeekFrom::Start(0))?;
        let mut read_back = Vec::with_capacity(bytes.len());
        file.read_to_end(&mut read_back)?;
        if raw_blake3(&read_back) != expected_digest {
            return Err(std::io::Error::other(
                "read-back digest verification failed",
            ));
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(variant_audit_error(
            command,
            format,
            true,
            "VARIANT_AUDIT_IO_ERROR",
            format!(
                "failed writing output `{}`: {err}",
                normalize_display_path(path)
            ),
        ));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(variant_audit_error(
            command,
            format,
            true,
            "VARIANT_AUDIT_IO_ERROR",
            format!(
                "failed committing output `{}`: {err}",
                normalize_display_path(path)
            ),
        ));
    }

    Ok(())
}

fn raw_blake3(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(bytes);
    hasher.finalize()
}

// ---------------------------------------------------------------------------
// Minimal deterministic RON -> ParsedJson parser (supports structs, maps,
// arrays, strings, numbers, bools, None/Some, and single-arg tuple enums like
// `Mod(10)` -> `{"kind": "Mod", "priority": 10}`).
// ---------------------------------------------------------------------------

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

fn parse_ron_to_json(input: &str) -> Result<ParsedJson, String> {
    let mut parser = RonParser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let val = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing RON tokens at byte offset {}", parser.pos));
    }
    Ok(val)
}

impl<'a> RonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.bytes[self.pos..].starts_with(b"//") {
                self.pos += 2;
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
            } else if self.bytes[self.pos..].starts_with(b"/*") {
                self.pos += 2;
                let mut closed = false;
                while self.pos + 1 < self.bytes.len() {
                    if self.bytes[self.pos] == b'*' && self.bytes[self.pos + 1] == b'/' {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    return Err(String::from("unterminated RON block comment"));
                }
            } else {
                return Ok(());
            }
        }
    }

    fn parse_value(&mut self) -> Result<ParsedJson, String> {
        self.skip_ws_and_comments()?;
        self.depth += 1;
        if self.depth > MAX_I18N_VARIANT_AUDIT_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds maximum of {MAX_I18N_VARIANT_AUDIT_RON_DEPTH}"
            ));
        }
        let result = match self.peek() {
            Some(b'(') => self.parse_struct_body(),
            Some(b'{') => self.parse_map(),
            Some(b'[') => self.parse_list(),
            Some(b'"') => self.parse_string().map(ParsedJson::String),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b) if b.is_ascii_alphabetic() || b == b'_' => self.parse_ident_value(),
            Some(other) => Err(format!(
                "unexpected RON character `{}` at offset {}",
                other as char, self.pos
            )),
            None => Err(String::from("unexpected end of RON input")),
        };
        self.depth -= 1;
        result
    }

    fn parse_ident_value(&mut self) -> Result<ParsedJson, String> {
        let ident = self.parse_ident()?;
        self.skip_ws_and_comments()?;
        match ident.as_str() {
            "true" => Ok(ParsedJson::Bool(true)),
            "false" => Ok(ParsedJson::Bool(false)),
            "None" => Ok(ParsedJson::Null),
            "Some" => {
                self.expect_byte(b'(')?;
                let inner = self.parse_value()?;
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b',') {
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                }
                self.expect_byte(b')')?;
                Ok(inner)
            }
            "Dlc" | "Mod" | "Patch" if self.peek() == Some(b'(') => {
                self.pos += 1;
                let prio = self.parse_value()?;
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b',') {
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                }
                self.expect_byte(b')')?;
                let mut map = BTreeMap::new();
                map.insert(String::from("kind"), ParsedJson::String(ident));
                map.insert(String::from("priority"), prio);
                Ok(ParsedJson::Object(map))
            }
            _ => {
                if self.peek() == Some(b'(') {
                    self.parse_struct_body()
                } else {
                    Ok(ParsedJson::String(ident))
                }
            }
        }
    }

    fn parse_struct_body(&mut self) -> Result<ParsedJson, String> {
        self.expect_byte(b'(')?;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(ParsedJson::Object(map));
            }
            let key = self.parse_ident()?;
            self.skip_ws_and_comments()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(ParsedJson::Object(map));
            } else {
                return Err(format!(
                    "expected `,` or `)` in RON struct at offset {}",
                    self.pos
                ));
            }
        }
    }

    fn parse_map(&mut self) -> Result<ParsedJson, String> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(ParsedJson::Object(map));
            }
            let key = if self.peek() == Some(b'"') {
                self.parse_string()?
            } else {
                self.parse_ident()?
            };
            self.skip_ws_and_comments()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(ParsedJson::Object(map));
            } else {
                return Err(format!(
                    "expected `,` or `}}` in RON map at offset {}",
                    self.pos
                ));
            }
        }
    }

    fn parse_list(&mut self) -> Result<ParsedJson, String> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(ParsedJson::Array(items));
            }
            let val = self.parse_value()?;
            items.push(val);
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(ParsedJson::Array(items));
            } else {
                return Err(format!(
                    "expected `,` or `]` in RON list at offset {}",
                    self.pos
                ));
            }
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        self.skip_ws_and_comments()?;
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected RON identifier at offset {}", self.pos));
        }
        Ok(String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(esc) = self.peek() else {
                        return Err(String::from("unterminated RON escape sequence"));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        other => {
                            return Err(format!("unsupported RON escape `\\{}`", other as char));
                        }
                    }
                }
                _ => {
                    // Decode UTF-8 safely by slicing from `self.pos - 1`.
                    let start = self.pos - 1;
                    let remaining = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|_| String::from("invalid UTF-8 in RON string"))?;
                    let ch = remaining
                        .chars()
                        .next()
                        .ok_or_else(|| String::from("unexpected end of RON string"))?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(String::from("unterminated RON string literal"))
    }

    fn parse_number(&mut self) -> Result<ParsedJson, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid UTF-8 in RON number"))?
            .replace('_', "");
        if raw.starts_with('-') {
            let n = raw
                .parse::<i64>()
                .map_err(|err| format!("invalid RON i64 `{raw}`: {err}"))?;
            Ok(ParsedJson::I64(n))
        } else {
            let n = raw
                .parse::<u64>()
                .map_err(|err| format!("invalid RON u64 `{raw}`: {err}"))?;
            Ok(ParsedJson::U64(n))
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(other) => Err(format!(
                "expected `{}` in RON at offset {}, found `{}`",
                expected as char, self.pos, other as char
            )),
            None => Err(format!(
                "expected `{}` in RON at offset {}, reached end of input",
                expected as char, self.pos
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    #[test]
    fn parse_config_ron_and_json_match() {
        let ron_cfg = r#"
        I18nVariantAuditConfig(
            default_locale: Some("en-US"),
            target_locales: ["en-US", "zh-Hans", "zh-TW"],
            fallback_chains: {
                "zh-HK": ["zh-HK", "zh-TW", "zh-Hans", "en-US"],
            },
            policy: Some(AllowFallback),
            required_kinds: [Texture, Audio],
            treat_default_fallback_as_error: Some(true),
            fail_on_warning: Some(false),
            strict: Some(false),
        )
        "#;
        let json_cfg = r#"{
            "default_locale": "en-US",
            "target_locales": ["en-US", "zh-Hans", "zh-TW"],
            "fallback_chains": {
                "zh-HK": ["zh-HK", "zh-TW", "zh-Hans", "en-US"]
            },
            "policy": "AllowFallback",
            "required_kinds": ["Texture", "Audio"],
            "treat_default_fallback_as_error": true,
            "fail_on_warning": false,
            "strict": false
        }"#;

        let parsed_ron = parse_variant_audit_config_str(ron_cfg, None).expect("parse RON config");
        let parsed_json =
            parse_variant_audit_config_str(json_cfg, None).expect("parse JSON config");
        assert_eq!(parsed_ron, parsed_json);
    }

    #[test]
    fn parse_authoring_manifest_ron_and_json_produce_identical_catalog_digest() {
        let d1 = sample_digest(0xaa);
        let d2 = sample_digest(0xbb);
        let ron_manifest = format!(
            r#"
            (
                default_locale: "en-US",
                registered_assets: {{
                    "textures/banner.png": Texture,
                }},
                entries: [
                    (
                        logical_path: "textures/banner.png",
                        kind: Texture,
                        locale_tag: "en-US",
                        variant_path: "textures/en-US/banner.png",
                        origin: (mount_id: "base", tier: Base, priority: 0),
                        blake3_hex: "{d1}",
                        byte_size: 1024,
                    ),
                    (
                        logical_path: "textures/banner.png",
                        kind: Texture,
                        locale_tag: "zh-Hans",
                        variant_path: "textures/zh-Hans/banner.png",
                        origin: (mount_id: "mod.zh", tier: Mod(10), priority: 10),
                        blake3_hex: "{d2}",
                        byte_size: 2048,
                    ),
                ],
            )
            "#
        );
        let json_manifest = format!(
            r#"{{
                "default_locale": "en-US",
                "registered_assets": {{
                    "textures/banner.png": "Texture"
                }},
                "entries": [
                    {{
                        "logical_path": "textures/banner.png",
                        "kind": "Texture",
                        "locale_tag": "zh-Hans",
                        "variant_path": "textures/zh-Hans/banner.png",
                        "origin": {{"mount_id": "mod.zh", "tier": {{"kind": "Mod", "priority": 10}}, "priority": 10}},
                        "blake3_hex": "{d2}",
                        "byte_size": 2048
                    }},
                    {{
                        "logical_path": "textures/banner.png",
                        "kind": "Texture",
                        "locale_tag": "en-US",
                        "variant_path": "textures/en-US/banner.png",
                        "origin": {{"mount_id": "base", "tier": {{"kind": "Base", "priority": null}}, "priority": 0}},
                        "blake3_hex": "{d1}",
                        "byte_size": 1024
                    }}
                ]
            }}"#
        );

        let cat_ron = parse_variant_catalog_str(&ron_manifest, None).expect("parse RON manifest");
        let cat_json =
            parse_variant_catalog_str(&json_manifest, None).expect("parse JSON manifest");
        assert_eq!(cat_ron.catalog_digest_blake3, cat_json.catalog_digest_blake3);
        assert_eq!(cat_ron, cat_json);
    }

    #[test]
    fn reserved_path_maps_to_conflict_exit_code() {
        let d1 = sample_digest(0x11);
        let manifest = format!(
            r#"{{
                "default_locale": "en-US",
                "registered_assets": {{ "mod.ron": "Narrative" }},
                "entries": [
                    {{
                        "logical_path": "mod.ron",
                        "kind": "Narrative",
                        "locale_tag": "en-US",
                        "variant_path": "narrative/en-US/mod.ron",
                        "origin": {{"mount_id": "base", "tier": "Base", "priority": 0}},
                        "blake3_hex": "{d1}",
                        "byte_size": 64
                    }}
                ]
            }}"#
        );
        let err = parse_variant_catalog_str(&manifest, None)
            .expect_err("reserved path must be rejected");
        assert_eq!(err.exit_code(), EXIT_I18N_VARIANT_AUDIT_CONFLICT);
    }
}
