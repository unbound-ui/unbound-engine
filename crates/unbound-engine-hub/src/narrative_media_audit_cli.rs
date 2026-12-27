use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_assets::{
    DEFAULT_FALLBACK_LOCALE, LipSyncCue, MAX_NARRATIVE_MEDIA_BUNDLE_BYTES, MountLayerOrigin,
    MountLayerTier, NarrativeAuditFinding, NarrativeAuditOptions, NarrativeFallbackPolicy,
    NarrativeLineSpec, NarrativeLocaleCoverage, NarrativeMediaAuditReport,
    NarrativeMediaBindingEntry, NarrativeMediaBundleManifest, NarrativeMediaError,
    NarrativeMediaResolver, ResolvedNarrativeLine, SubtitleCue, build_locale_fallback_chain,
    normalize_locale_tag, validate_narrative_line_key, validate_narrative_scene_id,
};
use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::JsonValue;
use crate::{
    EXIT_NARRATIVE_MEDIA_AUDIT_FAILED, EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED,
    EXIT_NARRATIVE_MEDIA_RESOLVE_MISSING, EXIT_OK, HubError,
};

pub const NARRATIVE_MEDIA_AUDIT_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const NARRATIVE_MEDIA_RESOLVE_CLI_JSON_SCHEMA_VERSION: u64 = 1;

pub const NARRATIVE_MEDIA_AUDIT_CLI_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:narrative-media-audit-cli:v1\0";
pub const NARRATIVE_MEDIA_RESOLVE_CLI_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:narrative-media-resolve-cli:v1\0";

pub const MAX_NARRATIVE_MEDIA_AUDIT_MANIFEST_FILES: usize = 64;
pub const MAX_NARRATIVE_MEDIA_AUDIT_FILE_BYTES: u64 = MAX_NARRATIVE_MEDIA_BUNDLE_BYTES as u64;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NarrativeMediaAuditOutputFormat {
    #[default]
    Text,
    Json,
    Ron,
}

impl NarrativeMediaAuditOutputFormat {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaAuditCliOptions {
    pub manifest_paths: Vec<PathBuf>,
    pub default_locale: Option<String>,
    pub locales: BTreeSet<String>,
    pub policy: NarrativeFallbackPolicy,
    pub treat_default_fallback_as_error: bool,
    pub treat_same_priority_conflict_as_error: bool,
    pub fail_on_warning: bool,
    pub strict: bool,
    pub format: NarrativeMediaAuditOutputFormat,
    pub out_path: Option<PathBuf>,
}

impl Default for NarrativeMediaAuditCliOptions {
    fn default() -> Self {
        Self {
            manifest_paths: Vec::new(),
            default_locale: None,
            locales: BTreeSet::new(),
            policy: NarrativeFallbackPolicy::AllowFallback,
            treat_default_fallback_as_error: false,
            treat_same_priority_conflict_as_error: false,
            fail_on_warning: false,
            strict: false,
            format: NarrativeMediaAuditOutputFormat::Text,
            out_path: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaResolveCliOptions {
    pub manifest_paths: Vec<PathBuf>,
    pub default_locale: Option<String>,
    pub line_keys: Vec<String>,
    pub scene_ids: Vec<String>,
    pub locales: BTreeSet<String>,
    pub fallback_chain: Vec<String>,
    pub policy: NarrativeFallbackPolicy,
    pub format: NarrativeMediaAuditOutputFormat,
    pub out_path: Option<PathBuf>,
}

impl Default for NarrativeMediaResolveCliOptions {
    fn default() -> Self {
        Self {
            manifest_paths: Vec::new(),
            default_locale: None,
            line_keys: Vec::new(),
            scene_ids: Vec::new(),
            locales: BTreeSet::new(),
            fallback_chain: Vec::new(),
            policy: NarrativeFallbackPolicy::AllowFallback,
            format: NarrativeMediaAuditOutputFormat::Text,
            out_path: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaAuditCliReport {
    pub schema_version: u64,
    pub manifest_digest_blake3: [u8; 32],
    pub report_digest_blake3: [u8; 32],
    pub cli_report_digest_blake3: [u8; 32],
    pub policy: NarrativeFallbackPolicy,
    pub treat_default_fallback_as_error: bool,
    pub treat_same_priority_conflict_as_error: bool,
    pub fail_on_warning: bool,
    pub strict: bool,
    pub total_voiceover_exact_hits: usize,
    pub total_voiceover_fallbacks: usize,
    pub total_voiceover_missing: usize,
    pub total_subtitle_exact_hits: usize,
    pub total_subtitle_fallbacks: usize,
    pub total_subtitle_missing: usize,
    pub audit_report: NarrativeMediaAuditReport,
}

impl NarrativeMediaAuditCliReport {
    #[must_use]
    pub fn manifest_digest_hex(&self) -> String {
        hash_to_hex(&self.manifest_digest_blake3)
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        hash_to_hex(&self.report_digest_blake3)
    }

    #[must_use]
    pub fn cli_report_digest_hex(&self) -> String {
        hash_to_hex(&self.cli_report_digest_blake3)
    }

    #[must_use]
    pub fn gate_failure(&self) -> Option<(u8, &'static str)> {
        if self.audit_report.timecode_error_count > 0 {
            return Some((
                EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED,
                "NARRATIVE_MEDIA_AUDIT_TIMECODE_ERROR",
            ));
        }

        if self.audit_report.has_errors() {
            return Some((
                EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED,
                "NARRATIVE_MEDIA_AUDIT_ERROR",
            ));
        }

        if (self.treat_same_priority_conflict_as_error || self.strict)
            && self.audit_report.same_priority_conflict_count > 0
        {
            return Some((
                EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED,
                "NARRATIVE_MEDIA_AUDIT_SAME_PRIORITY_CONFLICT",
            ));
        }

        if (self.fail_on_warning || self.strict)
            && self.audit_report.severity_summary.warning_count > 0
        {
            return Some((
                EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED,
                "NARRATIVE_MEDIA_AUDIT_WARNING_BLOCKED",
            ));
        }

        if self.strict && (self.total_voiceover_fallbacks > 0 || self.total_subtitle_fallbacks > 0)
        {
            return Some((
                EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED,
                "NARRATIVE_MEDIA_AUDIT_STRICT_FALLBACK_USED",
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

    pub fn to_plain_text_into(&self, out: &mut String) {
        out.clear();
        let status = if self.gate_passed() { "ok" } else { "failed" };
        let _ = write!(
            out,
            "narrative-media-audit: status={status} exit_code={} policy={} default_locale={} locales={} registered_lines={} unregistered_bindings={} orphan_audio={} conflicts={} timecode_errors={} vo_exact={} vo_fallback={} vo_missing={} sub_exact={} sub_fallback={} sub_missing={} errors={} warnings={} manifest_digest_blake3={} report_digest_blake3={} cli_report_digest_blake3={}",
            self.exit_code(),
            self.policy.as_str(),
            self.audit_report.default_locale,
            self.audit_report.audited_locales.len(),
            self.audit_report.registered_line_count,
            self.audit_report.unregistered_line_binding_count,
            self.audit_report.orphan_audio_asset_count,
            self.audit_report.same_priority_conflict_count,
            self.audit_report.timecode_error_count,
            self.total_voiceover_exact_hits,
            self.total_voiceover_fallbacks,
            self.total_voiceover_missing,
            self.total_subtitle_exact_hits,
            self.total_subtitle_fallbacks,
            self.total_subtitle_missing,
            self.audit_report.severity_summary.error_count,
            self.audit_report.severity_summary.warning_count,
            self.manifest_digest_hex(),
            self.report_digest_hex(),
            self.cli_report_digest_hex(),
        );
        for cov in self.audit_report.locale_coverage.values() {
            let _ = write!(
                out,
                "\n  - locale={} total={} vo_exact={} vo_fallback={} vo_missing={} sub_exact={} sub_fallback={} sub_missing={}",
                cov.locale_tag,
                cov.total_lines,
                cov.voiceover_exact_hits,
                cov.voiceover_fallbacks,
                cov.voiceover_missing,
                cov.subtitle_exact_hits,
                cov.subtitle_fallbacks,
                cov.subtitle_missing,
            );
        }
        for finding in &self.audit_report.findings {
            let line = finding.line_key.as_deref().unwrap_or("-");
            let loc = finding.locale_tag.as_deref().unwrap_or("-");
            let asset = finding.asset_path.as_deref().unwrap_or("-");
            let _ = write!(
                out,
                "\n  ! [{}] {} line={} locale={} asset={} detail={}",
                finding.severity.as_str(),
                finding.kind.as_str(),
                line,
                loc,
                asset,
                finding.detail,
            );
        }
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut out = String::with_capacity(
            256 + self.audit_report.locale_coverage.len() * 128
                + self.audit_report.findings.len() * 112,
        );
        self.to_plain_text_into(&mut out);
        out
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        self.to_json_value().write_pretty_into(out);
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out);
        out
    }

    fn to_json_value(&self) -> JsonValue {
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
        let findings: Vec<JsonValue> = self
            .audit_report
            .findings
            .iter()
            .map(audit_finding_to_json)
            .collect();

        JsonValue::object([
            ("audited_locales", JsonValue::Array(audited_locales)),
            (
                "cli_report_digest_blake3",
                JsonValue::string(self.cli_report_digest_hex()),
            ),
            ("command", JsonValue::string("narrative-media-audit")),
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
                "manifest_digest_blake3",
                JsonValue::string(self.manifest_digest_hex()),
            ),
            (
                "orphan_audio_asset_count",
                JsonValue::usize(self.audit_report.orphan_audio_asset_count),
            ),
            ("policy", JsonValue::string(self.policy.as_str())),
            (
                "registered_line_count",
                JsonValue::usize(self.audit_report.registered_line_count),
            ),
            (
                "report_digest_blake3",
                JsonValue::string(self.report_digest_hex()),
            ),
            (
                "same_priority_conflict_count",
                JsonValue::usize(self.audit_report.same_priority_conflict_count),
            ),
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
                "timecode_error_count",
                JsonValue::usize(self.audit_report.timecode_error_count),
            ),
            (
                "total_subtitle_exact_hits",
                JsonValue::usize(self.total_subtitle_exact_hits),
            ),
            (
                "total_subtitle_fallbacks",
                JsonValue::usize(self.total_subtitle_fallbacks),
            ),
            (
                "total_subtitle_missing",
                JsonValue::usize(self.total_subtitle_missing),
            ),
            (
                "total_voiceover_exact_hits",
                JsonValue::usize(self.total_voiceover_exact_hits),
            ),
            (
                "total_voiceover_fallbacks",
                JsonValue::usize(self.total_voiceover_fallbacks),
            ),
            (
                "total_voiceover_missing",
                JsonValue::usize(self.total_voiceover_missing),
            ),
            (
                "treat_default_fallback_as_error",
                JsonValue::Bool(self.treat_default_fallback_as_error),
            ),
            (
                "treat_same_priority_conflict_as_error",
                JsonValue::Bool(self.treat_same_priority_conflict_as_error),
            ),
            (
                "unregistered_line_binding_count",
                JsonValue::usize(self.audit_report.unregistered_line_binding_count),
            ),
        ])
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), HubError> {
        self.audit_report.to_canonical_ron_into(out).map_err(|err| {
            narrative_failed_error(
                "narrative-media-audit",
                NarrativeMediaAuditOutputFormat::Ron,
                "NARRATIVE_MEDIA_RON_SERIALIZE_FAILED",
                format!("failed to serialize narrative media audit report to RON: {err}"),
            )
        })
    }

    pub fn to_canonical_ron(&self) -> Result<String, HubError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaResolveEntry {
    pub line_key: String,
    pub requested_locale: String,
    pub requested_chain: Vec<String>,
    pub resolution: Option<ResolvedNarrativeLine>,
    pub missing_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaResolveCliReport {
    pub schema_version: u64,
    pub manifest_digest_blake3: [u8; 32],
    pub resolve_digest_blake3: [u8; 32],
    pub policy: NarrativeFallbackPolicy,
    pub entries: Vec<NarrativeMediaResolveEntry>,
    pub missing_count: usize,
}

impl NarrativeMediaResolveCliReport {
    #[must_use]
    pub fn manifest_digest_hex(&self) -> String {
        hash_to_hex(&self.manifest_digest_blake3)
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
            EXIT_NARRATIVE_MEDIA_RESOLVE_MISSING
        }
    }

    pub fn to_plain_text_into(&self, out: &mut String) {
        out.clear();
        let status = if self.gate_passed() { "ok" } else { "failed" };
        let _ = write!(
            out,
            "narrative-media-audit resolve: status={status} exit_code={} policy={} entries={} missing={} manifest_digest_blake3={} resolve_digest_blake3={}",
            self.exit_code(),
            self.policy.as_str(),
            self.entries.len(),
            self.missing_count,
            self.manifest_digest_hex(),
            self.resolve_digest_hex(),
        );
        for entry in &self.entries {
            if let Some(res) = &entry.resolution {
                let vo_path = res.voiceover_audio_path.as_deref().unwrap_or("-");
                let vo_loc = res.voiceover_matched_locale.as_deref().unwrap_or("-");
                let vo_mount = res
                    .voiceover_origin
                    .as_ref()
                    .map_or("-", |o| o.mount_id.as_str());
                let sub_key = res.subtitle_key.as_deref().unwrap_or("-");
                let sub_loc = res.subtitle_matched_locale.as_deref().unwrap_or("-");
                let _ = write!(
                    out,
                    "\n  - line={} requested={} vo_locale={} vo_path={} vo_mount={} vo_depth={} sub_locale={} sub_key={} sub_cues={} lip_cues={} overrides={}",
                    entry.line_key,
                    entry.requested_locale,
                    vo_loc,
                    vo_path,
                    vo_mount,
                    format_opt_usize_dash(res.voiceover_fallback_depth),
                    sub_loc,
                    sub_key,
                    res.subtitle_cues.len(),
                    res.lip_sync_cues.len(),
                    res.override_count,
                );
            } else {
                let reason = entry.missing_reason.as_deref().unwrap_or("not found");
                let _ = write!(
                    out,
                    "\n  ! line={} requested={} missing={reason}",
                    entry.line_key, entry.requested_locale,
                );
            }
        }
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut out = String::with_capacity(192 + self.entries.len() * 144);
        self.to_plain_text_into(&mut out);
        out
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        self.to_json_value().write_pretty_into(out);
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out);
        out
    }

    fn to_json_value(&self) -> JsonValue {
        let status = if self.gate_passed() { "ok" } else { "failed" };
        let error_code = if self.gate_passed() {
            JsonValue::Null
        } else {
            JsonValue::string("NARRATIVE_MEDIA_RESOLVE_MISSING")
        };
        let entries_json: Vec<JsonValue> = self.entries.iter().map(resolve_entry_to_json).collect();

        JsonValue::object([
            (
                "command",
                JsonValue::string("narrative-media-audit resolve"),
            ),
            ("entries", JsonValue::Array(entries_json)),
            ("entry_count", JsonValue::usize(self.entries.len())),
            ("error_code", error_code),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            (
                "manifest_digest_blake3",
                JsonValue::string(self.manifest_digest_hex()),
            ),
            ("missing_count", JsonValue::usize(self.missing_count)),
            ("policy", JsonValue::string(self.policy.as_str())),
            (
                "resolve_digest_blake3",
                JsonValue::string(self.resolve_digest_hex()),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string(status)),
        ])
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        let _ = writeln!(out, "NarrativeMediaResolveCliReport(");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(
            out,
            "    manifest_digest_blake3: \"{}\",",
            self.manifest_digest_hex()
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
            let _ = writeln!(out, "        NarrativeMediaResolveEntry(");
            out.push_str("            line_key: \"");
            push_escaped_ron_str(&entry.line_key, out);
            out.push_str("\",\n");
            out.push_str("            requested_locale: \"");
            push_escaped_ron_str(&entry.requested_locale, out);
            out.push_str("\",\n");
            out.push_str("            requested_chain: [");
            for (idx, loc) in entry.requested_chain.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                out.push('"');
                push_escaped_ron_str(loc, out);
                out.push('"');
            }
            out.push_str("],\n");

            if let Some(res) = &entry.resolution {
                write_ron_opt_str_field(out, "            ", "scene_id", res.scene_id.as_deref());
                write_ron_opt_str_field(
                    out,
                    "            ",
                    "speaker_id",
                    res.speaker_id.as_deref(),
                );
                write_ron_opt_str_field(
                    out,
                    "            ",
                    "voiceover_audio_path",
                    res.voiceover_audio_path.as_deref(),
                );
                write_ron_opt_str_field(
                    out,
                    "            ",
                    "voiceover_blake3_hex",
                    res.voiceover_blake3_hex.as_deref(),
                );
                let _ = writeln!(
                    out,
                    "            voiceover_byte_size: {},",
                    res.voiceover_byte_size
                );
                let _ = writeln!(
                    out,
                    "            voiceover_duration_ms: {},",
                    res.voiceover_duration_ms
                );
                write_ron_opt_str_field(
                    out,
                    "            ",
                    "voiceover_matched_locale",
                    res.voiceover_matched_locale.as_deref(),
                );
                write_ron_opt_str_field(
                    out,
                    "            ",
                    "voiceover_mount_id",
                    res.voiceover_origin.as_ref().map(|o| o.mount_id.as_str()),
                );
                write_ron_opt_usize_field(
                    out,
                    "            ",
                    "voiceover_fallback_depth",
                    res.voiceover_fallback_depth,
                );
                let _ = writeln!(
                    out,
                    "            voiceover_hit_default_locale: {},",
                    res.voiceover_hit_default_locale
                );
                write_ron_opt_str_field(
                    out,
                    "            ",
                    "subtitle_key",
                    res.subtitle_key.as_deref(),
                );
                write_ron_opt_str_field(
                    out,
                    "            ",
                    "subtitle_matched_locale",
                    res.subtitle_matched_locale.as_deref(),
                );
                write_ron_opt_str_field(
                    out,
                    "            ",
                    "subtitle_mount_id",
                    res.subtitle_origin.as_ref().map(|o| o.mount_id.as_str()),
                );
                write_ron_opt_usize_field(
                    out,
                    "            ",
                    "subtitle_fallback_depth",
                    res.subtitle_fallback_depth,
                );
                let _ = writeln!(
                    out,
                    "            subtitle_hit_default_locale: {},",
                    res.subtitle_hit_default_locale
                );
                let _ = writeln!(
                    out,
                    "            subtitle_used_spec_default: {},",
                    res.subtitle_used_spec_default
                );
                let _ = writeln!(
                    out,
                    "            subtitle_cue_count: {},",
                    res.subtitle_cues.len()
                );
                let _ = writeln!(
                    out,
                    "            lip_sync_cue_count: {},",
                    res.lip_sync_cues.len()
                );
                let _ = writeln!(out, "            override_count: {},", res.override_count);
                let _ = writeln!(
                    out,
                    "            resolution_digest_blake3: Some(\"{}\"),",
                    res.resolution_digest_hex()
                );
                let _ = writeln!(out, "            missing_reason: None,");
            } else {
                let _ = writeln!(out, "            scene_id: None,");
                let _ = writeln!(out, "            speaker_id: None,");
                let _ = writeln!(out, "            voiceover_audio_path: None,");
                let _ = writeln!(out, "            voiceover_blake3_hex: None,");
                let _ = writeln!(out, "            voiceover_byte_size: 0,");
                let _ = writeln!(out, "            voiceover_duration_ms: 0,");
                let _ = writeln!(out, "            voiceover_matched_locale: None,");
                let _ = writeln!(out, "            voiceover_mount_id: None,");
                let _ = writeln!(out, "            voiceover_fallback_depth: None,");
                let _ = writeln!(out, "            voiceover_hit_default_locale: false,");
                let _ = writeln!(out, "            subtitle_key: None,");
                let _ = writeln!(out, "            subtitle_matched_locale: None,");
                let _ = writeln!(out, "            subtitle_mount_id: None,");
                let _ = writeln!(out, "            subtitle_fallback_depth: None,");
                let _ = writeln!(out, "            subtitle_hit_default_locale: false,");
                let _ = writeln!(out, "            subtitle_used_spec_default: false,");
                let _ = writeln!(out, "            subtitle_cue_count: 0,");
                let _ = writeln!(out, "            lip_sync_cue_count: 0,");
                let _ = writeln!(out, "            override_count: 0,");
                let _ = writeln!(out, "            resolution_digest_blake3: None,");
                write_ron_opt_str_field(
                    out,
                    "            ",
                    "missing_reason",
                    entry.missing_reason.as_deref(),
                );
            }
            let _ = writeln!(out, "        ),");
        }
        let _ = writeln!(out, "    ],");
        let _ = writeln!(out, ")");
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(256 + self.entries.len() * 320);
        self.to_canonical_ron_into(&mut out);
        out
    }
}

#[must_use]
pub fn narrative_media_audit_usage_text() -> String {
    [
        "USAGE:",
        "  unbound-engine-hub narrative-media-audit [audit] --manifest <manifest.ron|json>... [--default-locale <tag>] [--locale <tag>]... [--policy allow-fallback|require-exact|require-language] [--fail-on-default-fallback] [--fail-on-conflict] [--fail-on-warning] [--strict] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub narrative-media-audit resolve --manifest <manifest.ron|json>... (--line <line_key>... | --scene <scene_id>...) [--default-locale <tag>] [--locale <tag>]... [--fallback-chain <l1,l2,...>] [--policy allow-fallback|require-exact|require-language] [--format text|json|ron] [--json] [--ron] [--out <path>]",
    ]
    .join("\n")
}

pub fn parse_narrative_media_manifest_str(
    raw: &str,
) -> Result<NarrativeMediaBundleManifest, NarrativeMediaError> {
    let normalized = normalize_lf(raw);
    let trimmed = normalized.trim_start();
    if trimmed.is_empty() {
        return Err(NarrativeMediaError::Deserialize {
            format: "manifest",
            message: String::from("narrative media bundle manifest input is empty"),
        });
    }
    if trimmed.starts_with('{') {
        NarrativeMediaBundleManifest::from_json_str(&normalized)
    } else {
        NarrativeMediaBundleManifest::from_ron_str(&normalized)
    }
}

pub(crate) fn run_narrative_media_audit_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(HubError::InvalidArguments(format!(
            "missing arguments for `narrative-media-audit`\n\n{}",
            narrative_media_audit_usage_text()
        )));
    };
    match first {
        "audit" => run_audit_cmd(&args[1..]),
        "resolve" => run_resolve_cmd(&args[1..]),
        "help" | "--help" | "-h" => Ok(narrative_media_audit_usage_text()),
        other if other.starts_with('-') => run_audit_cmd(args),
        other => Err(HubError::InvalidArguments(format!(
            "unknown `narrative-media-audit` subcommand `{other}`\n\n{}",
            narrative_media_audit_usage_text()
        ))),
    }
}

fn run_audit_cmd(args: &[String]) -> Result<String, HubError> {
    let mut options = NarrativeMediaAuditCliOptions::default();
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(narrative_media_audit_usage_text());
        } else if arg == "--manifest" || arg == "--bundle" {
            let value = next_flag_value(args, idx, arg)?;
            options.manifest_paths.push(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg
            .strip_prefix("--manifest=")
            .or_else(|| arg.strip_prefix("--bundle="))
        {
            options.manifest_paths.push(PathBuf::from(value));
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
        } else if arg == "--policy" {
            let value = next_flag_value(args, idx, arg)?;
            options.policy = parse_policy_str(value).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--policy=") {
            options.policy = parse_policy_str(value).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--fail-on-default-fallback" {
            options.treat_default_fallback_as_error = true;
            idx += 1;
        } else if arg == "--fail-on-conflict" {
            options.treat_same_priority_conflict_as_error = true;
            idx += 1;
        } else if arg == "--fail-on-warning" || arg == "--fail-on-warnings" {
            options.fail_on_warning = true;
            idx += 1;
        } else if arg == "--strict" {
            options.strict = true;
            idx += 1;
        } else if arg == "--format" {
            let value = next_flag_value(args, idx, arg)?;
            options.format = NarrativeMediaAuditOutputFormat::parse(value)
                .map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            options.format = NarrativeMediaAuditOutputFormat::parse(value)
                .map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--json" {
            options.format = NarrativeMediaAuditOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            options.format = NarrativeMediaAuditOutputFormat::Ron;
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
                "unknown argument `{arg}` for `narrative-media-audit`\n\n{}",
                narrative_media_audit_usage_text()
            )));
        }
    }

    if options.manifest_paths.is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--manifest <manifest.ron|json>`\n\n{}",
            narrative_media_audit_usage_text()
        )));
    }

    let report = audit_narrative_media_cli(&options)?;
    let rendered = match options.format {
        NarrativeMediaAuditOutputFormat::Text => report.to_plain_text(),
        NarrativeMediaAuditOutputFormat::Json => report.to_deterministic_json(),
        NarrativeMediaAuditOutputFormat::Ron => report.to_canonical_ron()?,
    };

    if let Some(out_path) = &options.out_path {
        let out_payload = match options.format {
            NarrativeMediaAuditOutputFormat::Json => report.to_deterministic_json(),
            NarrativeMediaAuditOutputFormat::Ron => report.to_canonical_ron()?,
            NarrativeMediaAuditOutputFormat::Text => {
                if path_has_extension(out_path, "ron") {
                    report.to_canonical_ron()?
                } else {
                    report.to_deterministic_json()
                }
            }
        };
        atomic_write_normalized_lf(
            out_path,
            ".narrative_media_audit_",
            &out_payload,
            "narrative-media-audit",
            options.format,
        )?;
    }

    if let Some((_, code)) = report.gate_failure() {
        return Err(HubError::NarrativeMediaAuditRejected {
            code,
            report: rendered,
        });
    }

    Ok(rendered)
}

fn run_resolve_cmd(args: &[String]) -> Result<String, HubError> {
    let mut options = NarrativeMediaResolveCliOptions::default();
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(narrative_media_audit_usage_text());
        } else if arg == "--manifest" || arg == "--bundle" {
            let value = next_flag_value(args, idx, arg)?;
            options.manifest_paths.push(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg
            .strip_prefix("--manifest=")
            .or_else(|| arg.strip_prefix("--bundle="))
        {
            options.manifest_paths.push(PathBuf::from(value));
            idx += 1;
        } else if arg == "--default-locale" {
            let value = next_flag_value(args, idx, arg)?;
            options.default_locale = Some(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--default-locale=") {
            options.default_locale = Some(value.to_owned());
            idx += 1;
        } else if arg == "--line" {
            let value = next_flag_value(args, idx, arg)?;
            options.line_keys.push(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--line=") {
            options.line_keys.push(value.to_owned());
            idx += 1;
        } else if arg == "--scene" {
            let value = next_flag_value(args, idx, arg)?;
            options.scene_ids.push(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--scene=") {
            options.scene_ids.push(value.to_owned());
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
            options.format = NarrativeMediaAuditOutputFormat::parse(value)
                .map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            options.format = NarrativeMediaAuditOutputFormat::parse(value)
                .map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--json" {
            options.format = NarrativeMediaAuditOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            options.format = NarrativeMediaAuditOutputFormat::Ron;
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
                "unknown argument `{arg}` for `narrative-media-audit resolve`\n\n{}",
                narrative_media_audit_usage_text()
            )));
        }
    }

    if options.manifest_paths.is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--manifest <manifest.ron|json>`\n\n{}",
            narrative_media_audit_usage_text()
        )));
    }
    if options.line_keys.is_empty() && options.scene_ids.is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--line <line_key>` or `--scene <scene_id>`\n\n{}",
            narrative_media_audit_usage_text()
        )));
    }

    let report = resolve_narrative_media_cli(&options)?;
    let rendered = match options.format {
        NarrativeMediaAuditOutputFormat::Text => report.to_plain_text(),
        NarrativeMediaAuditOutputFormat::Json => report.to_deterministic_json(),
        NarrativeMediaAuditOutputFormat::Ron => report.to_canonical_ron(),
    };

    if let Some(out_path) = &options.out_path {
        let out_payload = match options.format {
            NarrativeMediaAuditOutputFormat::Json => report.to_deterministic_json(),
            NarrativeMediaAuditOutputFormat::Ron => report.to_canonical_ron(),
            NarrativeMediaAuditOutputFormat::Text => {
                if path_has_extension(out_path, "ron") {
                    report.to_canonical_ron()
                } else {
                    report.to_deterministic_json()
                }
            }
        };
        atomic_write_normalized_lf(
            out_path,
            ".narrative_media_resolve_",
            &out_payload,
            "narrative-media-audit resolve",
            options.format,
        )?;
    }

    if !report.gate_passed() {
        return Err(HubError::NarrativeMediaResolveMissing {
            code: "NARRATIVE_MEDIA_RESOLVE_MISSING",
            report: rendered,
        });
    }

    Ok(rendered)
}

pub fn audit_narrative_media_cli(
    options: &NarrativeMediaAuditCliOptions,
) -> Result<NarrativeMediaAuditCliReport, HubError> {
    let command = "narrative-media-audit";
    let manifest = load_and_merge_manifests(
        &options.manifest_paths,
        options.default_locale.as_deref(),
        command,
        options.format,
    )?;

    let mut target_locales_set = BTreeSet::new();
    for raw_locale in &options.locales {
        target_locales_set.insert(normalize_cli_locale(raw_locale, command, options.format)?);
    }

    let treat_default_fallback_as_error = options.treat_default_fallback_as_error || options.strict;
    let treat_same_priority_conflict_as_error =
        options.treat_same_priority_conflict_as_error || options.strict;

    let audit_options = NarrativeAuditOptions {
        target_locales: target_locales_set.into_iter().collect(),
        policy: options.policy,
        treat_default_fallback_as_error,
        treat_same_priority_conflict_as_error,
    };

    let resolver = NarrativeMediaResolver::new(&manifest);
    let audit_report = resolver
        .audit(&audit_options)
        .map_err(|err| map_narrative_error(err, command, options.format))?;

    let mut total_voiceover_exact_hits = 0usize;
    let mut total_voiceover_fallbacks = 0usize;
    let mut total_voiceover_missing = 0usize;
    let mut total_subtitle_exact_hits = 0usize;
    let mut total_subtitle_fallbacks = 0usize;
    let mut total_subtitle_missing = 0usize;

    for cov in audit_report.locale_coverage.values() {
        total_voiceover_exact_hits += cov.voiceover_exact_hits;
        total_voiceover_fallbacks += cov.voiceover_fallbacks;
        total_voiceover_missing += cov.voiceover_missing;
        total_subtitle_exact_hits += cov.subtitle_exact_hits;
        total_subtitle_fallbacks += cov.subtitle_fallbacks;
        total_subtitle_missing += cov.subtitle_missing;
    }

    let cli_report_digest_blake3 = compute_audit_cli_report_digest(
        &manifest.manifest_digest_blake3,
        &audit_report.report_digest_blake3,
        options.policy,
        treat_default_fallback_as_error,
        treat_same_priority_conflict_as_error,
        options.fail_on_warning,
        options.strict,
    );

    Ok(NarrativeMediaAuditCliReport {
        schema_version: NARRATIVE_MEDIA_AUDIT_CLI_JSON_SCHEMA_VERSION,
        manifest_digest_blake3: manifest.manifest_digest_blake3,
        report_digest_blake3: audit_report.report_digest_blake3,
        cli_report_digest_blake3,
        policy: options.policy,
        treat_default_fallback_as_error,
        treat_same_priority_conflict_as_error,
        fail_on_warning: options.fail_on_warning,
        strict: options.strict,
        total_voiceover_exact_hits,
        total_voiceover_fallbacks,
        total_voiceover_missing,
        total_subtitle_exact_hits,
        total_subtitle_fallbacks,
        total_subtitle_missing,
        audit_report,
    })
}

pub fn resolve_narrative_media_cli(
    options: &NarrativeMediaResolveCliOptions,
) -> Result<NarrativeMediaResolveCliReport, HubError> {
    let command = "narrative-media-audit resolve";
    let manifest = load_and_merge_manifests(
        &options.manifest_paths,
        options.default_locale.as_deref(),
        command,
        options.format,
    )?;

    let mut target_lines = BTreeSet::new();
    for raw_line in &options.line_keys {
        let normalized = validate_narrative_line_key(raw_line)
            .map_err(|err| map_narrative_error(err, command, options.format))?;
        target_lines.insert(normalized);
    }

    let mut missing_scenes = BTreeSet::new();
    for raw_scene in &options.scene_ids {
        let normalized_scene = validate_narrative_scene_id(raw_scene)
            .map_err(|err| map_narrative_error(err, command, options.format))?;
        let scene_lines = manifest.line_keys_for_scene(&normalized_scene);
        if scene_lines.is_empty() {
            missing_scenes.insert(normalized_scene);
        } else {
            for line_key in scene_lines {
                target_lines.insert(line_key);
            }
        }
    }

    let resolver = NarrativeMediaResolver::new(&manifest);
    let mut entries = Vec::new();
    let mut missing_count = 0usize;

    if !options.fallback_chain.is_empty() {
        let norm_chain = normalize_chain(&options.fallback_chain, command, options.format)?;
        let chain_refs: Vec<&str> = norm_chain.iter().map(String::as_str).collect();
        let primary = norm_chain[0].clone();

        for scene_id in &missing_scenes {
            missing_count += 1;
            entries.push(NarrativeMediaResolveEntry {
                line_key: format!("scene:{scene_id}"),
                requested_locale: primary.clone(),
                requested_chain: norm_chain.clone(),
                resolution: None,
                missing_reason: Some(format!(
                    "no registered narrative lines found for scene `{scene_id}`"
                )),
            });
        }

        for line_key in &target_lines {
            match resolver.resolve_line(line_key, &chain_refs, options.policy) {
                Ok(res) => entries.push(NarrativeMediaResolveEntry {
                    line_key: line_key.clone(),
                    requested_locale: primary.clone(),
                    requested_chain: res.requested_chain.clone(),
                    resolution: Some(res),
                    missing_reason: None,
                }),
                Err(err) => {
                    missing_count += 1;
                    entries.push(NarrativeMediaResolveEntry {
                        line_key: line_key.clone(),
                        requested_locale: primary.clone(),
                        requested_chain: norm_chain.clone(),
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
            target_locales.insert(manifest.default_locale.clone());
        }

        for locale in &target_locales {
            let chain =
                build_locale_fallback_chain(locale, &manifest.default_locale).map_err(|err| {
                    narrative_failed_error(
                        command,
                        options.format,
                        "NARRATIVE_MEDIA_INVALID_LOCALE",
                        format!("invalid locale `{locale}`: {err}"),
                    )
                })?;

            for scene_id in &missing_scenes {
                missing_count += 1;
                entries.push(NarrativeMediaResolveEntry {
                    line_key: format!("scene:{scene_id}"),
                    requested_locale: locale.clone(),
                    requested_chain: chain.clone(),
                    resolution: None,
                    missing_reason: Some(format!(
                        "no registered narrative lines found for scene `{scene_id}`"
                    )),
                });
            }

            for line_key in &target_lines {
                match resolver.resolve_line_for_locale(line_key, locale, options.policy) {
                    Ok(res) => entries.push(NarrativeMediaResolveEntry {
                        line_key: line_key.clone(),
                        requested_locale: locale.clone(),
                        requested_chain: res.requested_chain.clone(),
                        resolution: Some(res),
                        missing_reason: None,
                    }),
                    Err(err) => {
                        missing_count += 1;
                        entries.push(NarrativeMediaResolveEntry {
                            line_key: line_key.clone(),
                            requested_locale: locale.clone(),
                            requested_chain: chain.clone(),
                            resolution: None,
                            missing_reason: Some(err.to_string()),
                        });
                    }
                }
            }
        }
    }

    let resolve_digest_blake3 = compute_resolve_cli_report_digest(
        &manifest.manifest_digest_blake3,
        options.policy,
        &entries,
    );

    Ok(NarrativeMediaResolveCliReport {
        schema_version: NARRATIVE_MEDIA_RESOLVE_CLI_JSON_SCHEMA_VERSION,
        manifest_digest_blake3: manifest.manifest_digest_blake3,
        resolve_digest_blake3,
        policy: options.policy,
        entries,
        missing_count,
    })
}

fn load_and_merge_manifests(
    paths: &[PathBuf],
    cli_default_locale: Option<&str>,
    command: &str,
    format: NarrativeMediaAuditOutputFormat,
) -> Result<NarrativeMediaBundleManifest, HubError> {
    if paths.len() > MAX_NARRATIVE_MEDIA_AUDIT_MANIFEST_FILES {
        return Err(narrative_failed_error(
            command,
            format,
            "NARRATIVE_MEDIA_TOO_MANY_MANIFESTS",
            format!(
                "too many manifest files ({}, maximum supported is {MAX_NARRATIVE_MEDIA_AUDIT_MANIFEST_FILES})",
                paths.len()
            ),
        ));
    }

    let mut manifests = Vec::with_capacity(paths.len());
    for path in paths {
        let raw =
            read_utf8_file_limited(path, MAX_NARRATIVE_MEDIA_AUDIT_FILE_BYTES, command, format)?;
        let parsed = parse_narrative_media_manifest_str(&raw)
            .map_err(|err| map_narrative_error(err, command, format))?;
        manifests.push(parsed);
    }

    if manifests.len() == 1
        && cli_default_locale.is_none()
        && let Some(single) = manifests.pop()
    {
        return Ok(single);
    }

    let mut chosen_default: Option<String> = match cli_default_locale {
        Some(raw) => Some(normalize_cli_locale(raw, command, format)?),
        None => None,
    };

    let mut known_audio_assets = BTreeSet::new();
    let mut lines: BTreeMap<String, NarrativeLineSpec> = BTreeMap::new();
    let mut bindings: Vec<NarrativeMediaBindingEntry> = Vec::new();

    for manifest in manifests {
        if cli_default_locale.is_none() {
            if let Some(existing) = &chosen_default {
                if existing != &manifest.default_locale {
                    return Err(narrative_rejected_error(
                        command,
                        format,
                        "NARRATIVE_MEDIA_DEFAULT_LOCALE_CONFLICT",
                        format!(
                            "conflicting default_locale across manifests: `{existing}` vs `{}` (pass `--default-locale` to disambiguate)",
                            manifest.default_locale
                        ),
                    ));
                }
            } else {
                chosen_default = Some(manifest.default_locale.clone());
            }
        }

        known_audio_assets.extend(manifest.known_audio_assets);

        for (line_key, spec) in manifest.lines {
            if let Some(existing) = lines.get(&line_key) {
                if existing != &spec {
                    return Err(narrative_rejected_error(
                        command,
                        format,
                        "NARRATIVE_MEDIA_CONFLICTING_LINE_SPEC",
                        format!(
                            "conflicting NarrativeLineSpec for `{line_key}` across merged manifests"
                        ),
                    ));
                }
            } else {
                lines.insert(line_key, spec);
            }
        }

        for locales in manifest.bindings.into_values() {
            for slot in locales.into_values() {
                bindings.push(slot.active);
                bindings.extend(slot.override_chain);
            }
        }
    }

    bindings.sort_by(|a, b| {
        a.line_key
            .cmp(&b.line_key)
            .then_with(|| a.locale_tag.cmp(&b.locale_tag))
            .then_with(|| a.origin.mount_id.cmp(&b.origin.mount_id))
    });

    NarrativeMediaBundleManifest::builder()
        .with_default_locale(
            chosen_default.unwrap_or_else(|| String::from(DEFAULT_FALLBACK_LOCALE)),
        )
        .register_known_audio_assets(known_audio_assets)
        .register_lines(lines.into_values())
        .add_bindings(bindings)
        .build()
        .map_err(|err| map_narrative_error(err, command, format))
}

fn locale_coverage_to_json(cov: &NarrativeLocaleCoverage) -> JsonValue {
    JsonValue::object([
        ("locale_tag", JsonValue::string(&cov.locale_tag)),
        (
            "subtitle_exact_hits",
            JsonValue::usize(cov.subtitle_exact_hits),
        ),
        (
            "subtitle_fallbacks",
            JsonValue::usize(cov.subtitle_fallbacks),
        ),
        ("subtitle_missing", JsonValue::usize(cov.subtitle_missing)),
        ("total_lines", JsonValue::usize(cov.total_lines)),
        (
            "voiceover_exact_hits",
            JsonValue::usize(cov.voiceover_exact_hits),
        ),
        (
            "voiceover_fallbacks",
            JsonValue::usize(cov.voiceover_fallbacks),
        ),
        ("voiceover_missing", JsonValue::usize(cov.voiceover_missing)),
    ])
}

fn audit_finding_to_json(finding: &NarrativeAuditFinding) -> JsonValue {
    JsonValue::object([
        (
            "asset_path",
            finding
                .asset_path
                .as_deref()
                .map_or(JsonValue::Null, JsonValue::string),
        ),
        ("detail", JsonValue::string(&finding.detail)),
        ("kind", JsonValue::string(finding.kind.as_str())),
        (
            "line_key",
            finding
                .line_key
                .as_deref()
                .map_or(JsonValue::Null, JsonValue::string),
        ),
        (
            "locale_tag",
            finding
                .locale_tag
                .as_deref()
                .map_or(JsonValue::Null, JsonValue::string),
        ),
        ("severity", JsonValue::string(finding.severity.as_str())),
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

fn subtitle_cue_to_json(cue: &SubtitleCue) -> JsonValue {
    JsonValue::object([
        ("end_ms", JsonValue::U64(u64::from(cue.end_ms))),
        ("start_ms", JsonValue::U64(u64::from(cue.start_ms))),
        ("subtitle_key", JsonValue::string(&cue.subtitle_key)),
    ])
}

fn lip_sync_cue_to_json(cue: &LipSyncCue) -> JsonValue {
    JsonValue::object([
        ("at_ms", JsonValue::U64(u64::from(cue.at_ms))),
        ("duration_ms", JsonValue::U64(u64::from(cue.duration_ms))),
        ("viseme", JsonValue::string(cue.viseme.as_str())),
        (
            "weight_permille",
            JsonValue::U64(u64::from(cue.weight_permille)),
        ),
    ])
}

fn resolve_entry_to_json(entry: &NarrativeMediaResolveEntry) -> JsonValue {
    let req_chain: Vec<JsonValue> = entry
        .requested_chain
        .iter()
        .map(JsonValue::string)
        .collect();
    if let Some(res) = &entry.resolution {
        let sub_cues: Vec<JsonValue> = res.subtitle_cues.iter().map(subtitle_cue_to_json).collect();
        let lip_cues: Vec<JsonValue> = res.lip_sync_cues.iter().map(lip_sync_cue_to_json).collect();
        JsonValue::object([
            ("line_key", JsonValue::string(&entry.line_key)),
            ("lip_sync_cues", JsonValue::Array(lip_cues)),
            ("missing", JsonValue::Bool(false)),
            ("missing_reason", JsonValue::Null),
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
            (
                "scene_id",
                res.scene_id
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "speaker_id",
                res.speaker_id
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            ("subtitle_cues", JsonValue::Array(sub_cues)),
            (
                "subtitle_fallback_depth",
                res.subtitle_fallback_depth
                    .map_or(JsonValue::Null, JsonValue::usize),
            ),
            (
                "subtitle_hit_default_locale",
                JsonValue::Bool(res.subtitle_hit_default_locale),
            ),
            (
                "subtitle_key",
                res.subtitle_key
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "subtitle_matched_locale",
                res.subtitle_matched_locale
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "subtitle_origin",
                res.subtitle_origin
                    .as_ref()
                    .map_or(JsonValue::Null, mount_origin_to_json),
            ),
            (
                "subtitle_used_spec_default",
                JsonValue::Bool(res.subtitle_used_spec_default),
            ),
            (
                "voiceover_audio_path",
                res.voiceover_audio_path
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "voiceover_blake3_hex",
                res.voiceover_blake3_hex
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "voiceover_byte_size",
                JsonValue::U64(res.voiceover_byte_size),
            ),
            (
                "voiceover_duration_ms",
                JsonValue::U64(u64::from(res.voiceover_duration_ms)),
            ),
            (
                "voiceover_fallback_depth",
                res.voiceover_fallback_depth
                    .map_or(JsonValue::Null, JsonValue::usize),
            ),
            (
                "voiceover_hit_default_locale",
                JsonValue::Bool(res.voiceover_hit_default_locale),
            ),
            (
                "voiceover_matched_locale",
                res.voiceover_matched_locale
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "voiceover_origin",
                res.voiceover_origin
                    .as_ref()
                    .map_or(JsonValue::Null, mount_origin_to_json),
            ),
        ])
    } else {
        JsonValue::object([
            ("line_key", JsonValue::string(&entry.line_key)),
            ("missing", JsonValue::Bool(true)),
            (
                "missing_reason",
                entry
                    .missing_reason
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            ("requested_chain", JsonValue::Array(req_chain)),
            (
                "requested_locale",
                JsonValue::string(&entry.requested_locale),
            ),
            ("subtitle_key", JsonValue::Null),
            ("voiceover_audio_path", JsonValue::Null),
        ])
    }
}

fn compute_audit_cli_report_digest(
    manifest_digest: &[u8; 32],
    report_digest: &[u8; 32],
    policy: NarrativeFallbackPolicy,
    treat_default_fallback_as_error: bool,
    treat_same_priority_conflict_as_error: bool,
    fail_on_warning: bool,
    strict: bool,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_MEDIA_AUDIT_CLI_DIGEST_DOMAIN);
    hasher.write_u64(NARRATIVE_MEDIA_AUDIT_CLI_JSON_SCHEMA_VERSION);
    hasher.write_bytes(manifest_digest);
    hasher.write_bytes(report_digest);
    write_len_prefixed_str(&mut hasher, policy.as_str());
    hasher.write_bytes(&[
        u8::from(treat_default_fallback_as_error),
        u8::from(treat_same_priority_conflict_as_error),
        u8::from(fail_on_warning),
        u8::from(strict),
    ]);
    hasher.finalize()
}

fn compute_resolve_cli_report_digest(
    manifest_digest: &[u8; 32],
    policy: NarrativeFallbackPolicy,
    entries: &[NarrativeMediaResolveEntry],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_MEDIA_RESOLVE_CLI_DIGEST_DOMAIN);
    hasher.write_u64(NARRATIVE_MEDIA_RESOLVE_CLI_JSON_SCHEMA_VERSION);
    hasher.write_bytes(manifest_digest);
    write_len_prefixed_str(&mut hasher, policy.as_str());
    hasher.write_u64(entries.len() as u64);
    for entry in entries {
        write_len_prefixed_str(&mut hasher, &entry.line_key);
        write_len_prefixed_str(&mut hasher, &entry.requested_locale);
        hasher.write_u64(entry.requested_chain.len() as u64);
        for loc in &entry.requested_chain {
            write_len_prefixed_str(&mut hasher, loc);
        }
        if let Some(res) = &entry.resolution {
            hasher.write_bytes(&[1]);
            hasher.write_bytes(&res.resolution_digest_blake3);
        } else {
            hasher.write_bytes(&[0]);
            if let Some(reason) = &entry.missing_reason {
                write_len_prefixed_str(&mut hasher, reason);
            } else {
                hasher.write_u64(0);
            }
        }
    }
    hasher.finalize()
}

fn write_len_prefixed_str(hasher: &mut Blake3Hasher, value: &str) {
    hasher.write_u64(value.len() as u64);
    hasher.write_bytes(value.as_bytes());
}

fn map_narrative_error(
    err: NarrativeMediaError,
    command: &str,
    format: NarrativeMediaAuditOutputFormat,
) -> HubError {
    match &err {
        NarrativeMediaError::InvalidVirtualPath { .. } => narrative_rejected_error(
            command,
            format,
            "NARRATIVE_MEDIA_INVALID_VIRTUAL_PATH",
            err.to_string(),
        ),
        NarrativeMediaError::ReservedPath { .. } => narrative_rejected_error(
            command,
            format,
            "NARRATIVE_MEDIA_RESERVED_PATH",
            err.to_string(),
        ),
        NarrativeMediaError::InvalidLineKey { .. } => narrative_rejected_error(
            command,
            format,
            "NARRATIVE_MEDIA_INVALID_LINE_KEY",
            err.to_string(),
        ),
        NarrativeMediaError::InvalidSceneId { .. } => narrative_rejected_error(
            command,
            format,
            "NARRATIVE_MEDIA_INVALID_SCENE_ID",
            err.to_string(),
        ),
        NarrativeMediaError::InvalidSubtitleKey { .. } => narrative_rejected_error(
            command,
            format,
            "NARRATIVE_MEDIA_INVALID_SUBTITLE_KEY",
            err.to_string(),
        ),
        NarrativeMediaError::InvalidMountId { .. } => narrative_rejected_error(
            command,
            format,
            "NARRATIVE_MEDIA_INVALID_MOUNT_ID",
            err.to_string(),
        ),
        NarrativeMediaError::InvalidDigestHex { .. } => narrative_rejected_error(
            command,
            format,
            "NARRATIVE_MEDIA_INVALID_DIGEST",
            err.to_string(),
        ),
        NarrativeMediaError::InvalidAudioBinding { .. } => narrative_rejected_error(
            command,
            format,
            "NARRATIVE_MEDIA_INVALID_AUDIO_BINDING",
            err.to_string(),
        ),
        NarrativeMediaError::DuplicateLineSpec { .. } => narrative_rejected_error(
            command,
            format,
            "NARRATIVE_MEDIA_DUPLICATE_LINE_SPEC",
            err.to_string(),
        ),
        NarrativeMediaError::DuplicateBindingEntry { .. } => narrative_rejected_error(
            command,
            format,
            "NARRATIVE_MEDIA_DUPLICATE_BINDING",
            err.to_string(),
        ),
        NarrativeMediaError::SelfDigestMismatch { .. } => narrative_rejected_error(
            command,
            format,
            "NARRATIVE_MEDIA_DIGEST_MISMATCH",
            err.to_string(),
        ),
        NarrativeMediaError::NonCanonicalOrder { .. } => narrative_rejected_error(
            command,
            format,
            "NARRATIVE_MEDIA_NON_CANONICAL_ORDER",
            err.to_string(),
        ),
        NarrativeMediaError::BindingNotFound { .. } => HubError::NarrativeMediaResolveMissing {
            code: "NARRATIVE_MEDIA_RESOLVE_MISSING",
            report: format_error_payload(
                command,
                format,
                EXIT_NARRATIVE_MEDIA_RESOLVE_MISSING,
                "NARRATIVE_MEDIA_RESOLVE_MISSING",
                &err.to_string(),
            ),
        },
        NarrativeMediaError::InvalidLocale { .. } => narrative_failed_error(
            command,
            format,
            "NARRATIVE_MEDIA_INVALID_LOCALE",
            err.to_string(),
        ),
        NarrativeMediaError::EmptyFallbackChain => narrative_failed_error(
            command,
            format,
            "NARRATIVE_MEDIA_EMPTY_FALLBACK_CHAIN",
            err.to_string(),
        ),
        NarrativeMediaError::UnsupportedSchemaVersion { .. } => narrative_failed_error(
            command,
            format,
            "NARRATIVE_MEDIA_SCHEMA_UNSUPPORTED",
            err.to_string(),
        ),
        NarrativeMediaError::SizeLimitExceeded { .. } => narrative_failed_error(
            command,
            format,
            "NARRATIVE_MEDIA_SIZE_LIMIT_EXCEEDED",
            err.to_string(),
        ),
        NarrativeMediaError::Deserialize { .. } => narrative_failed_error(
            command,
            format,
            "NARRATIVE_MEDIA_DESERIALIZE_FAILED",
            err.to_string(),
        ),
    }
}

fn narrative_rejected_error(
    command: &str,
    format: NarrativeMediaAuditOutputFormat,
    code: &'static str,
    message: String,
) -> HubError {
    HubError::NarrativeMediaAuditRejected {
        code,
        report: format_error_payload(
            command,
            format,
            EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED,
            code,
            &message,
        ),
    }
}

fn narrative_failed_error(
    command: &str,
    format: NarrativeMediaAuditOutputFormat,
    code: &'static str,
    message: String,
) -> HubError {
    HubError::NarrativeMediaAuditFailed {
        code,
        report: format_error_payload(
            command,
            format,
            EXIT_NARRATIVE_MEDIA_AUDIT_FAILED,
            code,
            &message,
        ),
    }
}

fn format_error_payload(
    command: &str,
    format: NarrativeMediaAuditOutputFormat,
    exit_code: u8,
    code: &'static str,
    message: &str,
) -> String {
    match format {
        NarrativeMediaAuditOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string(command)),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(NARRATIVE_MEDIA_AUDIT_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        NarrativeMediaAuditOutputFormat::Ron => {
            let mut out = String::with_capacity(160 + command.len() + message.len());
            out.push_str("NarrativeMediaAuditCliError(\n    command: \"");
            push_escaped_ron_str(command, &mut out);
            let _ = write!(
                out,
                "\",\n    status: \"failed\",\n    exit_code: {exit_code},\n    error_code: \"{code}\",\n    message: \""
            );
            push_escaped_ron_str(message, &mut out);
            out.push_str("\",\n)\n");
            out
        }
        NarrativeMediaAuditOutputFormat::Text => {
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
            narrative_media_audit_usage_text()
        ))
    })
}

fn parse_policy_str(raw: &str) -> Result<NarrativeFallbackPolicy, String> {
    match raw {
        "allow-fallback" | "allow_fallback" | "AllowFallback" => {
            Ok(NarrativeFallbackPolicy::AllowFallback)
        }
        "require-exact" | "require_exact" | "require-exact-locale" | "RequireExactLocale" => {
            Ok(NarrativeFallbackPolicy::RequireExactLocale)
        }
        "require-language"
        | "require_language"
        | "require-language-match"
        | "RequireLanguageMatch" => Ok(NarrativeFallbackPolicy::RequireLanguageMatch),
        other => Err(format!(
            "invalid policy `{other}` (expected `allow-fallback`, `require-exact`, or `require-language`)"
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

fn normalize_cli_locale(
    raw: &str,
    command: &str,
    format: NarrativeMediaAuditOutputFormat,
) -> Result<String, HubError> {
    normalize_locale_tag(raw).map_err(|err| {
        narrative_failed_error(
            command,
            format,
            "NARRATIVE_MEDIA_INVALID_LOCALE",
            format!("invalid locale tag `{raw}`: {err}"),
        )
    })
}

fn normalize_chain(
    chain: &[String],
    command: &str,
    format: NarrativeMediaAuditOutputFormat,
) -> Result<Vec<String>, HubError> {
    if chain.is_empty() {
        return Err(narrative_failed_error(
            command,
            format,
            "NARRATIVE_MEDIA_EMPTY_FALLBACK_CHAIN",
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

fn path_has_extension(path: &Path, expected: &str) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case(expected))
}

fn normalize_lf(input: &str) -> String {
    if !input.contains('\r') {
        return input.to_owned();
    }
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

fn push_escaped_ron_str(raw: &str, out: &mut String) {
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
}

fn write_ron_opt_str_field(out: &mut String, indent: &str, key: &str, value: Option<&str>) {
    out.push_str(indent);
    out.push_str(key);
    match value {
        Some(text) => {
            out.push_str(": Some(\"");
            push_escaped_ron_str(text, out);
            out.push_str("\"),\n");
        }
        None => out.push_str(": None,\n"),
    }
}

fn write_ron_opt_usize_field(out: &mut String, indent: &str, key: &str, value: Option<usize>) {
    match value {
        Some(v) => {
            let _ = writeln!(out, "{indent}{key}: Some({v}),");
        }
        None => {
            let _ = writeln!(out, "{indent}{key}: None,");
        }
    }
}

fn format_opt_usize_dash(value: Option<usize>) -> String {
    match value {
        Some(v) => v.to_string(),
        None => String::from("-"),
    }
}

fn read_utf8_file_limited(
    path: &Path,
    max_bytes: u64,
    command: &str,
    format: NarrativeMediaAuditOutputFormat,
) -> Result<String, HubError> {
    let meta = fs::metadata(path).map_err(|err| {
        narrative_failed_error(
            command,
            format,
            "NARRATIVE_MEDIA_IO_ERROR",
            format!("cannot read `{}`: {err}", normalize_display_path(path)),
        )
    })?;
    if meta.len() > max_bytes {
        return Err(narrative_failed_error(
            command,
            format,
            "NARRATIVE_MEDIA_FILE_TOO_LARGE",
            format!(
                "file `{}` size {} bytes exceeds maximum {max_bytes} bytes",
                normalize_display_path(path),
                meta.len()
            ),
        ));
    }
    let bytes = fs::read(path).map_err(|err| {
        narrative_failed_error(
            command,
            format,
            "NARRATIVE_MEDIA_IO_ERROR",
            format!("failed reading `{}`: {err}", normalize_display_path(path)),
        )
    })?;
    String::from_utf8(bytes).map_err(|err| {
        narrative_failed_error(
            command,
            format,
            "NARRATIVE_MEDIA_INVALID_UTF8",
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
    format: NarrativeMediaAuditOutputFormat,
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
        narrative_failed_error(
            command,
            format,
            "NARRATIVE_MEDIA_IO_ERROR",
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
        return Err(narrative_failed_error(
            command,
            format,
            "NARRATIVE_MEDIA_IO_ERROR",
            format!(
                "failed writing output `{}`: {err}",
                normalize_display_path(path)
            ),
        ));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(narrative_failed_error(
            command,
            format,
            "NARRATIVE_MEDIA_IO_ERROR",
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

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_assets::LipSyncViseme;

    fn sample_digest(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn sample_manifest() -> NarrativeMediaBundleManifest {
        let line = NarrativeLineSpec::new(
            "ch01.intro.greeting",
            "scene.ch01.intro",
            "dialogue.ch01.greeting",
        )
        .expect("line spec")
        .with_speaker_id("npc.elder");

        let en_binding = NarrativeMediaBindingEntry::new(
            "ch01.intro.greeting",
            "en-US",
            MountLayerOrigin {
                mount_id: String::from("base"),
                tier: MountLayerTier::Base,
                priority: 0,
            },
            Some(String::from("audio/vo/en-US/ch01_greeting.ogg")),
            Some(sample_digest(0xaa)),
            4096,
            2400,
            Some(String::from("dialogue.ch01.greeting")),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 2200,
                subtitle_key: String::from("dialogue.ch01.greeting"),
            }],
            vec![LipSyncCue {
                at_ms: 100,
                duration_ms: 300,
                viseme: LipSyncViseme::AA,
                weight_permille: 800,
            }],
        )
        .expect("en binding");

        NarrativeMediaBundleManifest::builder()
            .with_default_locale("en-US")
            .register_known_audio_asset("audio/vo/en-US/ch01_greeting.ogg")
            .register_line(line)
            .add_binding(en_binding)
            .build()
            .expect("build manifest")
    }

    #[test]
    fn parse_manifest_ron_json_and_crlf_match() {
        let manifest = sample_manifest();
        let ron_crlf = manifest
            .to_canonical_ron()
            .expect("ron")
            .replace('\n', "\r\n");
        let json_crlf = manifest.to_deterministic_json(true).replace('\n', "\r\n");

        let parsed_ron =
            parse_narrative_media_manifest_str(&ron_crlf).expect("parse RON CRLF manifest");
        let parsed_json =
            parse_narrative_media_manifest_str(&json_crlf).expect("parse JSON CRLF manifest");
        assert_eq!(parsed_ron, manifest);
        assert_eq!(parsed_json, manifest);
    }

    #[test]
    fn into_writers_clear_and_match_allocating_helpers() {
        let manifest = sample_manifest();
        let resolver = NarrativeMediaResolver::new(&manifest);
        let audit_report = resolver
            .audit(&NarrativeAuditOptions::default())
            .expect("audit");
        let cli_audit = NarrativeMediaAuditCliReport {
            schema_version: NARRATIVE_MEDIA_AUDIT_CLI_JSON_SCHEMA_VERSION,
            manifest_digest_blake3: manifest.manifest_digest_blake3,
            report_digest_blake3: audit_report.report_digest_blake3,
            cli_report_digest_blake3: compute_audit_cli_report_digest(
                &manifest.manifest_digest_blake3,
                &audit_report.report_digest_blake3,
                NarrativeFallbackPolicy::AllowFallback,
                false,
                false,
                false,
                false,
            ),
            policy: NarrativeFallbackPolicy::AllowFallback,
            treat_default_fallback_as_error: false,
            treat_same_priority_conflict_as_error: false,
            fail_on_warning: false,
            strict: false,
            total_voiceover_exact_hits: 1,
            total_voiceover_fallbacks: 0,
            total_voiceover_missing: 0,
            total_subtitle_exact_hits: 1,
            total_subtitle_fallbacks: 0,
            total_subtitle_missing: 0,
            audit_report,
        };

        let mut buf = String::from("stale-buffer-content");
        cli_audit.to_plain_text_into(&mut buf);
        assert_eq!(buf, cli_audit.to_plain_text());

        cli_audit.to_deterministic_json_into(&mut buf);
        assert_eq!(buf, cli_audit.to_deterministic_json());

        cli_audit.to_canonical_ron_into(&mut buf).expect("ron into");
        assert_eq!(buf, cli_audit.to_canonical_ron().expect("ron"));
    }
}
