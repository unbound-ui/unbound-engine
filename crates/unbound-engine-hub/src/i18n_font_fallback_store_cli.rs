use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_assets::normalize_locale_tag;
use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_I18N_FONT_FALLBACK_STORE_CORRUPTED, EXIT_I18N_FONT_FALLBACK_STORE_FAILED,
    EXIT_I18N_FONT_FALLBACK_STORE_NOT_FOUND, EXIT_OK, HubError,
};

pub const I18N_FONT_FALLBACK_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const I18N_FONT_FALLBACK_SCHEMA_VERSION: u32 = 1;
pub const I18N_FONT_FALLBACK_STORE_DIR_NAME: &str = "i18n_font_fallback_policies";
pub const I18N_FONT_FALLBACK_ACTIVE_FILE_NAME: &str = "active_font_fallback_policy.ron";
pub const I18N_FONT_FALLBACK_HISTORY_DIR_NAME: &str = "history";
pub const I18N_FONT_FALLBACK_QUARANTINE_DIR_NAME: &str = "quarantine";
pub const I18N_FONT_FALLBACK_FILE_EXTENSION: &str = ".font_fallback.ron";
pub const I18N_FONT_FALLBACK_BACKUP_SUFFIX: &str = ".bak";
pub const I18N_FONT_FALLBACK_TEMP_SUFFIX: &str = ".tmp";
pub const I18N_FONT_FALLBACK_QUARANTINE_SUFFIX: &str = ".quarantine";

pub const I18N_FONT_FALLBACK_POLICY_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-font-fallback-policy:v1\0";
pub const I18N_FONT_FALLBACK_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-font-fallback-snapshot:v1\0";
pub const I18N_FONT_FALLBACK_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-font-fallback-diff:v1\0";
pub const I18N_FONT_FALLBACK_CLI_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:i18n-font-fallback-store-cli:v1\0";

pub const I18N_FONT_FALLBACK_MAX_LOCALES: usize = 256;
pub const I18N_FONT_FALLBACK_MAX_CHAIN_LEN: usize = 32;
pub const I18N_FONT_FALLBACK_MAX_DIAGNOSTICS: usize = 4096;
pub const I18N_FONT_FALLBACK_DEFAULT_MAX_HISTORY: usize = 16;
pub const I18N_FONT_FALLBACK_MAX_HISTORY_LIMIT: usize = 256;
pub const I18N_FONT_FALLBACK_DEFAULT_MAX_QUARANTINE: usize = 32;
pub const I18N_FONT_FALLBACK_MAX_QUARANTINE_LIMIT: usize = 256;
pub const I18N_FONT_FALLBACK_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
pub const I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE: u32 = 10_000;
pub const I18N_FONT_FALLBACK_MIN_WEIGHT_CLASS: u16 = 100;
pub const I18N_FONT_FALLBACK_MAX_WEIGHT_CLASS: u16 = 900;
pub const I18N_FONT_FALLBACK_MIN_SIZE_ADJUST_BPS: u32 = 5_000;
pub const I18N_FONT_FALLBACK_MAX_SIZE_ADJUST_BPS: u32 = 20_000;
pub const MAX_I18N_FONT_FALLBACK_RON_DEPTH: usize = 64;

const MAX_FONT_FAMILY_LEN: usize = 128;
const MAX_VIRTUAL_PATH_LEN: usize = 512;
const MAX_SAMPLE_MISSING_CODEPOINTS: usize = 64;
const MAX_RESOLVED_BY_FONTS: usize = 32;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const DIGEST_HEX_LEN: usize = 64;
const RESERVED_VIRTUAL_PATH_PREFIXES: &[&str] = &["engine/internal/", "crash-bundle/", "meta/"];

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nFontFallbackStoreOutputFormat {
    Text,
    Json,
    Ron,
}

impl I18nFontFallbackStoreOutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "ron" => Ok(Self::Ron),
            other => Err(format!(
                "unsupported output format `{other}` (expected `text`, `json`, or `ron`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nFontFallbackStoreIntegrityStatus {
    Healthy,
    Empty,
    Corrupted,
}

impl I18nFontFallbackStoreIntegrityStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Empty => "empty",
            Self::Corrupted => "corrupted",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackScriptProfile {
    Latin,
    Cjk,
    Rtl,
    Emoji,
    Cyrillic,
    Devanagari,
    Symbol,
}

impl I18nFontFallbackScriptProfile {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Latin => "Latin",
            Self::Cjk => "Cjk",
            Self::Rtl => "Rtl",
            Self::Emoji => "Emoji",
            Self::Cyrillic => "Cyrillic",
            Self::Devanagari => "Devanagari",
            Self::Symbol => "Symbol",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Latin" => Ok(Self::Latin),
            "Cjk" => Ok(Self::Cjk),
            "Rtl" => Ok(Self::Rtl),
            "Emoji" => Ok(Self::Emoji),
            "Cyrillic" => Ok(Self::Cyrillic),
            "Devanagari" => Ok(Self::Devanagari),
            "Symbol" => Ok(Self::Symbol),
            other => Err(format!("unknown I18nFontScriptProfile `{other}`")),
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Latin => 1,
            Self::Cjk => 2,
            Self::Rtl => 3,
            Self::Emoji => 4,
            Self::Cyrillic => 5,
            Self::Devanagari => 6,
            Self::Symbol => 7,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackRole {
    Primary,
    ScriptFallback,
    EmojiFallback,
    LastResort,
}

impl I18nFontFallbackRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "Primary",
            Self::ScriptFallback => "ScriptFallback",
            Self::EmojiFallback => "EmojiFallback",
            Self::LastResort => "LastResort",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Primary" => Ok(Self::Primary),
            "ScriptFallback" => Ok(Self::ScriptFallback),
            "EmojiFallback" => Ok(Self::EmojiFallback),
            "LastResort" => Ok(Self::LastResort),
            other => Err(format!("unknown I18nFontFallbackRole `{other}`")),
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Primary => 1,
            Self::ScriptFallback => 2,
            Self::EmojiFallback => 3,
            Self::LastResort => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackCoverageStatus {
    Full,
    Degraded,
    MissingRequired,
}

impl I18nFontFallbackCoverageStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "Full",
            Self::Degraded => "Degraded",
            Self::MissingRequired => "MissingRequired",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Full" => Ok(Self::Full),
            "Degraded" => Ok(Self::Degraded),
            "MissingRequired" => Ok(Self::MissingRequired),
            other => Err(format!("unknown I18nGlyphCoverageStatus `{other}`")),
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Full => 1,
            Self::Degraded => 2,
            Self::MissingRequired => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackDiffKind {
    Added,
    Removed,
    Modified,
}

impl I18nFontFallbackDiffKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackEntry {
    pub font_family: String,
    pub asset_virtual_path: String,
    pub script_profile: I18nFontFallbackScriptProfile,
    pub role: I18nFontFallbackRole,
    pub weight_class: u16,
    pub size_adjust_bps: u32,
    pub font_blake3_hex: String,
    pub glyph_count: u32,
}

impl I18nFontFallbackEntry {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        font_family: impl Into<String>,
        asset_virtual_path: impl AsRef<str>,
        script_profile: I18nFontFallbackScriptProfile,
        role: I18nFontFallbackRole,
        weight_class: u16,
        size_adjust_bps: u32,
        font_blake3_hex: impl Into<String>,
        glyph_count: u32,
    ) -> Result<Self, String> {
        let asset_virtual_path =
            validate_i18n_font_fallback_virtual_path(asset_virtual_path.as_ref())?;
        let entry = Self {
            font_family: font_family.into(),
            asset_virtual_path,
            script_profile,
            role,
            weight_class,
            size_adjust_bps,
            font_blake3_hex: font_blake3_hex.into(),
            glyph_count,
        };
        entry.validate()?;
        Ok(entry)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_font_family("font_family", &self.font_family)?;
        let norm_path = validate_i18n_font_fallback_virtual_path(&self.asset_virtual_path)?;
        if norm_path != self.asset_virtual_path {
            return Err(format!(
                "asset_virtual_path `{}` is not canonical (expected `{norm_path}`)",
                self.asset_virtual_path
            ));
        }
        if !(I18N_FONT_FALLBACK_MIN_WEIGHT_CLASS..=I18N_FONT_FALLBACK_MAX_WEIGHT_CLASS)
            .contains(&self.weight_class)
        {
            return Err(format!(
                "weight_class {} out of range {}..={}",
                self.weight_class,
                I18N_FONT_FALLBACK_MIN_WEIGHT_CLASS,
                I18N_FONT_FALLBACK_MAX_WEIGHT_CLASS
            ));
        }
        if !(I18N_FONT_FALLBACK_MIN_SIZE_ADJUST_BPS..=I18N_FONT_FALLBACK_MAX_SIZE_ADJUST_BPS)
            .contains(&self.size_adjust_bps)
        {
            return Err(format!(
                "size_adjust_bps {} out of range {}..={}",
                self.size_adjust_bps,
                I18N_FONT_FALLBACK_MIN_SIZE_ADJUST_BPS,
                I18N_FONT_FALLBACK_MAX_SIZE_ADJUST_BPS
            ));
        }
        validate_digest_hex("font_blake3_hex", &self.font_blake3_hex)?;
        if self.glyph_count == 0 {
            return Err(String::from("glyph_count must be >= 1"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleFontPolicy {
    pub locale_tag: String,
    pub primary_script: I18nFontFallbackScriptProfile,
    pub is_rtl: bool,
    pub min_acceptable_coverage_bps: u32,
    pub fallback_chain: Vec<I18nFontFallbackEntry>,
}

impl I18nLocaleFontPolicy {
    pub fn new(
        locale_tag: impl AsRef<str>,
        primary_script: I18nFontFallbackScriptProfile,
        is_rtl: bool,
        min_acceptable_coverage_bps: u32,
        fallback_chain: Vec<I18nFontFallbackEntry>,
    ) -> Result<Self, String> {
        let locale_tag = normalize_policy_locale("locale_tag", locale_tag.as_ref())?;
        let policy = Self {
            locale_tag,
            primary_script,
            is_rtl,
            min_acceptable_coverage_bps,
            fallback_chain,
        };
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), String> {
        let norm_locale = normalize_policy_locale("locale_tag", &self.locale_tag)?;
        if norm_locale != self.locale_tag {
            return Err(format!(
                "locale_tag `{}` is not canonical (expected `{norm_locale}`)",
                self.locale_tag
            ));
        }
        if self.min_acceptable_coverage_bps > I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE {
            return Err(format!(
                "min_acceptable_coverage_bps {} exceeds {}",
                self.min_acceptable_coverage_bps, I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE
            ));
        }
        if self.fallback_chain.is_empty() {
            return Err(String::from(
                "fallback_chain must contain at least 1 font entry",
            ));
        }
        if self.fallback_chain.len() > I18N_FONT_FALLBACK_MAX_CHAIN_LEN {
            return Err(format!(
                "fallback_chain length {} exceeds limit {I18N_FONT_FALLBACK_MAX_CHAIN_LEN}",
                self.fallback_chain.len()
            ));
        }
        let mut seen = BTreeSet::new();
        for entry in &self.fallback_chain {
            entry.validate()?;
            let key = (
                entry.font_family.as_str(),
                entry.asset_virtual_path.as_str(),
            );
            if !seen.insert(key) {
                return Err(format!(
                    "duplicate fallback entry (`{}`, `{}`) in locale `{}`",
                    entry.font_family, entry.asset_virtual_path, self.locale_tag
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlyphCoverageDiagnostic {
    pub locale_tag: String,
    pub script_profile: I18nFontFallbackScriptProfile,
    pub required_codepoints: u32,
    pub covered_codepoints: u32,
    pub missing_codepoints: u32,
    pub coverage_bps: u32,
    pub sample_missing_codepoints: BTreeSet<u32>,
    pub status: I18nFontFallbackCoverageStatus,
    pub resolved_by_fonts: Vec<String>,
}

impl I18nGlyphCoverageDiagnostic {
    pub fn new(
        locale_tag: impl AsRef<str>,
        script_profile: I18nFontFallbackScriptProfile,
        required_codepoints: u32,
        covered_codepoints: u32,
        sample_missing_codepoints: BTreeSet<u32>,
        status: I18nFontFallbackCoverageStatus,
        resolved_by_fonts: Vec<String>,
    ) -> Result<Self, String> {
        let locale_tag = normalize_policy_locale("locale_tag", locale_tag.as_ref())?;
        if covered_codepoints > required_codepoints {
            return Err(format!(
                "covered_codepoints ({covered_codepoints}) exceeds required_codepoints ({required_codepoints})"
            ));
        }
        let missing_codepoints = required_codepoints - covered_codepoints;
        let coverage_bps =
            compute_i18n_font_glyph_coverage_bps(covered_codepoints, required_codepoints);
        let diagnostic = Self {
            locale_tag,
            script_profile,
            required_codepoints,
            covered_codepoints,
            missing_codepoints,
            coverage_bps,
            sample_missing_codepoints,
            status,
            resolved_by_fonts,
        };
        diagnostic.validate()?;
        Ok(diagnostic)
    }

    pub fn validate(&self) -> Result<(), String> {
        let norm_locale = normalize_policy_locale("locale_tag", &self.locale_tag)?;
        if norm_locale != self.locale_tag {
            return Err(format!(
                "locale_tag `{}` is not canonical (expected `{norm_locale}`)",
                self.locale_tag
            ));
        }
        if self.covered_codepoints > self.required_codepoints {
            return Err(format!(
                "covered_codepoints ({}) exceeds required_codepoints ({})",
                self.covered_codepoints, self.required_codepoints
            ));
        }
        let expected_missing = self.required_codepoints - self.covered_codepoints;
        if self.missing_codepoints != expected_missing {
            return Err(format!(
                "missing_codepoints ({}) does not equal required - covered ({expected_missing})",
                self.missing_codepoints
            ));
        }
        let expected_bps =
            compute_i18n_font_glyph_coverage_bps(self.covered_codepoints, self.required_codepoints);
        if self.coverage_bps != expected_bps {
            return Err(format!(
                "coverage_bps ({}) does not match computed {expected_bps}",
                self.coverage_bps
            ));
        }
        if self.status == I18nFontFallbackCoverageStatus::Full && self.missing_codepoints > 0 {
            return Err(String::from("status is Full but missing_codepoints > 0"));
        }
        if self.sample_missing_codepoints.len() > MAX_SAMPLE_MISSING_CODEPOINTS {
            return Err(format!(
                "sample_missing_codepoints length {} exceeds limit {MAX_SAMPLE_MISSING_CODEPOINTS}",
                self.sample_missing_codepoints.len()
            ));
        }
        if self.missing_codepoints == 0 && !self.sample_missing_codepoints.is_empty() {
            return Err(String::from(
                "sample_missing_codepoints must be empty when missing_codepoints == 0",
            ));
        }
        for &cp in &self.sample_missing_codepoints {
            if char::from_u32(cp).is_none() {
                return Err(format!("invalid Unicode scalar value 0x{cp:X}"));
            }
        }
        if self.resolved_by_fonts.len() > MAX_RESOLVED_BY_FONTS {
            return Err(format!(
                "resolved_by_fonts length {} exceeds limit {MAX_RESOLVED_BY_FONTS}",
                self.resolved_by_fonts.len()
            ));
        }
        let mut seen_fonts = BTreeSet::new();
        for family in &self.resolved_by_fonts {
            validate_font_family("resolved_by_fonts", family)?;
            if !seen_fonts.insert(family.as_str()) {
                return Err(format!(
                    "duplicate font family `{family}` in resolved_by_fonts"
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackPolicySnapshot {
    pub schema_version: u32,
    pub snapshot_seq: u64,
    pub default_locale: String,
    pub locale_policies: BTreeMap<String, I18nLocaleFontPolicy>,
    pub coverage_diagnostics: Vec<I18nGlyphCoverageDiagnostic>,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
    pub policy_blake3_hex: String,
    pub content_blake3_hex: String,
}

impl I18nFontFallbackPolicySnapshot {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        snapshot_seq: u64,
        default_locale: impl AsRef<str>,
        locale_policies: BTreeMap<String, I18nLocaleFontPolicy>,
        mut coverage_diagnostics: Vec<I18nGlyphCoverageDiagnostic>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        let default_locale = normalize_policy_locale("default_locale", default_locale.as_ref())?;
        coverage_diagnostics.sort_by(|a, b| {
            a.locale_tag
                .cmp(&b.locale_tag)
                .then_with(|| a.script_profile.cmp(&b.script_profile))
        });
        let mut snapshot = Self {
            schema_version: I18N_FONT_FALLBACK_SCHEMA_VERSION,
            snapshot_seq,
            default_locale,
            locale_policies,
            coverage_diagnostics,
            tags,
            metadata,
            policy_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.validate_fields()?;
        snapshot.policy_blake3_hex = snapshot.compute_policy_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        Ok(snapshot)
    }

    pub fn validate(&self) -> Result<(), String> {
        self.validate_fields()?;
        validate_digest_hex("policy_blake3_hex", &self.policy_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        let expected_policy = self.compute_policy_blake3_hex();
        if self.policy_blake3_hex != expected_policy {
            return Err(format!(
                "snapshot seq {} policy_blake3_hex mismatch: expected `{expected_policy}`, found `{}`",
                self.snapshot_seq, self.policy_blake3_hex
            ));
        }

        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(format!(
                "snapshot seq {} content_blake3_hex mismatch: expected `{expected_content}`, found `{}`",
                self.snapshot_seq, self.content_blake3_hex
            ));
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.schema_version != I18N_FONT_FALLBACK_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version {} (expected {I18N_FONT_FALLBACK_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if self.snapshot_seq == 0 {
            return Err(String::from("snapshot_seq must be >= 1"));
        }
        let norm_default = normalize_policy_locale("default_locale", &self.default_locale)?;
        if norm_default != self.default_locale {
            return Err(format!(
                "default_locale `{}` is not canonical (expected `{norm_default}`)",
                self.default_locale
            ));
        }
        if self.locale_policies.len() > I18N_FONT_FALLBACK_MAX_LOCALES {
            return Err(format!(
                "locale_policies count {} exceeds limit {I18N_FONT_FALLBACK_MAX_LOCALES}",
                self.locale_policies.len()
            ));
        }
        for (key, policy) in &self.locale_policies {
            policy.validate()?;
            if key != &policy.locale_tag {
                return Err(format!(
                    "locale_policies key `{key}` does not match policy.locale_tag `{}`",
                    policy.locale_tag
                ));
            }
        }
        if self.coverage_diagnostics.len() > I18N_FONT_FALLBACK_MAX_DIAGNOSTICS {
            return Err(format!(
                "coverage_diagnostics count {} exceeds limit {I18N_FONT_FALLBACK_MAX_DIAGNOSTICS}",
                self.coverage_diagnostics.len()
            ));
        }
        for (idx, diag) in self.coverage_diagnostics.iter().enumerate() {
            diag.validate()?;
            if idx > 0 {
                let prev = &self.coverage_diagnostics[idx - 1];
                let prev_key = (prev.locale_tag.as_str(), prev.script_profile);
                let cur_key = (diag.locale_tag.as_str(), diag.script_profile);
                match prev_key.cmp(&cur_key) {
                    std::cmp::Ordering::Less => {}
                    std::cmp::Ordering::Equal => {
                        return Err(format!(
                            "duplicate coverage diagnostic for `{}[{}]`",
                            diag.locale_tag,
                            diag.script_profile.as_str()
                        ));
                    }
                    std::cmp::Ordering::Greater => {
                        return Err(format!(
                            "coverage_diagnostics not in canonical order: `{}[{}]` follows `{}[{}]`",
                            diag.locale_tag,
                            diag.script_profile.as_str(),
                            prev.locale_tag,
                            prev.script_profile.as_str()
                        ));
                    }
                }
            }
        }
        validate_tags(&self.tags)?;
        validate_metadata(&self.metadata)?;
        Ok(())
    }

    #[must_use]
    pub fn compute_policy_blake3_hex(&self) -> String {
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(I18N_FONT_FALLBACK_POLICY_DIGEST_DOMAIN);
        encode_str(&mut scratch, &self.default_locale);

        encode_len(&mut scratch, self.locale_policies.len());
        for (locale_key, policy) in &self.locale_policies {
            encode_str(&mut scratch, locale_key);
            encode_locale_policy(&mut scratch, policy);
        }

        encode_len(&mut scratch, self.coverage_diagnostics.len());
        for diag in &self.coverage_diagnostics {
            encode_coverage_diagnostic(&mut scratch, diag);
        }

        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&scratch);
        hash_to_hex(&hasher.finalize())
    }

    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let policy_hex = self.compute_policy_blake3_hex();
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(I18N_FONT_FALLBACK_SNAPSHOT_DIGEST_DOMAIN);
        encode_u32(&mut scratch, self.schema_version);
        encode_u64(&mut scratch, self.snapshot_seq);
        encode_str(&mut scratch, &self.default_locale);
        encode_str(&mut scratch, &policy_hex);

        encode_len(&mut scratch, self.tags.len());
        for tag in &self.tags {
            encode_str(&mut scratch, tag);
        }

        encode_len(&mut scratch, self.metadata.len());
        for (k, v) in &self.metadata {
            encode_str(&mut scratch, k);
            encode_str(&mut scratch, v);
        }

        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&scratch);
        hash_to_hex(&hasher.finalize())
    }

    #[must_use]
    pub fn min_coverage_bps(&self) -> u32 {
        self.coverage_diagnostics
            .iter()
            .map(|d| d.coverage_bps)
            .min()
            .unwrap_or(I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE)
    }

    #[must_use]
    pub fn total_fallback_entries(&self) -> usize {
        self.locale_policies
            .values()
            .map(|p| p.fallback_chain.len())
            .sum()
    }

    #[must_use]
    pub fn missing_required_count(&self) -> usize {
        self.coverage_diagnostics
            .iter()
            .filter(|d| d.status == I18nFontFallbackCoverageStatus::MissingRequired)
            .count()
    }

    #[must_use]
    pub fn summary(&self) -> I18nFontFallbackSnapshotSummary {
        I18nFontFallbackSnapshotSummary {
            snapshot_seq: self.snapshot_seq,
            default_locale: self.default_locale.clone(),
            locale_count: self.locale_policies.len(),
            total_fallback_entries: self.total_fallback_entries(),
            diagnostic_count: self.coverage_diagnostics.len(),
            min_coverage_bps: self.min_coverage_bps(),
            missing_required_count: self.missing_required_count(),
            policy_blake3_hex: self.policy_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(1024);
        out.push_str("(\n");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(out, "    snapshot_seq: {},", self.snapshot_seq);
        out.push_str("    default_locale: ");
        write_escaped_string(&mut out, &self.default_locale);
        out.push_str(",\n");

        out.push_str("    locale_policies: ");
        if self.locale_policies.is_empty() {
            out.push_str("{},\n");
        } else {
            out.push_str("{\n");
            for (locale, policy) in &self.locale_policies {
                out.push_str("        ");
                write_escaped_string(&mut out, locale);
                out.push_str(": (\n");
                out.push_str("            locale_tag: ");
                write_escaped_string(&mut out, &policy.locale_tag);
                out.push_str(",\n");
                let _ = writeln!(
                    out,
                    "            primary_script: {},",
                    policy.primary_script.as_str()
                );
                let _ = writeln!(out, "            is_rtl: {},", policy.is_rtl);
                let _ = writeln!(
                    out,
                    "            min_acceptable_coverage_bps: {},",
                    policy.min_acceptable_coverage_bps
                );
                out.push_str("            fallback_chain: [\n");
                for entry in &policy.fallback_chain {
                    out.push_str("                (\n");
                    out.push_str("                    font_family: ");
                    write_escaped_string(&mut out, &entry.font_family);
                    out.push_str(",\n");
                    out.push_str("                    asset_virtual_path: ");
                    write_escaped_string(&mut out, &entry.asset_virtual_path);
                    out.push_str(",\n");
                    let _ = writeln!(
                        out,
                        "                    script_profile: {},",
                        entry.script_profile.as_str()
                    );
                    let _ = writeln!(out, "                    role: {},", entry.role.as_str());
                    let _ = writeln!(
                        out,
                        "                    weight_class: {},",
                        entry.weight_class
                    );
                    let _ = writeln!(
                        out,
                        "                    size_adjust_bps: {},",
                        entry.size_adjust_bps
                    );
                    out.push_str("                    font_blake3_hex: ");
                    write_escaped_string(&mut out, &entry.font_blake3_hex);
                    out.push_str(",\n");
                    let _ = writeln!(
                        out,
                        "                    glyph_count: {},",
                        entry.glyph_count
                    );
                    out.push_str("                ),\n");
                }
                out.push_str("            ],\n");
                out.push_str("        ),\n");
            }
            out.push_str("    },\n");
        }

        out.push_str("    coverage_diagnostics: ");
        if self.coverage_diagnostics.is_empty() {
            out.push_str("[],\n");
        } else {
            out.push_str("[\n");
            for diag in &self.coverage_diagnostics {
                out.push_str("        (\n");
                out.push_str("            locale_tag: ");
                write_escaped_string(&mut out, &diag.locale_tag);
                out.push_str(",\n");
                let _ = writeln!(
                    out,
                    "            script_profile: {},",
                    diag.script_profile.as_str()
                );
                let _ = writeln!(
                    out,
                    "            required_codepoints: {},",
                    diag.required_codepoints
                );
                let _ = writeln!(
                    out,
                    "            covered_codepoints: {},",
                    diag.covered_codepoints
                );
                let _ = writeln!(
                    out,
                    "            missing_codepoints: {},",
                    diag.missing_codepoints
                );
                let _ = writeln!(out, "            coverage_bps: {},", diag.coverage_bps);
                out.push_str("            sample_missing_codepoints: [");
                for (idx, cp) in diag.sample_missing_codepoints.iter().enumerate() {
                    if idx > 0 {
                        out.push_str(", ");
                    }
                    let _ = write!(out, "{cp}");
                }
                out.push_str("],\n");
                let _ = writeln!(out, "            status: {},", diag.status.as_str());
                write_ron_string_slice(&mut out, "resolved_by_fonts", &diag.resolved_by_fonts, 12);
                out.push_str("        ),\n");
            }
            out.push_str("    ],\n");
        }

        write_ron_string_set(&mut out, "tags", &self.tags, 4);
        write_ron_string_map(&mut out, "metadata", &self.metadata, 4);
        out.push_str("    policy_blake3_hex: ");
        write_escaped_string(&mut out, &self.policy_blake3_hex);
        out.push_str(",\n");
        out.push_str("    content_blake3_hex: ");
        write_escaped_string(&mut out, &self.content_blake3_hex);
        out.push_str(",\n");
        out.push_str(")\n");
        out
    }

    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        let mut policies = BTreeMap::new();
        for (locale, policy) in &self.locale_policies {
            let chain = policy
                .fallback_chain
                .iter()
                .map(|entry| {
                    JsonValue::object([
                        (
                            "asset_virtual_path",
                            JsonValue::string(&entry.asset_virtual_path),
                        ),
                        ("font_blake3_hex", JsonValue::string(&entry.font_blake3_hex)),
                        ("font_family", JsonValue::string(&entry.font_family)),
                        ("glyph_count", JsonValue::U64(u64::from(entry.glyph_count))),
                        ("role", JsonValue::string(entry.role.as_str())),
                        (
                            "script_profile",
                            JsonValue::string(entry.script_profile.as_str()),
                        ),
                        (
                            "size_adjust_bps",
                            JsonValue::U64(u64::from(entry.size_adjust_bps)),
                        ),
                        (
                            "weight_class",
                            JsonValue::U64(u64::from(entry.weight_class)),
                        ),
                    ])
                })
                .collect();
            policies.insert(
                locale.clone(),
                JsonValue::object([
                    ("fallback_chain", JsonValue::Array(chain)),
                    ("is_rtl", JsonValue::Bool(policy.is_rtl)),
                    ("locale_tag", JsonValue::string(&policy.locale_tag)),
                    (
                        "min_acceptable_coverage_bps",
                        JsonValue::U64(u64::from(policy.min_acceptable_coverage_bps)),
                    ),
                    (
                        "primary_script",
                        JsonValue::string(policy.primary_script.as_str()),
                    ),
                ]),
            );
        }

        let diags = self
            .coverage_diagnostics
            .iter()
            .map(|diag| {
                JsonValue::object([
                    ("coverage_bps", JsonValue::U64(u64::from(diag.coverage_bps))),
                    (
                        "covered_codepoints",
                        JsonValue::U64(u64::from(diag.covered_codepoints)),
                    ),
                    ("locale_tag", JsonValue::string(&diag.locale_tag)),
                    (
                        "missing_codepoints",
                        JsonValue::U64(u64::from(diag.missing_codepoints)),
                    ),
                    (
                        "required_codepoints",
                        JsonValue::U64(u64::from(diag.required_codepoints)),
                    ),
                    (
                        "resolved_by_fonts",
                        JsonValue::Array(
                            diag.resolved_by_fonts
                                .iter()
                                .map(JsonValue::string)
                                .collect(),
                        ),
                    ),
                    (
                        "sample_missing_codepoints",
                        JsonValue::Array(
                            diag.sample_missing_codepoints
                                .iter()
                                .map(|&cp| JsonValue::U64(u64::from(cp)))
                                .collect(),
                        ),
                    ),
                    (
                        "script_profile",
                        JsonValue::string(diag.script_profile.as_str()),
                    ),
                    ("status", JsonValue::string(diag.status.as_str())),
                ])
            })
            .collect();

        let mut meta = BTreeMap::new();
        for (k, v) in &self.metadata {
            meta.insert(k.clone(), JsonValue::string(v));
        }

        let root = JsonValue::object([
            (
                "content_blake3_hex",
                JsonValue::string(&self.content_blake3_hex),
            ),
            ("coverage_diagnostics", JsonValue::Array(diags)),
            ("default_locale", JsonValue::string(&self.default_locale)),
            ("locale_policies", JsonValue::Object(policies)),
            ("metadata", JsonValue::Object(meta)),
            (
                "policy_blake3_hex",
                JsonValue::string(&self.policy_blake3_hex),
            ),
            (
                "schema_version",
                JsonValue::U64(u64::from(self.schema_version)),
            ),
            ("snapshot_seq", JsonValue::U64(self.snapshot_seq)),
            (
                "tags",
                JsonValue::Array(self.tags.iter().map(JsonValue::string).collect()),
            ),
        ]);
        let mut rendered = root.to_pretty_string();
        if !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        rendered
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackSnapshotSummary {
    pub snapshot_seq: u64,
    pub default_locale: String,
    pub locale_count: usize,
    pub total_fallback_entries: usize,
    pub diagnostic_count: usize,
    pub min_coverage_bps: u32,
    pub missing_required_count: usize,
    pub policy_blake3_hex: String,
    pub content_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleFontPolicyDiff {
    pub locale_tag: String,
    pub kind: I18nFontFallbackDiffKind,
    pub before: Option<I18nLocaleFontPolicy>,
    pub after: Option<I18nLocaleFontPolicy>,
    pub added_fonts: BTreeSet<String>,
    pub removed_fonts: BTreeSet<String>,
    pub reordered: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlyphCoverageDiff {
    pub locale_tag: String,
    pub script_profile: I18nFontFallbackScriptProfile,
    pub kind: I18nFontFallbackDiffKind,
    pub before: Option<I18nGlyphCoverageDiagnostic>,
    pub after: Option<I18nGlyphCoverageDiagnostic>,
    pub covered_codepoints_delta: i64,
    pub missing_codepoints_delta: i64,
    pub coverage_bps_delta: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackPolicyDiff {
    pub from_seq: u64,
    pub to_seq: u64,
    pub from_policy_blake3_hex: String,
    pub to_policy_blake3_hex: String,
    pub added_locale_count: usize,
    pub removed_locale_count: usize,
    pub modified_locale_count: usize,
    pub unchanged_locale_count: usize,
    pub locale_policy_diffs: Vec<I18nLocaleFontPolicyDiff>,
    pub coverage_diffs: Vec<I18nGlyphCoverageDiff>,
    pub diff_blake3_hex: String,
}

impl I18nFontFallbackPolicyDiff {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.locale_policy_diffs.is_empty() && self.coverage_diffs.is_empty()
    }

    #[must_use]
    pub fn has_coverage_regression(&self) -> bool {
        self.coverage_diffs
            .iter()
            .any(|d| d.coverage_bps_delta < 0 || d.missing_codepoints_delta > 0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackStoreHistoryItem {
    pub sequence: u64,
    pub file_name: String,
    pub valid: bool,
    pub summary: Option<I18nFontFallbackSnapshotSummary>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackStoreInspectOptions {
    pub store_dir: PathBuf,
    pub format: I18nFontFallbackStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackStoreVerifyOptions {
    pub store_dir: PathBuf,
    pub strict: bool,
    pub target_seq: Option<u64>,
    pub format: I18nFontFallbackStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackStoreDiffOptions {
    pub store_dir: PathBuf,
    pub from_seq: u64,
    pub to_seq: u64,
    pub fail_on_change: bool,
    pub fail_on_coverage_regression: bool,
    pub format: I18nFontFallbackStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackStoreAuditOptions {
    pub store_dir: PathBuf,
    pub min_coverage_bps: Option<u32>,
    pub fail_on_missing_required: bool,
    pub format: I18nFontFallbackStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackStorePruneOptions {
    pub store_dir: PathBuf,
    pub max_history: usize,
    pub max_quarantine: usize,
    pub clean_tmp: bool,
    pub dry_run: bool,
    pub format: I18nFontFallbackStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackStoreInspectReport {
    pub store_dir: String,
    pub integrity_status: I18nFontFallbackStoreIntegrityStatus,
    pub active_exists: bool,
    pub active_valid: bool,
    pub active_summary: Option<I18nFontFallbackSnapshotSummary>,
    pub active_error: Option<String>,
    pub backup_exists: bool,
    pub backup_valid: bool,
    pub backup_error: Option<String>,
    pub history_items: Vec<I18nFontFallbackStoreHistoryItem>,
    pub quarantine_files: Vec<String>,
    pub stale_tmp_files: Vec<String>,
    pub issues: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackStoreVerifyReport {
    pub store_dir: String,
    pub strict: bool,
    pub target_seq: Option<u64>,
    pub verified: bool,
    pub integrity_status: I18nFontFallbackStoreIntegrityStatus,
    pub checked_file_count: usize,
    pub valid_file_count: usize,
    pub failed_file_count: usize,
    pub active_summary: Option<I18nFontFallbackSnapshotSummary>,
    pub issues: Vec<String>,
    pub warnings: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackStoreDiffReport {
    pub store_dir: String,
    pub fail_on_change: bool,
    pub fail_on_coverage_regression: bool,
    pub changed: bool,
    pub coverage_regressed: bool,
    pub diff: I18nFontFallbackPolicyDiff,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackStoreAuditTransition {
    pub from_seq: u64,
    pub to_seq: u64,
    pub added_locale_count: usize,
    pub removed_locale_count: usize,
    pub modified_locale_count: usize,
    pub coverage_diff_count: usize,
    pub coverage_regressed: bool,
    pub diff_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackStoreAuditReport {
    pub store_dir: String,
    pub integrity_status: I18nFontFallbackStoreIntegrityStatus,
    pub min_coverage_bps_gate: Option<u32>,
    pub fail_on_missing_required: bool,
    pub policy_gate_passed: bool,
    pub active_summary: Option<I18nFontFallbackSnapshotSummary>,
    pub history_count: usize,
    pub valid_history_count: usize,
    pub corrupted_history_count: usize,
    pub quarantine_files: Vec<String>,
    pub stale_tmp_files: Vec<String>,
    pub transitions: Vec<I18nFontFallbackStoreAuditTransition>,
    pub issues: Vec<String>,
    pub audit_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackStorePruneReport {
    pub store_dir: String,
    pub dry_run: bool,
    pub max_history: usize,
    pub max_quarantine: usize,
    pub clean_tmp: bool,
    pub protected_active_seq: Option<u64>,
    pub pruned_history_files: Vec<String>,
    pub pruned_quarantine_files: Vec<String>,
    pub cleaned_tmp_files: Vec<String>,
    pub retained_history_count: usize,
    pub retained_quarantine_count: usize,
    pub report_blake3_hex: String,
}

#[must_use]
pub fn i18n_font_fallback_store_usage_text() -> String {
    [
        "unbound-engine-hub i18n-font-fallback-store - inspect, verify, diff, audit, and prune atomic i18n font fallback policy stores",
        "",
        "USAGE:",
        "  unbound-engine-hub i18n-font-fallback-store inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-font-fallback-store verify (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-font-fallback-store diff (<store_dir> | --store <store_dir>) --from <seq> --to <seq> [--fail-on-change] [--fail-on-coverage-regression] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-font-fallback-store audit (<store_dir> | --store <store_dir>) [--min-coverage-bps <u32>] [--fail-on-missing-required] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-font-fallback-store prune (<store_dir> | --store <store_dir>) [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "",
        "EXIT CODES:",
        "  0   operation succeeded cleanly",
        "  93  store corruption, tampering, integrity mismatch, or audit/diff gate violation detected",
        "  94  requested store directory or snapshot sequence not found",
        "  95  I/O, parse, or argument error",
    ]
    .join("\n")
}

#[must_use]
pub fn i18n_font_fallback_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}{I18N_FONT_FALLBACK_FILE_EXTENSION}")
}

#[must_use]
pub fn parse_i18n_font_fallback_history_sequence(file_name: &str) -> Option<u64> {
    let stem = file_name
        .strip_prefix("seq_")?
        .strip_suffix(I18N_FONT_FALLBACK_FILE_EXTENSION)?;
    if stem.len() != 20 || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    stem.parse::<u64>().ok().filter(|&seq| seq > 0)
}

#[must_use]
pub fn compute_i18n_font_glyph_coverage_bps(
    covered_codepoints: u32,
    required_codepoints: u32,
) -> u32 {
    if required_codepoints == 0 {
        return I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE;
    }
    let clamped = covered_codepoints.min(required_codepoints);
    let scaled = u64::from(clamped)
        .saturating_mul(u64::from(I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE))
        / u64::from(required_codepoints);
    u32::try_from(scaled).unwrap_or(I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE)
}

pub fn validate_i18n_font_fallback_virtual_path(raw_path: &str) -> Result<String, String> {
    if raw_path.is_empty() {
        return Err(String::from("virtual path must not be empty"));
    }
    if raw_path.len() > MAX_VIRTUAL_PATH_LEN {
        return Err(format!(
            "virtual path exceeds max length {MAX_VIRTUAL_PATH_LEN}"
        ));
    }
    if raw_path.contains('\\') {
        return Err(String::from("backslashes are forbidden in virtual paths"));
    }
    if raw_path.starts_with('/') || raw_path.ends_with('/') {
        return Err(String::from("leading or trailing `/` is forbidden"));
    }
    if raw_path.chars().any(|ch| ch.is_control() || ch == '\0') {
        return Err(String::from("control characters are forbidden"));
    }
    if raw_path.contains(':') {
        return Err(String::from("drive letters or `:` are forbidden"));
    }
    let mut segments = Vec::new();
    for segment in raw_path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(format!("forbidden path segment `{segment}`"));
        }
        segments.push(segment);
    }
    let normalized = segments.join("/");
    for prefix in RESERVED_VIRTUAL_PATH_PREFIXES {
        if normalized.starts_with(prefix) {
            return Err(format!(
                "virtual path `{normalized}` uses reserved prefix `{prefix}`"
            ));
        }
    }
    Ok(normalized)
}

pub fn save_i18n_font_fallback_snapshot(
    root_or_store_dir: &Path,
    snapshot: &I18nFontFallbackPolicySnapshot,
    max_history: usize,
) -> Result<PathBuf, String> {
    snapshot.validate()?;
    let bounded_max_history = max_history.clamp(1, I18N_FONT_FALLBACK_MAX_HISTORY_LIMIT);
    let store_dir = resolve_store_dir(root_or_store_dir);
    let history_dir = store_dir.join(I18N_FONT_FALLBACK_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(I18N_FONT_FALLBACK_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&history_dir).map_err(|err| {
        format!(
            "failed to create history dir `{}`: {err}",
            normalize_display_path(&history_dir)
        )
    })?;
    fs::create_dir_all(&quarantine_dir).map_err(|err| {
        format!(
            "failed to create quarantine dir `{}`: {err}",
            normalize_display_path(&quarantine_dir)
        )
    })?;

    let payload = snapshot.to_canonical_ron();
    if payload.len() > I18N_FONT_FALLBACK_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "serialized snapshot size {} exceeds limit {I18N_FONT_FALLBACK_MAX_PAYLOAD_BYTES}",
            payload.len()
        ));
    }

    let history_path =
        history_dir.join(i18n_font_fallback_history_file_name(snapshot.snapshot_seq));
    write_bytes_atomic(&history_path, payload.as_bytes())?;

    let active_path = store_dir.join(I18N_FONT_FALLBACK_ACTIVE_FILE_NAME);
    if active_path.exists() {
        let existing = fs::read(&active_path).map_err(|err| {
            format!(
                "failed to read existing active snapshot `{}`: {err}",
                normalize_display_path(&active_path)
            )
        })?;
        let backup_path = backup_path_for(&active_path);
        write_bytes_atomic(&backup_path, &existing)?;
    }
    write_bytes_atomic(&active_path, payload.as_bytes())?;

    prune_history_files_internal(
        &history_dir,
        bounded_max_history,
        Some(snapshot.snapshot_seq),
    )?;
    Ok(store_dir)
}

pub fn run_i18n_font_fallback_store_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(store_failed_error(
            "I18N_FONT_FALLBACK_STORE_MISSING_SUBCOMMAND",
            I18nFontFallbackStoreOutputFormat::Text,
            &format!(
                "missing subcommand for `i18n-font-fallback-store` (expected `inspect`, `verify`, `diff`, `audit`, or `prune`)\n\n{}",
                i18n_font_fallback_store_usage_text()
            ),
        ));
    };

    match first {
        "help" | "--help" | "-h" => Ok(i18n_font_fallback_store_usage_text()),
        "inspect" => run_inspect_cli(&args[1..]),
        "verify" => run_verify_cli(&args[1..]),
        "diff" => run_diff_cli(&args[1..]),
        "audit" => run_audit_cli(&args[1..]),
        "prune" => run_prune_cli(&args[1..]),
        other => Err(store_failed_error(
            "I18N_FONT_FALLBACK_STORE_UNKNOWN_SUBCOMMAND",
            detect_requested_format(&args[1..]),
            &format!(
                "unknown `i18n-font-fallback-store` subcommand `{other}` (expected `inspect`, `verify`, `diff`, `audit`, or `prune`)"
            ),
        )),
    }
}

pub fn inspect_i18n_font_fallback_store_cli(
    options: &I18nFontFallbackStoreInspectOptions,
) -> Result<(I18nFontFallbackStoreInspectReport, String), HubError> {
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "I18N_FONT_FALLBACK_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let report = build_inspect_report(&store_dir).map_err(|msg| {
        store_failed_error("I18N_FONT_FALLBACK_STORE_IO_ERROR", options.format, &msg)
    })?;
    let rendered = render_inspect_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "I18N_FONT_FALLBACK_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if report.integrity_status == I18nFontFallbackStoreIntegrityStatus::Corrupted {
        return Err(HubError::I18nFontFallbackStoreCorrupted {
            code: "I18N_FONT_FALLBACK_STORE_CORRUPTED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn verify_i18n_font_fallback_store_cli(
    options: &I18nFontFallbackStoreVerifyOptions,
) -> Result<(I18nFontFallbackStoreVerifyReport, String), HubError> {
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "I18N_FONT_FALLBACK_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let (report, missing_target) =
        build_verify_report(&store_dir, options.strict, options.target_seq).map_err(|msg| {
            store_failed_error("I18N_FONT_FALLBACK_STORE_IO_ERROR", options.format, &msg)
        })?;
    let rendered = render_verify_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "I18N_FONT_FALLBACK_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if missing_target {
        return Err(HubError::I18nFontFallbackStoreNotFound {
            code: "I18N_FONT_FALLBACK_STORE_SEQ_NOT_FOUND",
            report: rendered,
        });
    }
    if !report.verified {
        return Err(HubError::I18nFontFallbackStoreCorrupted {
            code: "I18N_FONT_FALLBACK_STORE_VERIFY_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn diff_i18n_font_fallback_store_cli(
    options: &I18nFontFallbackStoreDiffOptions,
) -> Result<(I18nFontFallbackStoreDiffReport, String), HubError> {
    if options.from_seq == 0 || options.to_seq == 0 {
        return Err(store_failed_error(
            "I18N_FONT_FALLBACK_STORE_INVALID_SEQUENCE",
            options.format,
            "diff requires --from and --to sequence numbers >= 1",
        ));
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "I18N_FONT_FALLBACK_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let before = load_snapshot_for_seq(&store_dir, options.from_seq, options.format)?;
    let after = load_snapshot_for_seq(&store_dir, options.to_seq, options.format)?;
    let diff = compute_i18n_font_fallback_diff(&before, &after).map_err(|msg| {
        store_corrupted_error(
            "I18N_FONT_FALLBACK_STORE_DIFF_INVALID",
            options.format,
            &msg,
        )
    })?;
    let changed = !diff.is_empty();
    let coverage_regressed = diff.has_coverage_regression();
    let mut report = I18nFontFallbackStoreDiffReport {
        store_dir: normalize_display_path(&store_dir),
        fail_on_change: options.fail_on_change,
        fail_on_coverage_regression: options.fail_on_coverage_regression,
        changed,
        coverage_regressed,
        diff,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_diff_report_digest(&report);
    let rendered = render_diff_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "I18N_FONT_FALLBACK_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if options.fail_on_change && report.changed {
        return Err(HubError::I18nFontFallbackStoreCorrupted {
            code: "I18N_FONT_FALLBACK_STORE_DIFF_REGRESSION",
            report: rendered,
        });
    }
    if options.fail_on_coverage_regression && report.coverage_regressed {
        return Err(HubError::I18nFontFallbackStoreCorrupted {
            code: "I18N_FONT_FALLBACK_STORE_COVERAGE_REGRESSION",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn audit_i18n_font_fallback_store_cli(
    options: &I18nFontFallbackStoreAuditOptions,
) -> Result<(I18nFontFallbackStoreAuditReport, String), HubError> {
    if let Some(min_bps) = options.min_coverage_bps
        && min_bps > I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE
    {
        return Err(store_failed_error(
            "I18N_FONT_FALLBACK_STORE_INVALID_CONFIG",
            options.format,
            &format!(
                "--min-coverage-bps must be in 0..={I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE}, got {min_bps}"
            ),
        ));
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "I18N_FONT_FALLBACK_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let report = build_audit_report(
        &store_dir,
        options.min_coverage_bps,
        options.fail_on_missing_required,
    )
    .map_err(|msg| store_failed_error("I18N_FONT_FALLBACK_STORE_IO_ERROR", options.format, &msg))?;
    let rendered = render_audit_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "I18N_FONT_FALLBACK_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if report.integrity_status == I18nFontFallbackStoreIntegrityStatus::Corrupted
        || !report.policy_gate_passed
    {
        return Err(HubError::I18nFontFallbackStoreCorrupted {
            code: "I18N_FONT_FALLBACK_STORE_AUDIT_BLOCKED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn prune_i18n_font_fallback_store_cli(
    options: &I18nFontFallbackStorePruneOptions,
) -> Result<(I18nFontFallbackStorePruneReport, String), HubError> {
    if options.max_history == 0 || options.max_history > I18N_FONT_FALLBACK_MAX_HISTORY_LIMIT {
        return Err(store_failed_error(
            "I18N_FONT_FALLBACK_STORE_INVALID_CONFIG",
            options.format,
            &format!(
                "--max-history must be in 1..={I18N_FONT_FALLBACK_MAX_HISTORY_LIMIT}, got {}",
                options.max_history
            ),
        ));
    }
    if options.max_quarantine == 0
        || options.max_quarantine > I18N_FONT_FALLBACK_MAX_QUARANTINE_LIMIT
    {
        return Err(store_failed_error(
            "I18N_FONT_FALLBACK_STORE_INVALID_CONFIG",
            options.format,
            &format!(
                "--max-quarantine must be in 1..={I18N_FONT_FALLBACK_MAX_QUARANTINE_LIMIT}, got {}",
                options.max_quarantine
            ),
        ));
    }

    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "I18N_FONT_FALLBACK_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }

    let report = execute_prune(&store_dir, options).map_err(|msg| {
        store_failed_error(
            "I18N_FONT_FALLBACK_STORE_PRUNE_FAILED",
            options.format,
            &msg,
        )
    })?;
    let rendered = render_prune_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "I18N_FONT_FALLBACK_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    Ok((report, rendered))
}

pub fn compute_i18n_font_fallback_diff(
    before: &I18nFontFallbackPolicySnapshot,
    after: &I18nFontFallbackPolicySnapshot,
) -> Result<I18nFontFallbackPolicyDiff, String> {
    before.validate()?;
    after.validate()?;

    let mut all_locales: BTreeSet<&str> = BTreeSet::new();
    all_locales.extend(before.locale_policies.keys().map(String::as_str));
    all_locales.extend(after.locale_policies.keys().map(String::as_str));

    let mut locale_policy_diffs = Vec::new();
    let mut added_locale_count = 0usize;
    let mut removed_locale_count = 0usize;
    let mut modified_locale_count = 0usize;
    let mut unchanged_locale_count = 0usize;

    for locale in all_locales {
        match (
            before.locale_policies.get(locale),
            after.locale_policies.get(locale),
        ) {
            (None, Some(after_policy)) => {
                added_locale_count += 1;
                let added_fonts = after_policy
                    .fallback_chain
                    .iter()
                    .map(|e| e.font_family.clone())
                    .collect();
                locale_policy_diffs.push(I18nLocaleFontPolicyDiff {
                    locale_tag: after_policy.locale_tag.clone(),
                    kind: I18nFontFallbackDiffKind::Added,
                    before: None,
                    after: Some(after_policy.clone()),
                    added_fonts,
                    removed_fonts: BTreeSet::new(),
                    reordered: false,
                });
            }
            (Some(before_policy), None) => {
                removed_locale_count += 1;
                let removed_fonts = before_policy
                    .fallback_chain
                    .iter()
                    .map(|e| e.font_family.clone())
                    .collect();
                locale_policy_diffs.push(I18nLocaleFontPolicyDiff {
                    locale_tag: before_policy.locale_tag.clone(),
                    kind: I18nFontFallbackDiffKind::Removed,
                    before: Some(before_policy.clone()),
                    after: None,
                    added_fonts: BTreeSet::new(),
                    removed_fonts,
                    reordered: false,
                });
            }
            (Some(before_policy), Some(after_policy)) => {
                if before_policy == after_policy {
                    unchanged_locale_count += 1;
                } else {
                    modified_locale_count += 1;
                    let before_set: BTreeSet<&str> = before_policy
                        .fallback_chain
                        .iter()
                        .map(|e| e.font_family.as_str())
                        .collect();
                    let after_set: BTreeSet<&str> = after_policy
                        .fallback_chain
                        .iter()
                        .map(|e| e.font_family.as_str())
                        .collect();
                    let added_fonts: BTreeSet<String> = after_set
                        .difference(&before_set)
                        .map(|&s| s.to_owned())
                        .collect();
                    let removed_fonts: BTreeSet<String> = before_set
                        .difference(&after_set)
                        .map(|&s| s.to_owned())
                        .collect();
                    let before_common: Vec<&str> = before_policy
                        .fallback_chain
                        .iter()
                        .map(|e| e.font_family.as_str())
                        .filter(|f| after_set.contains(f))
                        .collect();
                    let after_common: Vec<&str> = after_policy
                        .fallback_chain
                        .iter()
                        .map(|e| e.font_family.as_str())
                        .filter(|f| before_set.contains(f))
                        .collect();
                    let reordered = before_common != after_common;
                    locale_policy_diffs.push(I18nLocaleFontPolicyDiff {
                        locale_tag: before_policy.locale_tag.clone(),
                        kind: I18nFontFallbackDiffKind::Modified,
                        before: Some(before_policy.clone()),
                        after: Some(after_policy.clone()),
                        added_fonts,
                        removed_fonts,
                        reordered,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut before_diags: BTreeMap<
        (&str, I18nFontFallbackScriptProfile),
        &I18nGlyphCoverageDiagnostic,
    > = BTreeMap::new();
    for diag in &before.coverage_diagnostics {
        before_diags.insert((diag.locale_tag.as_str(), diag.script_profile), diag);
    }
    let mut after_diags: BTreeMap<
        (&str, I18nFontFallbackScriptProfile),
        &I18nGlyphCoverageDiagnostic,
    > = BTreeMap::new();
    for diag in &after.coverage_diagnostics {
        after_diags.insert((diag.locale_tag.as_str(), diag.script_profile), diag);
    }

    let mut all_diag_keys: BTreeSet<(&str, I18nFontFallbackScriptProfile)> = BTreeSet::new();
    all_diag_keys.extend(before_diags.keys().copied());
    all_diag_keys.extend(after_diags.keys().copied());

    let mut coverage_diffs = Vec::new();
    for key in all_diag_keys {
        match (before_diags.get(&key), after_diags.get(&key)) {
            (None, Some(&after_diag)) => {
                coverage_diffs.push(I18nGlyphCoverageDiff {
                    locale_tag: after_diag.locale_tag.clone(),
                    script_profile: after_diag.script_profile,
                    kind: I18nFontFallbackDiffKind::Added,
                    before: None,
                    after: Some(after_diag.clone()),
                    covered_codepoints_delta: i64::from(after_diag.covered_codepoints),
                    missing_codepoints_delta: i64::from(after_diag.missing_codepoints),
                    coverage_bps_delta: i32::try_from(after_diag.coverage_bps).unwrap_or(0),
                });
            }
            (Some(&before_diag), None) => {
                coverage_diffs.push(I18nGlyphCoverageDiff {
                    locale_tag: before_diag.locale_tag.clone(),
                    script_profile: before_diag.script_profile,
                    kind: I18nFontFallbackDiffKind::Removed,
                    before: Some(before_diag.clone()),
                    after: None,
                    covered_codepoints_delta: -i64::from(before_diag.covered_codepoints),
                    missing_codepoints_delta: -i64::from(before_diag.missing_codepoints),
                    coverage_bps_delta: -i32::try_from(before_diag.coverage_bps).unwrap_or(0),
                });
            }
            (Some(&before_diag), Some(&after_diag)) => {
                if before_diag != after_diag {
                    let covered_delta = i64::from(after_diag.covered_codepoints)
                        - i64::from(before_diag.covered_codepoints);
                    let missing_delta = i64::from(after_diag.missing_codepoints)
                        - i64::from(before_diag.missing_codepoints);
                    let bps_delta = i32::try_from(
                        i64::from(after_diag.coverage_bps) - i64::from(before_diag.coverage_bps),
                    )
                    .unwrap_or(0);
                    coverage_diffs.push(I18nGlyphCoverageDiff {
                        locale_tag: before_diag.locale_tag.clone(),
                        script_profile: before_diag.script_profile,
                        kind: I18nFontFallbackDiffKind::Modified,
                        before: Some(before_diag.clone()),
                        after: Some(after_diag.clone()),
                        covered_codepoints_delta: covered_delta,
                        missing_codepoints_delta: missing_delta,
                        coverage_bps_delta: bps_delta,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut diff = I18nFontFallbackPolicyDiff {
        from_seq: before.snapshot_seq,
        to_seq: after.snapshot_seq,
        from_policy_blake3_hex: before.policy_blake3_hex.clone(),
        to_policy_blake3_hex: after.policy_blake3_hex.clone(),
        added_locale_count,
        removed_locale_count,
        modified_locale_count,
        unchanged_locale_count,
        locale_policy_diffs,
        coverage_diffs,
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_diff_blake3_hex(&diff);
    Ok(diff)
}

pub fn parse_i18n_font_fallback_snapshot_str(
    input: &str,
) -> Result<I18nFontFallbackPolicySnapshot, String> {
    if input.len() > I18N_FONT_FALLBACK_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "snapshot payload size {} exceeds limit {I18N_FONT_FALLBACK_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let trimmed = input.trim_start();
    let snapshot = if trimmed.starts_with('{') {
        parse_snapshot_json_str(trimmed)?
    } else {
        parse_snapshot_ron_str(trimmed)?
    };
    snapshot.validate()?;
    Ok(snapshot)
}

fn run_inspect_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut format = I18nFontFallbackStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(i18n_font_fallback_store_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--store`",
                    )
                })?;
                store_dir = Some(PathBuf::from(value));
            }
            "--format" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--format`",
                    )
                })?;
                format = I18nFontFallbackStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error("I18N_FONT_FALLBACK_STORE_INVALID_FORMAT", format, &msg)
                })?;
            }
            "--json" => format = I18nFontFallbackStoreOutputFormat::Json,
            "--ron" => format = I18nFontFallbackStoreOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(store_failed_error(
                    "I18N_FONT_FALLBACK_STORE_UNKNOWN_FLAG",
                    format,
                    &format!("unknown flag `{other}` for `i18n-font-fallback-store inspect`"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_UNEXPECTED_ARG",
                        format,
                        &format!("unexpected positional argument `{positional}`"),
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    let store_dir = store_dir.ok_or_else(|| {
        store_failed_error(
            "I18N_FONT_FALLBACK_STORE_MISSING_STORE",
            format,
            "missing required store directory path (pass `<store_dir>` or `--store <store_dir>`)",
        )
    })?;
    let (_, rendered) =
        inspect_i18n_font_fallback_store_cli(&I18nFontFallbackStoreInspectOptions {
            store_dir,
            format,
            out_path,
        })?;
    Ok(rendered)
}

fn run_verify_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut strict = false;
    let mut target_seq: Option<u64> = None;
    let mut format = I18nFontFallbackStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(i18n_font_fallback_store_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--store`",
                    )
                })?;
                store_dir = Some(PathBuf::from(value));
            }
            "--strict" => strict = true,
            "--seq" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--seq`",
                    )
                })?;
                let parsed = value.parse::<u64>().map_err(|_| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_INVALID_SEQUENCE",
                        format,
                        &format!("invalid `--seq` value `{value}` (expected integer >= 1)"),
                    )
                })?;
                if parsed == 0 {
                    return Err(store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_INVALID_SEQUENCE",
                        format,
                        "`--seq` must be >= 1",
                    ));
                }
                target_seq = Some(parsed);
            }
            "--format" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--format`",
                    )
                })?;
                format = I18nFontFallbackStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error("I18N_FONT_FALLBACK_STORE_INVALID_FORMAT", format, &msg)
                })?;
            }
            "--json" => format = I18nFontFallbackStoreOutputFormat::Json,
            "--ron" => format = I18nFontFallbackStoreOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(store_failed_error(
                    "I18N_FONT_FALLBACK_STORE_UNKNOWN_FLAG",
                    format,
                    &format!("unknown flag `{other}` for `i18n-font-fallback-store verify`"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_UNEXPECTED_ARG",
                        format,
                        &format!("unexpected positional argument `{positional}`"),
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    let store_dir = store_dir.ok_or_else(|| {
        store_failed_error(
            "I18N_FONT_FALLBACK_STORE_MISSING_STORE",
            format,
            "missing required store directory path (pass `<store_dir>` or `--store <store_dir>`)",
        )
    })?;
    let (_, rendered) = verify_i18n_font_fallback_store_cli(&I18nFontFallbackStoreVerifyOptions {
        store_dir,
        strict,
        target_seq,
        format,
        out_path,
    })?;
    Ok(rendered)
}

fn run_diff_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut from_seq: Option<u64> = None;
    let mut to_seq: Option<u64> = None;
    let mut fail_on_change = false;
    let mut fail_on_coverage_regression = false;
    let mut format = I18nFontFallbackStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(i18n_font_fallback_store_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--store`",
                    )
                })?;
                store_dir = Some(PathBuf::from(value));
            }
            "--from" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--from`",
                    )
                })?;
                let parsed = value.parse::<u64>().map_err(|_| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_INVALID_SEQUENCE",
                        format,
                        &format!("invalid `--from` value `{value}` (expected integer >= 1)"),
                    )
                })?;
                from_seq = Some(parsed);
            }
            "--to" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--to`",
                    )
                })?;
                let parsed = value.parse::<u64>().map_err(|_| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_INVALID_SEQUENCE",
                        format,
                        &format!("invalid `--to` value `{value}` (expected integer >= 1)"),
                    )
                })?;
                to_seq = Some(parsed);
            }
            "--fail-on-change" => fail_on_change = true,
            "--fail-on-coverage-regression" => fail_on_coverage_regression = true,
            "--format" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--format`",
                    )
                })?;
                format = I18nFontFallbackStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error("I18N_FONT_FALLBACK_STORE_INVALID_FORMAT", format, &msg)
                })?;
            }
            "--json" => format = I18nFontFallbackStoreOutputFormat::Json,
            "--ron" => format = I18nFontFallbackStoreOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(store_failed_error(
                    "I18N_FONT_FALLBACK_STORE_UNKNOWN_FLAG",
                    format,
                    &format!("unknown flag `{other}` for `i18n-font-fallback-store diff`"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_UNEXPECTED_ARG",
                        format,
                        &format!("unexpected positional argument `{positional}`"),
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    let store_dir = store_dir.ok_or_else(|| {
        store_failed_error(
            "I18N_FONT_FALLBACK_STORE_MISSING_STORE",
            format,
            "missing required store directory path (pass `<store_dir>` or `--store <store_dir>`)",
        )
    })?;
    let from_seq = from_seq.ok_or_else(|| {
        store_failed_error(
            "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
            format,
            "missing required `--from <seq>` argument",
        )
    })?;
    let to_seq = to_seq.ok_or_else(|| {
        store_failed_error(
            "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
            format,
            "missing required `--to <seq>` argument",
        )
    })?;
    let (_, rendered) = diff_i18n_font_fallback_store_cli(&I18nFontFallbackStoreDiffOptions {
        store_dir,
        from_seq,
        to_seq,
        fail_on_change,
        fail_on_coverage_regression,
        format,
        out_path,
    })?;
    Ok(rendered)
}

fn run_audit_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut min_coverage_bps: Option<u32> = None;
    let mut fail_on_missing_required = false;
    let mut format = I18nFontFallbackStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(i18n_font_fallback_store_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--store`",
                    )
                })?;
                store_dir = Some(PathBuf::from(value));
            }
            "--min-coverage-bps" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--min-coverage-bps`",
                    )
                })?;
                let parsed = value.parse::<u32>().map_err(|_| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_INVALID_CONFIG",
                        format,
                        &format!(
                            "invalid `--min-coverage-bps` value `{value}` (expected 0..=10000)"
                        ),
                    )
                })?;
                min_coverage_bps = Some(parsed);
            }
            "--fail-on-missing-required" => fail_on_missing_required = true,
            "--format" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--format`",
                    )
                })?;
                format = I18nFontFallbackStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error("I18N_FONT_FALLBACK_STORE_INVALID_FORMAT", format, &msg)
                })?;
            }
            "--json" => format = I18nFontFallbackStoreOutputFormat::Json,
            "--ron" => format = I18nFontFallbackStoreOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(store_failed_error(
                    "I18N_FONT_FALLBACK_STORE_UNKNOWN_FLAG",
                    format,
                    &format!("unknown flag `{other}` for `i18n-font-fallback-store audit`"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_UNEXPECTED_ARG",
                        format,
                        &format!("unexpected positional argument `{positional}`"),
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    let store_dir = store_dir.ok_or_else(|| {
        store_failed_error(
            "I18N_FONT_FALLBACK_STORE_MISSING_STORE",
            format,
            "missing required store directory path (pass `<store_dir>` or `--store <store_dir>`)",
        )
    })?;
    let (_, rendered) = audit_i18n_font_fallback_store_cli(&I18nFontFallbackStoreAuditOptions {
        store_dir,
        min_coverage_bps,
        fail_on_missing_required,
        format,
        out_path,
    })?;
    Ok(rendered)
}

fn run_prune_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut max_history = I18N_FONT_FALLBACK_DEFAULT_MAX_HISTORY;
    let mut max_quarantine = I18N_FONT_FALLBACK_DEFAULT_MAX_QUARANTINE;
    let mut clean_tmp = false;
    let mut dry_run = false;
    let mut format = I18nFontFallbackStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(i18n_font_fallback_store_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--store`",
                    )
                })?;
                store_dir = Some(PathBuf::from(value));
            }
            "--max-history" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--max-history`",
                    )
                })?;
                max_history = value.parse::<usize>().map_err(|_| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_INVALID_CONFIG",
                        format,
                        &format!("invalid `--max-history` value `{value}`"),
                    )
                })?;
            }
            "--max-quarantine" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--max-quarantine`",
                    )
                })?;
                max_quarantine = value.parse::<usize>().map_err(|_| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_INVALID_CONFIG",
                        format,
                        &format!("invalid `--max-quarantine` value `{value}`"),
                    )
                })?;
            }
            "--clean-tmp" => clean_tmp = true,
            "--dry-run" => dry_run = true,
            "--format" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--format`",
                    )
                })?;
                format = I18nFontFallbackStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error("I18N_FONT_FALLBACK_STORE_INVALID_FORMAT", format, &msg)
                })?;
            }
            "--json" => format = I18nFontFallbackStoreOutputFormat::Json,
            "--ron" => format = I18nFontFallbackStoreOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_MISSING_ARG",
                        format,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(store_failed_error(
                    "I18N_FONT_FALLBACK_STORE_UNKNOWN_FLAG",
                    format,
                    &format!("unknown flag `{other}` for `i18n-font-fallback-store prune`"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(store_failed_error(
                        "I18N_FONT_FALLBACK_STORE_UNEXPECTED_ARG",
                        format,
                        &format!("unexpected positional argument `{positional}`"),
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    let store_dir = store_dir.ok_or_else(|| {
        store_failed_error(
            "I18N_FONT_FALLBACK_STORE_MISSING_STORE",
            format,
            "missing required store directory path (pass `<store_dir>` or `--store <store_dir>`)",
        )
    })?;
    let (_, rendered) = prune_i18n_font_fallback_store_cli(&I18nFontFallbackStorePruneOptions {
        store_dir,
        max_history,
        max_quarantine,
        clean_tmp,
        dry_run,
        format,
        out_path,
    })?;
    Ok(rendered)
}

fn build_inspect_report(store_dir: &Path) -> Result<I18nFontFallbackStoreInspectReport, String> {
    let active_path = store_dir.join(I18N_FONT_FALLBACK_ACTIVE_FILE_NAME);
    let backup_path = backup_path_for(&active_path);
    let history_dir = store_dir.join(I18N_FONT_FALLBACK_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(I18N_FONT_FALLBACK_QUARANTINE_DIR_NAME);

    let mut issues = Vec::new();
    let active_exists = active_path.exists();
    let mut active_valid = false;
    let mut active_summary = None;
    let mut active_error = None;
    if active_exists {
        match read_and_validate_snapshot_file(&active_path, None) {
            Ok(snap) => {
                active_valid = true;
                active_summary = Some(snap.summary());
            }
            Err(err) => {
                issues.push(format!("active snapshot invalid: {err}"));
                active_error = Some(err);
            }
        }
    }

    let backup_exists = backup_path.exists();
    let mut backup_valid = false;
    let mut backup_error = None;
    if backup_exists {
        match read_and_validate_snapshot_file(&backup_path, None) {
            Ok(_) => backup_valid = true,
            Err(err) => {
                issues.push(format!("backup snapshot invalid: {err}"));
                backup_error = Some(err);
            }
        }
    }

    let mut history_items = Vec::new();
    if history_dir.exists() {
        for name in list_sorted_file_names(&history_dir)? {
            let Some(seq) = parse_i18n_font_fallback_history_sequence(&name) else {
                continue;
            };
            let path = history_dir.join(&name);
            match read_and_validate_snapshot_file(&path, Some(seq)) {
                Ok(snap) => history_items.push(I18nFontFallbackStoreHistoryItem {
                    sequence: seq,
                    file_name: name,
                    valid: true,
                    summary: Some(snap.summary()),
                    error: None,
                }),
                Err(err) => {
                    issues.push(format!("history `{name}` invalid: {err}"));
                    history_items.push(I18nFontFallbackStoreHistoryItem {
                        sequence: seq,
                        file_name: name,
                        valid: false,
                        summary: None,
                        error: Some(err),
                    });
                }
            }
        }
    }
    history_items.sort_by_key(|item| item.sequence);

    let quarantine_files = if quarantine_dir.exists() {
        list_sorted_file_names(&quarantine_dir)?
            .into_iter()
            .filter(|n| n.ends_with(I18N_FONT_FALLBACK_QUARANTINE_SUFFIX))
            .collect()
    } else {
        Vec::new()
    };

    let stale_tmp_files = collect_stale_tmp_files(store_dir)?;

    let integrity_status = if !issues.is_empty() {
        I18nFontFallbackStoreIntegrityStatus::Corrupted
    } else if !active_exists && history_items.is_empty() {
        I18nFontFallbackStoreIntegrityStatus::Empty
    } else {
        I18nFontFallbackStoreIntegrityStatus::Healthy
    };

    let mut report = I18nFontFallbackStoreInspectReport {
        store_dir: normalize_display_path(store_dir),
        integrity_status,
        active_exists,
        active_valid,
        active_summary,
        active_error,
        backup_exists,
        backup_valid,
        backup_error,
        history_items,
        quarantine_files,
        stale_tmp_files,
        issues,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_inspect_report_digest(&report);
    Ok(report)
}

fn build_verify_report(
    store_dir: &Path,
    strict: bool,
    target_seq: Option<u64>,
) -> Result<(I18nFontFallbackStoreVerifyReport, bool), String> {
    let active_path = store_dir.join(I18N_FONT_FALLBACK_ACTIVE_FILE_NAME);
    let backup_path = backup_path_for(&active_path);
    let history_dir = store_dir.join(I18N_FONT_FALLBACK_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(I18N_FONT_FALLBACK_QUARANTINE_DIR_NAME);

    let mut checked_file_count = 0usize;
    let mut valid_file_count = 0usize;
    let mut failed_file_count = 0usize;
    let mut issues = Vec::new();
    let mut warnings = Vec::new();
    let mut active_summary = None;

    if let Some(seq) = target_seq {
        let target_name = i18n_font_fallback_history_file_name(seq);
        let target_path = history_dir.join(&target_name);
        if !target_path.exists() {
            issues.push(format!("requested snapshot sequence {seq} not found"));
            let mut report = I18nFontFallbackStoreVerifyReport {
                store_dir: normalize_display_path(store_dir),
                strict,
                target_seq,
                verified: false,
                integrity_status: I18nFontFallbackStoreIntegrityStatus::Corrupted,
                checked_file_count: 0,
                valid_file_count: 0,
                failed_file_count: 1,
                active_summary: None,
                issues,
                warnings,
                report_blake3_hex: String::new(),
            };
            report.report_blake3_hex = compute_verify_report_digest(&report);
            return Ok((report, true));
        }
        checked_file_count = 1;
        match read_and_validate_snapshot_file(&target_path, Some(seq)) {
            Ok(snap) => {
                valid_file_count = 1;
                active_summary = Some(snap.summary());
            }
            Err(err) => {
                failed_file_count = 1;
                issues.push(format!("history `{target_name}` invalid: {err}"));
            }
        }
        let verified = failed_file_count == 0;
        let integrity_status = if verified {
            I18nFontFallbackStoreIntegrityStatus::Healthy
        } else {
            I18nFontFallbackStoreIntegrityStatus::Corrupted
        };
        let mut report = I18nFontFallbackStoreVerifyReport {
            store_dir: normalize_display_path(store_dir),
            strict,
            target_seq,
            verified,
            integrity_status,
            checked_file_count,
            valid_file_count,
            failed_file_count,
            active_summary,
            issues,
            warnings,
            report_blake3_hex: String::new(),
        };
        report.report_blake3_hex = compute_verify_report_digest(&report);
        return Ok((report, false));
    }

    if active_path.exists() {
        checked_file_count += 1;
        match read_and_validate_snapshot_file(&active_path, None) {
            Ok(snap) => {
                valid_file_count += 1;
                active_summary = Some(snap.summary());
            }
            Err(err) => {
                failed_file_count += 1;
                issues.push(format!("active snapshot invalid: {err}"));
            }
        }
    } else if strict {
        issues.push(String::from("strict verify requires active snapshot file"));
    }

    if backup_path.exists() {
        checked_file_count += 1;
        match read_and_validate_snapshot_file(&backup_path, None) {
            Ok(_) => valid_file_count += 1,
            Err(err) => {
                failed_file_count += 1;
                issues.push(format!("backup snapshot invalid: {err}"));
            }
        }
    }

    let mut history_seqs = BTreeSet::new();
    if history_dir.exists() {
        for name in list_sorted_file_names(&history_dir)? {
            let Some(seq) = parse_i18n_font_fallback_history_sequence(&name) else {
                continue;
            };
            checked_file_count += 1;
            let path = history_dir.join(&name);
            match read_and_validate_snapshot_file(&path, Some(seq)) {
                Ok(_) => {
                    valid_file_count += 1;
                    history_seqs.insert(seq);
                }
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("history `{name}` invalid: {err}"));
                }
            }
        }
    }

    if let Some(active) = &active_summary
        && !history_seqs.contains(&active.snapshot_seq)
    {
        let msg = format!(
            "active snapshot seq {} is missing from history directory",
            active.snapshot_seq
        );
        if strict {
            issues.push(msg);
        } else {
            warnings.push(msg);
        }
    }

    let stale_tmp = collect_stale_tmp_files(store_dir)?;
    if !stale_tmp.is_empty() {
        let msg = format!(
            "found {} stale temporary file(s): {}",
            stale_tmp.len(),
            stale_tmp.join(", ")
        );
        if strict {
            issues.push(msg);
        } else {
            warnings.push(msg);
        }
    }

    let quarantine_files: Vec<String> = if quarantine_dir.exists() {
        list_sorted_file_names(&quarantine_dir)?
            .into_iter()
            .filter(|n| n.ends_with(I18N_FONT_FALLBACK_QUARANTINE_SUFFIX))
            .collect()
    } else {
        Vec::new()
    };
    if !quarantine_files.is_empty() {
        let msg = format!(
            "found {} quarantined file(s): {}",
            quarantine_files.len(),
            quarantine_files.join(", ")
        );
        if strict {
            issues.push(msg);
        } else {
            warnings.push(msg);
        }
    }

    let verified = failed_file_count == 0 && issues.is_empty();
    let integrity_status = if !verified {
        I18nFontFallbackStoreIntegrityStatus::Corrupted
    } else if checked_file_count == 0 {
        I18nFontFallbackStoreIntegrityStatus::Empty
    } else {
        I18nFontFallbackStoreIntegrityStatus::Healthy
    };

    let mut report = I18nFontFallbackStoreVerifyReport {
        store_dir: normalize_display_path(store_dir),
        strict,
        target_seq,
        verified,
        integrity_status,
        checked_file_count,
        valid_file_count,
        failed_file_count,
        active_summary,
        issues,
        warnings,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_verify_report_digest(&report);
    Ok((report, false))
}

fn build_audit_report(
    store_dir: &Path,
    min_coverage_bps: Option<u32>,
    fail_on_missing_required: bool,
) -> Result<I18nFontFallbackStoreAuditReport, String> {
    let active_path = store_dir.join(I18N_FONT_FALLBACK_ACTIVE_FILE_NAME);
    let history_dir = store_dir.join(I18N_FONT_FALLBACK_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(I18N_FONT_FALLBACK_QUARANTINE_DIR_NAME);

    let mut issues = Vec::new();
    let mut policy_gate_passed = true;
    let mut active_summary = None;

    if active_path.exists() {
        match read_and_validate_snapshot_file(&active_path, None) {
            Ok(snap) => {
                if let Some(min_bps) = min_coverage_bps
                    && snap.min_coverage_bps() < min_bps
                {
                    policy_gate_passed = false;
                    issues.push(format!(
                        "active snapshot seq {} min_coverage_bps {} is below threshold {min_bps}",
                        snap.snapshot_seq,
                        snap.min_coverage_bps()
                    ));
                }
                if fail_on_missing_required && snap.missing_required_count() > 0 {
                    policy_gate_passed = false;
                    issues.push(format!(
                        "active snapshot seq {} has {} MissingRequired glyph coverage diagnostic(s)",
                        snap.snapshot_seq,
                        snap.missing_required_count()
                    ));
                }
                active_summary = Some(snap.summary());
            }
            Err(err) => {
                issues.push(format!("active snapshot invalid: {err}"));
            }
        }
    }

    let mut valid_snapshots: Vec<I18nFontFallbackPolicySnapshot> = Vec::new();
    let mut history_count = 0usize;
    let mut corrupted_history_count = 0usize;

    if history_dir.exists() {
        for name in list_sorted_file_names(&history_dir)? {
            let Some(seq) = parse_i18n_font_fallback_history_sequence(&name) else {
                continue;
            };
            history_count += 1;
            let path = history_dir.join(&name);
            match read_and_validate_snapshot_file(&path, Some(seq)) {
                Ok(snap) => valid_snapshots.push(snap),
                Err(err) => {
                    corrupted_history_count += 1;
                    issues.push(format!("history `{name}` invalid: {err}"));
                }
            }
        }
    }
    valid_snapshots.sort_by_key(|s| s.snapshot_seq);

    let mut transitions = Vec::new();
    for pair in valid_snapshots.windows(2) {
        let diff = compute_i18n_font_fallback_diff(&pair[0], &pair[1])?;
        transitions.push(I18nFontFallbackStoreAuditTransition {
            from_seq: diff.from_seq,
            to_seq: diff.to_seq,
            added_locale_count: diff.added_locale_count,
            removed_locale_count: diff.removed_locale_count,
            modified_locale_count: diff.modified_locale_count,
            coverage_diff_count: diff.coverage_diffs.len(),
            coverage_regressed: diff.has_coverage_regression(),
            diff_blake3_hex: diff.diff_blake3_hex,
        });
    }

    let quarantine_files = if quarantine_dir.exists() {
        list_sorted_file_names(&quarantine_dir)?
            .into_iter()
            .filter(|n| n.ends_with(I18N_FONT_FALLBACK_QUARANTINE_SUFFIX))
            .collect()
    } else {
        Vec::new()
    };
    let stale_tmp_files = collect_stale_tmp_files(store_dir)?;

    let has_corruption =
        corrupted_history_count > 0 || (active_path.exists() && active_summary.is_none());
    let integrity_status = if has_corruption {
        I18nFontFallbackStoreIntegrityStatus::Corrupted
    } else if active_summary.is_none() && history_count == 0 {
        I18nFontFallbackStoreIntegrityStatus::Empty
    } else {
        I18nFontFallbackStoreIntegrityStatus::Healthy
    };

    let mut report = I18nFontFallbackStoreAuditReport {
        store_dir: normalize_display_path(store_dir),
        integrity_status,
        min_coverage_bps_gate: min_coverage_bps,
        fail_on_missing_required,
        policy_gate_passed,
        active_summary,
        history_count,
        valid_history_count: valid_snapshots.len(),
        corrupted_history_count,
        quarantine_files,
        stale_tmp_files,
        transitions,
        issues,
        audit_blake3_hex: String::new(),
    };
    report.audit_blake3_hex = compute_audit_report_digest(&report);
    Ok(report)
}

fn execute_prune(
    store_dir: &Path,
    options: &I18nFontFallbackStorePruneOptions,
) -> Result<I18nFontFallbackStorePruneReport, String> {
    let active_path = store_dir.join(I18N_FONT_FALLBACK_ACTIVE_FILE_NAME);
    let history_dir = store_dir.join(I18N_FONT_FALLBACK_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(I18N_FONT_FALLBACK_QUARANTINE_DIR_NAME);

    let protected_active_seq = if active_path.exists() {
        read_and_validate_snapshot_file(&active_path, None)
            .ok()
            .map(|s| s.snapshot_seq)
    } else {
        None
    };

    let mut pruned_history_files = Vec::new();
    let mut retained_history_count = 0usize;
    if history_dir.exists() {
        let mut entries: Vec<(u64, String)> = Vec::new();
        for name in list_sorted_file_names(&history_dir)? {
            if let Some(seq) = parse_i18n_font_fallback_history_sequence(&name) {
                entries.push((seq, name));
            }
        }
        entries.sort_by_key(|(seq, _)| *seq);
        if entries.len() > options.max_history {
            let excess = entries.len() - options.max_history;
            let mut removed = 0usize;
            for (seq, name) in &entries {
                if removed >= excess {
                    break;
                }
                if Some(*seq) == protected_active_seq {
                    continue;
                }
                pruned_history_files.push(name.clone());
                removed += 1;
                if !options.dry_run {
                    let path = history_dir.join(name);
                    if path.exists() {
                        fs::remove_file(&path).map_err(|err| {
                            format!(
                                "failed to prune history file `{}`: {err}",
                                normalize_display_path(&path)
                            )
                        })?;
                    }
                }
            }
            retained_history_count = entries.len().saturating_sub(pruned_history_files.len());
        } else {
            retained_history_count = entries.len();
        }
    }

    let mut pruned_quarantine_files = Vec::new();
    let mut retained_quarantine_count = 0usize;
    if quarantine_dir.exists() {
        let q_entries: Vec<String> = list_sorted_file_names(&quarantine_dir)?
            .into_iter()
            .filter(|n| n.ends_with(I18N_FONT_FALLBACK_QUARANTINE_SUFFIX))
            .collect();
        if q_entries.len() > options.max_quarantine {
            let excess = q_entries.len() - options.max_quarantine;
            for name in q_entries.iter().take(excess) {
                pruned_quarantine_files.push(name.clone());
                if !options.dry_run {
                    let path = quarantine_dir.join(name);
                    if path.exists() {
                        fs::remove_file(&path).map_err(|err| {
                            format!(
                                "failed to prune quarantine file `{}`: {err}",
                                normalize_display_path(&path)
                            )
                        })?;
                    }
                }
            }
            retained_quarantine_count = q_entries
                .len()
                .saturating_sub(pruned_quarantine_files.len());
        } else {
            retained_quarantine_count = q_entries.len();
        }
    }

    let mut cleaned_tmp_files = Vec::new();
    if options.clean_tmp {
        let stale = collect_stale_tmp_files(store_dir)?;
        for rel in stale {
            let full = store_dir.join(&rel);
            cleaned_tmp_files.push(rel);
            if !options.dry_run && full.exists() {
                fs::remove_file(&full).map_err(|err| {
                    format!(
                        "failed to remove stale temp file `{}`: {err}",
                        normalize_display_path(&full)
                    )
                })?;
            }
        }
    }

    let mut report = I18nFontFallbackStorePruneReport {
        store_dir: normalize_display_path(store_dir),
        dry_run: options.dry_run,
        max_history: options.max_history,
        max_quarantine: options.max_quarantine,
        clean_tmp: options.clean_tmp,
        protected_active_seq,
        pruned_history_files,
        pruned_quarantine_files,
        cleaned_tmp_files,
        retained_history_count,
        retained_quarantine_count,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_prune_report_digest(&report);
    Ok(report)
}

fn load_snapshot_for_seq(
    store_dir: &Path,
    seq: u64,
    format: I18nFontFallbackStoreOutputFormat,
) -> Result<I18nFontFallbackPolicySnapshot, HubError> {
    let history_path = store_dir
        .join(I18N_FONT_FALLBACK_HISTORY_DIR_NAME)
        .join(i18n_font_fallback_history_file_name(seq));
    if history_path.exists() {
        return read_and_validate_snapshot_file(&history_path, Some(seq)).map_err(|msg| {
            store_corrupted_error(
                "I18N_FONT_FALLBACK_STORE_SNAPSHOT_CORRUPTED",
                format,
                &format!("history snapshot seq {seq} invalid: {msg}"),
            )
        });
    }
    let active_path = store_dir.join(I18N_FONT_FALLBACK_ACTIVE_FILE_NAME);
    if active_path.exists()
        && let Ok(active) = read_and_validate_snapshot_file(&active_path, None)
        && active.snapshot_seq == seq
    {
        return Ok(active);
    }
    Err(store_not_found_error(
        "I18N_FONT_FALLBACK_STORE_SEQ_NOT_FOUND",
        format,
        &format!("snapshot sequence {seq} not found in store"),
    ))
}

fn read_and_validate_snapshot_file(
    path: &Path,
    expected_seq: Option<u64>,
) -> Result<I18nFontFallbackPolicySnapshot, String> {
    let bytes = fs::read(path)
        .map_err(|err| format!("failed to read `{}`: {err}", normalize_display_path(path)))?;
    if bytes.len() > I18N_FONT_FALLBACK_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "payload size {} exceeds limit {I18N_FONT_FALLBACK_MAX_PAYLOAD_BYTES}",
            bytes.len()
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|err| format!("invalid UTF-8: {err}"))?;
    let snapshot = parse_i18n_font_fallback_snapshot_str(text)?;
    if let Some(seq) = expected_seq
        && snapshot.snapshot_seq != seq
    {
        return Err(format!(
            "snapshot_seq mismatch: expected {seq}, found {}",
            snapshot.snapshot_seq
        ));
    }
    Ok(snapshot)
}

fn resolve_store_dir(path: &Path) -> PathBuf {
    let direct_active = path.join(I18N_FONT_FALLBACK_ACTIVE_FILE_NAME);
    let direct_history = path.join(I18N_FONT_FALLBACK_HISTORY_DIR_NAME);
    if direct_active.exists() || direct_history.exists() {
        return path.to_path_buf();
    }
    let nested = path.join(I18N_FONT_FALLBACK_STORE_DIR_NAME);
    if nested.exists() {
        return nested;
    }
    if path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == I18N_FONT_FALLBACK_STORE_DIR_NAME)
    {
        return path.to_path_buf();
    }
    nested
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(I18N_FONT_FALLBACK_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn list_sorted_file_names(dir: &Path) -> Result<Vec<String>, String> {
    let entries = fs::read_dir(dir).map_err(|err| {
        format!(
            "failed to read directory `{}`: {err}",
            normalize_display_path(dir)
        )
    })?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            format!(
                "failed to read directory entry in `{}`: {err}",
                normalize_display_path(dir)
            )
        })?;
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

fn collect_stale_tmp_files(store_dir: &Path) -> Result<Vec<String>, String> {
    let mut stale = Vec::new();
    for name in list_sorted_file_names(store_dir)? {
        if name.ends_with(I18N_FONT_FALLBACK_TEMP_SUFFIX) {
            stale.push(name);
        }
    }
    for sub in [
        I18N_FONT_FALLBACK_HISTORY_DIR_NAME,
        I18N_FONT_FALLBACK_QUARANTINE_DIR_NAME,
    ] {
        let sub_dir = store_dir.join(sub);
        if sub_dir.exists() {
            for name in list_sorted_file_names(&sub_dir)? {
                if name.ends_with(I18N_FONT_FALLBACK_TEMP_SUFFIX) {
                    stale.push(format!("{sub}/{name}"));
                }
            }
        }
    }
    stale.sort();
    Ok(stale)
}

fn prune_history_files_internal(
    history_dir: &Path,
    max_history: usize,
    protected_seq: Option<u64>,
) -> Result<(), String> {
    let mut entries: Vec<(u64, String)> = Vec::new();
    for name in list_sorted_file_names(history_dir)? {
        if let Some(seq) = parse_i18n_font_fallback_history_sequence(&name) {
            entries.push((seq, name));
        }
    }
    entries.sort_by_key(|(seq, _)| *seq);
    if entries.len() <= max_history {
        return Ok(());
    }
    let excess = entries.len() - max_history;
    for (seq, name) in entries.into_iter().take(excess) {
        if Some(seq) == protected_seq {
            continue;
        }
        let path = history_dir.join(&name);
        if path.exists() {
            fs::remove_file(&path).map_err(|err| {
                format!(
                    "failed to prune history file `{}`: {err}",
                    normalize_display_path(&path)
                )
            })?;
        }
    }
    Ok(())
}

fn write_report_file_atomic(out_path: &Path, rendered: &str) -> Result<(), String> {
    let mut normalized = String::with_capacity(rendered.len() + 1);
    for chunk in rendered.split('\r') {
        normalized.push_str(chunk);
    }
    if !normalized.ends_with('\n') {
        normalized.push('\n');
    }
    write_bytes_atomic(out_path, normalized.as_bytes())
}

fn write_bytes_atomic(target: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "failed to create parent directory `{}`: {err}",
                normalize_display_path(parent)
            )
        })?;
    }
    let counter = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let temp_name = format!(".{file_name}.{pid}.{counter}{I18N_FONT_FALLBACK_TEMP_SUFFIX}");
    let temp_path = target.with_file_name(temp_name);

    let write_res = (|| -> Result<(), String> {
        let mut file = fs::File::create(&temp_path).map_err(|err| {
            format!(
                "failed to create temp file `{}`: {err}",
                normalize_display_path(&temp_path)
            )
        })?;
        file.write_all(bytes).map_err(|err| {
            format!(
                "failed to write temp file `{}`: {err}",
                normalize_display_path(&temp_path)
            )
        })?;
        file.sync_all().map_err(|err| {
            format!(
                "failed to sync temp file `{}`: {err}",
                normalize_display_path(&temp_path)
            )
        })?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&temp_path, target) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "failed to rename temp file `{}` to `{}`: {err}",
            normalize_display_path(&temp_path),
            normalize_display_path(target)
        ));
    }
    Ok(())
}

fn detect_requested_format(args: &[String]) -> I18nFontFallbackStoreOutputFormat {
    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--json" => return I18nFontFallbackStoreOutputFormat::Json,
            "--ron" => return I18nFontFallbackStoreOutputFormat::Ron,
            "--format" => {
                if let Some(next) = args.get(idx + 1)
                    && let Ok(fmt) = I18nFontFallbackStoreOutputFormat::parse(next)
                {
                    return fmt;
                }
            }
            _ => {}
        }
        idx += 1;
    }
    I18nFontFallbackStoreOutputFormat::Text
}

fn store_corrupted_error(
    code: &'static str,
    format: I18nFontFallbackStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::I18nFontFallbackStoreCorrupted {
        code,
        report: render_error_report(
            code,
            EXIT_I18N_FONT_FALLBACK_STORE_CORRUPTED,
            message,
            format,
        ),
    }
}

fn store_not_found_error(
    code: &'static str,
    format: I18nFontFallbackStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::I18nFontFallbackStoreNotFound {
        code,
        report: render_error_report(
            code,
            EXIT_I18N_FONT_FALLBACK_STORE_NOT_FOUND,
            message,
            format,
        ),
    }
}

fn store_failed_error(
    code: &'static str,
    format: I18nFontFallbackStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::I18nFontFallbackStoreFailed {
        code,
        report: render_error_report(code, EXIT_I18N_FONT_FALLBACK_STORE_FAILED, message, format),
    }
}

fn render_error_report(
    code: &str,
    exit_code: u8,
    message: &str,
    format: I18nFontFallbackStoreOutputFormat,
) -> String {
    match format {
        I18nFontFallbackStoreOutputFormat::Text => format!("[{code}] {message}"),
        I18nFontFallbackStoreOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string("i18n-font-fallback-store")),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(I18N_FONT_FALLBACK_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        I18nFontFallbackStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_FONT_FALLBACK_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"i18n-font-fallback-store\",\n");
            out.push_str("    status: \"failed\",\n");
            let _ = writeln!(out, "    exit_code: {exit_code},");
            out.push_str("    error_code: ");
            write_escaped_string(&mut out, code);
            out.push_str(",\n");
            out.push_str("    message: ");
            write_escaped_string(&mut out, message);
            out.push_str(",\n");
            out.push(')');
            out
        }
    }
}

fn normalize_policy_locale(field: &str, raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 64 {
        return Err(format!("{field} `{raw}` length must be in 1..=64"));
    }
    if !raw.is_ascii() {
        return Err(format!("{field} `{raw}` must be ASCII"));
    }
    let normalized = normalize_locale_tag(raw).map_err(|err| format!("{field}: {err}"))?;
    if normalized.is_empty() {
        return Err(format!("{field} `{raw}` normalized to empty locale"));
    }
    Ok(normalized)
}

fn validate_font_family(field: &str, family: &str) -> Result<(), String> {
    if family.is_empty() {
        return Err(format!("{field} must not be empty"));
    }
    if family.len() > MAX_FONT_FAMILY_LEN {
        return Err(format!("{field} exceeds max length {MAX_FONT_FAMILY_LEN}"));
    }
    if family.trim() != family {
        return Err(format!(
            "{field} must not have leading or trailing whitespace"
        ));
    }
    if family.chars().any(char::is_control) {
        return Err(format!("{field} must not contain control characters"));
    }
    Ok(())
}

fn validate_digest_hex(field: &str, value: &str) -> Result<(), String> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "{field} `{value}` must be 64 lowercase hexadecimal characters"
        ));
    }
    Ok(())
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), String> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(format!(
            "tags count {} exceeds limit {MAX_TAG_COUNT}",
            tags.len()
        ));
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN {
            return Err(format!("tag length must be in 1..={MAX_TAG_LEN}"));
        }
        if tag.chars().any(char::is_control) {
            return Err(String::from("tag must not contain control characters"));
        }
    }
    Ok(())
}

fn validate_metadata(metadata: &BTreeMap<String, String>) -> Result<(), String> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(format!(
            "metadata count {} exceeds limit {MAX_METADATA_COUNT}",
            metadata.len()
        ));
    }
    for (key, value) in metadata {
        if key.is_empty() || key.len() > MAX_METADATA_KEY_LEN {
            return Err(format!(
                "metadata key length must be in 1..={MAX_METADATA_KEY_LEN}"
            ));
        }
        if value.len() > MAX_METADATA_VALUE_LEN {
            return Err(format!(
                "metadata value length must be <= {MAX_METADATA_VALUE_LEN}"
            ));
        }
        if key.chars().any(char::is_control) || value.chars().any(char::is_control) {
            return Err(String::from(
                "metadata key/value must not contain control characters",
            ));
        }
    }
    Ok(())
}

fn encode_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_i32(out: &mut Vec<u8>, value: i32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_len(out: &mut Vec<u8>, len: usize) {
    encode_u64(out, len as u64);
}

fn encode_str(out: &mut Vec<u8>, text: &str) {
    encode_len(out, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn encode_font_entry(out: &mut Vec<u8>, entry: &I18nFontFallbackEntry) {
    encode_str(out, &entry.font_family);
    encode_str(out, &entry.asset_virtual_path);
    out.push(entry.script_profile.digest_tag());
    out.push(entry.role.digest_tag());
    encode_u16(out, entry.weight_class);
    encode_u32(out, entry.size_adjust_bps);
    encode_str(out, &entry.font_blake3_hex);
    encode_u32(out, entry.glyph_count);
}

fn encode_locale_policy(out: &mut Vec<u8>, policy: &I18nLocaleFontPolicy) {
    encode_str(out, &policy.locale_tag);
    out.push(policy.primary_script.digest_tag());
    out.push(u8::from(policy.is_rtl));
    encode_u32(out, policy.min_acceptable_coverage_bps);
    encode_len(out, policy.fallback_chain.len());
    for entry in &policy.fallback_chain {
        encode_font_entry(out, entry);
    }
}

fn encode_coverage_diagnostic(out: &mut Vec<u8>, diag: &I18nGlyphCoverageDiagnostic) {
    encode_str(out, &diag.locale_tag);
    out.push(diag.script_profile.digest_tag());
    encode_u32(out, diag.required_codepoints);
    encode_u32(out, diag.covered_codepoints);
    encode_u32(out, diag.missing_codepoints);
    encode_u32(out, diag.coverage_bps);
    encode_len(out, diag.sample_missing_codepoints.len());
    for &cp in &diag.sample_missing_codepoints {
        encode_u32(out, cp);
    }
    out.push(diag.status.digest_tag());
    encode_len(out, diag.resolved_by_fonts.len());
    for family in &diag.resolved_by_fonts {
        encode_str(out, family);
    }
}

fn compute_diff_blake3_hex(diff: &I18nFontFallbackPolicyDiff) -> String {
    let mut scratch = Vec::with_capacity(512);
    scratch.extend_from_slice(I18N_FONT_FALLBACK_DIFF_DIGEST_DOMAIN);
    encode_u64(&mut scratch, diff.from_seq);
    encode_u64(&mut scratch, diff.to_seq);
    encode_str(&mut scratch, &diff.from_policy_blake3_hex);
    encode_str(&mut scratch, &diff.to_policy_blake3_hex);
    encode_len(&mut scratch, diff.added_locale_count);
    encode_len(&mut scratch, diff.removed_locale_count);
    encode_len(&mut scratch, diff.modified_locale_count);
    encode_len(&mut scratch, diff.unchanged_locale_count);

    encode_len(&mut scratch, diff.locale_policy_diffs.len());
    for item in &diff.locale_policy_diffs {
        encode_str(&mut scratch, &item.locale_tag);
        scratch.push(item.kind.digest_tag());
        match &item.before {
            Some(p) => {
                scratch.push(1);
                encode_locale_policy(&mut scratch, p);
            }
            None => scratch.push(0),
        }
        match &item.after {
            Some(p) => {
                scratch.push(1);
                encode_locale_policy(&mut scratch, p);
            }
            None => scratch.push(0),
        }
        encode_len(&mut scratch, item.added_fonts.len());
        for f in &item.added_fonts {
            encode_str(&mut scratch, f);
        }
        encode_len(&mut scratch, item.removed_fonts.len());
        for f in &item.removed_fonts {
            encode_str(&mut scratch, f);
        }
        scratch.push(u8::from(item.reordered));
    }

    encode_len(&mut scratch, diff.coverage_diffs.len());
    for item in &diff.coverage_diffs {
        encode_str(&mut scratch, &item.locale_tag);
        scratch.push(item.script_profile.digest_tag());
        scratch.push(item.kind.digest_tag());
        match &item.before {
            Some(d) => {
                scratch.push(1);
                encode_coverage_diagnostic(&mut scratch, d);
            }
            None => scratch.push(0),
        }
        match &item.after {
            Some(d) => {
                scratch.push(1);
                encode_coverage_diagnostic(&mut scratch, d);
            }
            None => scratch.push(0),
        }
        encode_i64(&mut scratch, item.covered_codepoints_delta);
        encode_i64(&mut scratch, item.missing_codepoints_delta);
        encode_i32(&mut scratch, item.coverage_bps_delta);
    }

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(&scratch);
    hash_to_hex(&hasher.finalize())
}

fn compute_inspect_report_digest(report: &I18nFontFallbackStoreInspectReport) -> String {
    let mut scratch = Vec::with_capacity(256);
    scratch.extend_from_slice(I18N_FONT_FALLBACK_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut scratch, "inspect");
    encode_str(&mut scratch, &report.store_dir);
    encode_str(&mut scratch, report.integrity_status.as_str());
    scratch.push(u8::from(report.active_exists));
    scratch.push(u8::from(report.active_valid));
    scratch.push(u8::from(report.backup_exists));
    scratch.push(u8::from(report.backup_valid));
    encode_len(&mut scratch, report.history_items.len());
    for item in &report.history_items {
        encode_u64(&mut scratch, item.sequence);
        encode_str(&mut scratch, &item.file_name);
        scratch.push(u8::from(item.valid));
        if let Some(s) = &item.summary {
            encode_str(&mut scratch, &s.content_blake3_hex);
        }
    }
    encode_len(&mut scratch, report.quarantine_files.len());
    for q in &report.quarantine_files {
        encode_str(&mut scratch, q);
    }
    encode_len(&mut scratch, report.stale_tmp_files.len());
    for t in &report.stale_tmp_files {
        encode_str(&mut scratch, t);
    }
    encode_len(&mut scratch, report.issues.len());
    for issue in &report.issues {
        encode_str(&mut scratch, issue);
    }
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(&scratch);
    hash_to_hex(&hasher.finalize())
}

fn compute_verify_report_digest(report: &I18nFontFallbackStoreVerifyReport) -> String {
    let mut scratch = Vec::with_capacity(256);
    scratch.extend_from_slice(I18N_FONT_FALLBACK_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut scratch, "verify");
    encode_str(&mut scratch, &report.store_dir);
    scratch.push(u8::from(report.strict));
    encode_u64(&mut scratch, report.target_seq.unwrap_or(0));
    scratch.push(u8::from(report.verified));
    encode_str(&mut scratch, report.integrity_status.as_str());
    encode_len(&mut scratch, report.checked_file_count);
    encode_len(&mut scratch, report.valid_file_count);
    encode_len(&mut scratch, report.failed_file_count);
    encode_len(&mut scratch, report.issues.len());
    for issue in &report.issues {
        encode_str(&mut scratch, issue);
    }
    encode_len(&mut scratch, report.warnings.len());
    for w in &report.warnings {
        encode_str(&mut scratch, w);
    }
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(&scratch);
    hash_to_hex(&hasher.finalize())
}

fn compute_diff_report_digest(report: &I18nFontFallbackStoreDiffReport) -> String {
    let mut scratch = Vec::with_capacity(256);
    scratch.extend_from_slice(I18N_FONT_FALLBACK_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut scratch, "diff");
    encode_str(&mut scratch, &report.store_dir);
    scratch.push(u8::from(report.fail_on_change));
    scratch.push(u8::from(report.fail_on_coverage_regression));
    scratch.push(u8::from(report.changed));
    scratch.push(u8::from(report.coverage_regressed));
    encode_str(&mut scratch, &report.diff.diff_blake3_hex);
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(&scratch);
    hash_to_hex(&hasher.finalize())
}

fn compute_audit_report_digest(report: &I18nFontFallbackStoreAuditReport) -> String {
    let mut scratch = Vec::with_capacity(256);
    scratch.extend_from_slice(I18N_FONT_FALLBACK_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut scratch, "audit");
    encode_str(&mut scratch, &report.store_dir);
    encode_str(&mut scratch, report.integrity_status.as_str());
    encode_u32(
        &mut scratch,
        report.min_coverage_bps_gate.unwrap_or(u32::MAX),
    );
    scratch.push(u8::from(report.fail_on_missing_required));
    scratch.push(u8::from(report.policy_gate_passed));
    encode_len(&mut scratch, report.history_count);
    encode_len(&mut scratch, report.valid_history_count);
    encode_len(&mut scratch, report.corrupted_history_count);
    encode_len(&mut scratch, report.transitions.len());
    for tr in &report.transitions {
        encode_u64(&mut scratch, tr.from_seq);
        encode_u64(&mut scratch, tr.to_seq);
        encode_str(&mut scratch, &tr.diff_blake3_hex);
    }
    encode_len(&mut scratch, report.issues.len());
    for issue in &report.issues {
        encode_str(&mut scratch, issue);
    }
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(&scratch);
    hash_to_hex(&hasher.finalize())
}

fn compute_prune_report_digest(report: &I18nFontFallbackStorePruneReport) -> String {
    let mut scratch = Vec::with_capacity(256);
    scratch.extend_from_slice(I18N_FONT_FALLBACK_CLI_REPORT_DIGEST_DOMAIN);
    encode_str(&mut scratch, "prune");
    encode_str(&mut scratch, &report.store_dir);
    scratch.push(u8::from(report.dry_run));
    encode_len(&mut scratch, report.max_history);
    encode_len(&mut scratch, report.max_quarantine);
    scratch.push(u8::from(report.clean_tmp));
    encode_u64(&mut scratch, report.protected_active_seq.unwrap_or(0));
    encode_len(&mut scratch, report.pruned_history_files.len());
    for f in &report.pruned_history_files {
        encode_str(&mut scratch, f);
    }
    encode_len(&mut scratch, report.pruned_quarantine_files.len());
    for f in &report.pruned_quarantine_files {
        encode_str(&mut scratch, f);
    }
    encode_len(&mut scratch, report.cleaned_tmp_files.len());
    for f in &report.cleaned_tmp_files {
        encode_str(&mut scratch, f);
    }
    encode_len(&mut scratch, report.retained_history_count);
    encode_len(&mut scratch, report.retained_quarantine_count);
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(&scratch);
    hash_to_hex(&hasher.finalize())
}

fn summary_to_json(summary: &I18nFontFallbackSnapshotSummary) -> JsonValue {
    JsonValue::object([
        (
            "content_blake3_hex",
            JsonValue::string(&summary.content_blake3_hex),
        ),
        ("default_locale", JsonValue::string(&summary.default_locale)),
        (
            "diagnostic_count",
            JsonValue::usize(summary.diagnostic_count),
        ),
        ("locale_count", JsonValue::usize(summary.locale_count)),
        (
            "min_coverage_bps",
            JsonValue::U64(u64::from(summary.min_coverage_bps)),
        ),
        (
            "missing_required_count",
            JsonValue::usize(summary.missing_required_count),
        ),
        (
            "policy_blake3_hex",
            JsonValue::string(&summary.policy_blake3_hex),
        ),
        ("snapshot_seq", JsonValue::U64(summary.snapshot_seq)),
        (
            "total_fallback_entries",
            JsonValue::usize(summary.total_fallback_entries),
        ),
    ])
}

fn render_inspect_report(
    report: &I18nFontFallbackStoreInspectReport,
    format: I18nFontFallbackStoreOutputFormat,
) -> String {
    let exit_code = if report.integrity_status == I18nFontFallbackStoreIntegrityStatus::Corrupted {
        EXIT_I18N_FONT_FALLBACK_STORE_CORRUPTED
    } else {
        EXIT_OK
    };
    let status = if exit_code == EXIT_OK { "ok" } else { "failed" };

    match format {
        I18nFontFallbackStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "command: i18n-font-fallback-store inspect");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "integrity_status: {}",
                report.integrity_status.as_str()
            );
            let _ = writeln!(
                out,
                "active: exists={} valid={}",
                report.active_exists, report.active_valid
            );
            if let Some(s) = &report.active_summary {
                let _ = writeln!(
                    out,
                    "active_summary: seq={} default_locale={} locales={} entries={} diagnostics={} min_coverage_bps={} missing_required={}",
                    s.snapshot_seq,
                    s.default_locale,
                    s.locale_count,
                    s.total_fallback_entries,
                    s.diagnostic_count,
                    s.min_coverage_bps,
                    s.missing_required_count
                );
            }
            let _ = writeln!(
                out,
                "backup: exists={} valid={}",
                report.backup_exists, report.backup_valid
            );
            let _ = writeln!(out, "history_count: {}", report.history_items.len());
            let _ = writeln!(out, "quarantine_count: {}", report.quarantine_files.len());
            let _ = writeln!(out, "stale_tmp_count: {}", report.stale_tmp_files.len());
            let _ = writeln!(out, "issues: {}", report.issues.len());
            for issue in &report.issues {
                let _ = writeln!(out, "  - {issue}");
            }
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        I18nFontFallbackStoreOutputFormat::Json => {
            let history_json = report
                .history_items
                .iter()
                .map(|item| {
                    JsonValue::object([
                        (
                            "error",
                            item.error
                                .as_deref()
                                .map(JsonValue::string)
                                .unwrap_or(JsonValue::Null),
                        ),
                        ("file_name", JsonValue::string(&item.file_name)),
                        ("sequence", JsonValue::U64(item.sequence)),
                        (
                            "summary",
                            item.summary
                                .as_ref()
                                .map(summary_to_json)
                                .unwrap_or(JsonValue::Null),
                        ),
                        ("valid", JsonValue::Bool(item.valid)),
                    ])
                })
                .collect();

            JsonValue::object([
                (
                    "active_error",
                    report
                        .active_error
                        .as_deref()
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
                ("active_exists", JsonValue::Bool(report.active_exists)),
                (
                    "active_summary",
                    report
                        .active_summary
                        .as_ref()
                        .map(summary_to_json)
                        .unwrap_or(JsonValue::Null),
                ),
                ("active_valid", JsonValue::Bool(report.active_valid)),
                (
                    "backup_error",
                    report
                        .backup_error
                        .as_deref()
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
                ("backup_exists", JsonValue::Bool(report.backup_exists)),
                ("backup_valid", JsonValue::Bool(report.backup_valid)),
                (
                    "command",
                    JsonValue::string("i18n-font-fallback-store inspect"),
                ),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                ("history_items", JsonValue::Array(history_json)),
                (
                    "integrity_status",
                    JsonValue::string(report.integrity_status.as_str()),
                ),
                (
                    "issues",
                    JsonValue::Array(report.issues.iter().map(JsonValue::string).collect()),
                ),
                (
                    "quarantine_files",
                    JsonValue::Array(
                        report
                            .quarantine_files
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                (
                    "report_blake3_hex",
                    JsonValue::string(&report.report_blake3_hex),
                ),
                (
                    "schema_version",
                    JsonValue::U64(I18N_FONT_FALLBACK_CLI_JSON_SCHEMA_VERSION),
                ),
                (
                    "stale_tmp_files",
                    JsonValue::Array(
                        report
                            .stale_tmp_files
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                ("status", JsonValue::string(status)),
                ("store_dir", JsonValue::string(&report.store_dir)),
            ])
            .to_pretty_string()
        }
        I18nFontFallbackStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_FONT_FALLBACK_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"i18n-font-fallback-store inspect\",\n");
            let _ = writeln!(out, "    status: \"{status}\",");
            let _ = writeln!(out, "    exit_code: {exit_code},");
            out.push_str("    store_dir: ");
            write_escaped_string(&mut out, &report.store_dir);
            out.push_str(",\n");
            let _ = writeln!(
                out,
                "    integrity_status: \"{}\",",
                report.integrity_status.as_str()
            );
            let _ = writeln!(out, "    active_exists: {},", report.active_exists);
            let _ = writeln!(out, "    active_valid: {},", report.active_valid);
            let _ = writeln!(out, "    backup_exists: {},", report.backup_exists);
            let _ = writeln!(out, "    backup_valid: {},", report.backup_valid);
            let _ = writeln!(out, "    history_count: {},", report.history_items.len());
            write_ron_string_slice(&mut out, "quarantine_files", &report.quarantine_files, 4);
            write_ron_string_slice(&mut out, "stale_tmp_files", &report.stale_tmp_files, 4);
            write_ron_string_slice(&mut out, "issues", &report.issues, 4);
            out.push_str("    report_blake3_hex: ");
            write_escaped_string(&mut out, &report.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_verify_report(
    report: &I18nFontFallbackStoreVerifyReport,
    format: I18nFontFallbackStoreOutputFormat,
) -> String {
    let exit_code = if report.verified {
        EXIT_OK
    } else if report.target_seq.is_some() && report.checked_file_count == 0 {
        EXIT_I18N_FONT_FALLBACK_STORE_NOT_FOUND
    } else {
        EXIT_I18N_FONT_FALLBACK_STORE_CORRUPTED
    };
    let status = if report.verified { "ok" } else { "failed" };

    match format {
        I18nFontFallbackStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "command: i18n-font-fallback-store verify");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(out, "strict: {}", report.strict);
            let _ = writeln!(out, "verified: {}", report.verified);
            let _ = writeln!(
                out,
                "integrity_status: {}",
                report.integrity_status.as_str()
            );
            let _ = writeln!(
                out,
                "files: checked={} valid={} failed={}",
                report.checked_file_count, report.valid_file_count, report.failed_file_count
            );
            let _ = writeln!(out, "issues: {}", report.issues.len());
            for issue in &report.issues {
                let _ = writeln!(out, "  - {issue}");
            }
            let _ = writeln!(out, "warnings: {}", report.warnings.len());
            for w in &report.warnings {
                let _ = writeln!(out, "  - {w}");
            }
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        I18nFontFallbackStoreOutputFormat::Json => JsonValue::object([
            (
                "active_summary",
                report
                    .active_summary
                    .as_ref()
                    .map(summary_to_json)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "checked_file_count",
                JsonValue::usize(report.checked_file_count),
            ),
            (
                "command",
                JsonValue::string("i18n-font-fallback-store verify"),
            ),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            (
                "failed_file_count",
                JsonValue::usize(report.failed_file_count),
            ),
            (
                "integrity_status",
                JsonValue::string(report.integrity_status.as_str()),
            ),
            (
                "issues",
                JsonValue::Array(report.issues.iter().map(JsonValue::string).collect()),
            ),
            (
                "report_blake3_hex",
                JsonValue::string(&report.report_blake3_hex),
            ),
            (
                "schema_version",
                JsonValue::U64(I18N_FONT_FALLBACK_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string(status)),
            ("store_dir", JsonValue::string(&report.store_dir)),
            ("strict", JsonValue::Bool(report.strict)),
            (
                "target_seq",
                report
                    .target_seq
                    .map(JsonValue::U64)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "valid_file_count",
                JsonValue::usize(report.valid_file_count),
            ),
            ("verified", JsonValue::Bool(report.verified)),
            (
                "warnings",
                JsonValue::Array(report.warnings.iter().map(JsonValue::string).collect()),
            ),
        ])
        .to_pretty_string(),
        I18nFontFallbackStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_FONT_FALLBACK_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"i18n-font-fallback-store verify\",\n");
            let _ = writeln!(out, "    status: \"{status}\",");
            let _ = writeln!(out, "    exit_code: {exit_code},");
            out.push_str("    store_dir: ");
            write_escaped_string(&mut out, &report.store_dir);
            out.push_str(",\n");
            let _ = writeln!(out, "    strict: {},", report.strict);
            let _ = writeln!(out, "    verified: {},", report.verified);
            let _ = writeln!(
                out,
                "    integrity_status: \"{}\",",
                report.integrity_status.as_str()
            );
            let _ = writeln!(
                out,
                "    checked_file_count: {},",
                report.checked_file_count
            );
            let _ = writeln!(out, "    valid_file_count: {},", report.valid_file_count);
            let _ = writeln!(out, "    failed_file_count: {},", report.failed_file_count);
            write_ron_string_slice(&mut out, "issues", &report.issues, 4);
            write_ron_string_slice(&mut out, "warnings", &report.warnings, 4);
            out.push_str("    report_blake3_hex: ");
            write_escaped_string(&mut out, &report.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_diff_report(
    report: &I18nFontFallbackStoreDiffReport,
    format: I18nFontFallbackStoreOutputFormat,
) -> String {
    let blocked = (report.fail_on_change && report.changed)
        || (report.fail_on_coverage_regression && report.coverage_regressed);
    let exit_code = if blocked {
        EXIT_I18N_FONT_FALLBACK_STORE_CORRUPTED
    } else {
        EXIT_OK
    };
    let status = if blocked { "failed" } else { "ok" };

    match format {
        I18nFontFallbackStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "command: i18n-font-fallback-store diff");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(out, "from_seq: {}", report.diff.from_seq);
            let _ = writeln!(out, "to_seq: {}", report.diff.to_seq);
            let _ = writeln!(out, "changed: {}", report.changed);
            let _ = writeln!(out, "coverage_regressed: {}", report.coverage_regressed);
            let _ = writeln!(
                out,
                "locales: added={} removed={} modified={} unchanged={}",
                report.diff.added_locale_count,
                report.diff.removed_locale_count,
                report.diff.modified_locale_count,
                report.diff.unchanged_locale_count
            );
            let _ = writeln!(out, "coverage_diffs: {}", report.diff.coverage_diffs.len());
            let _ = writeln!(out, "diff_blake3_hex: {}", report.diff.diff_blake3_hex);
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        I18nFontFallbackStoreOutputFormat::Json => {
            let locale_diffs = report
                .diff
                .locale_policy_diffs
                .iter()
                .map(|d| {
                    JsonValue::object([
                        (
                            "added_fonts",
                            JsonValue::Array(d.added_fonts.iter().map(JsonValue::string).collect()),
                        ),
                        ("kind", JsonValue::string(d.kind.as_str())),
                        ("locale_tag", JsonValue::string(&d.locale_tag)),
                        (
                            "removed_fonts",
                            JsonValue::Array(
                                d.removed_fonts.iter().map(JsonValue::string).collect(),
                            ),
                        ),
                        ("reordered", JsonValue::Bool(d.reordered)),
                    ])
                })
                .collect();
            let coverage_diffs = report
                .diff
                .coverage_diffs
                .iter()
                .map(|d| {
                    JsonValue::object([
                        (
                            "coverage_bps_delta",
                            JsonValue::I64(i64::from(d.coverage_bps_delta)),
                        ),
                        (
                            "covered_codepoints_delta",
                            JsonValue::I64(d.covered_codepoints_delta),
                        ),
                        ("kind", JsonValue::string(d.kind.as_str())),
                        ("locale_tag", JsonValue::string(&d.locale_tag)),
                        (
                            "missing_codepoints_delta",
                            JsonValue::I64(d.missing_codepoints_delta),
                        ),
                        (
                            "script_profile",
                            JsonValue::string(d.script_profile.as_str()),
                        ),
                    ])
                })
                .collect();

            JsonValue::object([
                (
                    "added_locale_count",
                    JsonValue::usize(report.diff.added_locale_count),
                ),
                ("changed", JsonValue::Bool(report.changed)),
                (
                    "command",
                    JsonValue::string("i18n-font-fallback-store diff"),
                ),
                ("coverage_diffs", JsonValue::Array(coverage_diffs)),
                (
                    "coverage_regressed",
                    JsonValue::Bool(report.coverage_regressed),
                ),
                (
                    "diff_blake3_hex",
                    JsonValue::string(&report.diff.diff_blake3_hex),
                ),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                ("fail_on_change", JsonValue::Bool(report.fail_on_change)),
                (
                    "fail_on_coverage_regression",
                    JsonValue::Bool(report.fail_on_coverage_regression),
                ),
                (
                    "from_policy_blake3_hex",
                    JsonValue::string(&report.diff.from_policy_blake3_hex),
                ),
                ("from_seq", JsonValue::U64(report.diff.from_seq)),
                ("locale_policy_diffs", JsonValue::Array(locale_diffs)),
                (
                    "modified_locale_count",
                    JsonValue::usize(report.diff.modified_locale_count),
                ),
                (
                    "removed_locale_count",
                    JsonValue::usize(report.diff.removed_locale_count),
                ),
                (
                    "report_blake3_hex",
                    JsonValue::string(&report.report_blake3_hex),
                ),
                (
                    "schema_version",
                    JsonValue::U64(I18N_FONT_FALLBACK_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string(status)),
                ("store_dir", JsonValue::string(&report.store_dir)),
                (
                    "to_policy_blake3_hex",
                    JsonValue::string(&report.diff.to_policy_blake3_hex),
                ),
                ("to_seq", JsonValue::U64(report.diff.to_seq)),
                (
                    "unchanged_locale_count",
                    JsonValue::usize(report.diff.unchanged_locale_count),
                ),
            ])
            .to_pretty_string()
        }
        I18nFontFallbackStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_FONT_FALLBACK_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"i18n-font-fallback-store diff\",\n");
            let _ = writeln!(out, "    status: \"{status}\",");
            let _ = writeln!(out, "    exit_code: {exit_code},");
            out.push_str("    store_dir: ");
            write_escaped_string(&mut out, &report.store_dir);
            out.push_str(",\n");
            let _ = writeln!(out, "    from_seq: {},", report.diff.from_seq);
            let _ = writeln!(out, "    to_seq: {},", report.diff.to_seq);
            let _ = writeln!(out, "    changed: {},", report.changed);
            let _ = writeln!(
                out,
                "    coverage_regressed: {},",
                report.coverage_regressed
            );
            let _ = writeln!(
                out,
                "    added_locale_count: {},",
                report.diff.added_locale_count
            );
            let _ = writeln!(
                out,
                "    removed_locale_count: {},",
                report.diff.removed_locale_count
            );
            let _ = writeln!(
                out,
                "    modified_locale_count: {},",
                report.diff.modified_locale_count
            );
            let _ = writeln!(
                out,
                "    unchanged_locale_count: {},",
                report.diff.unchanged_locale_count
            );
            out.push_str("    diff_blake3_hex: ");
            write_escaped_string(&mut out, &report.diff.diff_blake3_hex);
            out.push_str(",\n");
            out.push_str("    report_blake3_hex: ");
            write_escaped_string(&mut out, &report.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_audit_report(
    report: &I18nFontFallbackStoreAuditReport,
    format: I18nFontFallbackStoreOutputFormat,
) -> String {
    let blocked = report.integrity_status == I18nFontFallbackStoreIntegrityStatus::Corrupted
        || !report.policy_gate_passed;
    let exit_code = if blocked {
        EXIT_I18N_FONT_FALLBACK_STORE_CORRUPTED
    } else {
        EXIT_OK
    };
    let status = if blocked { "failed" } else { "ok" };

    match format {
        I18nFontFallbackStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "command: i18n-font-fallback-store audit");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "integrity_status: {}",
                report.integrity_status.as_str()
            );
            let _ = writeln!(out, "policy_gate_passed: {}", report.policy_gate_passed);
            let _ = writeln!(
                out,
                "history: total={} valid={} corrupted={}",
                report.history_count, report.valid_history_count, report.corrupted_history_count
            );
            let _ = writeln!(out, "transitions: {}", report.transitions.len());
            let _ = writeln!(out, "issues: {}", report.issues.len());
            for issue in &report.issues {
                let _ = writeln!(out, "  - {issue}");
            }
            let _ = write!(out, "audit_blake3_hex: {}", report.audit_blake3_hex);
            out
        }
        I18nFontFallbackStoreOutputFormat::Json => {
            let transitions_json = report
                .transitions
                .iter()
                .map(|tr| {
                    JsonValue::object([
                        (
                            "added_locale_count",
                            JsonValue::usize(tr.added_locale_count),
                        ),
                        (
                            "coverage_diff_count",
                            JsonValue::usize(tr.coverage_diff_count),
                        ),
                        ("coverage_regressed", JsonValue::Bool(tr.coverage_regressed)),
                        ("diff_blake3_hex", JsonValue::string(&tr.diff_blake3_hex)),
                        ("from_seq", JsonValue::U64(tr.from_seq)),
                        (
                            "modified_locale_count",
                            JsonValue::usize(tr.modified_locale_count),
                        ),
                        (
                            "removed_locale_count",
                            JsonValue::usize(tr.removed_locale_count),
                        ),
                        ("to_seq", JsonValue::U64(tr.to_seq)),
                    ])
                })
                .collect();

            JsonValue::object([
                (
                    "active_summary",
                    report
                        .active_summary
                        .as_ref()
                        .map(summary_to_json)
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "audit_blake3_hex",
                    JsonValue::string(&report.audit_blake3_hex),
                ),
                (
                    "command",
                    JsonValue::string("i18n-font-fallback-store audit"),
                ),
                (
                    "corrupted_history_count",
                    JsonValue::usize(report.corrupted_history_count),
                ),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                (
                    "fail_on_missing_required",
                    JsonValue::Bool(report.fail_on_missing_required),
                ),
                ("history_count", JsonValue::usize(report.history_count)),
                (
                    "integrity_status",
                    JsonValue::string(report.integrity_status.as_str()),
                ),
                (
                    "issues",
                    JsonValue::Array(report.issues.iter().map(JsonValue::string).collect()),
                ),
                (
                    "min_coverage_bps_gate",
                    report
                        .min_coverage_bps_gate
                        .map(|v| JsonValue::U64(u64::from(v)))
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "policy_gate_passed",
                    JsonValue::Bool(report.policy_gate_passed),
                ),
                (
                    "quarantine_files",
                    JsonValue::Array(
                        report
                            .quarantine_files
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                (
                    "schema_version",
                    JsonValue::U64(I18N_FONT_FALLBACK_CLI_JSON_SCHEMA_VERSION),
                ),
                (
                    "stale_tmp_files",
                    JsonValue::Array(
                        report
                            .stale_tmp_files
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                ("status", JsonValue::string(status)),
                ("store_dir", JsonValue::string(&report.store_dir)),
                ("transitions", JsonValue::Array(transitions_json)),
                (
                    "valid_history_count",
                    JsonValue::usize(report.valid_history_count),
                ),
            ])
            .to_pretty_string()
        }
        I18nFontFallbackStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_FONT_FALLBACK_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"i18n-font-fallback-store audit\",\n");
            let _ = writeln!(out, "    status: \"{status}\",");
            let _ = writeln!(out, "    exit_code: {exit_code},");
            out.push_str("    store_dir: ");
            write_escaped_string(&mut out, &report.store_dir);
            out.push_str(",\n");
            let _ = writeln!(
                out,
                "    integrity_status: \"{}\",",
                report.integrity_status.as_str()
            );
            let _ = writeln!(
                out,
                "    policy_gate_passed: {},",
                report.policy_gate_passed
            );
            let _ = writeln!(out, "    history_count: {},", report.history_count);
            let _ = writeln!(
                out,
                "    valid_history_count: {},",
                report.valid_history_count
            );
            let _ = writeln!(
                out,
                "    corrupted_history_count: {},",
                report.corrupted_history_count
            );
            let _ = writeln!(out, "    transition_count: {},", report.transitions.len());
            write_ron_string_slice(&mut out, "issues", &report.issues, 4);
            out.push_str("    audit_blake3_hex: ");
            write_escaped_string(&mut out, &report.audit_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_prune_report(
    report: &I18nFontFallbackStorePruneReport,
    format: I18nFontFallbackStoreOutputFormat,
) -> String {
    match format {
        I18nFontFallbackStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "command: i18n-font-fallback-store prune");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(out, "dry_run: {}", report.dry_run);
            let _ = writeln!(
                out,
                "limits: max_history={} max_quarantine={} clean_tmp={}",
                report.max_history, report.max_quarantine, report.clean_tmp
            );
            let _ = writeln!(
                out,
                "pruned: history={} quarantine={} tmp={}",
                report.pruned_history_files.len(),
                report.pruned_quarantine_files.len(),
                report.cleaned_tmp_files.len()
            );
            let _ = writeln!(
                out,
                "retained: history={} quarantine={}",
                report.retained_history_count, report.retained_quarantine_count
            );
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        I18nFontFallbackStoreOutputFormat::Json => JsonValue::object([
            ("clean_tmp", JsonValue::Bool(report.clean_tmp)),
            (
                "cleaned_tmp_files",
                JsonValue::Array(
                    report
                        .cleaned_tmp_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "command",
                JsonValue::string("i18n-font-fallback-store prune"),
            ),
            ("dry_run", JsonValue::Bool(report.dry_run)),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("max_history", JsonValue::usize(report.max_history)),
            ("max_quarantine", JsonValue::usize(report.max_quarantine)),
            (
                "protected_active_seq",
                report
                    .protected_active_seq
                    .map(JsonValue::U64)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "pruned_history_files",
                JsonValue::Array(
                    report
                        .pruned_history_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "pruned_quarantine_files",
                JsonValue::Array(
                    report
                        .pruned_quarantine_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "report_blake3_hex",
                JsonValue::string(&report.report_blake3_hex),
            ),
            (
                "retained_history_count",
                JsonValue::usize(report.retained_history_count),
            ),
            (
                "retained_quarantine_count",
                JsonValue::usize(report.retained_quarantine_count),
            ),
            (
                "schema_version",
                JsonValue::U64(I18N_FONT_FALLBACK_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("ok")),
            ("store_dir", JsonValue::string(&report.store_dir)),
        ])
        .to_pretty_string(),
        I18nFontFallbackStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_FONT_FALLBACK_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"i18n-font-fallback-store prune\",\n");
            out.push_str("    status: \"ok\",\n");
            let _ = writeln!(out, "    exit_code: {EXIT_OK},");
            out.push_str("    store_dir: ");
            write_escaped_string(&mut out, &report.store_dir);
            out.push_str(",\n");
            let _ = writeln!(out, "    dry_run: {},", report.dry_run);
            let _ = writeln!(out, "    max_history: {},", report.max_history);
            let _ = writeln!(out, "    max_quarantine: {},", report.max_quarantine);
            let _ = writeln!(out, "    clean_tmp: {},", report.clean_tmp);
            write_ron_string_slice(
                &mut out,
                "pruned_history_files",
                &report.pruned_history_files,
                4,
            );
            write_ron_string_slice(
                &mut out,
                "pruned_quarantine_files",
                &report.pruned_quarantine_files,
                4,
            );
            write_ron_string_slice(&mut out, "cleaned_tmp_files", &report.cleaned_tmp_files, 4);
            let _ = writeln!(
                out,
                "    retained_history_count: {},",
                report.retained_history_count
            );
            let _ = writeln!(
                out,
                "    retained_quarantine_count: {},",
                report.retained_quarantine_count
            );
            out.push_str("    report_blake3_hex: ");
            write_escaped_string(&mut out, &report.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn write_escaped_string(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_ron_string_set(out: &mut String, field: &str, set: &BTreeSet<String>, indent: usize) {
    let pad = " ".repeat(indent);
    if set.is_empty() {
        let _ = writeln!(out, "{pad}{field}: [],");
        return;
    }
    let _ = writeln!(out, "{pad}{field}: [");
    for item in set {
        out.push_str(&pad);
        out.push_str("    ");
        write_escaped_string(out, item);
        out.push_str(",\n");
    }
    let _ = writeln!(out, "{pad}],");
}

fn write_ron_string_slice(out: &mut String, field: &str, slice: &[String], indent: usize) {
    let pad = " ".repeat(indent);
    if slice.is_empty() {
        let _ = writeln!(out, "{pad}{field}: [],");
        return;
    }
    let _ = writeln!(out, "{pad}{field}: [");
    for item in slice {
        out.push_str(&pad);
        out.push_str("    ");
        write_escaped_string(out, item);
        out.push_str(",\n");
    }
    let _ = writeln!(out, "{pad}],");
}

fn write_ron_string_map(
    out: &mut String,
    field: &str,
    map: &BTreeMap<String, String>,
    indent: usize,
) {
    let pad = " ".repeat(indent);
    if map.is_empty() {
        let _ = writeln!(out, "{pad}{field}: {{}},");
        return;
    }
    let _ = writeln!(out, "{pad}{field}: {{");
    for (k, v) in map {
        out.push_str(&pad);
        out.push_str("    ");
        write_escaped_string(out, k);
        out.push_str(": ");
        write_escaped_string(out, v);
        out.push_str(",\n");
    }
    let _ = writeln!(out, "{pad}}},");
}

fn parse_snapshot_json_str(input: &str) -> Result<I18nFontFallbackPolicySnapshot, String> {
    let parsed = ParsedJson::parse(input).map_err(|err| format!("JSON parse error: {err}"))?;
    let obj = parsed
        .as_object()
        .map_err(|err| format!("expected top-level JSON object: {err}"))?;

    let allowed = [
        "schema_version",
        "snapshot_seq",
        "default_locale",
        "locale_policies",
        "coverage_diagnostics",
        "tags",
        "metadata",
        "policy_blake3_hex",
        "content_blake3_hex",
    ];
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown snapshot JSON field `{key}`"));
        }
    }

    let schema_version = json_req_u32(obj, "schema_version")?;
    let snapshot_seq = json_req_u64(obj, "snapshot_seq")?;
    let default_locale = json_req_str(obj, "default_locale")?.to_owned();

    let policies_obj = obj
        .get("locale_policies")
        .ok_or_else(|| String::from("missing `locale_policies` object"))?
        .as_object()
        .map_err(|err| format!("invalid `locale_policies` object: {err}"))?;
    let mut locale_policies = BTreeMap::new();
    for (locale_key, val) in policies_obj {
        let p_obj = val
            .as_object()
            .map_err(|err| format!("locale_policies[`{locale_key}`] must be an object: {err}"))?;
        let policy = parse_locale_policy_json(p_obj)?;
        locale_policies.insert(locale_key.clone(), policy);
    }

    let diags_arr = obj
        .get("coverage_diagnostics")
        .ok_or_else(|| String::from("missing `coverage_diagnostics` array"))?
        .as_array()
        .map_err(|err| format!("invalid `coverage_diagnostics` array: {err}"))?;
    let mut coverage_diagnostics = Vec::with_capacity(diags_arr.len());
    for item in diags_arr {
        let d_obj = item
            .as_object()
            .map_err(|err| format!("coverage_diagnostics item must be an object: {err}"))?;
        coverage_diagnostics.push(parse_coverage_diagnostic_json(d_obj)?);
    }

    let tags_arr = obj
        .get("tags")
        .ok_or_else(|| String::from("missing `tags` array"))?
        .as_array()
        .map_err(|err| format!("invalid `tags` array: {err}"))?;
    let mut tags = BTreeSet::new();
    for item in tags_arr {
        let s = item
            .as_str()
            .map_err(|err| format!("tags element must be a string: {err}"))?;
        tags.insert(s.to_owned());
    }

    let meta_obj = obj
        .get("metadata")
        .ok_or_else(|| String::from("missing `metadata` object"))?
        .as_object()
        .map_err(|err| format!("invalid `metadata` object: {err}"))?;
    let mut metadata = BTreeMap::new();
    for (k, v) in meta_obj {
        let s = v
            .as_str()
            .map_err(|err| format!("metadata[`{k}`] must be a string: {err}"))?;
        metadata.insert(k.clone(), s.to_owned());
    }

    let policy_blake3_hex = json_req_str(obj, "policy_blake3_hex")?.to_owned();
    let content_blake3_hex = json_req_str(obj, "content_blake3_hex")?.to_owned();

    Ok(I18nFontFallbackPolicySnapshot {
        schema_version,
        snapshot_seq,
        default_locale,
        locale_policies,
        coverage_diagnostics,
        tags,
        metadata,
        policy_blake3_hex,
        content_blake3_hex,
    })
}

fn parse_locale_policy_json(
    obj: &BTreeMap<String, ParsedJson>,
) -> Result<I18nLocaleFontPolicy, String> {
    let allowed = [
        "locale_tag",
        "primary_script",
        "is_rtl",
        "min_acceptable_coverage_bps",
        "fallback_chain",
    ];
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown I18nLocaleFontPolicy JSON field `{key}`"));
        }
    }
    let locale_tag = json_req_str(obj, "locale_tag")?.to_owned();
    let primary_script =
        I18nFontFallbackScriptProfile::parse(json_req_str(obj, "primary_script")?)?;
    let is_rtl = obj
        .get("is_rtl")
        .ok_or_else(|| String::from("missing `is_rtl` bool"))?
        .as_bool()
        .map_err(|err| format!("invalid `is_rtl` bool: {err}"))?;
    let min_acceptable_coverage_bps = json_req_u32(obj, "min_acceptable_coverage_bps")?;
    let chain_arr = obj
        .get("fallback_chain")
        .ok_or_else(|| String::from("missing `fallback_chain` array"))?
        .as_array()
        .map_err(|err| format!("invalid `fallback_chain` array: {err}"))?;
    let mut fallback_chain = Vec::with_capacity(chain_arr.len());
    for item in chain_arr {
        let e_obj = item
            .as_object()
            .map_err(|err| format!("fallback_chain entry must be an object: {err}"))?;
        fallback_chain.push(parse_font_entry_json(e_obj)?);
    }
    Ok(I18nLocaleFontPolicy {
        locale_tag,
        primary_script,
        is_rtl,
        min_acceptable_coverage_bps,
        fallback_chain,
    })
}

fn parse_font_entry_json(
    obj: &BTreeMap<String, ParsedJson>,
) -> Result<I18nFontFallbackEntry, String> {
    let allowed = [
        "font_family",
        "asset_virtual_path",
        "script_profile",
        "role",
        "weight_class",
        "size_adjust_bps",
        "font_blake3_hex",
        "glyph_count",
    ];
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown I18nFontFallbackEntry JSON field `{key}`"));
        }
    }
    let font_family = json_req_str(obj, "font_family")?.to_owned();
    let asset_virtual_path = json_req_str(obj, "asset_virtual_path")?.to_owned();
    let script_profile =
        I18nFontFallbackScriptProfile::parse(json_req_str(obj, "script_profile")?)?;
    let role = I18nFontFallbackRole::parse(json_req_str(obj, "role")?)?;
    let weight_class = u16::try_from(json_req_u64(obj, "weight_class")?)
        .map_err(|_| String::from("weight_class out of u16 range"))?;
    let size_adjust_bps = json_req_u32(obj, "size_adjust_bps")?;
    let font_blake3_hex = json_req_str(obj, "font_blake3_hex")?.to_owned();
    let glyph_count = json_req_u32(obj, "glyph_count")?;
    Ok(I18nFontFallbackEntry {
        font_family,
        asset_virtual_path,
        script_profile,
        role,
        weight_class,
        size_adjust_bps,
        font_blake3_hex,
        glyph_count,
    })
}

fn parse_coverage_diagnostic_json(
    obj: &BTreeMap<String, ParsedJson>,
) -> Result<I18nGlyphCoverageDiagnostic, String> {
    let allowed = [
        "locale_tag",
        "script_profile",
        "required_codepoints",
        "covered_codepoints",
        "missing_codepoints",
        "coverage_bps",
        "sample_missing_codepoints",
        "status",
        "resolved_by_fonts",
    ];
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!(
                "unknown I18nGlyphCoverageDiagnostic JSON field `{key}`"
            ));
        }
    }
    let locale_tag = json_req_str(obj, "locale_tag")?.to_owned();
    let script_profile =
        I18nFontFallbackScriptProfile::parse(json_req_str(obj, "script_profile")?)?;
    let required_codepoints = json_req_u32(obj, "required_codepoints")?;
    let covered_codepoints = json_req_u32(obj, "covered_codepoints")?;
    let missing_codepoints = json_req_u32(obj, "missing_codepoints")?;
    let coverage_bps = json_req_u32(obj, "coverage_bps")?;
    let samples_arr = obj
        .get("sample_missing_codepoints")
        .ok_or_else(|| String::from("missing `sample_missing_codepoints` array"))?
        .as_array()
        .map_err(|err| format!("invalid `sample_missing_codepoints` array: {err}"))?;
    let mut sample_missing_codepoints = BTreeSet::new();
    for item in samples_arr {
        let v = item
            .as_u64()
            .map_err(|err| format!("sample_missing_codepoints element must be u32: {err}"))?;
        let cp = u32::try_from(v)
            .map_err(|_| format!("sample_missing_codepoints value {v} out of u32 range"))?;
        sample_missing_codepoints.insert(cp);
    }
    let status = I18nFontFallbackCoverageStatus::parse(json_req_str(obj, "status")?)?;
    let fonts_arr = obj
        .get("resolved_by_fonts")
        .ok_or_else(|| String::from("missing `resolved_by_fonts` array"))?
        .as_array()
        .map_err(|err| format!("invalid `resolved_by_fonts` array: {err}"))?;
    let mut resolved_by_fonts = Vec::with_capacity(fonts_arr.len());
    for item in fonts_arr {
        let f = item
            .as_str()
            .map_err(|err| format!("resolved_by_fonts element must be string: {err}"))?;
        resolved_by_fonts.push(f.to_owned());
    }
    Ok(I18nGlyphCoverageDiagnostic {
        locale_tag,
        script_profile,
        required_codepoints,
        covered_codepoints,
        missing_codepoints,
        coverage_bps,
        sample_missing_codepoints,
        status,
        resolved_by_fonts,
    })
}

fn json_req_str<'a>(obj: &'a BTreeMap<String, ParsedJson>, key: &str) -> Result<&'a str, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing string field `{key}`"))?
        .as_str()
        .map_err(|err| format!("invalid string field `{key}`: {err}"))
}

fn json_req_u64(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u64, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing u64 field `{key}`"))?
        .as_u64()
        .map_err(|err| format!("invalid u64 field `{key}`: {err}"))
}

fn json_req_u32(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u32, String> {
    let val = json_req_u64(obj, key)?;
    u32::try_from(val).map_err(|_| format!("field `{key}` value {val} out of u32 range"))
}

#[derive(Debug, Clone)]
enum RonValue {
    Bool(bool),
    Int(i128),
    Str(String),
    Ident(String),
    List(Vec<RonValue>),
    Map(Vec<(RonValue, RonValue)>),
    Struct(BTreeMap<String, RonValue>),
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

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else if b == b'/' && self.bytes.get(self.pos + 1) == Some(&b'/') {
                self.pos += 2;
                while let Some(c) = self.peek() {
                    self.pos += 1;
                    if c == b'\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn enter_depth(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_I18N_FONT_FALLBACK_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds {MAX_I18N_FONT_FALLBACK_RON_DEPTH}"
            ));
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_value(&mut self) -> Result<RonValue, String> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(String::from("unexpected end of RON input"));
        };
        match b {
            b'(' => self.parse_struct(),
            b'[' => self.parse_list(),
            b'{' => self.parse_map(),
            b'"' => self.parse_string().map(RonValue::Str),
            b'-' | b'0'..=b'9' => self.parse_int().map(RonValue::Int),
            c if c.is_ascii_alphabetic() || c == b'_' => self.parse_ident_or_bool(),
            other => Err(format!(
                "unexpected byte 0x{other:02x} at offset {}",
                self.pos
            )),
        }
    }

    fn parse_struct(&mut self) -> Result<RonValue, String> {
        self.enter_depth()?;
        self.pos += 1;
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b')') {
                self.pos += 1;
                self.leave_depth();
                return Ok(RonValue::Struct(fields));
            }
            let key = self.parse_ident()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected `:` after field `{key}` at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if fields.insert(key.clone(), value).is_some() {
                return Err(format!("duplicate RON field `{key}`"));
            }
            self.skip_ws();
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() != Some(b')') {
                return Err(format!("expected `,` or `)` at offset {}", self.pos));
            }
        }
    }

    fn parse_list(&mut self) -> Result<RonValue, String> {
        self.enter_depth()?;
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.leave_depth();
                return Ok(RonValue::List(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws();
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() != Some(b']') {
                return Err(format!("expected `,` or `]` at offset {}", self.pos));
            }
        }
    }

    fn parse_map(&mut self) -> Result<RonValue, String> {
        self.enter_depth()?;
        self.pos += 1;
        let mut entries = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.leave_depth();
                return Ok(RonValue::Map(entries));
            }
            let key = self.parse_value()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` in RON map at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() != Some(b'}') {
                return Err(format!("expected `,` or `}}` at offset {}", self.pos));
            }
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        self.skip_ws();
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected identifier at offset {}", self.pos));
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(ToOwned::to_owned)
            .map_err(|err| format!("invalid UTF-8 identifier: {err}"))
    }

    fn parse_ident_or_bool(&mut self) -> Result<RonValue, String> {
        let ident = self.parse_ident()?;
        match ident.as_str() {
            "true" => Ok(RonValue::Bool(true)),
            "false" => Ok(RonValue::Bool(false)),
            _ => {
                self.skip_ws();
                if self.peek() == Some(b'(') {
                    self.parse_struct()
                } else {
                    Ok(RonValue::Ident(ident))
                }
            }
        }
    }

    fn parse_int(&mut self) -> Result<i128, String> {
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
            .map_err(|err| format!("invalid integer bytes: {err}"))?;
        let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
        cleaned
            .parse::<i128>()
            .map_err(|_| format!("invalid integer `{raw}` at offset {start}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(String::from("unterminated escape sequence in RON string"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'0' => out.push('\0'),
                    b'u' => {
                        if self.peek() != Some(b'{') {
                            return Err(String::from("expected `{` after `\\u` in RON string"));
                        }
                        self.pos += 1;
                        let hex_start = self.pos;
                        while let Some(c) = self.peek() {
                            if c == b'}' {
                                break;
                            }
                            self.pos += 1;
                        }
                        if self.peek() != Some(b'}') {
                            return Err(String::from("unterminated `\\u{...}` escape"));
                        }
                        let hex_str = std::str::from_utf8(&self.bytes[hex_start..self.pos])
                            .map_err(|err| format!("invalid unicode escape: {err}"))?;
                        self.pos += 1;
                        let code = u32::from_str_radix(hex_str, 16)
                            .map_err(|_| format!("invalid unicode hex `{hex_str}`"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| format!("invalid unicode scalar 0x{code:x}"))?;
                        out.push(ch);
                    }
                    other => {
                        return Err(format!("unsupported RON escape `\\{}`", other as char));
                    }
                }
            } else {
                let remaining = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|err| format!("invalid UTF-8 in RON string: {err}"))?;
                let ch = remaining
                    .chars()
                    .next()
                    .ok_or_else(|| String::from("unexpected EOF in RON string"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(String::from("unterminated RON string"))
    }
}

fn parse_snapshot_ron_str(input: &str) -> Result<I18nFontFallbackPolicySnapshot, String> {
    let mut parser = RonParser::new(input);
    let root = parser.parse_value()?;
    parser.skip_ws();
    if parser.peek().is_some() {
        return Err(format!(
            "trailing characters in RON at offset {}",
            parser.pos
        ));
    }
    let RonValue::Struct(fields) = root else {
        return Err(String::from("expected top-level RON struct"));
    };

    let allowed = [
        "schema_version",
        "snapshot_seq",
        "default_locale",
        "locale_policies",
        "coverage_diagnostics",
        "tags",
        "metadata",
        "policy_blake3_hex",
        "content_blake3_hex",
    ];
    for key in fields.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown snapshot RON field `{key}`"));
        }
    }

    let schema_version = ron_req_u32(&fields, "schema_version")?;
    let snapshot_seq = ron_req_u64(&fields, "snapshot_seq")?;
    let default_locale = ron_req_str(&fields, "default_locale")?.to_owned();

    let mut locale_policies = BTreeMap::new();
    match fields.get("locale_policies") {
        Some(RonValue::Map(entries)) => {
            for (k, v) in entries {
                let RonValue::Str(locale_key) = k else {
                    return Err(String::from("locale_policies map key must be a string"));
                };
                let RonValue::Struct(p_fields) = v else {
                    return Err(format!("locale_policies[`{locale_key}`] must be a struct"));
                };
                if locale_policies
                    .insert(locale_key.clone(), parse_locale_policy_ron(p_fields)?)
                    .is_some()
                {
                    return Err(format!("duplicate locale_policies key `{locale_key}`"));
                }
            }
        }
        _ => return Err(String::from("missing or invalid `locale_policies` map")),
    }

    let mut coverage_diagnostics = Vec::new();
    match fields.get("coverage_diagnostics") {
        Some(RonValue::List(items)) => {
            for item in items {
                let RonValue::Struct(d_fields) = item else {
                    return Err(String::from("coverage_diagnostics item must be a struct"));
                };
                coverage_diagnostics.push(parse_coverage_diagnostic_ron(d_fields)?);
            }
        }
        _ => {
            return Err(String::from(
                "missing or invalid `coverage_diagnostics` list",
            ));
        }
    }

    let mut tags = BTreeSet::new();
    match fields.get("tags") {
        Some(RonValue::List(items)) => {
            for item in items {
                let RonValue::Str(s) = item else {
                    return Err(String::from("tags element must be a string"));
                };
                tags.insert(s.clone());
            }
        }
        _ => return Err(String::from("missing or invalid `tags` list")),
    }

    let mut metadata = BTreeMap::new();
    match fields.get("metadata") {
        Some(RonValue::Map(entries)) => {
            for (k, v) in entries {
                let (RonValue::Str(ks), RonValue::Str(vs)) = (k, v) else {
                    return Err(String::from("metadata entries must be string -> string"));
                };
                metadata.insert(ks.clone(), vs.clone());
            }
        }
        _ => return Err(String::from("missing or invalid `metadata` map")),
    }

    let policy_blake3_hex = ron_req_str(&fields, "policy_blake3_hex")?.to_owned();
    let content_blake3_hex = ron_req_str(&fields, "content_blake3_hex")?.to_owned();

    Ok(I18nFontFallbackPolicySnapshot {
        schema_version,
        snapshot_seq,
        default_locale,
        locale_policies,
        coverage_diagnostics,
        tags,
        metadata,
        policy_blake3_hex,
        content_blake3_hex,
    })
}

fn parse_locale_policy_ron(
    fields: &BTreeMap<String, RonValue>,
) -> Result<I18nLocaleFontPolicy, String> {
    let allowed = [
        "locale_tag",
        "primary_script",
        "is_rtl",
        "min_acceptable_coverage_bps",
        "fallback_chain",
    ];
    for key in fields.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown I18nLocaleFontPolicy RON field `{key}`"));
        }
    }
    let locale_tag = ron_req_str(fields, "locale_tag")?.to_owned();
    let primary_script =
        I18nFontFallbackScriptProfile::parse(ron_req_ident(fields, "primary_script")?)?;
    let is_rtl = ron_req_bool(fields, "is_rtl")?;
    let min_acceptable_coverage_bps = ron_req_u32(fields, "min_acceptable_coverage_bps")?;
    let mut fallback_chain = Vec::new();
    match fields.get("fallback_chain") {
        Some(RonValue::List(items)) => {
            for item in items {
                let RonValue::Struct(e_fields) = item else {
                    return Err(String::from("fallback_chain item must be a struct"));
                };
                fallback_chain.push(parse_font_entry_ron(e_fields)?);
            }
        }
        _ => return Err(String::from("missing or invalid `fallback_chain` list")),
    }
    Ok(I18nLocaleFontPolicy {
        locale_tag,
        primary_script,
        is_rtl,
        min_acceptable_coverage_bps,
        fallback_chain,
    })
}

fn parse_font_entry_ron(
    fields: &BTreeMap<String, RonValue>,
) -> Result<I18nFontFallbackEntry, String> {
    let allowed = [
        "font_family",
        "asset_virtual_path",
        "script_profile",
        "role",
        "weight_class",
        "size_adjust_bps",
        "font_blake3_hex",
        "glyph_count",
    ];
    for key in fields.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown I18nFontFallbackEntry RON field `{key}`"));
        }
    }
    let font_family = ron_req_str(fields, "font_family")?.to_owned();
    let asset_virtual_path = ron_req_str(fields, "asset_virtual_path")?.to_owned();
    let script_profile =
        I18nFontFallbackScriptProfile::parse(ron_req_ident(fields, "script_profile")?)?;
    let role = I18nFontFallbackRole::parse(ron_req_ident(fields, "role")?)?;
    let weight_class = u16::try_from(ron_req_u64(fields, "weight_class")?)
        .map_err(|_| String::from("weight_class out of u16 range"))?;
    let size_adjust_bps = ron_req_u32(fields, "size_adjust_bps")?;
    let font_blake3_hex = ron_req_str(fields, "font_blake3_hex")?.to_owned();
    let glyph_count = ron_req_u32(fields, "glyph_count")?;
    Ok(I18nFontFallbackEntry {
        font_family,
        asset_virtual_path,
        script_profile,
        role,
        weight_class,
        size_adjust_bps,
        font_blake3_hex,
        glyph_count,
    })
}

fn parse_coverage_diagnostic_ron(
    fields: &BTreeMap<String, RonValue>,
) -> Result<I18nGlyphCoverageDiagnostic, String> {
    let allowed = [
        "locale_tag",
        "script_profile",
        "required_codepoints",
        "covered_codepoints",
        "missing_codepoints",
        "coverage_bps",
        "sample_missing_codepoints",
        "status",
        "resolved_by_fonts",
    ];
    for key in fields.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!(
                "unknown I18nGlyphCoverageDiagnostic RON field `{key}`"
            ));
        }
    }
    let locale_tag = ron_req_str(fields, "locale_tag")?.to_owned();
    let script_profile =
        I18nFontFallbackScriptProfile::parse(ron_req_ident(fields, "script_profile")?)?;
    let required_codepoints = ron_req_u32(fields, "required_codepoints")?;
    let covered_codepoints = ron_req_u32(fields, "covered_codepoints")?;
    let missing_codepoints = ron_req_u32(fields, "missing_codepoints")?;
    let coverage_bps = ron_req_u32(fields, "coverage_bps")?;

    let mut sample_missing_codepoints = BTreeSet::new();
    match fields.get("sample_missing_codepoints") {
        Some(RonValue::List(items)) => {
            for item in items {
                let RonValue::Int(v) = item else {
                    return Err(String::from(
                        "sample_missing_codepoints item must be integer",
                    ));
                };
                let cp = u32::try_from(*v)
                    .map_err(|_| format!("sample_missing_codepoints value {v} out of u32 range"))?;
                sample_missing_codepoints.insert(cp);
            }
        }
        _ => {
            return Err(String::from(
                "missing or invalid `sample_missing_codepoints` list",
            ));
        }
    }

    let status = I18nFontFallbackCoverageStatus::parse(ron_req_ident(fields, "status")?)?;

    let mut resolved_by_fonts = Vec::new();
    match fields.get("resolved_by_fonts") {
        Some(RonValue::List(items)) => {
            for item in items {
                let RonValue::Str(s) = item else {
                    return Err(String::from("resolved_by_fonts item must be a string"));
                };
                resolved_by_fonts.push(s.clone());
            }
        }
        _ => return Err(String::from("missing or invalid `resolved_by_fonts` list")),
    }

    Ok(I18nGlyphCoverageDiagnostic {
        locale_tag,
        script_profile,
        required_codepoints,
        covered_codepoints,
        missing_codepoints,
        coverage_bps,
        sample_missing_codepoints,
        status,
        resolved_by_fonts,
    })
}

fn ron_req_str<'a>(fields: &'a BTreeMap<String, RonValue>, key: &str) -> Result<&'a str, String> {
    match fields.get(key) {
        Some(RonValue::Str(s)) => Ok(s.as_str()),
        _ => Err(format!("missing or invalid RON string field `{key}`")),
    }
}

fn ron_req_ident<'a>(fields: &'a BTreeMap<String, RonValue>, key: &str) -> Result<&'a str, String> {
    match fields.get(key) {
        Some(RonValue::Ident(s)) | Some(RonValue::Str(s)) => Ok(s.as_str()),
        _ => Err(format!("missing or invalid RON enum field `{key}`")),
    }
}

fn ron_req_bool(fields: &BTreeMap<String, RonValue>, key: &str) -> Result<bool, String> {
    match fields.get(key) {
        Some(RonValue::Bool(b)) => Ok(*b),
        _ => Err(format!("missing or invalid RON bool field `{key}`")),
    }
}

fn ron_req_u64(fields: &BTreeMap<String, RonValue>, key: &str) -> Result<u64, String> {
    match fields.get(key) {
        Some(RonValue::Int(v)) => {
            u64::try_from(*v).map_err(|_| format!("RON field `{key}` value {v} out of u64 range"))
        }
        _ => Err(format!("missing or invalid RON u64 field `{key}`")),
    }
}

fn ron_req_u32(fields: &BTreeMap<String, RonValue>, key: &str) -> Result<u32, String> {
    let val = ron_req_u64(fields, key)?;
    u32::try_from(val).map_err(|_| format!("RON field `{key}` value {val} out of u32 range"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn make_sample_snapshot(seq: u64, covered: u32) -> I18nFontFallbackPolicySnapshot {
        let entry = I18nFontFallbackEntry::new(
            "Noto Sans CJK SC",
            "fonts/cjk/NotoSansCJKsc-Regular.otf",
            I18nFontFallbackScriptProfile::Cjk,
            I18nFontFallbackRole::Primary,
            400,
            10_000,
            sample_digest(0xab),
            65_535,
        )
        .expect("entry");
        let policy = I18nLocaleFontPolicy::new(
            "zh-CN",
            I18nFontFallbackScriptProfile::Cjk,
            false,
            9_500,
            vec![entry],
        )
        .expect("policy");
        let mut policies = BTreeMap::new();
        policies.insert(policy.locale_tag.clone(), policy);

        let missing_samples = if covered < 1000 {
            BTreeSet::from([0x4E00])
        } else {
            BTreeSet::new()
        };
        let status = if covered == 1000 {
            I18nFontFallbackCoverageStatus::Full
        } else {
            I18nFontFallbackCoverageStatus::Degraded
        };
        let diag = I18nGlyphCoverageDiagnostic::new(
            "zh-CN",
            I18nFontFallbackScriptProfile::Cjk,
            1000,
            covered,
            missing_samples,
            status,
            vec![String::from("Noto Sans CJK SC")],
        )
        .expect("diag");

        I18nFontFallbackPolicySnapshot::new(
            seq,
            "zh-CN",
            policies,
            vec![diag],
            BTreeSet::from([String::from("release")]),
            BTreeMap::from([(String::from("env"), String::from("test"))]),
        )
        .expect("snapshot")
    }

    #[test]
    fn snapshot_ron_and_json_roundtrip_preserve_digests() {
        let snap = make_sample_snapshot(1, 1000);
        let ron = snap.to_canonical_ron();
        let from_ron = parse_i18n_font_fallback_snapshot_str(&ron).expect("parse ron");
        assert_eq!(snap, from_ron);

        let json = snap.to_canonical_json();
        let from_json = parse_i18n_font_fallback_snapshot_str(&json).expect("parse json");
        assert_eq!(snap, from_json);
    }

    #[test]
    fn diff_detects_coverage_regression_deterministically() {
        let s1 = make_sample_snapshot(1, 1000);
        let s2 = make_sample_snapshot(2, 920);
        let diff_a = compute_i18n_font_fallback_diff(&s1, &s2).expect("diff a");
        let diff_b = compute_i18n_font_fallback_diff(&s1, &s2).expect("diff b");
        assert_eq!(diff_a, diff_b);
        assert!(!diff_a.is_empty());
        assert!(diff_a.has_coverage_regression());
        assert_eq!(diff_a.coverage_diffs.len(), 1);
        assert_eq!(diff_a.coverage_diffs[0].coverage_bps_delta, -800);
    }
}
