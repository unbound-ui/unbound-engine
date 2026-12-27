use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_assets::{
    FontAssetDescriptor, FontAuditOptions, FontCoverageAuditReport, FontFallbackError,
    FontFallbackRegistry, FontMatchSource, FontRole, FontScript, I18N_FONT_FALLBACK_SCHEMA_VERSION,
    ModI18nOverlaySnapshot, ResolvedFontEntry, TofuSeverity, build_locale_fallback_chain,
    normalize_locale_tag, validate_font_id,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex, hex_to_hash};

pub const I18N_FONT_FALLBACK_BRIDGE_SCHEMA_VERSION: u32 = 1;
pub const I18N_FONT_FALLBACK_BRIDGE_PARTICIPANT_NAME: &str = "i18n_font_fallback_runtime_bridge";
pub const I18N_FONT_FALLBACK_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:i18n-font-fallback-runtime-state:v1\0";
pub const I18N_FONT_FALLBACK_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:i18n-font-fallback-runtime-snapshot:v1\0";
pub const I18N_FONT_FALLBACK_BRIDGE_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:i18n-font-fallback-change-report:v1\0";
pub const I18N_FONT_FALLBACK_BRIDGE_RESOLUTION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:i18n-font-fallback-resolution:v1\0";
pub const DEFAULT_MAX_FONT_FALLBACK_HISTORY_LEN: usize = 64;
pub const DEFAULT_MAX_FONT_FALLBACK_DIAGNOSTICS_LEN: usize = 128;

const MAX_SERIALIZED_BYTES: usize = 8 * 1024 * 1024;
const MAX_PARSE_DEPTH: usize = 64;
const MAX_FALLBACK_EXPANSION_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum GlyphCoveragePolicy {
    #[default]
    AllowFallback,
    RequirePrimaryOrScriptMatch,
    RejectAnyMissingGlyph,
}

impl GlyphCoveragePolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowFallback => "allow_fallback",
            Self::RequirePrimaryOrScriptMatch => "require_primary_or_script_match",
            Self::RejectAnyMissingGlyph => "reject_any_missing_glyph",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, I18nFontFallbackRuntimeBridgeError> {
        match raw {
            "allow_fallback" => Ok(Self::AllowFallback),
            "require_primary_or_script_match" => Ok(Self::RequirePrimaryOrScriptMatch),
            "reject_any_missing_glyph" => Ok(Self::RejectAnyMissingGlyph),
            other => Err(parse_err(
                "enum",
                format!("unknown GlyphCoveragePolicy `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::AllowFallback => 0,
            Self::RequirePrimaryOrScriptMatch => 1,
            Self::RejectAnyMissingGlyph => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackRuntimePolicy {
    pub coverage_policy: GlyphCoveragePolicy,
    pub reject_registry_with_critical_tofu: bool,
    pub record_fallback_diagnostics: bool,
    pub ignore_whitespace_and_control: bool,
    pub strip_named_placeholders: bool,
    pub critical_missing_ratio_bps: u32,
    pub max_sample_keys_per_codepoint: usize,
    pub max_history_len: usize,
    pub max_diagnostics_len: usize,
}

impl Default for I18nFontFallbackRuntimePolicy {
    fn default() -> Self {
        Self {
            coverage_policy: GlyphCoveragePolicy::AllowFallback,
            reject_registry_with_critical_tofu: false,
            record_fallback_diagnostics: true,
            ignore_whitespace_and_control: true,
            strip_named_placeholders: false,
            critical_missing_ratio_bps: 500,
            max_sample_keys_per_codepoint: 8,
            max_history_len: DEFAULT_MAX_FONT_FALLBACK_HISTORY_LEN,
            max_diagnostics_len: DEFAULT_MAX_FONT_FALLBACK_DIAGNOSTICS_LEN,
        }
    }
}

impl I18nFontFallbackRuntimePolicy {
    #[must_use]
    pub const fn with_coverage_policy(mut self, policy: GlyphCoveragePolicy) -> Self {
        self.coverage_policy = policy;
        self
    }

    #[must_use]
    pub const fn with_reject_registry_with_critical_tofu(mut self, reject: bool) -> Self {
        self.reject_registry_with_critical_tofu = reject;
        self
    }

    #[must_use]
    pub const fn with_record_fallback_diagnostics(mut self, record: bool) -> Self {
        self.record_fallback_diagnostics = record;
        self
    }

    #[must_use]
    pub const fn with_ignore_whitespace_and_control(mut self, ignore: bool) -> Self {
        self.ignore_whitespace_and_control = ignore;
        self
    }

    #[must_use]
    pub const fn with_strip_named_placeholders(mut self, strip: bool) -> Self {
        self.strip_named_placeholders = strip;
        self
    }

    #[must_use]
    pub const fn with_critical_missing_ratio_bps(mut self, bps: u32) -> Self {
        self.critical_missing_ratio_bps = bps;
        self
    }

    #[must_use]
    pub const fn with_max_history_len(mut self, max_history_len: usize) -> Self {
        self.max_history_len = max_history_len;
        self
    }

    #[must_use]
    pub const fn with_max_diagnostics_len(mut self, max_diagnostics_len: usize) -> Self {
        self.max_diagnostics_len = max_diagnostics_len;
        self
    }

    #[must_use]
    pub fn to_audit_options(&self) -> FontAuditOptions {
        FontAuditOptions {
            ignore_whitespace_and_control: self.ignore_whitespace_and_control,
            strip_named_placeholders: self.strip_named_placeholders,
            critical_missing_ratio_bps: self.critical_missing_ratio_bps,
            critical_key_prefixes: BTreeSet::new(),
            max_sample_keys_per_codepoint: self.max_sample_keys_per_codepoint,
        }
    }

    pub fn validate(&self) -> Result<(), I18nFontFallbackRuntimeBridgeError> {
        if self.max_history_len == 0 {
            return Err(I18nFontFallbackRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_history_len must be greater than 0"),
            });
        }
        if self.max_diagnostics_len == 0 {
            return Err(I18nFontFallbackRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_diagnostics_len must be greater than 0"),
            });
        }
        if self.critical_missing_ratio_bps > 10_000 {
            return Err(I18nFontFallbackRuntimeBridgeError::InvalidPolicy {
                reason: String::from("critical_missing_ratio_bps must not exceed 10000"),
            });
        }
        if self.max_sample_keys_per_codepoint == 0 {
            return Err(I18nFontFallbackRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_sample_keys_per_codepoint must be greater than 0"),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontRuntimeOverride {
    pub locale_tag: String,
    pub script: Option<FontScript>,
    pub font_ids: Vec<String>,
    pub reason: String,
}

impl I18nFontRuntimeOverride {
    pub fn new(
        locale_tag: impl AsRef<str>,
        script: Option<FontScript>,
        font_ids: impl IntoIterator<Item = impl Into<String>>,
        reason: impl Into<String>,
    ) -> Result<Self, I18nFontFallbackRuntimeBridgeError> {
        let locale_tag = normalize_bridge_locale(locale_tag.as_ref())?;
        let mut deduped = Vec::new();
        for raw_id in font_ids {
            let font_id = raw_id.into();
            validate_font_id(&font_id)?;
            if !deduped.contains(&font_id) {
                deduped.push(font_id);
            }
        }
        if deduped.is_empty() {
            return Err(I18nFontFallbackRuntimeBridgeError::InvalidOverride {
                locale_tag,
                reason: String::from("override font_ids must not be empty"),
            });
        }
        let reason = reason.into();
        if reason.trim().is_empty() {
            return Err(I18nFontFallbackRuntimeBridgeError::InvalidOverride {
                locale_tag,
                reason: String::from("override reason must not be empty"),
            });
        }
        Ok(Self {
            locale_tag,
            script,
            font_ids: deduped,
            reason,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct I18nFontFallbackRegistryPatch {
    pub new_default_locale: Option<String>,
    pub upsert_fonts: Vec<FontAssetDescriptor>,
    pub remove_fonts: BTreeSet<String>,
    pub set_locale_rules: BTreeMap<String, Vec<String>>,
    pub remove_locale_rules: BTreeSet<String>,
    pub set_script_fallbacks: BTreeMap<FontScript, Vec<String>>,
    pub remove_script_fallbacks: BTreeSet<FontScript>,
    pub replace_global_fallbacks: Option<Vec<String>>,
    pub set_locale_fallback_links: BTreeMap<String, Vec<String>>,
    pub remove_locale_fallback_links: BTreeSet<String>,
    pub set_font_fallback_links: BTreeMap<String, Vec<String>>,
    pub remove_font_fallback_links: BTreeSet<String>,
}

impl I18nFontFallbackRegistryPatch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_default_locale(mut self, locale: impl Into<String>) -> Self {
        self.new_default_locale = Some(locale.into());
        self
    }

    #[must_use]
    pub fn upsert_font(mut self, descriptor: FontAssetDescriptor) -> Self {
        self.upsert_fonts.push(descriptor);
        self
    }

    #[must_use]
    pub fn upsert_fonts(
        mut self,
        descriptors: impl IntoIterator<Item = FontAssetDescriptor>,
    ) -> Self {
        self.upsert_fonts.extend(descriptors);
        self
    }

    #[must_use]
    pub fn remove_font(mut self, font_id: impl Into<String>) -> Self {
        self.remove_fonts.insert(font_id.into());
        self
    }

    #[must_use]
    pub fn set_locale_rule(
        mut self,
        locale: impl Into<String>,
        font_ids: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.set_locale_rules.insert(
            locale.into(),
            font_ids.into_iter().map(Into::into).collect(),
        );
        self
    }

    #[must_use]
    pub fn remove_locale_rule(mut self, locale: impl Into<String>) -> Self {
        self.remove_locale_rules.insert(locale.into());
        self
    }

    #[must_use]
    pub fn set_script_fallback(
        mut self,
        script: FontScript,
        font_ids: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.set_script_fallbacks
            .insert(script, font_ids.into_iter().map(Into::into).collect());
        self
    }

    #[must_use]
    pub fn remove_script_fallback(mut self, script: FontScript) -> Self {
        self.remove_script_fallbacks.insert(script);
        self
    }

    #[must_use]
    pub fn with_global_fallbacks(
        mut self,
        font_ids: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.replace_global_fallbacks = Some(font_ids.into_iter().map(Into::into).collect());
        self
    }

    #[must_use]
    pub fn set_locale_fallback_link(
        mut self,
        locale: impl Into<String>,
        fallback_locales: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.set_locale_fallback_links.insert(
            locale.into(),
            fallback_locales.into_iter().map(Into::into).collect(),
        );
        self
    }

    #[must_use]
    pub fn remove_locale_fallback_link(mut self, locale: impl Into<String>) -> Self {
        self.remove_locale_fallback_links.insert(locale.into());
        self
    }

    #[must_use]
    pub fn set_font_fallback_link(
        mut self,
        font_id: impl Into<String>,
        fallback_font_ids: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.set_font_fallback_links.insert(
            font_id.into(),
            fallback_font_ids.into_iter().map(Into::into).collect(),
        );
        self
    }

    #[must_use]
    pub fn remove_font_fallback_link(mut self, font_id: impl Into<String>) -> Self {
        self.remove_font_fallback_links.insert(font_id.into());
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl I18nFontFallbackDiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, I18nFontFallbackRuntimeBridgeError> {
        match raw {
            "info" => Ok(Self::Info),
            "warning" => Ok(Self::Warning),
            "error" => Ok(Self::Error),
            other => Err(parse_err(
                "enum",
                format!("unknown I18nFontFallbackDiagnosticSeverity `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Error => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackDiagnosticKind {
    RegistryMounted,
    RegistryHotReplaced,
    RegistryIncrementalPatched,
    RegistryRejected,
    FallbackCycleRejected,
    LocaleSwitched,
    ScriptOverrideSwitched,
    RuntimeOverrideApplied,
    RuntimeOverrideRemoved,
    FallbackLinksUpdated,
    GlyphFallbackDegraded,
    MissingGlyphDetected,
    PieSessionEntered,
    PieSessionRolledBack,
}

impl I18nFontFallbackDiagnosticKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RegistryMounted => "registry_mounted",
            Self::RegistryHotReplaced => "registry_hot_replaced",
            Self::RegistryIncrementalPatched => "registry_incremental_patched",
            Self::RegistryRejected => "registry_rejected",
            Self::FallbackCycleRejected => "fallback_cycle_rejected",
            Self::LocaleSwitched => "locale_switched",
            Self::ScriptOverrideSwitched => "script_override_switched",
            Self::RuntimeOverrideApplied => "runtime_override_applied",
            Self::RuntimeOverrideRemoved => "runtime_override_removed",
            Self::FallbackLinksUpdated => "fallback_links_updated",
            Self::GlyphFallbackDegraded => "glyph_fallback_degraded",
            Self::MissingGlyphDetected => "missing_glyph_detected",
            Self::PieSessionEntered => "pie_session_entered",
            Self::PieSessionRolledBack => "pie_session_rolled_back",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, I18nFontFallbackRuntimeBridgeError> {
        match raw {
            "registry_mounted" => Ok(Self::RegistryMounted),
            "registry_hot_replaced" => Ok(Self::RegistryHotReplaced),
            "registry_incremental_patched" => Ok(Self::RegistryIncrementalPatched),
            "registry_rejected" => Ok(Self::RegistryRejected),
            "fallback_cycle_rejected" => Ok(Self::FallbackCycleRejected),
            "locale_switched" => Ok(Self::LocaleSwitched),
            "script_override_switched" => Ok(Self::ScriptOverrideSwitched),
            "runtime_override_applied" => Ok(Self::RuntimeOverrideApplied),
            "runtime_override_removed" => Ok(Self::RuntimeOverrideRemoved),
            "fallback_links_updated" => Ok(Self::FallbackLinksUpdated),
            "glyph_fallback_degraded" => Ok(Self::GlyphFallbackDegraded),
            "missing_glyph_detected" => Ok(Self::MissingGlyphDetected),
            "pie_session_entered" => Ok(Self::PieSessionEntered),
            "pie_session_rolled_back" => Ok(Self::PieSessionRolledBack),
            other => Err(parse_err(
                "enum",
                format!("unknown I18nFontFallbackDiagnosticKind `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::RegistryMounted => 0,
            Self::RegistryHotReplaced => 1,
            Self::RegistryIncrementalPatched => 2,
            Self::RegistryRejected => 3,
            Self::FallbackCycleRejected => 4,
            Self::LocaleSwitched => 5,
            Self::ScriptOverrideSwitched => 6,
            Self::RuntimeOverrideApplied => 7,
            Self::RuntimeOverrideRemoved => 8,
            Self::FallbackLinksUpdated => 9,
            Self::GlyphFallbackDegraded => 10,
            Self::MissingGlyphDetected => 11,
            Self::PieSessionEntered => 12,
            Self::PieSessionRolledBack => 13,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDiagnosticEntry {
    pub sequence: u64,
    pub severity: I18nFontFallbackDiagnosticSeverity,
    pub kind: I18nFontFallbackDiagnosticKind,
    pub locale_tag: Option<String>,
    pub font_id: Option<String>,
    pub codepoint_hex: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackChangeKind {
    RegistryMounted,
    LocaleSwitched,
    ScriptOverrideSwitched,
    RegistryHotReplaced,
    RegistryIncrementalPatched,
    FallbackLinksUpdated,
    RuntimeOverrideChanged,
}

impl I18nFontFallbackChangeKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RegistryMounted => "registry_mounted",
            Self::LocaleSwitched => "locale_switched",
            Self::ScriptOverrideSwitched => "script_override_switched",
            Self::RegistryHotReplaced => "registry_hot_replaced",
            Self::RegistryIncrementalPatched => "registry_incremental_patched",
            Self::FallbackLinksUpdated => "fallback_links_updated",
            Self::RuntimeOverrideChanged => "runtime_override_changed",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, I18nFontFallbackRuntimeBridgeError> {
        match raw {
            "registry_mounted" => Ok(Self::RegistryMounted),
            "locale_switched" => Ok(Self::LocaleSwitched),
            "script_override_switched" => Ok(Self::ScriptOverrideSwitched),
            "registry_hot_replaced" => Ok(Self::RegistryHotReplaced),
            "registry_incremental_patched" => Ok(Self::RegistryIncrementalPatched),
            "fallback_links_updated" => Ok(Self::FallbackLinksUpdated),
            "runtime_override_changed" => Ok(Self::RuntimeOverrideChanged),
            other => Err(parse_err(
                "enum",
                format!("unknown I18nFontFallbackChangeKind `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::RegistryMounted => 0,
            Self::LocaleSwitched => 1,
            Self::ScriptOverrideSwitched => 2,
            Self::RegistryHotReplaced => 3,
            Self::RegistryIncrementalPatched => 4,
            Self::FallbackLinksUpdated => 5,
            Self::RuntimeOverrideChanged => 6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontChainDiffStatus {
    Added,
    Removed,
    Updated,
    BecameEmpty,
}

impl I18nFontChainDiffStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Updated => "updated",
            Self::BecameEmpty => "became_empty",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, I18nFontFallbackRuntimeBridgeError> {
        match raw {
            "added" => Ok(Self::Added),
            "removed" => Ok(Self::Removed),
            "updated" => Ok(Self::Updated),
            "became_empty" => Ok(Self::BecameEmpty),
            other => Err(parse_err(
                "enum",
                format!("unknown I18nFontChainDiffStatus `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Added => 0,
            Self::Removed => 1,
            Self::Updated => 2,
            Self::BecameEmpty => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontChainDiff {
    pub locale_tag: String,
    pub status: I18nFontChainDiffStatus,
    pub previous_font_ids: Vec<String>,
    pub current_font_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontChainResolution {
    pub requested_locale: String,
    pub normalized_locale: String,
    pub resolved_script: FontScript,
    pub is_rtl: bool,
    pub locale_fallback_chain: Vec<String>,
    pub entries: Vec<ResolvedFontEntry>,
    pub used_runtime_override: bool,
    pub used_locale_fallback_link: bool,
    pub used_font_fallback_link: bool,
    pub resolution_digest_blake3: [u8; 32],
}

impl I18nFontChainResolution {
    #[must_use]
    pub fn font_ids(&self) -> Vec<&str> {
        self.entries.iter().map(|e| e.font_id.as_str()).collect()
    }

    #[must_use]
    pub fn resolution_digest_hex(&self) -> String {
        hash_to_hex(&self.resolution_digest_blake3)
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        self.compute_digest_blake3() == self.resolution_digest_blake3
    }

    fn compute_digest_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_FONT_FALLBACK_BRIDGE_RESOLUTION_DIGEST_DOMAIN);
        hash_chain_resolution_fields(&mut hasher, self);
        hasher.finalize()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlyphResolutionOutcome {
    pub locale: String,
    pub script: FontScript,
    pub total_glyphs: u64,
    pub primary_hits: u64,
    pub fallback_hits: u64,
    pub missing_glyphs: u64,
    pub coverage_bps: u32,
    pub severity: TofuSeverity,
    pub degraded_codepoints: Vec<(u32, String)>,
    pub missing_codepoints: Vec<u32>,
    pub hit_font_ids: Vec<String>,
    pub resolution_digest_blake3: [u8; 32],
}

impl I18nGlyphResolutionOutcome {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.missing_glyphs == 0
    }

    #[must_use]
    pub fn has_degradation(&self) -> bool {
        self.fallback_hits > 0 || self.missing_glyphs > 0
    }

    #[must_use]
    pub fn resolution_digest_hex(&self) -> String {
        hash_to_hex(&self.resolution_digest_blake3)
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        self.compute_digest_blake3() == self.resolution_digest_blake3
    }

    fn compute_digest_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_FONT_FALLBACK_BRIDGE_RESOLUTION_DIGEST_DOMAIN);
        hasher.write_str("glyph_text");
        hasher.write_str(&self.locale);
        hasher.write_bytes(&[font_script_tag(self.script)]);
        hasher.write_u64(self.total_glyphs);
        hasher.write_u64(self.primary_hits);
        hasher.write_u64(self.fallback_hits);
        hasher.write_u64(self.missing_glyphs);
        hasher.write_u32(self.coverage_bps);
        hasher.write_bytes(&[tofu_severity_tag(self.severity)]);
        hasher.write_u64(self.degraded_codepoints.len() as u64);
        for (cp, font_id) in &self.degraded_codepoints {
            hasher.write_u32(*cp);
            hasher.write_str(font_id);
        }
        hasher.write_u64(self.missing_codepoints.len() as u64);
        for &cp in &self.missing_codepoints {
            hasher.write_u32(cp);
        }
        hasher.write_u64(self.hit_font_ids.len() as u64);
        for font_id in &self.hit_font_ids {
            hasher.write_str(font_id);
        }
        hasher.finalize()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackChangeReport {
    pub schema_version: u32,
    pub change_sequence: u64,
    pub runtime_generation: u64,
    pub change_kind: I18nFontFallbackChangeKind,
    pub active_locale: String,
    pub active_script: FontScript,
    pub before_state_digest_hex: String,
    pub after_state_digest_hex: String,
    pub changed_chains: Vec<I18nFontChainDiff>,
    pub unchanged_count: usize,
    pub empty_chain_count: usize,
    pub report_digest_blake3: [u8; 32],
}

impl I18nFontFallbackChangeReport {
    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        hash_to_hex(&self.report_digest_blake3)
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        self.compute_digest_blake3() == self.report_digest_blake3
    }

    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nFontFallbackRuntimeBridgeError> {
        out.clear();
        write_change_report_ron(out, self);
        Ok(())
    }

    pub fn to_canonical_ron(&self) -> Result<String, I18nFontFallbackRuntimeBridgeError> {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, I18nFontFallbackRuntimeBridgeError> {
        check_size_limit(raw.len())?;
        let value = parse_ron_value(raw)?;
        let report = decode_change_report_value(&value, "RON")?;
        report.validate_integrity()?;
        Ok(report)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_change_report_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(1024);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, I18nFontFallbackRuntimeBridgeError> {
        check_size_limit(raw.len())?;
        let value = parse_json_value(raw)?;
        let report = decode_change_report_value(&value, "JSON")?;
        report.validate_integrity()?;
        Ok(report)
    }

    fn compute_digest_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_FONT_FALLBACK_BRIDGE_REPORT_DIGEST_DOMAIN);
        hasher.write_u32(self.schema_version);
        hasher.write_u64(self.change_sequence);
        hasher.write_u64(self.runtime_generation);
        hasher.write_bytes(&[self.change_kind.tag()]);
        hasher.write_str(&self.active_locale);
        hasher.write_bytes(&[font_script_tag(self.active_script)]);
        hasher.write_str(&self.before_state_digest_hex);
        hasher.write_str(&self.after_state_digest_hex);
        hasher.write_u64(self.changed_chains.len() as u64);
        for diff in &self.changed_chains {
            hasher.write_str(&diff.locale_tag);
            hasher.write_bytes(&[diff.status.tag()]);
            hasher.write_u64(diff.previous_font_ids.len() as u64);
            for id in &diff.previous_font_ids {
                hasher.write_str(id);
            }
            hasher.write_u64(diff.current_font_ids.len() as u64);
            for id in &diff.current_font_ids {
                hasher.write_str(id);
            }
        }
        hasher.write_u64(self.unchanged_count as u64);
        hasher.write_u64(self.empty_chain_count as u64);
        hasher.finalize()
    }

    fn validate_integrity(&self) -> Result<(), I18nFontFallbackRuntimeBridgeError> {
        if self.schema_version != I18N_FONT_FALLBACK_BRIDGE_SCHEMA_VERSION {
            return Err(
                I18nFontFallbackRuntimeBridgeError::UnsupportedSchemaVersion {
                    expected: I18N_FONT_FALLBACK_BRIDGE_SCHEMA_VERSION,
                    actual: self.schema_version,
                },
            );
        }
        let computed = self.compute_digest_blake3();
        if computed != self.report_digest_blake3 {
            return Err(I18nFontFallbackRuntimeBridgeError::SelfDigestMismatch {
                expected_hex: hash_to_hex(&self.report_digest_blake3),
                actual_hex: hash_to_hex(&computed),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackHistoryEntry {
    pub change_sequence: u64,
    pub runtime_generation: u64,
    pub change_kind: I18nFontFallbackChangeKind,
    pub active_locale: String,
    pub active_script: FontScript,
    pub changed_chain_count: usize,
    pub state_digest_hex: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct I18nFontFallbackRuntimeStats {
    pub total_text_resolutions: u64,
    pub total_glyphs_resolved: u64,
    pub primary_glyph_hits: u64,
    pub fallback_glyph_hits: u64,
    pub missing_glyph_hits: u64,
    pub locale_switch_count: u64,
    pub script_switch_count: u64,
    pub registry_update_count: u64,
    pub rejected_update_count: u64,
    pub cycle_rejection_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackRuntimeSnapshot {
    pub schema_version: u32,
    pub runtime_generation: u64,
    pub event_sequence: u64,
    pub change_sequence: u64,
    pub active_locale: String,
    pub script_override: Option<FontScript>,
    pub active_script: FontScript,
    pub policy: I18nFontFallbackRuntimePolicy,
    pub registry_digest_hex: String,
    pub default_locale: String,
    pub registered_font_count: usize,
    pub locale_fallback_links: BTreeMap<String, Vec<String>>,
    pub font_fallback_links: BTreeMap<String, Vec<String>>,
    pub runtime_overrides: Vec<I18nFontRuntimeOverride>,
    pub active_chain: I18nFontChainResolution,
    pub stats: I18nFontFallbackRuntimeStats,
    pub history: Vec<I18nFontFallbackHistoryEntry>,
    pub diagnostics: Vec<I18nFontFallbackDiagnosticEntry>,
    pub state_digest_blake3: [u8; 32],
    pub snapshot_digest_blake3: [u8; 32],
}

impl I18nFontFallbackRuntimeSnapshot {
    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    #[must_use]
    pub fn snapshot_digest_hex(&self) -> String {
        hash_to_hex(&self.snapshot_digest_blake3)
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        self.compute_digest_blake3() == self.snapshot_digest_blake3
    }

    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nFontFallbackRuntimeBridgeError> {
        out.clear();
        write_snapshot_ron(out, self);
        Ok(())
    }

    pub fn to_canonical_ron(&self) -> Result<String, I18nFontFallbackRuntimeBridgeError> {
        let mut out = String::with_capacity(2048);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, I18nFontFallbackRuntimeBridgeError> {
        check_size_limit(raw.len())?;
        let value = parse_ron_value(raw)?;
        let snapshot = decode_snapshot_value(&value, "RON")?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_snapshot_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(2048);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, I18nFontFallbackRuntimeBridgeError> {
        check_size_limit(raw.len())?;
        let value = parse_json_value(raw)?;
        let snapshot = decode_snapshot_value(&value, "JSON")?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }

    fn compute_digest_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_FONT_FALLBACK_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
        hasher.write_u32(self.schema_version);
        hasher.write_u64(self.runtime_generation);
        hasher.write_u64(self.event_sequence);
        hasher.write_u64(self.change_sequence);
        hasher.write_str(&self.active_locale);
        hash_opt_script(&mut hasher, self.script_override);
        hasher.write_bytes(&[font_script_tag(self.active_script)]);
        hash_policy(&mut hasher, &self.policy);
        hasher.write_str(&self.registry_digest_hex);
        hasher.write_str(&self.default_locale);
        hasher.write_u64(self.registered_font_count as u64);
        hash_string_list_map(&mut hasher, &self.locale_fallback_links);
        hash_string_list_map(&mut hasher, &self.font_fallback_links);
        hasher.write_u64(self.runtime_overrides.len() as u64);
        for ov in &self.runtime_overrides {
            hash_runtime_override(&mut hasher, ov);
        }
        hash_chain_resolution_fields(&mut hasher, &self.active_chain);
        hasher.write_bytes(&self.active_chain.resolution_digest_blake3);
        hash_stats(&mut hasher, &self.stats);
        hasher.write_u64(self.history.len() as u64);
        for item in &self.history {
            hash_history_entry(&mut hasher, item);
        }
        hasher.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            hash_diagnostic_entry(&mut hasher, diag);
        }
        hasher.write_bytes(&self.state_digest_blake3);
        hasher.finalize()
    }

    fn validate_integrity(&self) -> Result<(), I18nFontFallbackRuntimeBridgeError> {
        if self.schema_version != I18N_FONT_FALLBACK_BRIDGE_SCHEMA_VERSION {
            return Err(
                I18nFontFallbackRuntimeBridgeError::UnsupportedSchemaVersion {
                    expected: I18N_FONT_FALLBACK_BRIDGE_SCHEMA_VERSION,
                    actual: self.schema_version,
                },
            );
        }
        if !self.active_chain.verify_self_digest() {
            return Err(I18nFontFallbackRuntimeBridgeError::SelfDigestMismatch {
                expected_hex: hash_to_hex(&self.active_chain.resolution_digest_blake3),
                actual_hex: hash_to_hex(&self.active_chain.compute_digest_blake3()),
            });
        }
        let computed = self.compute_digest_blake3();
        if computed != self.snapshot_digest_blake3 {
            return Err(I18nFontFallbackRuntimeBridgeError::SelfDigestMismatch {
                expected_hex: hash_to_hex(&self.snapshot_digest_blake3),
                actual_hex: hash_to_hex(&computed),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nFontFallbackRuntimeBridgeError {
    FontFallback(FontFallbackError),
    TamperedRegistryDigest {
        expected_hex: String,
        actual_hex: String,
    },
    InvalidLocale {
        locale: String,
        reason: String,
    },
    InvalidPolicy {
        reason: String,
    },
    InvalidOverride {
        locale_tag: String,
        reason: String,
    },
    UnknownFontReference {
        context: String,
        font_id: String,
    },
    FallbackCycleDetected {
        domain: &'static str,
        cycle_path: Vec<String>,
    },
    CoveragePolicyRejected {
        locale: String,
        missing_glyphs: u64,
        fallback_hits: u64,
        reason: String,
    },
    CriticalTofuRejected {
        locale: String,
        missing_glyphs: u64,
        coverage_bps: u32,
    },
    PieSessionAlreadyActive,
    PieSessionNotActive,
    UnsupportedSchemaVersion {
        expected: u32,
        actual: u32,
    },
    SizeLimitExceeded {
        bytes: usize,
        max_bytes: usize,
    },
    SelfDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    Deserialize {
        format: &'static str,
        message: String,
    },
    Serialize {
        message: String,
    },
}

impl fmt::Display for I18nFontFallbackRuntimeBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FontFallback(err) => write!(f, "font fallback error: {err}"),
            Self::TamperedRegistryDigest {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "tampered font fallback registry digest: expected {expected_hex}, actual {actual_hex}"
            ),
            Self::InvalidLocale { locale, reason } => {
                write!(f, "invalid locale `{locale}`: {reason}")
            }
            Self::InvalidPolicy { reason } => {
                write!(f, "invalid font fallback runtime policy: {reason}")
            }
            Self::InvalidOverride { locale_tag, reason } => {
                write!(
                    f,
                    "invalid runtime font override for `{locale_tag}`: {reason}"
                )
            }
            Self::UnknownFontReference { context, font_id } => {
                write!(f, "unknown font `{font_id}` referenced by {context}")
            }
            Self::FallbackCycleDetected { domain, cycle_path } => write!(
                f,
                "illegal {domain} fallback cycle detected: {}",
                cycle_path.join(" -> ")
            ),
            Self::CoveragePolicyRejected {
                locale,
                missing_glyphs,
                fallback_hits,
                reason,
            } => write!(
                f,
                "glyph coverage policy rejected `{locale}` (missing={missing_glyphs}, fallback={fallback_hits}): {reason}"
            ),
            Self::CriticalTofuRejected {
                locale,
                missing_glyphs,
                coverage_bps,
            } => write!(
                f,
                "registry rejected by critical tofu gate for `{locale}` (missing={missing_glyphs}, coverage_bps={coverage_bps})"
            ),
            Self::PieSessionAlreadyActive => write!(f, "PIE session is already active"),
            Self::PieSessionNotActive => write!(f, "PIE session is not active"),
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => {
                write!(
                    f,
                    "serialized payload {bytes} bytes exceeds limit {max_bytes}"
                )
            }
            Self::SelfDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "self digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::Deserialize { format, message } => {
                write!(f, "failed to deserialize {format}: {message}")
            }
            Self::Serialize { message } => write!(f, "failed to serialize: {message}"),
        }
    }
}

impl std::error::Error for I18nFontFallbackRuntimeBridgeError {}

impl From<FontFallbackError> for I18nFontFallbackRuntimeBridgeError {
    fn from(value: FontFallbackError) -> Self {
        Self::FontFallback(value)
    }
}

#[derive(Debug, Clone)]
struct I18nFontFallbackPieSnapshot {
    runtime_generation: u64,
    event_sequence: u64,
    change_sequence: u64,
    active_locale: String,
    script_override: Option<FontScript>,
    policy: I18nFontFallbackRuntimePolicy,
    registry: FontFallbackRegistry,
    locale_fallback_links: BTreeMap<String, Vec<String>>,
    font_fallback_links: BTreeMap<String, Vec<String>>,
    runtime_overrides: BTreeMap<(String, Option<FontScript>), I18nFontRuntimeOverride>,
    probe_texts: BTreeMap<String, String>,
    stats: I18nFontFallbackRuntimeStats,
    history: Vec<I18nFontFallbackHistoryEntry>,
    diagnostics: Vec<I18nFontFallbackDiagnosticEntry>,
    state_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct I18nFontFallbackRuntimeBridge {
    runtime_generation: u64,
    event_sequence: u64,
    change_sequence: u64,
    active_locale: String,
    script_override: Option<FontScript>,
    policy: I18nFontFallbackRuntimePolicy,
    registry: FontFallbackRegistry,
    locale_fallback_links: BTreeMap<String, Vec<String>>,
    font_fallback_links: BTreeMap<String, Vec<String>>,
    runtime_overrides: BTreeMap<(String, Option<FontScript>), I18nFontRuntimeOverride>,
    probe_texts: BTreeMap<String, String>,
    stats: I18nFontFallbackRuntimeStats,
    history: Vec<I18nFontFallbackHistoryEntry>,
    diagnostics: Vec<I18nFontFallbackDiagnosticEntry>,
    state_digest_blake3: [u8; 32],
    pie_snapshot: Option<I18nFontFallbackPieSnapshot>,
}

impl I18nFontFallbackRuntimeBridge {
    pub fn new(
        registry: FontFallbackRegistry,
        active_locale: &str,
        policy: I18nFontFallbackRuntimePolicy,
    ) -> Result<Self, I18nFontFallbackRuntimeBridgeError> {
        policy.validate()?;
        verify_registry_integrity(&registry)?;
        let normalized_locale = normalize_bridge_locale(active_locale)?;
        let active_script = FontScript::infer_from_locale(&normalized_locale)?;

        let mut bridge = Self {
            runtime_generation: 1,
            event_sequence: 0,
            change_sequence: 1,
            active_locale: normalized_locale.clone(),
            script_override: None,
            policy,
            registry,
            locale_fallback_links: BTreeMap::new(),
            font_fallback_links: BTreeMap::new(),
            runtime_overrides: BTreeMap::new(),
            probe_texts: BTreeMap::new(),
            stats: I18nFontFallbackRuntimeStats::default(),
            history: Vec::new(),
            diagnostics: Vec::new(),
            state_digest_blake3: [0_u8; 32],
            pie_snapshot: None,
        };
        bridge.push_diagnostic(
            I18nFontFallbackDiagnosticSeverity::Info,
            I18nFontFallbackDiagnosticKind::RegistryMounted,
            Some(normalized_locale),
            None,
            None,
            format!(
                "mounted font fallback registry {} with {} fonts",
                bridge.registry.config_digest_hex(),
                bridge.registry.fonts.len()
            ),
        );
        bridge.recompute_state_digest();
        let initial_digest = bridge.state_digest_hex();
        let tracked_count = bridge.tracked_locales().len();
        bridge.push_history(I18nFontFallbackHistoryEntry {
            change_sequence: bridge.change_sequence,
            runtime_generation: bridge.runtime_generation,
            change_kind: I18nFontFallbackChangeKind::RegistryMounted,
            active_locale: bridge.active_locale.clone(),
            active_script,
            changed_chain_count: tracked_count,
            state_digest_hex: initial_digest,
        });
        bridge.recompute_state_digest();
        Ok(bridge)
    }

    pub fn from_registry_ron(
        raw_ron: &str,
        active_locale: &str,
        policy: I18nFontFallbackRuntimePolicy,
    ) -> Result<Self, I18nFontFallbackRuntimeBridgeError> {
        let registry = FontFallbackRegistry::from_ron_str(raw_ron)?;
        Self::new(registry, active_locale, policy)
    }

    #[must_use]
    pub const fn registry(&self) -> &FontFallbackRegistry {
        &self.registry
    }

    #[must_use]
    pub fn active_locale(&self) -> &str {
        &self.active_locale
    }

    #[must_use]
    pub const fn script_override(&self) -> Option<FontScript> {
        self.script_override
    }

    #[must_use]
    pub fn active_script(&self) -> FontScript {
        self.script_override.unwrap_or_else(|| {
            FontScript::infer_from_locale(&self.active_locale).unwrap_or(FontScript::Latin)
        })
    }

    #[must_use]
    pub const fn policy(&self) -> &I18nFontFallbackRuntimePolicy {
        &self.policy
    }

    #[must_use]
    pub const fn runtime_generation(&self) -> u64 {
        self.runtime_generation
    }

    #[must_use]
    pub const fn event_sequence(&self) -> u64 {
        self.event_sequence
    }

    #[must_use]
    pub const fn change_sequence(&self) -> u64 {
        self.change_sequence
    }

    #[must_use]
    pub const fn stats(&self) -> I18nFontFallbackRuntimeStats {
        self.stats
    }

    #[must_use]
    pub fn history(&self) -> &[I18nFontFallbackHistoryEntry] {
        &self.history
    }

    #[must_use]
    pub fn diagnostics(&self) -> &[I18nFontFallbackDiagnosticEntry] {
        &self.diagnostics
    }

    #[must_use]
    pub fn locale_fallback_links(&self) -> &BTreeMap<String, Vec<String>> {
        &self.locale_fallback_links
    }

    #[must_use]
    pub fn font_fallback_links(&self) -> &BTreeMap<String, Vec<String>> {
        &self.font_fallback_links
    }

    #[must_use]
    pub fn runtime_overrides(&self) -> Vec<&I18nFontRuntimeOverride> {
        self.runtime_overrides.values().collect()
    }

    #[must_use]
    pub const fn state_digest_blake3(&self) -> [u8; 32] {
        self.state_digest_blake3
    }

    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    #[must_use]
    pub const fn is_pie_session_active(&self) -> bool {
        self.pie_snapshot.is_some()
    }

    pub fn set_probe_texts<K, V>(&mut self, entries: impl IntoIterator<Item = (K, V)>)
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        self.probe_texts.clear();
        for (k, v) in entries {
            self.probe_texts
                .insert(k.as_ref().to_owned(), v.as_ref().to_owned());
        }
        self.recompute_state_digest();
    }

    pub fn enter_pie_session(&mut self) -> Result<[u8; 32], I18nFontFallbackRuntimeBridgeError> {
        if self.pie_snapshot.is_some() {
            return Err(I18nFontFallbackRuntimeBridgeError::PieSessionAlreadyActive);
        }
        let pre_pie = self.state_digest_blake3;
        self.capture_pie_snapshot();
        self.push_diagnostic(
            I18nFontFallbackDiagnosticSeverity::Info,
            I18nFontFallbackDiagnosticKind::PieSessionEntered,
            Some(self.active_locale.clone()),
            None,
            None,
            format!("entered PIE session from state {}", hash_to_hex(&pre_pie)),
        );
        self.recompute_state_digest();
        Ok(pre_pie)
    }

    pub fn exit_pie_session(&mut self) -> Result<[u8; 32], I18nFontFallbackRuntimeBridgeError> {
        if self.pie_snapshot.is_none() {
            return Err(I18nFontFallbackRuntimeBridgeError::PieSessionNotActive);
        }
        self.restore_pie_snapshot();
        Ok(self.state_digest_blake3)
    }

    pub fn set_locale_fallback_links<K, V, I>(
        &mut self,
        links: impl IntoIterator<Item = (K, I)>,
    ) -> Result<I18nFontFallbackChangeReport, I18nFontFallbackRuntimeBridgeError>
    where
        K: AsRef<str>,
        V: AsRef<str>,
        I: IntoIterator<Item = V>,
    {
        let mut staged = self.locale_fallback_links.clone();
        for (raw_from, raw_targets) in links {
            let from = normalize_bridge_locale(raw_from.as_ref())?;
            let mut normalized_targets = Vec::new();
            for raw_to in raw_targets {
                let to = normalize_bridge_locale(raw_to.as_ref())?;
                if !normalized_targets.contains(&to) {
                    normalized_targets.push(to);
                }
            }
            staged.insert(from, normalized_targets);
        }
        if let Some(cycle_path) = detect_directed_cycle(&staged) {
            let err = I18nFontFallbackRuntimeBridgeError::FallbackCycleDetected {
                domain: "locale",
                cycle_path,
            };
            self.record_cycle_rejection(&err);
            return Err(err);
        }

        let before_digest = self.state_digest_hex();
        let before_chains = self.resolve_all_tracked_chains();
        self.locale_fallback_links = staged;
        self.push_diagnostic(
            I18nFontFallbackDiagnosticSeverity::Info,
            I18nFontFallbackDiagnosticKind::FallbackLinksUpdated,
            Some(self.active_locale.clone()),
            None,
            None,
            format!(
                "updated locale fallback links ({} entries)",
                self.locale_fallback_links.len()
            ),
        );
        Ok(self.finalize_change(
            I18nFontFallbackChangeKind::FallbackLinksUpdated,
            before_digest,
            &before_chains,
        ))
    }

    pub fn set_font_fallback_links<K, V, I>(
        &mut self,
        links: impl IntoIterator<Item = (K, I)>,
    ) -> Result<I18nFontFallbackChangeReport, I18nFontFallbackRuntimeBridgeError>
    where
        K: AsRef<str>,
        V: AsRef<str>,
        I: IntoIterator<Item = V>,
    {
        let mut staged = self.font_fallback_links.clone();
        for (raw_from, raw_targets) in links {
            let from = raw_from.as_ref().to_owned();
            validate_font_id(&from)?;
            if !self.registry.fonts.contains_key(&from) {
                let err = I18nFontFallbackRuntimeBridgeError::UnknownFontReference {
                    context: String::from("font_fallback_links source"),
                    font_id: from,
                };
                self.record_rejected_update(&err);
                return Err(err);
            }
            let mut targets = Vec::new();
            for raw_to in raw_targets {
                let to = raw_to.as_ref().to_owned();
                validate_font_id(&to)?;
                if !self.registry.fonts.contains_key(&to) {
                    let err = I18nFontFallbackRuntimeBridgeError::UnknownFontReference {
                        context: format!("font_fallback_links `{from}`"),
                        font_id: to,
                    };
                    self.record_rejected_update(&err);
                    return Err(err);
                }
                if !targets.contains(&to) {
                    targets.push(to);
                }
            }
            staged.insert(from, targets);
        }
        if let Some(cycle_path) = detect_directed_cycle(&staged) {
            let err = I18nFontFallbackRuntimeBridgeError::FallbackCycleDetected {
                domain: "font",
                cycle_path,
            };
            self.record_cycle_rejection(&err);
            return Err(err);
        }

        let before_digest = self.state_digest_hex();
        let before_chains = self.resolve_all_tracked_chains();
        self.font_fallback_links = staged;
        self.push_diagnostic(
            I18nFontFallbackDiagnosticSeverity::Info,
            I18nFontFallbackDiagnosticKind::FallbackLinksUpdated,
            Some(self.active_locale.clone()),
            None,
            None,
            format!(
                "updated font fallback links ({} entries)",
                self.font_fallback_links.len()
            ),
        );
        Ok(self.finalize_change(
            I18nFontFallbackChangeKind::FallbackLinksUpdated,
            before_digest,
            &before_chains,
        ))
    }

    pub fn apply_runtime_override(
        &mut self,
        override_entry: I18nFontRuntimeOverride,
    ) -> Result<I18nFontFallbackChangeReport, I18nFontFallbackRuntimeBridgeError> {
        let validated = I18nFontRuntimeOverride::new(
            &override_entry.locale_tag,
            override_entry.script,
            override_entry.font_ids,
            override_entry.reason,
        )?;
        for font_id in &validated.font_ids {
            if !self.registry.fonts.contains_key(font_id) {
                let err = I18nFontFallbackRuntimeBridgeError::UnknownFontReference {
                    context: format!("runtime override `{}`", validated.locale_tag),
                    font_id: font_id.clone(),
                };
                self.record_rejected_update(&err);
                return Err(err);
            }
        }
        let before_digest = self.state_digest_hex();
        let before_chains = self.resolve_all_tracked_chains();
        let key = (validated.locale_tag.clone(), validated.script);
        self.push_diagnostic(
            I18nFontFallbackDiagnosticSeverity::Info,
            I18nFontFallbackDiagnosticKind::RuntimeOverrideApplied,
            Some(validated.locale_tag.clone()),
            validated.font_ids.first().cloned(),
            None,
            format!(
                "applied runtime font override [{}] ({})",
                validated.font_ids.join(", "),
                validated.reason
            ),
        );
        self.runtime_overrides.insert(key, validated);
        Ok(self.finalize_change(
            I18nFontFallbackChangeKind::RuntimeOverrideChanged,
            before_digest,
            &before_chains,
        ))
    }

    pub fn remove_runtime_override(
        &mut self,
        locale_tag: &str,
        script: Option<FontScript>,
    ) -> Result<Option<I18nFontFallbackChangeReport>, I18nFontFallbackRuntimeBridgeError> {
        let normalized = normalize_bridge_locale(locale_tag)?;
        let key = (normalized.clone(), script);
        if !self.runtime_overrides.contains_key(&key) {
            return Ok(None);
        }
        let before_digest = self.state_digest_hex();
        let before_chains = self.resolve_all_tracked_chains();
        let _ = self.runtime_overrides.remove(&key);
        self.push_diagnostic(
            I18nFontFallbackDiagnosticSeverity::Info,
            I18nFontFallbackDiagnosticKind::RuntimeOverrideRemoved,
            Some(normalized),
            None,
            None,
            String::from("removed runtime font override"),
        );
        Ok(Some(self.finalize_change(
            I18nFontFallbackChangeKind::RuntimeOverrideChanged,
            before_digest,
            &before_chains,
        )))
    }

    pub fn switch_locale(
        &mut self,
        new_locale: &str,
    ) -> Result<I18nFontFallbackChangeReport, I18nFontFallbackRuntimeBridgeError> {
        let normalized_locale = normalize_bridge_locale(new_locale)?;
        let _ = FontScript::infer_from_locale(&normalized_locale)?;
        let before_digest = self.state_digest_hex();
        let before_chains = self.resolve_all_tracked_chains();
        let previous_locale = self.active_locale.clone();
        self.active_locale = normalized_locale.clone();
        self.stats.locale_switch_count = self.stats.locale_switch_count.saturating_add(1);
        self.push_diagnostic(
            I18nFontFallbackDiagnosticSeverity::Info,
            I18nFontFallbackDiagnosticKind::LocaleSwitched,
            Some(normalized_locale.clone()),
            None,
            None,
            format!("switched locale `{previous_locale}` -> `{normalized_locale}`"),
        );
        Ok(self.finalize_change(
            I18nFontFallbackChangeKind::LocaleSwitched,
            before_digest,
            &before_chains,
        ))
    }

    pub fn switch_script_override(
        &mut self,
        script_override: Option<FontScript>,
    ) -> I18nFontFallbackChangeReport {
        let before_digest = self.state_digest_hex();
        let before_chains = self.resolve_all_tracked_chains();
        let prev = self.script_override;
        self.script_override = script_override;
        self.stats.script_switch_count = self.stats.script_switch_count.saturating_add(1);
        self.push_diagnostic(
            I18nFontFallbackDiagnosticSeverity::Info,
            I18nFontFallbackDiagnosticKind::ScriptOverrideSwitched,
            Some(self.active_locale.clone()),
            None,
            None,
            format!(
                "switched script override {} -> {}",
                prev.map(FontScript::as_iso15924).unwrap_or("auto"),
                script_override
                    .map(FontScript::as_iso15924)
                    .unwrap_or("auto")
            ),
        );
        self.finalize_change(
            I18nFontFallbackChangeKind::ScriptOverrideSwitched,
            before_digest,
            &before_chains,
        )
    }

    pub fn hot_replace_registry(
        &mut self,
        new_registry: FontFallbackRegistry,
    ) -> Result<I18nFontFallbackChangeReport, I18nFontFallbackRuntimeBridgeError> {
        if let Err(err) = verify_registry_integrity(&new_registry) {
            self.record_rejected_update(&err);
            return Err(err);
        }
        if let Err(err) = validate_links_against_registry(&self.font_fallback_links, &new_registry)
        {
            self.record_rejected_update(&err);
            return Err(err);
        }
        if let Err(err) =
            validate_overrides_against_registry(&self.runtime_overrides, &new_registry)
        {
            self.record_rejected_update(&err);
            return Err(err);
        }
        if self.policy.reject_registry_with_critical_tofu && !self.probe_texts.is_empty() {
            let report = new_registry.audit_entries(
                &self.active_locale,
                self.probe_texts
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str())),
                &self.policy.to_audit_options(),
            )?;
            if report.severity == TofuSeverity::Critical {
                let err = I18nFontFallbackRuntimeBridgeError::CriticalTofuRejected {
                    locale: self.active_locale.clone(),
                    missing_glyphs: report.missing_glyph_occurrences,
                    coverage_bps: report.coverage_bps,
                };
                self.record_rejected_update(&err);
                return Err(err);
            }
        }

        let before_digest = self.state_digest_hex();
        let before_chains = self.resolve_all_tracked_chains();
        let new_digest = new_registry.config_digest_hex();
        self.registry = new_registry;
        self.stats.registry_update_count = self.stats.registry_update_count.saturating_add(1);
        self.push_diagnostic(
            I18nFontFallbackDiagnosticSeverity::Info,
            I18nFontFallbackDiagnosticKind::RegistryHotReplaced,
            Some(self.active_locale.clone()),
            None,
            None,
            format!("hot replaced font fallback registry to digest {new_digest}"),
        );
        Ok(self.finalize_change(
            I18nFontFallbackChangeKind::RegistryHotReplaced,
            before_digest,
            &before_chains,
        ))
    }

    pub fn hot_replace_registry_from_ron(
        &mut self,
        raw_ron: &str,
    ) -> Result<I18nFontFallbackChangeReport, I18nFontFallbackRuntimeBridgeError> {
        match FontFallbackRegistry::from_ron_str(raw_ron) {
            Ok(registry) => self.hot_replace_registry(registry),
            Err(err) => {
                let bridge_err = I18nFontFallbackRuntimeBridgeError::FontFallback(err);
                self.record_rejected_update(&bridge_err);
                Err(bridge_err)
            }
        }
    }

    pub fn apply_incremental_patch(
        &mut self,
        patch: I18nFontFallbackRegistryPatch,
    ) -> Result<I18nFontFallbackChangeReport, I18nFontFallbackRuntimeBridgeError> {
        let mut staged_locale_links = self.locale_fallback_links.clone();
        for raw_rm in &patch.remove_locale_fallback_links {
            let norm = match normalize_bridge_locale(raw_rm) {
                Ok(v) => v,
                Err(err) => {
                    self.record_rejected_update(&err);
                    return Err(err);
                }
            };
            staged_locale_links.remove(&norm);
        }
        for (raw_from, raw_targets) in &patch.set_locale_fallback_links {
            let from = match normalize_bridge_locale(raw_from) {
                Ok(v) => v,
                Err(err) => {
                    self.record_rejected_update(&err);
                    return Err(err);
                }
            };
            let mut targets = Vec::new();
            for raw_to in raw_targets {
                let to = match normalize_bridge_locale(raw_to) {
                    Ok(v) => v,
                    Err(err) => {
                        self.record_rejected_update(&err);
                        return Err(err);
                    }
                };
                if !targets.contains(&to) {
                    targets.push(to);
                }
            }
            staged_locale_links.insert(from, targets);
        }
        if let Some(cycle_path) = detect_directed_cycle(&staged_locale_links) {
            let err = I18nFontFallbackRuntimeBridgeError::FallbackCycleDetected {
                domain: "locale",
                cycle_path,
            };
            self.record_cycle_rejection(&err);
            return Err(err);
        }

        let shadow_registry = match build_patched_registry(&self.registry, &patch) {
            Ok(reg) => reg,
            Err(err) => {
                self.record_rejected_update(&err);
                return Err(err);
            }
        };

        let mut staged_font_links = self.font_fallback_links.clone();
        for rm in &patch.remove_font_fallback_links {
            staged_font_links.remove(rm);
        }
        for (from, targets) in &patch.set_font_fallback_links {
            if let Err(err) = validate_font_id(from) {
                let bridge_err = I18nFontFallbackRuntimeBridgeError::FontFallback(err);
                self.record_rejected_update(&bridge_err);
                return Err(bridge_err);
            }
            let mut deduped = Vec::new();
            for t in targets {
                if let Err(err) = validate_font_id(t) {
                    let bridge_err = I18nFontFallbackRuntimeBridgeError::FontFallback(err);
                    self.record_rejected_update(&bridge_err);
                    return Err(bridge_err);
                }
                if !deduped.contains(t) {
                    deduped.push(t.clone());
                }
            }
            staged_font_links.insert(from.clone(), deduped);
        }
        if let Err(err) = validate_links_against_registry(&staged_font_links, &shadow_registry) {
            self.record_rejected_update(&err);
            return Err(err);
        }
        if let Some(cycle_path) = detect_directed_cycle(&staged_font_links) {
            let err = I18nFontFallbackRuntimeBridgeError::FallbackCycleDetected {
                domain: "font",
                cycle_path,
            };
            self.record_cycle_rejection(&err);
            return Err(err);
        }
        if let Err(err) =
            validate_overrides_against_registry(&self.runtime_overrides, &shadow_registry)
        {
            self.record_rejected_update(&err);
            return Err(err);
        }
        if self.policy.reject_registry_with_critical_tofu && !self.probe_texts.is_empty() {
            let report = shadow_registry.audit_entries(
                &self.active_locale,
                self.probe_texts
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str())),
                &self.policy.to_audit_options(),
            )?;
            if report.severity == TofuSeverity::Critical {
                let err = I18nFontFallbackRuntimeBridgeError::CriticalTofuRejected {
                    locale: self.active_locale.clone(),
                    missing_glyphs: report.missing_glyph_occurrences,
                    coverage_bps: report.coverage_bps,
                };
                self.record_rejected_update(&err);
                return Err(err);
            }
        }

        let before_digest = self.state_digest_hex();
        let before_chains = self.resolve_all_tracked_chains();
        let shadow_digest = shadow_registry.config_digest_hex();
        self.registry = shadow_registry;
        self.locale_fallback_links = staged_locale_links;
        self.font_fallback_links = staged_font_links;
        self.stats.registry_update_count = self.stats.registry_update_count.saturating_add(1);
        self.push_diagnostic(
            I18nFontFallbackDiagnosticSeverity::Info,
            I18nFontFallbackDiagnosticKind::RegistryIncrementalPatched,
            Some(self.active_locale.clone()),
            None,
            None,
            format!("applied incremental font fallback patch -> {shadow_digest}"),
        );
        Ok(self.finalize_change(
            I18nFontFallbackChangeKind::RegistryIncrementalPatched,
            before_digest,
            &before_chains,
        ))
    }

    pub fn resolve_active_chain(
        &self,
    ) -> Result<I18nFontChainResolution, I18nFontFallbackRuntimeBridgeError> {
        self.resolve_chain_for_locale_and_script(&self.active_locale, self.script_override)
    }

    pub fn resolve_chain_for_locale(
        &self,
        locale: &str,
    ) -> Result<I18nFontChainResolution, I18nFontFallbackRuntimeBridgeError> {
        self.resolve_chain_for_locale_and_script(locale, None)
    }

    pub fn resolve_chain_for_script(
        &self,
        script: FontScript,
    ) -> Result<I18nFontChainResolution, I18nFontFallbackRuntimeBridgeError> {
        self.resolve_chain_for_locale_and_script(&self.active_locale, Some(script))
    }

    pub fn resolve_chain_for_locale_and_script(
        &self,
        locale: &str,
        script_override: Option<FontScript>,
    ) -> Result<I18nFontChainResolution, I18nFontFallbackRuntimeBridgeError> {
        resolve_chain_from_state(
            &self.registry,
            &self.locale_fallback_links,
            &self.font_fallback_links,
            &self.runtime_overrides,
            locale,
            script_override,
        )
    }

    pub fn resolve_glyph_readonly(
        &self,
        locale: &str,
        script_override: Option<FontScript>,
        ch: char,
    ) -> Result<Option<(usize, ResolvedFontEntry)>, I18nFontFallbackRuntimeBridgeError> {
        let chain = self.resolve_chain_for_locale_and_script(locale, script_override)?;
        let cp = ch as u32;
        for (idx, entry) in chain.entries.iter().enumerate() {
            if let Some(desc) = self.registry.fonts.get(&entry.font_id)
                && desc.coverage.contains_codepoint(cp)
            {
                return Ok(Some((idx, entry.clone())));
            }
        }
        Ok(None)
    }

    pub fn resolve_text_readonly(
        &self,
        locale: &str,
        script_override: Option<FontScript>,
        text: &str,
    ) -> Result<I18nGlyphResolutionOutcome, I18nFontFallbackRuntimeBridgeError> {
        let chain = self.resolve_chain_for_locale_and_script(locale, script_override)?;
        evaluate_text_coverage(&self.registry, &chain, text, &self.policy)
    }

    pub fn resolve_text(
        &mut self,
        key: &str,
        text: &str,
    ) -> Result<I18nGlyphResolutionOutcome, I18nFontFallbackRuntimeBridgeError> {
        let chain = self.resolve_active_chain()?;
        let outcome = evaluate_text_coverage(&self.registry, &chain, text, &self.policy)?;

        self.stats.total_text_resolutions = self.stats.total_text_resolutions.saturating_add(1);
        self.stats.total_glyphs_resolved = self
            .stats
            .total_glyphs_resolved
            .saturating_add(outcome.total_glyphs);
        self.stats.primary_glyph_hits = self
            .stats
            .primary_glyph_hits
            .saturating_add(outcome.primary_hits);
        self.stats.fallback_glyph_hits = self
            .stats
            .fallback_glyph_hits
            .saturating_add(outcome.fallback_hits);
        self.stats.missing_glyph_hits = self
            .stats
            .missing_glyph_hits
            .saturating_add(outcome.missing_glyphs);

        if self.policy.record_fallback_diagnostics {
            for (cp, font_id) in &outcome.degraded_codepoints {
                let severity = match self.policy.coverage_policy {
                    GlyphCoveragePolicy::RequirePrimaryOrScriptMatch => {
                        I18nFontFallbackDiagnosticSeverity::Warning
                    }
                    _ => I18nFontFallbackDiagnosticSeverity::Info,
                };
                self.push_diagnostic(
                    severity,
                    I18nFontFallbackDiagnosticKind::GlyphFallbackDegraded,
                    Some(outcome.locale.clone()),
                    Some(font_id.clone()),
                    Some(format!("U+{cp:04X}")),
                    format!("key `{key}` fell back to `{font_id}` for U+{cp:04X}"),
                );
            }
            for &cp in &outcome.missing_codepoints {
                self.push_diagnostic(
                    I18nFontFallbackDiagnosticSeverity::Error,
                    I18nFontFallbackDiagnosticKind::MissingGlyphDetected,
                    Some(outcome.locale.clone()),
                    None,
                    Some(format!("U+{cp:04X}")),
                    format!("key `{key}` missing glyph U+{cp:04X} (tofu risk)"),
                );
            }
        }
        self.recompute_state_digest();

        match self.policy.coverage_policy {
            GlyphCoveragePolicy::RejectAnyMissingGlyph if outcome.missing_glyphs > 0 => {
                return Err(I18nFontFallbackRuntimeBridgeError::CoveragePolicyRejected {
                    locale: outcome.locale,
                    missing_glyphs: outcome.missing_glyphs,
                    fallback_hits: outcome.fallback_hits,
                    reason: format!("key `{key}` has missing glyphs under strict policy"),
                });
            }
            GlyphCoveragePolicy::RequirePrimaryOrScriptMatch
                if outcome.missing_glyphs > 0
                    || outcome.degraded_codepoints.iter().any(|(_, fid)| {
                        chain
                            .entries
                            .iter()
                            .find(|e| &e.font_id == fid)
                            .is_some_and(|e| {
                                matches!(e.source, FontMatchSource::GlobalFallback)
                                    || e.role == FontRole::LastResort
                            })
                    }) =>
            {
                return Err(I18nFontFallbackRuntimeBridgeError::CoveragePolicyRejected {
                    locale: outcome.locale,
                    missing_glyphs: outcome.missing_glyphs,
                    fallback_hits: outcome.fallback_hits,
                    reason: format!(
                        "key `{key}` degraded to global/last-resort fallback or missing glyph"
                    ),
                });
            }
            _ => {}
        }

        Ok(outcome)
    }

    pub fn audit_active_entries<K, V>(
        &self,
        entries: impl IntoIterator<Item = (K, V)>,
    ) -> Result<FontCoverageAuditReport, I18nFontFallbackRuntimeBridgeError>
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        Ok(self.registry.audit_entries(
            &self.active_locale,
            entries,
            &self.policy.to_audit_options(),
        )?)
    }

    pub fn audit_active_overlay_snapshot(
        &self,
        snapshot: &ModI18nOverlaySnapshot,
    ) -> Result<FontCoverageAuditReport, I18nFontFallbackRuntimeBridgeError> {
        Ok(self.registry.audit_overlay_snapshot(
            &self.active_locale,
            snapshot,
            &self.policy.to_audit_options(),
        )?)
    }

    #[must_use]
    pub fn capture_snapshot(&self) -> I18nFontFallbackRuntimeSnapshot {
        let active_chain = self.resolve_active_chain().unwrap_or_else(|_| {
            let mut empty = I18nFontChainResolution {
                requested_locale: self.active_locale.clone(),
                normalized_locale: self.active_locale.clone(),
                resolved_script: self.active_script(),
                is_rtl: self.active_script().is_rtl(),
                locale_fallback_chain: vec![self.active_locale.clone()],
                entries: Vec::new(),
                used_runtime_override: false,
                used_locale_fallback_link: false,
                used_font_fallback_link: false,
                resolution_digest_blake3: [0_u8; 32],
            };
            empty.resolution_digest_blake3 = empty.compute_digest_blake3();
            empty
        });

        let mut snapshot = I18nFontFallbackRuntimeSnapshot {
            schema_version: I18N_FONT_FALLBACK_BRIDGE_SCHEMA_VERSION,
            runtime_generation: self.runtime_generation,
            event_sequence: self.event_sequence,
            change_sequence: self.change_sequence,
            active_locale: self.active_locale.clone(),
            script_override: self.script_override,
            active_script: self.active_script(),
            policy: self.policy.clone(),
            registry_digest_hex: self.registry.config_digest_hex(),
            default_locale: self.registry.default_locale.clone(),
            registered_font_count: self.registry.fonts.len(),
            locale_fallback_links: self.locale_fallback_links.clone(),
            font_fallback_links: self.font_fallback_links.clone(),
            runtime_overrides: self.runtime_overrides.values().cloned().collect(),
            active_chain,
            stats: self.stats,
            history: self.history.clone(),
            diagnostics: self.diagnostics.clone(),
            state_digest_blake3: self.state_digest_blake3,
            snapshot_digest_blake3: [0_u8; 32],
        };
        snapshot.snapshot_digest_blake3 = snapshot.compute_digest_blake3();
        snapshot
    }

    fn tracked_locales(&self) -> BTreeSet<String> {
        let mut locales = BTreeSet::new();
        locales.insert(self.active_locale.clone());
        locales.insert(self.registry.default_locale.clone());
        for loc in self.registry.locale_rules.keys() {
            locales.insert(loc.clone());
        }
        for loc in self.locale_fallback_links.keys() {
            locales.insert(loc.clone());
        }
        for (loc, _) in self.runtime_overrides.keys() {
            locales.insert(loc.clone());
        }
        locales
    }

    fn resolve_all_tracked_chains(&self) -> BTreeMap<String, Vec<String>> {
        let mut out = BTreeMap::new();
        for loc in self.tracked_locales() {
            let script_ov = if loc == self.active_locale {
                self.script_override
            } else {
                None
            };
            let ids = self
                .resolve_chain_for_locale_and_script(&loc, script_ov)
                .map(|chain| chain.entries.into_iter().map(|e| e.font_id).collect())
                .unwrap_or_default();
            out.insert(loc, ids);
        }
        out
    }

    fn finalize_change(
        &mut self,
        change_kind: I18nFontFallbackChangeKind,
        before_state_digest_hex: String,
        before_chains: &BTreeMap<String, Vec<String>>,
    ) -> I18nFontFallbackChangeReport {
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.change_sequence = self.change_sequence.saturating_add(1);
        let after_chains = self.resolve_all_tracked_chains();
        let (changed_chains, unchanged_count, empty_chain_count) =
            compute_chain_diffs(before_chains, &after_chains);

        let active_script = self.active_script();
        self.recompute_state_digest();
        let after_state_digest_hex = self.state_digest_hex();
        self.push_history(I18nFontFallbackHistoryEntry {
            change_sequence: self.change_sequence,
            runtime_generation: self.runtime_generation,
            change_kind,
            active_locale: self.active_locale.clone(),
            active_script,
            changed_chain_count: changed_chains.len(),
            state_digest_hex: after_state_digest_hex,
        });
        self.recompute_state_digest();
        let final_state_digest_hex = self.state_digest_hex();

        let mut report = I18nFontFallbackChangeReport {
            schema_version: I18N_FONT_FALLBACK_BRIDGE_SCHEMA_VERSION,
            change_sequence: self.change_sequence,
            runtime_generation: self.runtime_generation,
            change_kind,
            active_locale: self.active_locale.clone(),
            active_script,
            before_state_digest_hex,
            after_state_digest_hex: final_state_digest_hex,
            changed_chains,
            unchanged_count,
            empty_chain_count,
            report_digest_blake3: [0_u8; 32],
        };
        report.report_digest_blake3 = report.compute_digest_blake3();
        report
    }

    fn record_rejected_update(&mut self, err: &I18nFontFallbackRuntimeBridgeError) {
        self.stats.rejected_update_count = self.stats.rejected_update_count.saturating_add(1);
        self.push_diagnostic(
            I18nFontFallbackDiagnosticSeverity::Error,
            I18nFontFallbackDiagnosticKind::RegistryRejected,
            Some(self.active_locale.clone()),
            None,
            None,
            err.to_string(),
        );
        self.recompute_state_digest();
    }

    fn record_cycle_rejection(&mut self, err: &I18nFontFallbackRuntimeBridgeError) {
        self.stats.rejected_update_count = self.stats.rejected_update_count.saturating_add(1);
        self.stats.cycle_rejection_count = self.stats.cycle_rejection_count.saturating_add(1);
        self.push_diagnostic(
            I18nFontFallbackDiagnosticSeverity::Error,
            I18nFontFallbackDiagnosticKind::FallbackCycleRejected,
            Some(self.active_locale.clone()),
            None,
            None,
            err.to_string(),
        );
        self.recompute_state_digest();
    }

    fn push_diagnostic(
        &mut self,
        severity: I18nFontFallbackDiagnosticSeverity,
        kind: I18nFontFallbackDiagnosticKind,
        locale_tag: Option<String>,
        font_id: Option<String>,
        codepoint_hex: Option<String>,
        detail: String,
    ) {
        self.event_sequence = self.event_sequence.saturating_add(1);
        self.diagnostics.push(I18nFontFallbackDiagnosticEntry {
            sequence: self.event_sequence,
            severity,
            kind,
            locale_tag,
            font_id,
            codepoint_hex,
            detail,
        });
        if self.diagnostics.len() > self.policy.max_diagnostics_len {
            let overflow = self.diagnostics.len() - self.policy.max_diagnostics_len;
            self.diagnostics.drain(0..overflow);
        }
    }

    fn push_history(&mut self, entry: I18nFontFallbackHistoryEntry) {
        self.history.push(entry);
        if self.history.len() > self.policy.max_history_len {
            let overflow = self.history.len() - self.policy.max_history_len;
            self.history.drain(0..overflow);
        }
    }

    fn recompute_state_digest(&mut self) {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_FONT_FALLBACK_BRIDGE_STATE_DIGEST_DOMAIN);
        hasher.write_u32(I18N_FONT_FALLBACK_BRIDGE_SCHEMA_VERSION);
        hasher.write_u64(self.runtime_generation);
        hasher.write_u64(self.event_sequence);
        hasher.write_u64(self.change_sequence);
        hasher.write_str(&self.active_locale);
        hash_opt_script(&mut hasher, self.script_override);
        hash_policy(&mut hasher, &self.policy);
        hasher.write_bytes(&self.registry.config_digest_blake3);
        hash_string_list_map(&mut hasher, &self.locale_fallback_links);
        hash_string_list_map(&mut hasher, &self.font_fallback_links);
        hasher.write_u64(self.runtime_overrides.len() as u64);
        for ov in self.runtime_overrides.values() {
            hash_runtime_override(&mut hasher, ov);
        }
        hasher.write_u64(self.probe_texts.len() as u64);
        for (k, v) in &self.probe_texts {
            hasher.write_str(k);
            hasher.write_str(v);
        }
        hash_stats(&mut hasher, &self.stats);
        hasher.write_u64(self.history.len() as u64);
        for item in &self.history {
            hash_history_entry(&mut hasher, item);
        }
        hasher.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            hash_diagnostic_entry(&mut hasher, diag);
        }
        self.state_digest_blake3 = hasher.finalize();
    }
}

impl PieParticipant for I18nFontFallbackRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        I18N_FONT_FALLBACK_BRIDGE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(I18nFontFallbackPieSnapshot {
            runtime_generation: self.runtime_generation,
            event_sequence: self.event_sequence,
            change_sequence: self.change_sequence,
            active_locale: self.active_locale.clone(),
            script_override: self.script_override,
            policy: self.policy.clone(),
            registry: self.registry.clone(),
            locale_fallback_links: self.locale_fallback_links.clone(),
            font_fallback_links: self.font_fallback_links.clone(),
            runtime_overrides: self.runtime_overrides.clone(),
            probe_texts: self.probe_texts.clone(),
            stats: self.stats,
            history: self.history.clone(),
            diagnostics: self.diagnostics.clone(),
            state_digest_blake3: self.state_digest_blake3,
        });
    }

    fn reset_pie_state(&mut self) {
        if let Some(saved) = self.pie_snapshot.as_ref() {
            self.runtime_generation = saved.runtime_generation;
            self.event_sequence = saved.event_sequence;
            self.change_sequence = saved.change_sequence;
            self.active_locale = saved.active_locale.clone();
            self.script_override = saved.script_override;
            self.policy = saved.policy.clone();
            self.registry = saved.registry.clone();
            self.locale_fallback_links = saved.locale_fallback_links.clone();
            self.font_fallback_links = saved.font_fallback_links.clone();
            self.runtime_overrides = saved.runtime_overrides.clone();
            self.probe_texts = saved.probe_texts.clone();
            self.stats = saved.stats;
            self.history = saved.history.clone();
            self.diagnostics = saved.diagnostics.clone();
            self.state_digest_blake3 = saved.state_digest_blake3;
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.runtime_generation = saved.runtime_generation;
            self.event_sequence = saved.event_sequence;
            self.change_sequence = saved.change_sequence;
            self.active_locale = saved.active_locale;
            self.script_override = saved.script_override;
            self.policy = saved.policy;
            self.registry = saved.registry;
            self.locale_fallback_links = saved.locale_fallback_links;
            self.font_fallback_links = saved.font_fallback_links;
            self.runtime_overrides = saved.runtime_overrides;
            self.probe_texts = saved.probe_texts;
            self.stats = saved.stats;
            self.history = saved.history;
            self.diagnostics = saved.diagnostics;
            self.state_digest_blake3 = saved.state_digest_blake3;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest_blake3
    }
}

fn verify_registry_integrity(
    registry: &FontFallbackRegistry,
) -> Result<(), I18nFontFallbackRuntimeBridgeError> {
    if registry.schema_version != I18N_FONT_FALLBACK_SCHEMA_VERSION {
        return Err(
            I18nFontFallbackRuntimeBridgeError::UnsupportedSchemaVersion {
                expected: I18N_FONT_FALLBACK_SCHEMA_VERSION,
                actual: registry.schema_version,
            },
        );
    }
    if !registry.verify_self_digest() {
        let mut builder =
            FontFallbackRegistry::builder().with_default_locale(&registry.default_locale);
        for desc in registry.fonts.values() {
            builder = builder.add_font(desc.clone());
        }
        for (locale, ids) in &registry.locale_rules {
            builder = builder.add_locale_rule(locale.clone(), ids.clone());
        }
        for (&script, ids) in &registry.script_fallbacks {
            builder = builder.add_script_fallback(script, ids.clone());
        }
        builder = builder.set_global_fallbacks(registry.global_fallbacks.clone());
        let actual_hex = builder
            .build()
            .map(|rebuilt| rebuilt.config_digest_hex())
            .unwrap_or_else(|_| String::from("invalid_registry_structure"));
        return Err(I18nFontFallbackRuntimeBridgeError::TamperedRegistryDigest {
            expected_hex: registry.config_digest_hex(),
            actual_hex,
        });
    }
    Ok(())
}

fn validate_links_against_registry(
    links: &BTreeMap<String, Vec<String>>,
    registry: &FontFallbackRegistry,
) -> Result<(), I18nFontFallbackRuntimeBridgeError> {
    for (from, targets) in links {
        if !registry.fonts.contains_key(from) {
            return Err(I18nFontFallbackRuntimeBridgeError::UnknownFontReference {
                context: String::from("font_fallback_links source"),
                font_id: from.clone(),
            });
        }
        for target in targets {
            if !registry.fonts.contains_key(target) {
                return Err(I18nFontFallbackRuntimeBridgeError::UnknownFontReference {
                    context: format!("font_fallback_links `{from}`"),
                    font_id: target.clone(),
                });
            }
        }
    }
    Ok(())
}

fn validate_overrides_against_registry(
    overrides: &BTreeMap<(String, Option<FontScript>), I18nFontRuntimeOverride>,
    registry: &FontFallbackRegistry,
) -> Result<(), I18nFontFallbackRuntimeBridgeError> {
    for ov in overrides.values() {
        for font_id in &ov.font_ids {
            if !registry.fonts.contains_key(font_id) {
                return Err(I18nFontFallbackRuntimeBridgeError::UnknownFontReference {
                    context: format!("runtime override `{}`", ov.locale_tag),
                    font_id: font_id.clone(),
                });
            }
        }
    }
    Ok(())
}

fn detect_directed_cycle(graph: &BTreeMap<String, Vec<String>>) -> Option<Vec<String>> {
    let mut color: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();
    for node in graph.keys() {
        if color.get(node.as_str()).copied().unwrap_or(0) == 0
            && let Some(cycle) = dfs_cycle(node.as_str(), graph, &mut color, &mut stack)
        {
            return Some(cycle);
        }
    }
    None
}

fn dfs_cycle<'a>(
    node: &'a str,
    graph: &'a BTreeMap<String, Vec<String>>,
    color: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<String>,
) -> Option<Vec<String>> {
    color.insert(node, 1);
    stack.push(node.to_owned());
    if let Some(neighbors) = graph.get(node) {
        for next in neighbors {
            let state = color.get(next.as_str()).copied().unwrap_or(0);
            if state == 1 {
                if let Some(pos) = stack.iter().position(|item| item == next) {
                    let mut cycle = stack[pos..].to_vec();
                    cycle.push(next.clone());
                    return Some(cycle);
                }
                return Some(vec![node.to_owned(), next.clone()]);
            }
            if state == 0
                && let Some(cycle) = dfs_cycle(next.as_str(), graph, color, stack)
            {
                return Some(cycle);
            }
        }
    }
    let _ = stack.pop();
    color.insert(node, 2);
    None
}

fn build_patched_registry(
    current: &FontFallbackRegistry,
    patch: &I18nFontFallbackRegistryPatch,
) -> Result<FontFallbackRegistry, I18nFontFallbackRuntimeBridgeError> {
    let default_locale = match &patch.new_default_locale {
        Some(raw) => normalize_bridge_locale(raw)?,
        None => current.default_locale.clone(),
    };

    let mut fonts = current.fonts.clone();
    for rm_id in &patch.remove_fonts {
        fonts.remove(rm_id);
    }
    let mut upsert_map: BTreeMap<String, FontAssetDescriptor> = BTreeMap::new();
    for desc in &patch.upsert_fonts {
        validate_font_id(&desc.font_id)?;
        if !patch.remove_fonts.contains(&desc.font_id) {
            upsert_map.insert(desc.font_id.clone(), desc.clone());
        }
    }
    for (id, desc) in upsert_map {
        fonts.insert(id, desc);
    }

    let mut locale_rules = current.locale_rules.clone();
    for raw_rm in &patch.remove_locale_rules {
        let norm = normalize_bridge_locale(raw_rm)?;
        locale_rules.remove(&norm);
    }
    for (raw_loc, ids) in &patch.set_locale_rules {
        let norm = normalize_bridge_locale(raw_loc)?;
        locale_rules.insert(norm, ids.clone());
    }

    let mut script_fallbacks = current.script_fallbacks.clone();
    for rm_script in &patch.remove_script_fallbacks {
        script_fallbacks.remove(rm_script);
    }
    for (&script, ids) in &patch.set_script_fallbacks {
        script_fallbacks.insert(script, ids.clone());
    }

    let global_fallbacks = match &patch.replace_global_fallbacks {
        Some(ids) => ids.clone(),
        None => current.global_fallbacks.clone(),
    };

    let mut builder = FontFallbackRegistry::builder().with_default_locale(default_locale);
    for desc in fonts.into_values() {
        builder = builder.add_font(desc);
    }
    for (loc, ids) in locale_rules {
        builder = builder.add_locale_rule(loc, ids);
    }
    for (script, ids) in script_fallbacks {
        builder = builder.add_script_fallback(script, ids);
    }
    builder = builder.set_global_fallbacks(global_fallbacks);
    Ok(builder.build()?)
}

fn expand_locale_chain(
    normalized_locale: &str,
    default_locale: &str,
    locale_fallback_links: &BTreeMap<String, Vec<String>>,
) -> Result<(Vec<String>, bool), I18nFontFallbackRuntimeBridgeError> {
    let base_chain =
        build_locale_fallback_chain(normalized_locale, default_locale).map_err(|err| {
            I18nFontFallbackRuntimeBridgeError::InvalidLocale {
                locale: normalized_locale.to_owned(),
                reason: err.to_string(),
            }
        })?;
    let mut expanded = Vec::new();
    let mut used_link = false;

    let mut queue = Vec::new();
    queue.push((normalized_locale.to_owned(), 0usize));
    let mut visited = BTreeSet::new();
    while !queue.is_empty() {
        let (curr, depth) = queue.remove(0);
        if !visited.insert(curr.clone()) {
            continue;
        }
        expanded.push(curr.clone());
        if depth < MAX_FALLBACK_EXPANSION_DEPTH
            && let Some(targets) = locale_fallback_links.get(&curr)
        {
            for target in targets {
                if !visited.contains(target) {
                    used_link = true;
                    queue.push((target.clone(), depth + 1));
                }
            }
        }
    }

    for loc in base_chain {
        if visited.insert(loc.clone()) {
            expanded.push(loc);
        }
    }

    Ok((expanded, used_link))
}

fn push_with_font_links(
    registry: &FontFallbackRegistry,
    font_fallback_links: &BTreeMap<String, Vec<String>>,
    font_id: &str,
    source: FontMatchSource,
    seen: &mut BTreeSet<String>,
    entries: &mut Vec<ResolvedFontEntry>,
    used_font_link: &mut bool,
) {
    let mut pending = vec![(font_id.to_owned(), source, 0usize, false)];
    let mut cursor = 0usize;
    while cursor < pending.len() {
        let (cur_id, cur_source, depth, via_link) = pending[cursor].clone();
        cursor += 1;
        if let Some(desc) = registry.fonts.get(&cur_id)
            && seen.insert(desc.font_id.clone())
        {
            if via_link {
                *used_font_link = true;
            }
            entries.push(ResolvedFontEntry {
                priority_rank: entries.len(),
                font_id: desc.font_id.clone(),
                asset_path: desc.asset_path.clone(),
                role: desc.role,
                source: cur_source.clone(),
            });
            if depth < MAX_FALLBACK_EXPANSION_DEPTH
                && let Some(linked) = font_fallback_links.get(&desc.font_id)
            {
                for next_id in linked {
                    if !seen.contains(next_id) {
                        pending.push((next_id.clone(), cur_source.clone(), depth + 1, true));
                    }
                }
            }
        }
    }
}

fn resolve_chain_from_state(
    registry: &FontFallbackRegistry,
    locale_fallback_links: &BTreeMap<String, Vec<String>>,
    font_fallback_links: &BTreeMap<String, Vec<String>>,
    runtime_overrides: &BTreeMap<(String, Option<FontScript>), I18nFontRuntimeOverride>,
    locale: &str,
    script_override: Option<FontScript>,
) -> Result<I18nFontChainResolution, I18nFontFallbackRuntimeBridgeError> {
    let normalized_locale = normalize_bridge_locale(locale)?;
    let resolved_script = match script_override {
        Some(s) => s,
        None => FontScript::infer_from_locale(&normalized_locale)?,
    };
    let (locale_fallback_chain, used_locale_fallback_link) = expand_locale_chain(
        &normalized_locale,
        &registry.default_locale,
        locale_fallback_links,
    )?;

    let mut seen = BTreeSet::new();
    let mut entries = Vec::new();
    let mut used_runtime_override = false;
    let mut used_font_fallback_link = false;

    for (idx, candidate_locale) in locale_fallback_chain.iter().enumerate() {
        let exact_ov = runtime_overrides
            .get(&(candidate_locale.clone(), Some(resolved_script)))
            .or_else(|| runtime_overrides.get(&(candidate_locale.clone(), None)));
        if let Some(ov) = exact_ov {
            used_runtime_override = true;
            let src = if idx == 0 {
                FontMatchSource::LocaleExact {
                    locale: candidate_locale.clone(),
                }
            } else {
                FontMatchSource::LocaleFallback {
                    locale: candidate_locale.clone(),
                }
            };
            for fid in &ov.font_ids {
                push_with_font_links(
                    registry,
                    font_fallback_links,
                    fid,
                    src.clone(),
                    &mut seen,
                    &mut entries,
                    &mut used_font_fallback_link,
                );
            }
        }
    }

    for (idx, candidate_locale) in locale_fallback_chain.iter().enumerate() {
        if let Some(font_ids) = registry.locale_rules.get(candidate_locale) {
            let src = if idx == 0 {
                FontMatchSource::LocaleExact {
                    locale: candidate_locale.clone(),
                }
            } else {
                FontMatchSource::LocaleFallback {
                    locale: candidate_locale.clone(),
                }
            };
            for fid in font_ids {
                push_with_font_links(
                    registry,
                    font_fallback_links,
                    fid,
                    src.clone(),
                    &mut seen,
                    &mut entries,
                    &mut used_font_fallback_link,
                );
            }
        }
    }

    if let Some(font_ids) = registry.script_fallbacks.get(&resolved_script) {
        let src = FontMatchSource::ScriptFallback {
            script: resolved_script,
        };
        for fid in font_ids {
            push_with_font_links(
                registry,
                font_fallback_links,
                fid,
                src.clone(),
                &mut seen,
                &mut entries,
                &mut used_font_fallback_link,
            );
        }
    }

    for candidate_locale in &locale_fallback_chain {
        let mut declared: Vec<&FontAssetDescriptor> = registry
            .fonts
            .values()
            .filter(|desc| desc.locales.contains(candidate_locale) && !seen.contains(&desc.font_id))
            .collect();
        declared.sort_by(|a, b| (a.role, &a.font_id).cmp(&(b.role, &b.font_id)));
        for desc in declared {
            push_with_font_links(
                registry,
                font_fallback_links,
                &desc.font_id,
                FontMatchSource::LocaleDeclared {
                    locale: candidate_locale.clone(),
                },
                &mut seen,
                &mut entries,
                &mut used_font_fallback_link,
            );
        }
    }

    let mut script_declared: Vec<&FontAssetDescriptor> = registry
        .fonts
        .values()
        .filter(|desc| desc.scripts.contains(&resolved_script) && !seen.contains(&desc.font_id))
        .collect();
    script_declared.sort_by(|a, b| (a.role, &a.font_id).cmp(&(b.role, &b.font_id)));
    for desc in script_declared {
        push_with_font_links(
            registry,
            font_fallback_links,
            &desc.font_id,
            FontMatchSource::ScriptDeclared {
                script: resolved_script,
            },
            &mut seen,
            &mut entries,
            &mut used_font_fallback_link,
        );
    }

    for fid in &registry.global_fallbacks {
        push_with_font_links(
            registry,
            font_fallback_links,
            fid,
            FontMatchSource::GlobalFallback,
            &mut seen,
            &mut entries,
            &mut used_font_fallback_link,
        );
    }

    let mut resolution = I18nFontChainResolution {
        requested_locale: locale.to_owned(),
        normalized_locale,
        resolved_script,
        is_rtl: resolved_script.is_rtl(),
        locale_fallback_chain,
        entries,
        used_runtime_override,
        used_locale_fallback_link,
        used_font_fallback_link,
        resolution_digest_blake3: [0_u8; 32],
    };
    resolution.resolution_digest_blake3 = resolution.compute_digest_blake3();
    Ok(resolution)
}

fn evaluate_text_coverage(
    registry: &FontFallbackRegistry,
    chain: &I18nFontChainResolution,
    text: &str,
    policy: &I18nFontFallbackRuntimePolicy,
) -> Result<I18nGlyphResolutionOutcome, I18nFontFallbackRuntimeBridgeError> {
    let chain_descriptors: Vec<(&ResolvedFontEntry, &FontAssetDescriptor)> = chain
        .entries
        .iter()
        .filter_map(|e| registry.fonts.get(&e.font_id).map(|d| (e, d)))
        .collect();

    let mut total_glyphs: u64 = 0;
    let mut primary_hits: u64 = 0;
    let mut fallback_hits: u64 = 0;
    let mut missing_glyphs: u64 = 0;
    let mut degraded_map: BTreeMap<u32, String> = BTreeMap::new();
    let mut missing_set: BTreeSet<u32> = BTreeSet::new();
    let mut hit_ranks: BTreeSet<usize> = BTreeSet::new();

    for ch in text.chars() {
        if policy.ignore_whitespace_and_control && is_ignorable_glyph_char(ch) {
            continue;
        }
        let cp = ch as u32;
        total_glyphs = total_glyphs.saturating_add(1);
        let mut matched: Option<(usize, &str)> = None;
        for (idx, (entry, desc)) in chain_descriptors.iter().enumerate() {
            if desc.coverage.contains_codepoint(cp) {
                matched = Some((idx, entry.font_id.as_str()));
                break;
            }
        }
        match matched {
            Some((0, _)) => {
                primary_hits = primary_hits.saturating_add(1);
                hit_ranks.insert(0);
            }
            Some((rank, fid)) => {
                fallback_hits = fallback_hits.saturating_add(1);
                hit_ranks.insert(rank);
                degraded_map.entry(cp).or_insert_with(|| fid.to_owned());
            }
            None => {
                missing_glyphs = missing_glyphs.saturating_add(1);
                missing_set.insert(cp);
            }
        }
    }

    let covered = primary_hits.saturating_add(fallback_hits);
    let coverage_bps = if total_glyphs == 0 {
        10_000
    } else {
        ratio_bps(covered, total_glyphs)
    };
    let missing_bps = if total_glyphs == 0 {
        0
    } else {
        ratio_bps(missing_glyphs, total_glyphs)
    };
    let severity = if missing_glyphs == 0 {
        if fallback_hits > 0 {
            TofuSeverity::Info
        } else {
            TofuSeverity::None
        }
    } else if chain_descriptors.is_empty() || missing_bps >= policy.critical_missing_ratio_bps {
        TofuSeverity::Critical
    } else {
        TofuSeverity::Warning
    };

    let hit_font_ids: Vec<String> = hit_ranks
        .into_iter()
        .filter_map(|rank| {
            chain_descriptors
                .get(rank)
                .map(|(entry, _)| entry.font_id.clone())
        })
        .collect();

    let mut outcome = I18nGlyphResolutionOutcome {
        locale: chain.normalized_locale.clone(),
        script: chain.resolved_script,
        total_glyphs,
        primary_hits,
        fallback_hits,
        missing_glyphs,
        coverage_bps,
        severity,
        degraded_codepoints: degraded_map.into_iter().collect(),
        missing_codepoints: missing_set.into_iter().collect(),
        hit_font_ids,
        resolution_digest_blake3: [0_u8; 32],
    };
    outcome.resolution_digest_blake3 = outcome.compute_digest_blake3();
    Ok(outcome)
}

fn is_ignorable_glyph_char(ch: char) -> bool {
    if ch.is_whitespace() || ch.is_control() {
        return true;
    }
    matches!(
        ch as u32,
        0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2069 | 0xFEFF
    )
}

fn ratio_bps(numerator: u64, denominator: u64) -> u32 {
    if denominator == 0 {
        return 0;
    }
    let scaled = (u128::from(numerator) * 10_000) / u128::from(denominator);
    scaled.min(10_000) as u32
}

fn compute_chain_diffs(
    before: &BTreeMap<String, Vec<String>>,
    after: &BTreeMap<String, Vec<String>>,
) -> (Vec<I18nFontChainDiff>, usize, usize) {
    let mut all_locales = BTreeSet::new();
    for k in before.keys() {
        all_locales.insert(k.as_str());
    }
    for k in after.keys() {
        all_locales.insert(k.as_str());
    }

    let mut diffs = Vec::new();
    let mut unchanged = 0usize;
    let mut empty_count = 0usize;

    for loc in all_locales {
        let prev = before.get(loc);
        let curr = after.get(loc);
        if curr.is_some_and(Vec::is_empty) {
            empty_count += 1;
        }
        match (prev, curr) {
            (Some(p), Some(c)) => {
                if p == c {
                    unchanged += 1;
                } else {
                    let status = if c.is_empty() {
                        I18nFontChainDiffStatus::BecameEmpty
                    } else {
                        I18nFontChainDiffStatus::Updated
                    };
                    diffs.push(I18nFontChainDiff {
                        locale_tag: loc.to_owned(),
                        status,
                        previous_font_ids: p.clone(),
                        current_font_ids: c.clone(),
                    });
                }
            }
            (None, Some(c)) => {
                let status = if c.is_empty() {
                    I18nFontChainDiffStatus::BecameEmpty
                } else {
                    I18nFontChainDiffStatus::Added
                };
                diffs.push(I18nFontChainDiff {
                    locale_tag: loc.to_owned(),
                    status,
                    previous_font_ids: Vec::new(),
                    current_font_ids: c.clone(),
                });
            }
            (Some(p), None) => {
                diffs.push(I18nFontChainDiff {
                    locale_tag: loc.to_owned(),
                    status: I18nFontChainDiffStatus::Removed,
                    previous_font_ids: p.clone(),
                    current_font_ids: Vec::new(),
                });
            }
            (None, None) => {}
        }
    }

    (diffs, unchanged, empty_count)
}

fn normalize_bridge_locale(raw: &str) -> Result<String, I18nFontFallbackRuntimeBridgeError> {
    normalize_locale_tag(raw).map_err(|err| I18nFontFallbackRuntimeBridgeError::InvalidLocale {
        locale: raw.to_owned(),
        reason: err.to_string(),
    })
}

fn check_size_limit(bytes: usize) -> Result<(), I18nFontFallbackRuntimeBridgeError> {
    if bytes > MAX_SERIALIZED_BYTES {
        return Err(I18nFontFallbackRuntimeBridgeError::SizeLimitExceeded {
            bytes,
            max_bytes: MAX_SERIALIZED_BYTES,
        });
    }
    Ok(())
}

fn parse_err(format: &'static str, message: String) -> I18nFontFallbackRuntimeBridgeError {
    I18nFontFallbackRuntimeBridgeError::Deserialize { format, message }
}

fn font_script_tag(script: FontScript) -> u8 {
    match script {
        FontScript::Latin => 0,
        FontScript::HanSimplified => 1,
        FontScript::HanTraditional => 2,
        FontScript::Japanese => 3,
        FontScript::Korean => 4,
        FontScript::Arabic => 5,
        FontScript::Hebrew => 6,
        FontScript::Cyrillic => 7,
        FontScript::Greek => 8,
        FontScript::Devanagari => 9,
        FontScript::Thai => 10,
        FontScript::Symbols => 11,
        FontScript::Common => 12,
    }
}

fn font_role_tag(role: FontRole) -> u8 {
    match role {
        FontRole::Primary => 0,
        FontRole::ScriptFallback => 1,
        FontRole::SymbolFallback => 2,
        FontRole::LastResort => 3,
    }
}

fn parse_font_role(raw: &str) -> Result<FontRole, I18nFontFallbackRuntimeBridgeError> {
    match raw {
        "primary" => Ok(FontRole::Primary),
        "script_fallback" => Ok(FontRole::ScriptFallback),
        "symbol_fallback" => Ok(FontRole::SymbolFallback),
        "last_resort" => Ok(FontRole::LastResort),
        other => Err(parse_err("enum", format!("unknown FontRole `{other}`"))),
    }
}

fn tofu_severity_tag(severity: TofuSeverity) -> u8 {
    match severity {
        TofuSeverity::None => 0,
        TofuSeverity::Info => 1,
        TofuSeverity::Warning => 2,
        TofuSeverity::Critical => 3,
    }
}

fn match_source_tag(source: &FontMatchSource) -> u8 {
    match source {
        FontMatchSource::LocaleExact { .. } => 0,
        FontMatchSource::LocaleFallback { .. } => 1,
        FontMatchSource::ScriptFallback { .. } => 2,
        FontMatchSource::LocaleDeclared { .. } => 3,
        FontMatchSource::ScriptDeclared { .. } => 4,
        FontMatchSource::GlobalFallback => 5,
    }
}

fn match_source_detail(source: &FontMatchSource) -> Option<&str> {
    match source {
        FontMatchSource::LocaleExact { locale }
        | FontMatchSource::LocaleFallback { locale }
        | FontMatchSource::LocaleDeclared { locale } => Some(locale.as_str()),
        FontMatchSource::ScriptFallback { script } | FontMatchSource::ScriptDeclared { script } => {
            Some(script.as_iso15924())
        }
        FontMatchSource::GlobalFallback => None,
    }
}

fn parse_match_source(
    kind: &str,
    detail: Option<String>,
) -> Result<FontMatchSource, I18nFontFallbackRuntimeBridgeError> {
    match kind {
        "locale_exact" => Ok(FontMatchSource::LocaleExact {
            locale: detail.ok_or_else(|| {
                parse_err("enum", String::from("locale_exact requires detail locale"))
            })?,
        }),
        "locale_fallback" => Ok(FontMatchSource::LocaleFallback {
            locale: detail.ok_or_else(|| {
                parse_err(
                    "enum",
                    String::from("locale_fallback requires detail locale"),
                )
            })?,
        }),
        "script_fallback" => {
            let tag = detail.ok_or_else(|| {
                parse_err(
                    "enum",
                    String::from("script_fallback requires detail script"),
                )
            })?;
            Ok(FontMatchSource::ScriptFallback {
                script: FontScript::from_iso15924(&tag)?,
            })
        }
        "locale_declared" => Ok(FontMatchSource::LocaleDeclared {
            locale: detail.ok_or_else(|| {
                parse_err(
                    "enum",
                    String::from("locale_declared requires detail locale"),
                )
            })?,
        }),
        "script_declared" => {
            let tag = detail.ok_or_else(|| {
                parse_err(
                    "enum",
                    String::from("script_declared requires detail script"),
                )
            })?;
            Ok(FontMatchSource::ScriptDeclared {
                script: FontScript::from_iso15924(&tag)?,
            })
        }
        "global_fallback" => Ok(FontMatchSource::GlobalFallback),
        other => Err(parse_err(
            "enum",
            format!("unknown FontMatchSource `{other}`"),
        )),
    }
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(text) => {
            hasher.write_bool(true);
            hasher.write_str(text);
        }
        None => hasher.write_bool(false),
    }
}

fn hash_opt_script(hasher: &mut Blake3Hasher, value: Option<FontScript>) {
    match value {
        Some(script) => {
            hasher.write_bool(true);
            hasher.write_bytes(&[font_script_tag(script)]);
        }
        None => hasher.write_bool(false),
    }
}

fn hash_policy(hasher: &mut Blake3Hasher, policy: &I18nFontFallbackRuntimePolicy) {
    hasher.write_bytes(&[policy.coverage_policy.tag()]);
    hasher.write_bool(policy.reject_registry_with_critical_tofu);
    hasher.write_bool(policy.record_fallback_diagnostics);
    hasher.write_bool(policy.ignore_whitespace_and_control);
    hasher.write_bool(policy.strip_named_placeholders);
    hasher.write_u32(policy.critical_missing_ratio_bps);
    hasher.write_u64(policy.max_sample_keys_per_codepoint as u64);
    hasher.write_u64(policy.max_history_len as u64);
    hasher.write_u64(policy.max_diagnostics_len as u64);
}

fn hash_string_list_map(hasher: &mut Blake3Hasher, map: &BTreeMap<String, Vec<String>>) {
    hasher.write_u64(map.len() as u64);
    for (k, list) in map {
        hasher.write_str(k);
        hasher.write_u64(list.len() as u64);
        for item in list {
            hasher.write_str(item);
        }
    }
}

fn hash_runtime_override(hasher: &mut Blake3Hasher, ov: &I18nFontRuntimeOverride) {
    hasher.write_str(&ov.locale_tag);
    hash_opt_script(hasher, ov.script);
    hasher.write_u64(ov.font_ids.len() as u64);
    for id in &ov.font_ids {
        hasher.write_str(id);
    }
    hasher.write_str(&ov.reason);
}

fn hash_chain_resolution_fields(hasher: &mut Blake3Hasher, res: &I18nFontChainResolution) {
    hasher.write_str(&res.requested_locale);
    hasher.write_str(&res.normalized_locale);
    hasher.write_bytes(&[font_script_tag(res.resolved_script)]);
    hasher.write_bool(res.is_rtl);
    hasher.write_u64(res.locale_fallback_chain.len() as u64);
    for loc in &res.locale_fallback_chain {
        hasher.write_str(loc);
    }
    hasher.write_u64(res.entries.len() as u64);
    for entry in &res.entries {
        hasher.write_u64(entry.priority_rank as u64);
        hasher.write_str(&entry.font_id);
        hasher.write_str(&entry.asset_path);
        hasher.write_bytes(&[font_role_tag(entry.role)]);
        hasher.write_bytes(&[match_source_tag(&entry.source)]);
        hash_opt_str(hasher, match_source_detail(&entry.source));
    }
    hasher.write_bool(res.used_runtime_override);
    hasher.write_bool(res.used_locale_fallback_link);
    hasher.write_bool(res.used_font_fallback_link);
}

fn hash_stats(hasher: &mut Blake3Hasher, stats: &I18nFontFallbackRuntimeStats) {
    hasher.write_u64(stats.total_text_resolutions);
    hasher.write_u64(stats.total_glyphs_resolved);
    hasher.write_u64(stats.primary_glyph_hits);
    hasher.write_u64(stats.fallback_glyph_hits);
    hasher.write_u64(stats.missing_glyph_hits);
    hasher.write_u64(stats.locale_switch_count);
    hasher.write_u64(stats.script_switch_count);
    hasher.write_u64(stats.registry_update_count);
    hasher.write_u64(stats.rejected_update_count);
    hasher.write_u64(stats.cycle_rejection_count);
}

fn hash_history_entry(hasher: &mut Blake3Hasher, entry: &I18nFontFallbackHistoryEntry) {
    hasher.write_u64(entry.change_sequence);
    hasher.write_u64(entry.runtime_generation);
    hasher.write_bytes(&[entry.change_kind.tag()]);
    hasher.write_str(&entry.active_locale);
    hasher.write_bytes(&[font_script_tag(entry.active_script)]);
    hasher.write_u64(entry.changed_chain_count as u64);
    hasher.write_str(&entry.state_digest_hex);
}

fn hash_diagnostic_entry(hasher: &mut Blake3Hasher, diag: &I18nFontFallbackDiagnosticEntry) {
    hasher.write_u64(diag.sequence);
    hasher.write_bytes(&[diag.severity.tag(), diag.kind.tag()]);
    hash_opt_str(hasher, diag.locale_tag.as_deref());
    hash_opt_str(hasher, diag.font_id.as_deref());
    hash_opt_str(hasher, diag.codepoint_hex.as_deref());
    hasher.write_str(&diag.detail);
}

struct JsonWriter<'a> {
    buf: &'a mut String,
    pretty: bool,
    depth: usize,
}

impl<'a> JsonWriter<'a> {
    fn new(buf: &'a mut String, pretty: bool) -> Self {
        Self {
            buf,
            pretty,
            depth: 0,
        }
    }

    fn finish_lf(self) {
        self.buf.push('\n');
    }

    fn push_newline_indent(&mut self) {
        if self.pretty {
            self.buf.push('\n');
            for _ in 0..self.depth {
                self.buf.push_str("  ");
            }
        }
    }

    fn begin_object(&mut self) {
        self.buf.push('{');
        self.depth += 1;
    }

    fn end_object(&mut self, empty: bool) {
        self.depth = self.depth.saturating_sub(1);
        if !empty {
            self.push_newline_indent();
        }
        self.buf.push('}');
    }

    fn begin_array(&mut self) {
        self.buf.push('[');
        self.depth += 1;
    }

    fn end_array(&mut self, empty: bool) {
        self.depth = self.depth.saturating_sub(1);
        if !empty {
            self.push_newline_indent();
        }
        self.buf.push(']');
    }

    fn field(&mut self, key: &str, first: bool) {
        if !first {
            self.buf.push(',');
        }
        self.push_newline_indent();
        self.write_str(key);
        self.buf.push(':');
        if self.pretty {
            self.buf.push(' ');
        }
    }

    fn array_item(&mut self, first: bool) {
        if !first {
            self.buf.push(',');
        }
        self.push_newline_indent();
    }

    fn write_str(&mut self, text: &str) {
        write_escaped_string(self.buf, text);
    }

    fn write_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(text) => self.write_str(text),
            None => self.buf.push_str("null"),
        }
    }

    fn write_bool(&mut self, value: bool) {
        self.buf.push_str(if value { "true" } else { "false" });
    }

    fn write_u32(&mut self, value: u32) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_u64(&mut self, value: u64) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_usize(&mut self, value: usize) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_hex32(&mut self, bytes: &[u8; 32]) {
        self.buf.push('"');
        write_lower_hex_into(self.buf, bytes);
        self.buf.push('"');
    }
}

fn write_lower_hex_into(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
}

fn write_escaped_string(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_ron_indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("    ");
    }
}

fn write_ron_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => {
            out.push_str("Some(");
            write_escaped_string(out, text);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn write_ron_string_list(out: &mut String, items: &[String], depth: usize) {
    if items.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for item in items {
        write_ron_indent(out, depth + 1);
        write_escaped_string(out, item);
        out.push_str(",\n");
    }
    write_ron_indent(out, depth);
    out.push(']');
}

fn write_ron_string_list_map(out: &mut String, map: &BTreeMap<String, Vec<String>>, depth: usize) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    for (k, v) in map {
        write_ron_indent(out, depth + 1);
        write_escaped_string(out, k);
        out.push_str(": ");
        write_ron_string_list(out, v, depth + 1);
        out.push_str(",\n");
    }
    write_ron_indent(out, depth);
    out.push('}');
}

fn write_change_report_ron(out: &mut String, report: &I18nFontFallbackChangeReport) {
    out.push_str("I18nFontFallbackChangeReport(\n");
    let _ = writeln!(out, "    schema_version: {},", report.schema_version);
    let _ = writeln!(out, "    change_sequence: {},", report.change_sequence);
    let _ = writeln!(
        out,
        "    runtime_generation: {},",
        report.runtime_generation
    );
    out.push_str("    change_kind: ");
    write_escaped_string(out, report.change_kind.as_str());
    out.push_str(",\n    active_locale: ");
    write_escaped_string(out, &report.active_locale);
    out.push_str(",\n    active_script: ");
    write_escaped_string(out, report.active_script.as_iso15924());
    out.push_str(",\n    before_state_digest_hex: ");
    write_escaped_string(out, &report.before_state_digest_hex);
    out.push_str(",\n    after_state_digest_hex: ");
    write_escaped_string(out, &report.after_state_digest_hex);
    out.push_str(",\n    changed_chains: ");
    if report.changed_chains.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for diff in &report.changed_chains {
            out.push_str("        I18nFontChainDiff(\n");
            out.push_str("            locale_tag: ");
            write_escaped_string(out, &diff.locale_tag);
            out.push_str(",\n            status: ");
            write_escaped_string(out, diff.status.as_str());
            out.push_str(",\n            previous_font_ids: ");
            write_ron_string_list(out, &diff.previous_font_ids, 3);
            out.push_str(",\n            current_font_ids: ");
            write_ron_string_list(out, &diff.current_font_ids, 3);
            out.push_str(",\n        ),\n");
        }
        out.push_str("    ],\n");
    }
    let _ = writeln!(out, "    unchanged_count: {},", report.unchanged_count);
    let _ = writeln!(out, "    empty_chain_count: {},", report.empty_chain_count);
    out.push_str("    report_digest_blake3: \"");
    write_lower_hex_into(out, &report.report_digest_blake3);
    out.push_str("\",\n)\n");
}

fn write_chain_resolution_ron(out: &mut String, res: &I18nFontChainResolution, depth: usize) {
    out.push_str("I18nFontChainResolution(\n");
    write_ron_indent(out, depth + 1);
    out.push_str("requested_locale: ");
    write_escaped_string(out, &res.requested_locale);
    out.push_str(",\n");
    write_ron_indent(out, depth + 1);
    out.push_str("normalized_locale: ");
    write_escaped_string(out, &res.normalized_locale);
    out.push_str(",\n");
    write_ron_indent(out, depth + 1);
    out.push_str("resolved_script: ");
    write_escaped_string(out, res.resolved_script.as_iso15924());
    out.push_str(",\n");
    write_ron_indent(out, depth + 1);
    let _ = writeln!(out, "is_rtl: {},", res.is_rtl);
    write_ron_indent(out, depth + 1);
    out.push_str("locale_fallback_chain: ");
    write_ron_string_list(out, &res.locale_fallback_chain, depth + 1);
    out.push_str(",\n");
    write_ron_indent(out, depth + 1);
    out.push_str("entries: ");
    if res.entries.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for entry in &res.entries {
            write_ron_indent(out, depth + 2);
            out.push_str("ResolvedFontEntry(\n");
            write_ron_indent(out, depth + 3);
            let _ = writeln!(out, "priority_rank: {},", entry.priority_rank);
            write_ron_indent(out, depth + 3);
            out.push_str("font_id: ");
            write_escaped_string(out, &entry.font_id);
            out.push_str(",\n");
            write_ron_indent(out, depth + 3);
            out.push_str("asset_path: ");
            write_escaped_string(out, &entry.asset_path);
            out.push_str(",\n");
            write_ron_indent(out, depth + 3);
            out.push_str("role: ");
            write_escaped_string(out, entry.role.as_str());
            out.push_str(",\n");
            write_ron_indent(out, depth + 3);
            out.push_str("source_kind: ");
            write_escaped_string(out, entry.source.kind_str());
            out.push_str(",\n");
            write_ron_indent(out, depth + 3);
            out.push_str("source_detail: ");
            write_ron_opt_str(out, match_source_detail(&entry.source));
            out.push_str(",\n");
            write_ron_indent(out, depth + 2);
            out.push_str("),\n");
        }
        write_ron_indent(out, depth + 1);
        out.push_str("],\n");
    }
    write_ron_indent(out, depth + 1);
    let _ = writeln!(out, "used_runtime_override: {},", res.used_runtime_override);
    write_ron_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "used_locale_fallback_link: {},",
        res.used_locale_fallback_link
    );
    write_ron_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "used_font_fallback_link: {},",
        res.used_font_fallback_link
    );
    write_ron_indent(out, depth + 1);
    out.push_str("resolution_digest_blake3: \"");
    write_lower_hex_into(out, &res.resolution_digest_blake3);
    out.push_str("\",\n");
    write_ron_indent(out, depth);
    out.push(')');
}

fn write_snapshot_ron(out: &mut String, snapshot: &I18nFontFallbackRuntimeSnapshot) {
    out.push_str("I18nFontFallbackRuntimeSnapshot(\n");
    let _ = writeln!(out, "    schema_version: {},", snapshot.schema_version);
    let _ = writeln!(
        out,
        "    runtime_generation: {},",
        snapshot.runtime_generation
    );
    let _ = writeln!(out, "    event_sequence: {},", snapshot.event_sequence);
    let _ = writeln!(out, "    change_sequence: {},", snapshot.change_sequence);
    out.push_str("    active_locale: ");
    write_escaped_string(out, &snapshot.active_locale);
    out.push_str(",\n    script_override: ");
    write_ron_opt_str(out, snapshot.script_override.map(FontScript::as_iso15924));
    out.push_str(",\n    active_script: ");
    write_escaped_string(out, snapshot.active_script.as_iso15924());
    out.push_str(",\n    policy: I18nFontFallbackRuntimePolicy(\n");
    out.push_str("        coverage_policy: ");
    write_escaped_string(out, snapshot.policy.coverage_policy.as_str());
    let _ = writeln!(
        out,
        ",\n        reject_registry_with_critical_tofu: {},",
        snapshot.policy.reject_registry_with_critical_tofu
    );
    let _ = writeln!(
        out,
        "        record_fallback_diagnostics: {},",
        snapshot.policy.record_fallback_diagnostics
    );
    let _ = writeln!(
        out,
        "        ignore_whitespace_and_control: {},",
        snapshot.policy.ignore_whitespace_and_control
    );
    let _ = writeln!(
        out,
        "        strip_named_placeholders: {},",
        snapshot.policy.strip_named_placeholders
    );
    let _ = writeln!(
        out,
        "        critical_missing_ratio_bps: {},",
        snapshot.policy.critical_missing_ratio_bps
    );
    let _ = writeln!(
        out,
        "        max_sample_keys_per_codepoint: {},",
        snapshot.policy.max_sample_keys_per_codepoint
    );
    let _ = writeln!(
        out,
        "        max_history_len: {},",
        snapshot.policy.max_history_len
    );
    let _ = writeln!(
        out,
        "        max_diagnostics_len: {},",
        snapshot.policy.max_diagnostics_len
    );
    out.push_str("    ),\n    registry_digest_hex: ");
    write_escaped_string(out, &snapshot.registry_digest_hex);
    out.push_str(",\n    default_locale: ");
    write_escaped_string(out, &snapshot.default_locale);
    let _ = writeln!(
        out,
        ",\n    registered_font_count: {},",
        snapshot.registered_font_count
    );
    out.push_str("    locale_fallback_links: ");
    write_ron_string_list_map(out, &snapshot.locale_fallback_links, 1);
    out.push_str(",\n    font_fallback_links: ");
    write_ron_string_list_map(out, &snapshot.font_fallback_links, 1);
    out.push_str(",\n    runtime_overrides: ");
    if snapshot.runtime_overrides.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for ov in &snapshot.runtime_overrides {
            out.push_str("        I18nFontRuntimeOverride(\n");
            out.push_str("            locale_tag: ");
            write_escaped_string(out, &ov.locale_tag);
            out.push_str(",\n            script: ");
            write_ron_opt_str(out, ov.script.map(FontScript::as_iso15924));
            out.push_str(",\n            font_ids: ");
            write_ron_string_list(out, &ov.font_ids, 3);
            out.push_str(",\n            reason: ");
            write_escaped_string(out, &ov.reason);
            out.push_str(",\n        ),\n");
        }
        out.push_str("    ],\n");
    }
    out.push_str("    active_chain: ");
    write_chain_resolution_ron(out, &snapshot.active_chain, 1);
    out.push_str(",\n    stats: I18nFontFallbackRuntimeStats(\n");
    let _ = writeln!(
        out,
        "        total_text_resolutions: {},",
        snapshot.stats.total_text_resolutions
    );
    let _ = writeln!(
        out,
        "        total_glyphs_resolved: {},",
        snapshot.stats.total_glyphs_resolved
    );
    let _ = writeln!(
        out,
        "        primary_glyph_hits: {},",
        snapshot.stats.primary_glyph_hits
    );
    let _ = writeln!(
        out,
        "        fallback_glyph_hits: {},",
        snapshot.stats.fallback_glyph_hits
    );
    let _ = writeln!(
        out,
        "        missing_glyph_hits: {},",
        snapshot.stats.missing_glyph_hits
    );
    let _ = writeln!(
        out,
        "        locale_switch_count: {},",
        snapshot.stats.locale_switch_count
    );
    let _ = writeln!(
        out,
        "        script_switch_count: {},",
        snapshot.stats.script_switch_count
    );
    let _ = writeln!(
        out,
        "        registry_update_count: {},",
        snapshot.stats.registry_update_count
    );
    let _ = writeln!(
        out,
        "        rejected_update_count: {},",
        snapshot.stats.rejected_update_count
    );
    let _ = writeln!(
        out,
        "        cycle_rejection_count: {},",
        snapshot.stats.cycle_rejection_count
    );
    out.push_str("    ),\n    history: ");
    if snapshot.history.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for item in &snapshot.history {
            out.push_str("        I18nFontFallbackHistoryEntry(\n");
            let _ = writeln!(
                out,
                "            change_sequence: {},",
                item.change_sequence
            );
            let _ = writeln!(
                out,
                "            runtime_generation: {},",
                item.runtime_generation
            );
            out.push_str("            change_kind: ");
            write_escaped_string(out, item.change_kind.as_str());
            out.push_str(",\n            active_locale: ");
            write_escaped_string(out, &item.active_locale);
            out.push_str(",\n            active_script: ");
            write_escaped_string(out, item.active_script.as_iso15924());
            let _ = writeln!(
                out,
                ",\n            changed_chain_count: {},",
                item.changed_chain_count
            );
            out.push_str("            state_digest_hex: ");
            write_escaped_string(out, &item.state_digest_hex);
            out.push_str(",\n        ),\n");
        }
        out.push_str("    ],\n");
    }
    out.push_str("    diagnostics: ");
    if snapshot.diagnostics.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for diag in &snapshot.diagnostics {
            out.push_str("        I18nFontFallbackDiagnosticEntry(\n");
            let _ = writeln!(out, "            sequence: {},", diag.sequence);
            out.push_str("            severity: ");
            write_escaped_string(out, diag.severity.as_str());
            out.push_str(",\n            kind: ");
            write_escaped_string(out, diag.kind.as_str());
            out.push_str(",\n            locale_tag: ");
            write_ron_opt_str(out, diag.locale_tag.as_deref());
            out.push_str(",\n            font_id: ");
            write_ron_opt_str(out, diag.font_id.as_deref());
            out.push_str(",\n            codepoint_hex: ");
            write_ron_opt_str(out, diag.codepoint_hex.as_deref());
            out.push_str(",\n            detail: ");
            write_escaped_string(out, &diag.detail);
            out.push_str(",\n        ),\n");
        }
        out.push_str("    ],\n");
    }
    out.push_str("    state_digest_blake3: \"");
    write_lower_hex_into(out, &snapshot.state_digest_blake3);
    out.push_str("\",\n    snapshot_digest_blake3: \"");
    write_lower_hex_into(out, &snapshot.snapshot_digest_blake3);
    out.push_str("\",\n)\n");
}

fn write_string_list_json(writer: &mut JsonWriter<'_>, items: &[String]) {
    writer.begin_array();
    for (idx, item) in items.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(item);
    }
    writer.end_array(items.is_empty());
}

fn write_string_list_map_json(writer: &mut JsonWriter<'_>, map: &BTreeMap<String, Vec<String>>) {
    writer.begin_object();
    for (idx, (k, v)) in map.iter().enumerate() {
        writer.field(k, idx == 0);
        write_string_list_json(writer, v);
    }
    writer.end_object(map.is_empty());
}

fn write_change_report_json(writer: &mut JsonWriter<'_>, report: &I18nFontFallbackChangeReport) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(report.schema_version);
    writer.field("change_sequence", false);
    writer.write_u64(report.change_sequence);
    writer.field("runtime_generation", false);
    writer.write_u64(report.runtime_generation);
    writer.field("change_kind", false);
    writer.write_str(report.change_kind.as_str());
    writer.field("active_locale", false);
    writer.write_str(&report.active_locale);
    writer.field("active_script", false);
    writer.write_str(report.active_script.as_iso15924());
    writer.field("before_state_digest_hex", false);
    writer.write_str(&report.before_state_digest_hex);
    writer.field("after_state_digest_hex", false);
    writer.write_str(&report.after_state_digest_hex);
    writer.field("changed_chains", false);
    writer.begin_array();
    for (idx, diff) in report.changed_chains.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("locale_tag", true);
        writer.write_str(&diff.locale_tag);
        writer.field("status", false);
        writer.write_str(diff.status.as_str());
        writer.field("previous_font_ids", false);
        write_string_list_json(writer, &diff.previous_font_ids);
        writer.field("current_font_ids", false);
        write_string_list_json(writer, &diff.current_font_ids);
        writer.end_object(false);
    }
    writer.end_array(report.changed_chains.is_empty());
    writer.field("unchanged_count", false);
    writer.write_usize(report.unchanged_count);
    writer.field("empty_chain_count", false);
    writer.write_usize(report.empty_chain_count);
    writer.field("report_digest_blake3", false);
    writer.write_hex32(&report.report_digest_blake3);
    writer.end_object(false);
}

fn write_chain_resolution_json(writer: &mut JsonWriter<'_>, res: &I18nFontChainResolution) {
    writer.begin_object();
    writer.field("requested_locale", true);
    writer.write_str(&res.requested_locale);
    writer.field("normalized_locale", false);
    writer.write_str(&res.normalized_locale);
    writer.field("resolved_script", false);
    writer.write_str(res.resolved_script.as_iso15924());
    writer.field("is_rtl", false);
    writer.write_bool(res.is_rtl);
    writer.field("locale_fallback_chain", false);
    write_string_list_json(writer, &res.locale_fallback_chain);
    writer.field("entries", false);
    writer.begin_array();
    for (idx, entry) in res.entries.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("priority_rank", true);
        writer.write_usize(entry.priority_rank);
        writer.field("font_id", false);
        writer.write_str(&entry.font_id);
        writer.field("asset_path", false);
        writer.write_str(&entry.asset_path);
        writer.field("role", false);
        writer.write_str(entry.role.as_str());
        writer.field("source_kind", false);
        writer.write_str(entry.source.kind_str());
        writer.field("source_detail", false);
        writer.write_opt_str(match_source_detail(&entry.source));
        writer.end_object(false);
    }
    writer.end_array(res.entries.is_empty());
    writer.field("used_runtime_override", false);
    writer.write_bool(res.used_runtime_override);
    writer.field("used_locale_fallback_link", false);
    writer.write_bool(res.used_locale_fallback_link);
    writer.field("used_font_fallback_link", false);
    writer.write_bool(res.used_font_fallback_link);
    writer.field("resolution_digest_blake3", false);
    writer.write_hex32(&res.resolution_digest_blake3);
    writer.end_object(false);
}

fn write_snapshot_json(writer: &mut JsonWriter<'_>, snapshot: &I18nFontFallbackRuntimeSnapshot) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(snapshot.schema_version);
    writer.field("runtime_generation", false);
    writer.write_u64(snapshot.runtime_generation);
    writer.field("event_sequence", false);
    writer.write_u64(snapshot.event_sequence);
    writer.field("change_sequence", false);
    writer.write_u64(snapshot.change_sequence);
    writer.field("active_locale", false);
    writer.write_str(&snapshot.active_locale);
    writer.field("script_override", false);
    writer.write_opt_str(snapshot.script_override.map(FontScript::as_iso15924));
    writer.field("active_script", false);
    writer.write_str(snapshot.active_script.as_iso15924());
    writer.field("policy", false);
    writer.begin_object();
    writer.field("coverage_policy", true);
    writer.write_str(snapshot.policy.coverage_policy.as_str());
    writer.field("reject_registry_with_critical_tofu", false);
    writer.write_bool(snapshot.policy.reject_registry_with_critical_tofu);
    writer.field("record_fallback_diagnostics", false);
    writer.write_bool(snapshot.policy.record_fallback_diagnostics);
    writer.field("ignore_whitespace_and_control", false);
    writer.write_bool(snapshot.policy.ignore_whitespace_and_control);
    writer.field("strip_named_placeholders", false);
    writer.write_bool(snapshot.policy.strip_named_placeholders);
    writer.field("critical_missing_ratio_bps", false);
    writer.write_u32(snapshot.policy.critical_missing_ratio_bps);
    writer.field("max_sample_keys_per_codepoint", false);
    writer.write_usize(snapshot.policy.max_sample_keys_per_codepoint);
    writer.field("max_history_len", false);
    writer.write_usize(snapshot.policy.max_history_len);
    writer.field("max_diagnostics_len", false);
    writer.write_usize(snapshot.policy.max_diagnostics_len);
    writer.end_object(false);
    writer.field("registry_digest_hex", false);
    writer.write_str(&snapshot.registry_digest_hex);
    writer.field("default_locale", false);
    writer.write_str(&snapshot.default_locale);
    writer.field("registered_font_count", false);
    writer.write_usize(snapshot.registered_font_count);
    writer.field("locale_fallback_links", false);
    write_string_list_map_json(writer, &snapshot.locale_fallback_links);
    writer.field("font_fallback_links", false);
    write_string_list_map_json(writer, &snapshot.font_fallback_links);
    writer.field("runtime_overrides", false);
    writer.begin_array();
    for (idx, ov) in snapshot.runtime_overrides.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("locale_tag", true);
        writer.write_str(&ov.locale_tag);
        writer.field("script", false);
        writer.write_opt_str(ov.script.map(FontScript::as_iso15924));
        writer.field("font_ids", false);
        write_string_list_json(writer, &ov.font_ids);
        writer.field("reason", false);
        writer.write_str(&ov.reason);
        writer.end_object(false);
    }
    writer.end_array(snapshot.runtime_overrides.is_empty());
    writer.field("active_chain", false);
    write_chain_resolution_json(writer, &snapshot.active_chain);
    writer.field("stats", false);
    writer.begin_object();
    writer.field("total_text_resolutions", true);
    writer.write_u64(snapshot.stats.total_text_resolutions);
    writer.field("total_glyphs_resolved", false);
    writer.write_u64(snapshot.stats.total_glyphs_resolved);
    writer.field("primary_glyph_hits", false);
    writer.write_u64(snapshot.stats.primary_glyph_hits);
    writer.field("fallback_glyph_hits", false);
    writer.write_u64(snapshot.stats.fallback_glyph_hits);
    writer.field("missing_glyph_hits", false);
    writer.write_u64(snapshot.stats.missing_glyph_hits);
    writer.field("locale_switch_count", false);
    writer.write_u64(snapshot.stats.locale_switch_count);
    writer.field("script_switch_count", false);
    writer.write_u64(snapshot.stats.script_switch_count);
    writer.field("registry_update_count", false);
    writer.write_u64(snapshot.stats.registry_update_count);
    writer.field("rejected_update_count", false);
    writer.write_u64(snapshot.stats.rejected_update_count);
    writer.field("cycle_rejection_count", false);
    writer.write_u64(snapshot.stats.cycle_rejection_count);
    writer.end_object(false);
    writer.field("history", false);
    writer.begin_array();
    for (idx, item) in snapshot.history.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("change_sequence", true);
        writer.write_u64(item.change_sequence);
        writer.field("runtime_generation", false);
        writer.write_u64(item.runtime_generation);
        writer.field("change_kind", false);
        writer.write_str(item.change_kind.as_str());
        writer.field("active_locale", false);
        writer.write_str(&item.active_locale);
        writer.field("active_script", false);
        writer.write_str(item.active_script.as_iso15924());
        writer.field("changed_chain_count", false);
        writer.write_usize(item.changed_chain_count);
        writer.field("state_digest_hex", false);
        writer.write_str(&item.state_digest_hex);
        writer.end_object(false);
    }
    writer.end_array(snapshot.history.is_empty());
    writer.field("diagnostics", false);
    writer.begin_array();
    for (idx, diag) in snapshot.diagnostics.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("sequence", true);
        writer.write_u64(diag.sequence);
        writer.field("severity", false);
        writer.write_str(diag.severity.as_str());
        writer.field("kind", false);
        writer.write_str(diag.kind.as_str());
        writer.field("locale_tag", false);
        writer.write_opt_str(diag.locale_tag.as_deref());
        writer.field("font_id", false);
        writer.write_opt_str(diag.font_id.as_deref());
        writer.field("codepoint_hex", false);
        writer.write_opt_str(diag.codepoint_hex.as_deref());
        writer.field("detail", false);
        writer.write_str(&diag.detail);
        writer.end_object(false);
    }
    writer.end_array(snapshot.diagnostics.is_empty());
    writer.field("state_digest_blake3", false);
    writer.write_hex32(&snapshot.state_digest_blake3);
    writer.field("snapshot_digest_blake3", false);
    writer.write_hex32(&snapshot.snapshot_digest_blake3);
    writer.end_object(false);
}

#[derive(Debug, Clone)]
enum ParsedValue {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<ParsedValue>),
    Map(BTreeMap<String, ParsedValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<ParsedValue, I18nFontFallbackRuntimeBridgeError> {
        if self.depth >= MAX_PARSE_DEPTH {
            return Err(parse_err(
                "JSON",
                String::from("maximum nesting depth exceeded"),
            ));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => {
                parse_quoted_string(self.bytes, &mut self.pos, "JSON").map(ParsedValue::Str)
            }
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(ParsedValue::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(ParsedValue::Bool(false))
            }
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(ParsedValue::Null)
            }
            Some(b'-' | b'0'..=b'9') => parse_signed_int(self.bytes, &mut self.pos, "JSON"),
            Some(ch) => Err(parse_err(
                "JSON",
                format!("unexpected token `{}` at byte {}", ch as char, self.pos),
            )),
            None => Err(parse_err("JSON", String::from("unexpected end of input"))),
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), I18nFontFallbackRuntimeBridgeError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(parse_err(
                "JSON",
                format!("invalid literal at byte {}", self.pos),
            ))
        }
    }

    fn parse_object(&mut self) -> Result<ParsedValue, I18nFontFallbackRuntimeBridgeError> {
        self.depth += 1;
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ParsedValue::Map(map));
        }
        loop {
            self.skip_ws();
            let key = parse_quoted_string(self.bytes, &mut self.pos, "JSON")?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(parse_err(
                    "JSON",
                    format!("expected `:` at byte {}", self.pos),
                ));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(parse_err("JSON", format!("duplicate object key `{key}`")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(parse_err(
                        "JSON",
                        format!("expected `,` or `}}` at byte {}", self.pos),
                    ));
                }
            }
        }
        self.depth -= 1;
        Ok(ParsedValue::Map(map))
    }

    fn parse_array(&mut self) -> Result<ParsedValue, I18nFontFallbackRuntimeBridgeError> {
        self.depth += 1;
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ParsedValue::Array(items));
        }
        loop {
            let value = self.parse_value()?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(parse_err(
                        "JSON",
                        format!("expected `,` or `]` at byte {}", self.pos),
                    ));
                }
            }
        }
        self.depth -= 1;
        Ok(ParsedValue::Array(items))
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

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<ParsedValue, I18nFontFallbackRuntimeBridgeError> {
        if self.depth >= MAX_PARSE_DEPTH {
            return Err(parse_err(
                "RON",
                String::from("maximum nesting depth exceeded"),
            ));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                parse_quoted_string(self.bytes, &mut self.pos, "RON").map(ParsedValue::Str)
            }
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_brace_map(),
            Some(b'(') => self.parse_struct_body(),
            Some(b'-' | b'0'..=b'9') => parse_signed_int(self.bytes, &mut self.pos, "RON"),
            Some(ch) if ch.is_ascii_alphabetic() || ch == b'_' => {
                let ident = self.parse_ident()?;
                self.skip_ws();
                match ident.as_str() {
                    "true" => Ok(ParsedValue::Bool(true)),
                    "false" => Ok(ParsedValue::Bool(false)),
                    "None" => Ok(ParsedValue::Null),
                    "Some" => {
                        if self.peek() != Some(b'(') {
                            return Err(parse_err(
                                "RON",
                                format!("expected `(` after `Some` at byte {}", self.pos),
                            ));
                        }
                        self.pos += 1;
                        self.depth += 1;
                        let inner = self.parse_value()?;
                        self.skip_ws();
                        if self.peek() != Some(b')') {
                            return Err(parse_err(
                                "RON",
                                format!("expected `)` after `Some` value at byte {}", self.pos),
                            ));
                        }
                        self.pos += 1;
                        self.depth -= 1;
                        Ok(inner)
                    }
                    _ => {
                        if self.peek() == Some(b'(') {
                            self.parse_struct_body()
                        } else {
                            Ok(ParsedValue::Str(ident))
                        }
                    }
                }
            }
            Some(ch) => Err(parse_err(
                "RON",
                format!("unexpected token `{}` at byte {}", ch as char, self.pos),
            )),
            None => Err(parse_err("RON", String::from("unexpected end of input"))),
        }
    }

    fn parse_ident(&mut self) -> Result<String, I18nFontFallbackRuntimeBridgeError> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(parse_err(
                "RON",
                format!("expected identifier at byte {}", self.pos),
            ));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| parse_err("RON", String::from("invalid UTF-8 in identifier")))?;
        Ok(slice.to_owned())
    }

    fn parse_struct_body(&mut self) -> Result<ParsedValue, I18nFontFallbackRuntimeBridgeError> {
        self.depth += 1;
        self.pos += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            let key = self.parse_ident()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(parse_err(
                    "RON",
                    format!("expected `:` after field `{key}` at byte {}", self.pos),
                ));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(parse_err("RON", format!("duplicate field `{key}`")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b')') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(parse_err(
                        "RON",
                        format!("expected `,` or `)` at byte {}", self.pos),
                    ));
                }
            }
        }
        self.depth -= 1;
        Ok(ParsedValue::Map(map))
    }

    fn parse_brace_map(&mut self) -> Result<ParsedValue, I18nFontFallbackRuntimeBridgeError> {
        self.depth += 1;
        self.pos += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }
            let key = parse_quoted_string(self.bytes, &mut self.pos, "RON")?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(parse_err(
                    "RON",
                    format!("expected `:` in map at byte {}", self.pos),
                ));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(parse_err("RON", format!("duplicate map key `{key}`")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(parse_err(
                        "RON",
                        format!("expected `,` or `}}` at byte {}", self.pos),
                    ));
                }
            }
        }
        self.depth -= 1;
        Ok(ParsedValue::Map(map))
    }

    fn parse_array(&mut self) -> Result<ParsedValue, I18nFontFallbackRuntimeBridgeError> {
        self.depth += 1;
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            let value = self.parse_value()?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(parse_err(
                        "RON",
                        format!("expected `,` or `]` at byte {}", self.pos),
                    ));
                }
            }
        }
        self.depth -= 1;
        Ok(ParsedValue::Array(items))
    }
}

fn parse_quoted_string(
    bytes: &[u8],
    pos: &mut usize,
    format: &'static str,
) -> Result<String, I18nFontFallbackRuntimeBridgeError> {
    if bytes.get(*pos) != Some(&b'"') {
        return Err(parse_err(
            format,
            format!("expected string at byte {}", *pos),
        ));
    }
    *pos += 1;
    let mut out = String::new();
    while *pos < bytes.len() {
        let b = bytes[*pos];
        match b {
            b'"' => {
                *pos += 1;
                return Ok(out);
            }
            b'\\' => {
                *pos += 1;
                let esc = *bytes
                    .get(*pos)
                    .ok_or_else(|| parse_err(format, String::from("unterminated escape")))?;
                *pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if *pos + 4 > bytes.len() {
                            return Err(parse_err(
                                format,
                                String::from("truncated \\uXXXX escape"),
                            ));
                        }
                        let hex_slice = std::str::from_utf8(&bytes[*pos..*pos + 4])
                            .map_err(|_| parse_err(format, String::from("invalid hex escape")))?;
                        *pos += 4;
                        let code = u16::from_str_radix(hex_slice, 16).map_err(|_| {
                            parse_err(format, format!("invalid hex escape `{hex_slice}`"))
                        })?;
                        let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                            parse_err(format, format!("invalid unicode escape \\u{code:04x}"))
                        })?;
                        out.push(ch);
                    }
                    other => {
                        return Err(parse_err(
                            format,
                            format!("invalid escape `\\{}`", other as char),
                        ));
                    }
                }
            }
            0x00..=0x1F => {
                return Err(parse_err(
                    format,
                    format!("unescaped control character at byte {}", *pos),
                ));
            }
            _ => {
                let rest = std::str::from_utf8(&bytes[*pos..])
                    .map_err(|_| parse_err(format, String::from("invalid UTF-8 in string")))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| parse_err(format, String::from("unexpected EOF in string")))?;
                out.push(ch);
                *pos += ch.len_utf8();
            }
        }
    }
    Err(parse_err(format, String::from("unterminated string")))
}

fn parse_signed_int(
    bytes: &[u8],
    pos: &mut usize,
    format: &'static str,
) -> Result<ParsedValue, I18nFontFallbackRuntimeBridgeError> {
    let start = *pos;
    if bytes.get(*pos) == Some(&b'-') {
        *pos += 1;
    }
    let digit_start = *pos;
    while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
        *pos += 1;
    }
    if *pos == digit_start {
        return Err(parse_err(
            format,
            format!("invalid integer at byte {start}"),
        ));
    }
    let slice = std::str::from_utf8(&bytes[start..*pos])
        .map_err(|_| parse_err(format, String::from("invalid UTF-8 in integer")))?;
    let num = slice
        .parse::<i128>()
        .map_err(|_| parse_err(format, format!("integer out of range `{slice}`")))?;
    Ok(ParsedValue::Int(num))
}

fn parse_json_value(raw: &str) -> Result<ParsedValue, I18nFontFallbackRuntimeBridgeError> {
    let mut parser = JsonParser::new(raw);
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parse_err(
            "JSON",
            format!("trailing bytes at offset {}", parser.pos),
        ));
    }
    Ok(value)
}

fn parse_ron_value(raw: &str) -> Result<ParsedValue, I18nFontFallbackRuntimeBridgeError> {
    let mut parser = RonParser::new(raw);
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parse_err(
            "RON",
            format!("trailing bytes at offset {}", parser.pos),
        ));
    }
    Ok(value)
}

fn expect_map<'a>(
    value: &'a ParsedValue,
    context: &str,
    format: &'static str,
) -> Result<&'a BTreeMap<String, ParsedValue>, I18nFontFallbackRuntimeBridgeError> {
    match value {
        ParsedValue::Map(map) => Ok(map),
        _ => Err(parse_err(
            format,
            format!("expected map/struct for {context}"),
        )),
    }
}

fn check_allowed_fields(
    map: &BTreeMap<String, ParsedValue>,
    allowed: &[&str],
    context: &str,
    format: &'static str,
) -> Result<(), I18nFontFallbackRuntimeBridgeError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(parse_err(
                format,
                format!("unknown field `{key}` in {context}"),
            ));
        }
    }
    Ok(())
}

fn req_field<'a>(
    map: &'a BTreeMap<String, ParsedValue>,
    key: &str,
    context: &str,
    format: &'static str,
) -> Result<&'a ParsedValue, I18nFontFallbackRuntimeBridgeError> {
    map.get(key)
        .ok_or_else(|| parse_err(format, format!("missing field `{key}` in {context}")))
}

fn expect_str<'a>(
    value: &'a ParsedValue,
    field: &str,
    format: &'static str,
) -> Result<&'a str, I18nFontFallbackRuntimeBridgeError> {
    match value {
        ParsedValue::Str(s) => Ok(s.as_str()),
        _ => Err(parse_err(format, format!("expected string for `{field}`"))),
    }
}

fn expect_opt_str(
    value: &ParsedValue,
    field: &str,
    format: &'static str,
) -> Result<Option<String>, I18nFontFallbackRuntimeBridgeError> {
    match value {
        ParsedValue::Null => Ok(None),
        ParsedValue::Str(s) => Ok(Some(s.clone())),
        _ => Err(parse_err(
            format,
            format!("expected string or null for `{field}`"),
        )),
    }
}

fn expect_bool(
    value: &ParsedValue,
    field: &str,
    format: &'static str,
) -> Result<bool, I18nFontFallbackRuntimeBridgeError> {
    match value {
        ParsedValue::Bool(b) => Ok(*b),
        _ => Err(parse_err(format, format!("expected bool for `{field}`"))),
    }
}

fn expect_u32(
    value: &ParsedValue,
    field: &str,
    format: &'static str,
) -> Result<u32, I18nFontFallbackRuntimeBridgeError> {
    match value {
        ParsedValue::Int(n) => {
            u32::try_from(*n).map_err(|_| parse_err(format, format!("invalid u32 for `{field}`")))
        }
        _ => Err(parse_err(format, format!("expected integer for `{field}`"))),
    }
}

fn expect_u64(
    value: &ParsedValue,
    field: &str,
    format: &'static str,
) -> Result<u64, I18nFontFallbackRuntimeBridgeError> {
    match value {
        ParsedValue::Int(n) => {
            u64::try_from(*n).map_err(|_| parse_err(format, format!("invalid u64 for `{field}`")))
        }
        _ => Err(parse_err(format, format!("expected integer for `{field}`"))),
    }
}

fn expect_usize(
    value: &ParsedValue,
    field: &str,
    format: &'static str,
) -> Result<usize, I18nFontFallbackRuntimeBridgeError> {
    match value {
        ParsedValue::Int(n) => usize::try_from(*n)
            .map_err(|_| parse_err(format, format!("invalid usize for `{field}`"))),
        _ => Err(parse_err(format, format!("expected integer for `{field}`"))),
    }
}

fn expect_array<'a>(
    value: &'a ParsedValue,
    field: &str,
    format: &'static str,
) -> Result<&'a [ParsedValue], I18nFontFallbackRuntimeBridgeError> {
    match value {
        ParsedValue::Array(items) => Ok(items.as_slice()),
        _ => Err(parse_err(format, format!("expected array for `{field}`"))),
    }
}

fn expect_hex32(
    value: &ParsedValue,
    field: &str,
    format: &'static str,
) -> Result<[u8; 32], I18nFontFallbackRuntimeBridgeError> {
    let raw = expect_str(value, field, format)?;
    hex_to_hash(raw).ok_or_else(|| {
        parse_err(
            format,
            format!("invalid 64-char hex digest `{raw}` for `{field}`"),
        )
    })
}

fn decode_string_array(
    value: &ParsedValue,
    field: &str,
    format: &'static str,
) -> Result<Vec<String>, I18nFontFallbackRuntimeBridgeError> {
    let arr = expect_array(value, field, format)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(expect_str(item, field, format)?.to_owned());
    }
    Ok(out)
}

fn decode_string_list_map(
    value: &ParsedValue,
    context: &str,
    format: &'static str,
) -> Result<BTreeMap<String, Vec<String>>, I18nFontFallbackRuntimeBridgeError> {
    let map = expect_map(value, context, format)?;
    let mut out = BTreeMap::new();
    for (k, v) in map {
        out.insert(k.clone(), decode_string_array(v, k, format)?);
    }
    Ok(out)
}

fn decode_change_report_value(
    value: &ParsedValue,
    format: &'static str,
) -> Result<I18nFontFallbackChangeReport, I18nFontFallbackRuntimeBridgeError> {
    let map = expect_map(value, "I18nFontFallbackChangeReport", format)?;
    check_allowed_fields(
        map,
        &[
            "schema_version",
            "change_sequence",
            "runtime_generation",
            "change_kind",
            "active_locale",
            "active_script",
            "before_state_digest_hex",
            "after_state_digest_hex",
            "changed_chains",
            "unchanged_count",
            "empty_chain_count",
            "report_digest_blake3",
        ],
        "I18nFontFallbackChangeReport",
        format,
    )?;

    let diffs_arr = expect_array(
        req_field(
            map,
            "changed_chains",
            "I18nFontFallbackChangeReport",
            format,
        )?,
        "changed_chains",
        format,
    )?;
    let mut changed_chains = Vec::with_capacity(diffs_arr.len());
    for item in diffs_arr {
        let dmap = expect_map(item, "I18nFontChainDiff", format)?;
        check_allowed_fields(
            dmap,
            &[
                "locale_tag",
                "status",
                "previous_font_ids",
                "current_font_ids",
            ],
            "I18nFontChainDiff",
            format,
        )?;
        changed_chains.push(I18nFontChainDiff {
            locale_tag: expect_str(
                req_field(dmap, "locale_tag", "I18nFontChainDiff", format)?,
                "locale_tag",
                format,
            )?
            .to_owned(),
            status: I18nFontChainDiffStatus::parse_str(expect_str(
                req_field(dmap, "status", "I18nFontChainDiff", format)?,
                "status",
                format,
            )?)?,
            previous_font_ids: decode_string_array(
                req_field(dmap, "previous_font_ids", "I18nFontChainDiff", format)?,
                "previous_font_ids",
                format,
            )?,
            current_font_ids: decode_string_array(
                req_field(dmap, "current_font_ids", "I18nFontChainDiff", format)?,
                "current_font_ids",
                format,
            )?,
        });
    }

    Ok(I18nFontFallbackChangeReport {
        schema_version: expect_u32(
            req_field(
                map,
                "schema_version",
                "I18nFontFallbackChangeReport",
                format,
            )?,
            "schema_version",
            format,
        )?,
        change_sequence: expect_u64(
            req_field(
                map,
                "change_sequence",
                "I18nFontFallbackChangeReport",
                format,
            )?,
            "change_sequence",
            format,
        )?,
        runtime_generation: expect_u64(
            req_field(
                map,
                "runtime_generation",
                "I18nFontFallbackChangeReport",
                format,
            )?,
            "runtime_generation",
            format,
        )?,
        change_kind: I18nFontFallbackChangeKind::parse_str(expect_str(
            req_field(map, "change_kind", "I18nFontFallbackChangeReport", format)?,
            "change_kind",
            format,
        )?)?,
        active_locale: expect_str(
            req_field(map, "active_locale", "I18nFontFallbackChangeReport", format)?,
            "active_locale",
            format,
        )?
        .to_owned(),
        active_script: FontScript::from_iso15924(expect_str(
            req_field(map, "active_script", "I18nFontFallbackChangeReport", format)?,
            "active_script",
            format,
        )?)?,
        before_state_digest_hex: expect_str(
            req_field(
                map,
                "before_state_digest_hex",
                "I18nFontFallbackChangeReport",
                format,
            )?,
            "before_state_digest_hex",
            format,
        )?
        .to_owned(),
        after_state_digest_hex: expect_str(
            req_field(
                map,
                "after_state_digest_hex",
                "I18nFontFallbackChangeReport",
                format,
            )?,
            "after_state_digest_hex",
            format,
        )?
        .to_owned(),
        changed_chains,
        unchanged_count: expect_usize(
            req_field(
                map,
                "unchanged_count",
                "I18nFontFallbackChangeReport",
                format,
            )?,
            "unchanged_count",
            format,
        )?,
        empty_chain_count: expect_usize(
            req_field(
                map,
                "empty_chain_count",
                "I18nFontFallbackChangeReport",
                format,
            )?,
            "empty_chain_count",
            format,
        )?,
        report_digest_blake3: expect_hex32(
            req_field(
                map,
                "report_digest_blake3",
                "I18nFontFallbackChangeReport",
                format,
            )?,
            "report_digest_blake3",
            format,
        )?,
    })
}

fn decode_chain_resolution_value(
    value: &ParsedValue,
    format: &'static str,
) -> Result<I18nFontChainResolution, I18nFontFallbackRuntimeBridgeError> {
    let map = expect_map(value, "I18nFontChainResolution", format)?;
    check_allowed_fields(
        map,
        &[
            "requested_locale",
            "normalized_locale",
            "resolved_script",
            "is_rtl",
            "locale_fallback_chain",
            "entries",
            "used_runtime_override",
            "used_locale_fallback_link",
            "used_font_fallback_link",
            "resolution_digest_blake3",
        ],
        "I18nFontChainResolution",
        format,
    )?;
    let entries_arr = expect_array(
        req_field(map, "entries", "I18nFontChainResolution", format)?,
        "entries",
        format,
    )?;
    let mut entries = Vec::with_capacity(entries_arr.len());
    for item in entries_arr {
        let emap = expect_map(item, "ResolvedFontEntry", format)?;
        check_allowed_fields(
            emap,
            &[
                "priority_rank",
                "font_id",
                "asset_path",
                "role",
                "source_kind",
                "source_detail",
            ],
            "ResolvedFontEntry",
            format,
        )?;
        let source_kind = expect_str(
            req_field(emap, "source_kind", "ResolvedFontEntry", format)?,
            "source_kind",
            format,
        )?;
        let source_detail = expect_opt_str(
            req_field(emap, "source_detail", "ResolvedFontEntry", format)?,
            "source_detail",
            format,
        )?;
        entries.push(ResolvedFontEntry {
            priority_rank: expect_usize(
                req_field(emap, "priority_rank", "ResolvedFontEntry", format)?,
                "priority_rank",
                format,
            )?,
            font_id: expect_str(
                req_field(emap, "font_id", "ResolvedFontEntry", format)?,
                "font_id",
                format,
            )?
            .to_owned(),
            asset_path: expect_str(
                req_field(emap, "asset_path", "ResolvedFontEntry", format)?,
                "asset_path",
                format,
            )?
            .to_owned(),
            role: parse_font_role(expect_str(
                req_field(emap, "role", "ResolvedFontEntry", format)?,
                "role",
                format,
            )?)?,
            source: parse_match_source(source_kind, source_detail)?,
        });
    }

    Ok(I18nFontChainResolution {
        requested_locale: expect_str(
            req_field(map, "requested_locale", "I18nFontChainResolution", format)?,
            "requested_locale",
            format,
        )?
        .to_owned(),
        normalized_locale: expect_str(
            req_field(map, "normalized_locale", "I18nFontChainResolution", format)?,
            "normalized_locale",
            format,
        )?
        .to_owned(),
        resolved_script: FontScript::from_iso15924(expect_str(
            req_field(map, "resolved_script", "I18nFontChainResolution", format)?,
            "resolved_script",
            format,
        )?)?,
        is_rtl: expect_bool(
            req_field(map, "is_rtl", "I18nFontChainResolution", format)?,
            "is_rtl",
            format,
        )?,
        locale_fallback_chain: decode_string_array(
            req_field(
                map,
                "locale_fallback_chain",
                "I18nFontChainResolution",
                format,
            )?,
            "locale_fallback_chain",
            format,
        )?,
        entries,
        used_runtime_override: expect_bool(
            req_field(
                map,
                "used_runtime_override",
                "I18nFontChainResolution",
                format,
            )?,
            "used_runtime_override",
            format,
        )?,
        used_locale_fallback_link: expect_bool(
            req_field(
                map,
                "used_locale_fallback_link",
                "I18nFontChainResolution",
                format,
            )?,
            "used_locale_fallback_link",
            format,
        )?,
        used_font_fallback_link: expect_bool(
            req_field(
                map,
                "used_font_fallback_link",
                "I18nFontChainResolution",
                format,
            )?,
            "used_font_fallback_link",
            format,
        )?,
        resolution_digest_blake3: expect_hex32(
            req_field(
                map,
                "resolution_digest_blake3",
                "I18nFontChainResolution",
                format,
            )?,
            "resolution_digest_blake3",
            format,
        )?,
    })
}

fn decode_snapshot_value(
    value: &ParsedValue,
    format: &'static str,
) -> Result<I18nFontFallbackRuntimeSnapshot, I18nFontFallbackRuntimeBridgeError> {
    let map = expect_map(value, "I18nFontFallbackRuntimeSnapshot", format)?;
    check_allowed_fields(
        map,
        &[
            "schema_version",
            "runtime_generation",
            "event_sequence",
            "change_sequence",
            "active_locale",
            "script_override",
            "active_script",
            "policy",
            "registry_digest_hex",
            "default_locale",
            "registered_font_count",
            "locale_fallback_links",
            "font_fallback_links",
            "runtime_overrides",
            "active_chain",
            "stats",
            "history",
            "diagnostics",
            "state_digest_blake3",
            "snapshot_digest_blake3",
        ],
        "I18nFontFallbackRuntimeSnapshot",
        format,
    )?;

    let pmap = expect_map(
        req_field(map, "policy", "I18nFontFallbackRuntimeSnapshot", format)?,
        "I18nFontFallbackRuntimePolicy",
        format,
    )?;
    check_allowed_fields(
        pmap,
        &[
            "coverage_policy",
            "reject_registry_with_critical_tofu",
            "record_fallback_diagnostics",
            "ignore_whitespace_and_control",
            "strip_named_placeholders",
            "critical_missing_ratio_bps",
            "max_sample_keys_per_codepoint",
            "max_history_len",
            "max_diagnostics_len",
        ],
        "I18nFontFallbackRuntimePolicy",
        format,
    )?;
    let policy = I18nFontFallbackRuntimePolicy {
        coverage_policy: GlyphCoveragePolicy::parse_str(expect_str(
            req_field(
                pmap,
                "coverage_policy",
                "I18nFontFallbackRuntimePolicy",
                format,
            )?,
            "coverage_policy",
            format,
        )?)?,
        reject_registry_with_critical_tofu: expect_bool(
            req_field(
                pmap,
                "reject_registry_with_critical_tofu",
                "I18nFontFallbackRuntimePolicy",
                format,
            )?,
            "reject_registry_with_critical_tofu",
            format,
        )?,
        record_fallback_diagnostics: expect_bool(
            req_field(
                pmap,
                "record_fallback_diagnostics",
                "I18nFontFallbackRuntimePolicy",
                format,
            )?,
            "record_fallback_diagnostics",
            format,
        )?,
        ignore_whitespace_and_control: expect_bool(
            req_field(
                pmap,
                "ignore_whitespace_and_control",
                "I18nFontFallbackRuntimePolicy",
                format,
            )?,
            "ignore_whitespace_and_control",
            format,
        )?,
        strip_named_placeholders: expect_bool(
            req_field(
                pmap,
                "strip_named_placeholders",
                "I18nFontFallbackRuntimePolicy",
                format,
            )?,
            "strip_named_placeholders",
            format,
        )?,
        critical_missing_ratio_bps: expect_u32(
            req_field(
                pmap,
                "critical_missing_ratio_bps",
                "I18nFontFallbackRuntimePolicy",
                format,
            )?,
            "critical_missing_ratio_bps",
            format,
        )?,
        max_sample_keys_per_codepoint: expect_usize(
            req_field(
                pmap,
                "max_sample_keys_per_codepoint",
                "I18nFontFallbackRuntimePolicy",
                format,
            )?,
            "max_sample_keys_per_codepoint",
            format,
        )?,
        max_history_len: expect_usize(
            req_field(
                pmap,
                "max_history_len",
                "I18nFontFallbackRuntimePolicy",
                format,
            )?,
            "max_history_len",
            format,
        )?,
        max_diagnostics_len: expect_usize(
            req_field(
                pmap,
                "max_diagnostics_len",
                "I18nFontFallbackRuntimePolicy",
                format,
            )?,
            "max_diagnostics_len",
            format,
        )?,
    };

    let ov_arr = expect_array(
        req_field(
            map,
            "runtime_overrides",
            "I18nFontFallbackRuntimeSnapshot",
            format,
        )?,
        "runtime_overrides",
        format,
    )?;
    let mut runtime_overrides = Vec::with_capacity(ov_arr.len());
    for item in ov_arr {
        let omap = expect_map(item, "I18nFontRuntimeOverride", format)?;
        check_allowed_fields(
            omap,
            &["locale_tag", "script", "font_ids", "reason"],
            "I18nFontRuntimeOverride",
            format,
        )?;
        let script = match expect_opt_str(
            req_field(omap, "script", "I18nFontRuntimeOverride", format)?,
            "script",
            format,
        )? {
            Some(s) => Some(FontScript::from_iso15924(&s)?),
            None => None,
        };
        runtime_overrides.push(I18nFontRuntimeOverride {
            locale_tag: expect_str(
                req_field(omap, "locale_tag", "I18nFontRuntimeOverride", format)?,
                "locale_tag",
                format,
            )?
            .to_owned(),
            script,
            font_ids: decode_string_array(
                req_field(omap, "font_ids", "I18nFontRuntimeOverride", format)?,
                "font_ids",
                format,
            )?,
            reason: expect_str(
                req_field(omap, "reason", "I18nFontRuntimeOverride", format)?,
                "reason",
                format,
            )?
            .to_owned(),
        });
    }

    let smap = expect_map(
        req_field(map, "stats", "I18nFontFallbackRuntimeSnapshot", format)?,
        "I18nFontFallbackRuntimeStats",
        format,
    )?;
    check_allowed_fields(
        smap,
        &[
            "total_text_resolutions",
            "total_glyphs_resolved",
            "primary_glyph_hits",
            "fallback_glyph_hits",
            "missing_glyph_hits",
            "locale_switch_count",
            "script_switch_count",
            "registry_update_count",
            "rejected_update_count",
            "cycle_rejection_count",
        ],
        "I18nFontFallbackRuntimeStats",
        format,
    )?;
    let stats = I18nFontFallbackRuntimeStats {
        total_text_resolutions: expect_u64(
            req_field(
                smap,
                "total_text_resolutions",
                "I18nFontFallbackRuntimeStats",
                format,
            )?,
            "total_text_resolutions",
            format,
        )?,
        total_glyphs_resolved: expect_u64(
            req_field(
                smap,
                "total_glyphs_resolved",
                "I18nFontFallbackRuntimeStats",
                format,
            )?,
            "total_glyphs_resolved",
            format,
        )?,
        primary_glyph_hits: expect_u64(
            req_field(
                smap,
                "primary_glyph_hits",
                "I18nFontFallbackRuntimeStats",
                format,
            )?,
            "primary_glyph_hits",
            format,
        )?,
        fallback_glyph_hits: expect_u64(
            req_field(
                smap,
                "fallback_glyph_hits",
                "I18nFontFallbackRuntimeStats",
                format,
            )?,
            "fallback_glyph_hits",
            format,
        )?,
        missing_glyph_hits: expect_u64(
            req_field(
                smap,
                "missing_glyph_hits",
                "I18nFontFallbackRuntimeStats",
                format,
            )?,
            "missing_glyph_hits",
            format,
        )?,
        locale_switch_count: expect_u64(
            req_field(
                smap,
                "locale_switch_count",
                "I18nFontFallbackRuntimeStats",
                format,
            )?,
            "locale_switch_count",
            format,
        )?,
        script_switch_count: expect_u64(
            req_field(
                smap,
                "script_switch_count",
                "I18nFontFallbackRuntimeStats",
                format,
            )?,
            "script_switch_count",
            format,
        )?,
        registry_update_count: expect_u64(
            req_field(
                smap,
                "registry_update_count",
                "I18nFontFallbackRuntimeStats",
                format,
            )?,
            "registry_update_count",
            format,
        )?,
        rejected_update_count: expect_u64(
            req_field(
                smap,
                "rejected_update_count",
                "I18nFontFallbackRuntimeStats",
                format,
            )?,
            "rejected_update_count",
            format,
        )?,
        cycle_rejection_count: expect_u64(
            req_field(
                smap,
                "cycle_rejection_count",
                "I18nFontFallbackRuntimeStats",
                format,
            )?,
            "cycle_rejection_count",
            format,
        )?,
    };

    let history_arr = expect_array(
        req_field(map, "history", "I18nFontFallbackRuntimeSnapshot", format)?,
        "history",
        format,
    )?;
    let mut history = Vec::with_capacity(history_arr.len());
    for item in history_arr {
        let hmap = expect_map(item, "I18nFontFallbackHistoryEntry", format)?;
        check_allowed_fields(
            hmap,
            &[
                "change_sequence",
                "runtime_generation",
                "change_kind",
                "active_locale",
                "active_script",
                "changed_chain_count",
                "state_digest_hex",
            ],
            "I18nFontFallbackHistoryEntry",
            format,
        )?;
        history.push(I18nFontFallbackHistoryEntry {
            change_sequence: expect_u64(
                req_field(
                    hmap,
                    "change_sequence",
                    "I18nFontFallbackHistoryEntry",
                    format,
                )?,
                "change_sequence",
                format,
            )?,
            runtime_generation: expect_u64(
                req_field(
                    hmap,
                    "runtime_generation",
                    "I18nFontFallbackHistoryEntry",
                    format,
                )?,
                "runtime_generation",
                format,
            )?,
            change_kind: I18nFontFallbackChangeKind::parse_str(expect_str(
                req_field(hmap, "change_kind", "I18nFontFallbackHistoryEntry", format)?,
                "change_kind",
                format,
            )?)?,
            active_locale: expect_str(
                req_field(
                    hmap,
                    "active_locale",
                    "I18nFontFallbackHistoryEntry",
                    format,
                )?,
                "active_locale",
                format,
            )?
            .to_owned(),
            active_script: FontScript::from_iso15924(expect_str(
                req_field(
                    hmap,
                    "active_script",
                    "I18nFontFallbackHistoryEntry",
                    format,
                )?,
                "active_script",
                format,
            )?)?,
            changed_chain_count: expect_usize(
                req_field(
                    hmap,
                    "changed_chain_count",
                    "I18nFontFallbackHistoryEntry",
                    format,
                )?,
                "changed_chain_count",
                format,
            )?,
            state_digest_hex: expect_str(
                req_field(
                    hmap,
                    "state_digest_hex",
                    "I18nFontFallbackHistoryEntry",
                    format,
                )?,
                "state_digest_hex",
                format,
            )?
            .to_owned(),
        });
    }

    let diag_arr = expect_array(
        req_field(
            map,
            "diagnostics",
            "I18nFontFallbackRuntimeSnapshot",
            format,
        )?,
        "diagnostics",
        format,
    )?;
    let mut diagnostics = Vec::with_capacity(diag_arr.len());
    for item in diag_arr {
        let dmap = expect_map(item, "I18nFontFallbackDiagnosticEntry", format)?;
        check_allowed_fields(
            dmap,
            &[
                "sequence",
                "severity",
                "kind",
                "locale_tag",
                "font_id",
                "codepoint_hex",
                "detail",
            ],
            "I18nFontFallbackDiagnosticEntry",
            format,
        )?;
        diagnostics.push(I18nFontFallbackDiagnosticEntry {
            sequence: expect_u64(
                req_field(dmap, "sequence", "I18nFontFallbackDiagnosticEntry", format)?,
                "sequence",
                format,
            )?,
            severity: I18nFontFallbackDiagnosticSeverity::parse_str(expect_str(
                req_field(dmap, "severity", "I18nFontFallbackDiagnosticEntry", format)?,
                "severity",
                format,
            )?)?,
            kind: I18nFontFallbackDiagnosticKind::parse_str(expect_str(
                req_field(dmap, "kind", "I18nFontFallbackDiagnosticEntry", format)?,
                "kind",
                format,
            )?)?,
            locale_tag: expect_opt_str(
                req_field(
                    dmap,
                    "locale_tag",
                    "I18nFontFallbackDiagnosticEntry",
                    format,
                )?,
                "locale_tag",
                format,
            )?,
            font_id: expect_opt_str(
                req_field(dmap, "font_id", "I18nFontFallbackDiagnosticEntry", format)?,
                "font_id",
                format,
            )?,
            codepoint_hex: expect_opt_str(
                req_field(
                    dmap,
                    "codepoint_hex",
                    "I18nFontFallbackDiagnosticEntry",
                    format,
                )?,
                "codepoint_hex",
                format,
            )?,
            detail: expect_str(
                req_field(dmap, "detail", "I18nFontFallbackDiagnosticEntry", format)?,
                "detail",
                format,
            )?
            .to_owned(),
        });
    }

    let script_override = match expect_opt_str(
        req_field(
            map,
            "script_override",
            "I18nFontFallbackRuntimeSnapshot",
            format,
        )?,
        "script_override",
        format,
    )? {
        Some(s) => Some(FontScript::from_iso15924(&s)?),
        None => None,
    };

    Ok(I18nFontFallbackRuntimeSnapshot {
        schema_version: expect_u32(
            req_field(
                map,
                "schema_version",
                "I18nFontFallbackRuntimeSnapshot",
                format,
            )?,
            "schema_version",
            format,
        )?,
        runtime_generation: expect_u64(
            req_field(
                map,
                "runtime_generation",
                "I18nFontFallbackRuntimeSnapshot",
                format,
            )?,
            "runtime_generation",
            format,
        )?,
        event_sequence: expect_u64(
            req_field(
                map,
                "event_sequence",
                "I18nFontFallbackRuntimeSnapshot",
                format,
            )?,
            "event_sequence",
            format,
        )?,
        change_sequence: expect_u64(
            req_field(
                map,
                "change_sequence",
                "I18nFontFallbackRuntimeSnapshot",
                format,
            )?,
            "change_sequence",
            format,
        )?,
        active_locale: expect_str(
            req_field(
                map,
                "active_locale",
                "I18nFontFallbackRuntimeSnapshot",
                format,
            )?,
            "active_locale",
            format,
        )?
        .to_owned(),
        script_override,
        active_script: FontScript::from_iso15924(expect_str(
            req_field(
                map,
                "active_script",
                "I18nFontFallbackRuntimeSnapshot",
                format,
            )?,
            "active_script",
            format,
        )?)?,
        policy,
        registry_digest_hex: expect_str(
            req_field(
                map,
                "registry_digest_hex",
                "I18nFontFallbackRuntimeSnapshot",
                format,
            )?,
            "registry_digest_hex",
            format,
        )?
        .to_owned(),
        default_locale: expect_str(
            req_field(
                map,
                "default_locale",
                "I18nFontFallbackRuntimeSnapshot",
                format,
            )?,
            "default_locale",
            format,
        )?
        .to_owned(),
        registered_font_count: expect_usize(
            req_field(
                map,
                "registered_font_count",
                "I18nFontFallbackRuntimeSnapshot",
                format,
            )?,
            "registered_font_count",
            format,
        )?,
        locale_fallback_links: decode_string_list_map(
            req_field(
                map,
                "locale_fallback_links",
                "I18nFontFallbackRuntimeSnapshot",
                format,
            )?,
            "locale_fallback_links",
            format,
        )?,
        font_fallback_links: decode_string_list_map(
            req_field(
                map,
                "font_fallback_links",
                "I18nFontFallbackRuntimeSnapshot",
                format,
            )?,
            "font_fallback_links",
            format,
        )?,
        runtime_overrides,
        active_chain: decode_chain_resolution_value(
            req_field(
                map,
                "active_chain",
                "I18nFontFallbackRuntimeSnapshot",
                format,
            )?,
            format,
        )?,
        stats,
        history,
        diagnostics,
        state_digest_blake3: expect_hex32(
            req_field(
                map,
                "state_digest_blake3",
                "I18nFontFallbackRuntimeSnapshot",
                format,
            )?,
            "state_digest_blake3",
            format,
        )?,
        snapshot_digest_blake3: expect_hex32(
            req_field(
                map,
                "snapshot_digest_blake3",
                "I18nFontFallbackRuntimeSnapshot",
                format,
            )?,
            "snapshot_digest_blake3",
            format,
        )?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_assets::UnicodeRangeSet;

    fn sample_registry() -> FontFallbackRegistry {
        let latin = FontAssetDescriptor::new(
            "font.latin.regular",
            "fonts/inter-regular.ttf",
            "Inter",
            FontRole::Primary,
            UnicodeRangeSet::basic_latin(),
        )
        .expect("latin font")
        .with_script(FontScript::Latin)
        .with_locale("en-US")
        .expect("en-US");

        let cjk = FontAssetDescriptor::new(
            "font.cjk.hans",
            "fonts/noto-sans-sc.otf",
            "Noto Sans SC",
            FontRole::ScriptFallback,
            UnicodeRangeSet::cjk_unified(),
        )
        .expect("cjk font")
        .with_script(FontScript::HanSimplified);

        let symbols = FontAssetDescriptor::new(
            "font.symbols",
            "fonts/noto-symbols.ttf",
            "Noto Symbols",
            FontRole::SymbolFallback,
            UnicodeRangeSet::common_symbols(),
        )
        .expect("symbols font")
        .with_script(FontScript::Symbols);

        FontFallbackRegistry::builder()
            .with_default_locale("en-US")
            .add_fonts([latin, cjk, symbols])
            .add_locale_rule("zh-CN", ["font.cjk.hans", "font.latin.regular"])
            .add_locale_rule("en-US", ["font.latin.regular"])
            .set_global_fallbacks(["font.symbols"])
            .build()
            .expect("registry")
    }

    #[test]
    fn directed_cycle_detector_catches_self_and_multi_hop_cycles() {
        let mut self_loop = BTreeMap::new();
        self_loop.insert(String::from("a"), vec![String::from("a")]);
        assert!(detect_directed_cycle(&self_loop).is_some());

        let mut three_cycle = BTreeMap::new();
        three_cycle.insert(String::from("a"), vec![String::from("b")]);
        three_cycle.insert(String::from("b"), vec![String::from("c")]);
        three_cycle.insert(String::from("c"), vec![String::from("a")]);
        let found = detect_directed_cycle(&three_cycle).expect("cycle expected");
        assert!(found.len() >= 4);
        assert_eq!(found.first(), found.last());

        let mut dag = BTreeMap::new();
        dag.insert(
            String::from("a"),
            vec![String::from("b"), String::from("c")],
        );
        dag.insert(String::from("b"), vec![String::from("d")]);
        dag.insert(String::from("c"), vec![String::from("d")]);
        assert!(detect_directed_cycle(&dag).is_none());
    }

    #[test]
    fn policy_validation_rejects_invalid_bounds() {
        assert!(
            I18nFontFallbackRuntimePolicy::default()
                .with_max_history_len(0)
                .validate()
                .is_err()
        );
        assert!(
            I18nFontFallbackRuntimePolicy::default()
                .with_max_diagnostics_len(0)
                .validate()
                .is_err()
        );
        assert!(
            I18nFontFallbackRuntimePolicy::default()
                .with_critical_missing_ratio_bps(10_001)
                .validate()
                .is_err()
        );
    }

    #[test]
    fn unit_resolve_chain_and_text_coverage() {
        let mut bridge = I18nFontFallbackRuntimeBridge::new(
            sample_registry(),
            "zh-CN",
            I18nFontFallbackRuntimePolicy::default(),
        )
        .expect("bridge");

        let chain = bridge.resolve_active_chain().expect("active chain");
        assert_eq!(
            chain.font_ids(),
            vec!["font.cjk.hans", "font.latin.regular", "font.symbols"]
        );
        assert!(chain.verify_self_digest());

        let outcome = bridge
            .resolve_text("ui.greeting", "你好 World →")
            .expect("resolve mixed text");
        assert!(outcome.is_clean());
        assert_eq!(outcome.primary_hits, 2);
        assert_eq!(outcome.fallback_hits, 6);
        assert_eq!(outcome.missing_glyphs, 0);
        assert_eq!(outcome.severity, TofuSeverity::Info);
        assert!(outcome.verify_self_digest());
    }
}
