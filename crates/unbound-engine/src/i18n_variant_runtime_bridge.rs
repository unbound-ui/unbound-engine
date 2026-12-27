use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_assets::{
    AssetVariantAuditOptions, AssetVariantEntry, AssetVariantKind, AssetVariantPolicy,
    I18N_ASSET_VARIANT_SCHEMA_VERSION, I18nAssetVariantAuditReport, I18nAssetVariantCatalog,
    I18nAssetVariantError, I18nAssetVariantResolver, build_locale_fallback_chain,
    is_valid_hex_digest, normalize_locale_tag, validate_variant_virtual_path,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex, hex_to_hash};

pub const I18N_VARIANT_BRIDGE_SCHEMA_VERSION: u32 = 1;
pub const I18N_VARIANT_BRIDGE_PARTICIPANT_NAME: &str = "i18n_variant_runtime_bridge";
pub const I18N_VARIANT_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:i18n-variant-runtime-state:v1\0";
pub const I18N_VARIANT_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:i18n-variant-runtime-snapshot:v1\0";
pub const I18N_VARIANT_BRIDGE_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:i18n-variant-change-report:v1\0";
pub const I18N_VARIANT_BRIDGE_RESOLUTION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:i18n-variant-resolution:v1\0";
pub const DEFAULT_MAX_VARIANT_HISTORY_LEN: usize = 64;
pub const DEFAULT_MAX_VARIANT_DIAGNOSTICS_LEN: usize = 128;

const MAX_SERIALIZED_BYTES: usize = 8 * 1024 * 1024;
const MAX_PARSE_DEPTH: usize = 64;
const MAX_RULE_ID_LEN: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum VariantPlatformProfile {
    #[default]
    Desktop,
    Console,
    Mobile,
    Handheld,
    Headless,
}

impl VariantPlatformProfile {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Console => "console",
            Self::Mobile => "mobile",
            Self::Handheld => "handheld",
            Self::Headless => "headless",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, I18nVariantRuntimeBridgeError> {
        match raw {
            "desktop" => Ok(Self::Desktop),
            "console" => Ok(Self::Console),
            "mobile" => Ok(Self::Mobile),
            "handheld" => Ok(Self::Handheld),
            "headless" => Ok(Self::Headless),
            other => Err(parse_err(
                "enum",
                format!("unknown VariantPlatformProfile `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Desktop => 0,
            Self::Console => 1,
            Self::Mobile => 2,
            Self::Handheld => 3,
            Self::Headless => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum VariantQualityTier {
    Low,
    Medium,
    #[default]
    High,
    Ultra,
}

impl VariantQualityTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Ultra => "ultra",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, I18nVariantRuntimeBridgeError> {
        match raw {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "ultra" => Ok(Self::Ultra),
            other => Err(parse_err(
                "enum",
                format!("unknown VariantQualityTier `{other}`"),
            )),
        }
    }

    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Low => 0,
            Self::Medium => 1,
            Self::High => 2,
            Self::Ultra => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct VariantConstraintProfile {
    pub platform: VariantPlatformProfile,
    pub quality: VariantQualityTier,
}

impl VariantConstraintProfile {
    #[must_use]
    pub const fn new(platform: VariantPlatformProfile, quality: VariantQualityTier) -> Self {
        Self { platform, quality }
    }

    #[must_use]
    pub const fn desktop_high() -> Self {
        Self::new(VariantPlatformProfile::Desktop, VariantQualityTier::High)
    }

    #[must_use]
    pub const fn mobile_low() -> Self {
        Self::new(VariantPlatformProfile::Mobile, VariantQualityTier::Low)
    }

    #[must_use]
    pub const fn console_ultra() -> Self {
        Self::new(VariantPlatformProfile::Console, VariantQualityTier::Ultra)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariantConstraintRule {
    pub rule_id: String,
    pub logical_path: String,
    pub locale_tag: Option<String>,
    pub platform: Option<VariantPlatformProfile>,
    pub min_quality: Option<VariantQualityTier>,
    pub max_quality: Option<VariantQualityTier>,
    pub priority: i32,
    pub variant_path: String,
    pub blake3_hex: String,
    pub byte_size: u64,
}

impl VariantConstraintRule {
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        rule_id: impl Into<String>,
        logical_path: impl AsRef<str>,
        locale_tag: Option<&str>,
        platform: Option<VariantPlatformProfile>,
        min_quality: Option<VariantQualityTier>,
        max_quality: Option<VariantQualityTier>,
        priority: i32,
        variant_path: impl AsRef<str>,
        blake3_hex: impl Into<String>,
        byte_size: u64,
    ) -> Result<Self, I18nVariantRuntimeBridgeError> {
        let rule_id = rule_id.into();
        validate_rule_id(&rule_id)?;
        let logical_path = validate_variant_virtual_path(logical_path.as_ref())?;
        let variant_path = validate_variant_virtual_path(variant_path.as_ref())?;
        let locale_tag = match locale_tag {
            Some(raw) => Some(normalize_bridge_locale(raw)?),
            None => None,
        };
        if let (Some(min_q), Some(max_q)) = (min_quality, max_quality)
            && min_q.rank() > max_q.rank()
        {
            return Err(I18nVariantRuntimeBridgeError::InvalidConstraintRule {
                rule_id,
                reason: String::from("min_quality must not exceed max_quality"),
            });
        }
        let blake3_hex = blake3_hex.into();
        if !is_valid_hex_digest(&blake3_hex) {
            return Err(I18nVariantRuntimeBridgeError::InvalidConstraintRule {
                rule_id,
                reason: format!("invalid blake3 hex digest `{blake3_hex}`"),
            });
        }
        Ok(Self {
            rule_id,
            logical_path,
            locale_tag,
            platform,
            min_quality,
            max_quality,
            priority,
            variant_path,
            blake3_hex,
            byte_size,
        })
    }

    #[must_use]
    pub fn matches(
        &self,
        logical_path: &str,
        locale_tag: &str,
        profile: VariantConstraintProfile,
    ) -> bool {
        if self.logical_path != logical_path {
            return false;
        }
        if let Some(required_locale) = &self.locale_tag
            && required_locale != locale_tag
        {
            return false;
        }
        if let Some(required_platform) = self.platform
            && required_platform != profile.platform
        {
            return false;
        }
        if let Some(min_q) = self.min_quality
            && profile.quality.rank() < min_q.rank()
        {
            return false;
        }
        if let Some(max_q) = self.max_quality
            && profile.quality.rank() > max_q.rank()
        {
            return false;
        }
        true
    }

    const fn specificity_rank(&self) -> (u8, u8, u8, i32) {
        let locale_spec = u8::from(self.locale_tag.is_some());
        let platform_spec = u8::from(self.platform.is_some());
        let quality_spec =
            u8::from(self.min_quality.is_some()) + u8::from(self.max_quality.is_some());
        (locale_spec, platform_spec, quality_spec, self.priority)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantRuntimeOverride {
    pub logical_path: String,
    pub kind: AssetVariantKind,
    pub locale_tag: String,
    pub variant_path: String,
    pub blake3_hex: String,
    pub byte_size: u64,
    pub reason: String,
}

impl I18nVariantRuntimeOverride {
    pub fn new(
        logical_path: impl AsRef<str>,
        kind: AssetVariantKind,
        locale_tag: impl AsRef<str>,
        variant_path: impl AsRef<str>,
        blake3_hex: impl Into<String>,
        byte_size: u64,
        reason: impl Into<String>,
    ) -> Result<Self, I18nVariantRuntimeBridgeError> {
        let logical_path = validate_variant_virtual_path(logical_path.as_ref())?;
        let locale_tag = normalize_bridge_locale(locale_tag.as_ref())?;
        let variant_path = validate_variant_virtual_path(variant_path.as_ref())?;
        let blake3_hex = blake3_hex.into();
        if !is_valid_hex_digest(&blake3_hex) {
            return Err(I18nVariantRuntimeBridgeError::InvalidOverride {
                logical_path,
                reason: format!("invalid blake3 hex digest `{blake3_hex}`"),
            });
        }
        let reason = reason.into();
        if reason.trim().is_empty() {
            return Err(I18nVariantRuntimeBridgeError::InvalidOverride {
                logical_path,
                reason: String::from("override reason must not be empty"),
            });
        }
        Ok(Self {
            logical_path,
            kind,
            locale_tag,
            variant_path,
            blake3_hex,
            byte_size,
            reason,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantRuntimePolicy {
    pub variant_policy: AssetVariantPolicy,
    pub reject_catalog_with_audit_errors: bool,
    pub treat_default_fallback_as_error: bool,
    pub record_fallback_diagnostics: bool,
    pub max_history_len: usize,
    pub max_diagnostics_len: usize,
}

impl Default for I18nVariantRuntimePolicy {
    fn default() -> Self {
        Self {
            variant_policy: AssetVariantPolicy::AllowFallback,
            reject_catalog_with_audit_errors: false,
            treat_default_fallback_as_error: false,
            record_fallback_diagnostics: true,
            max_history_len: DEFAULT_MAX_VARIANT_HISTORY_LEN,
            max_diagnostics_len: DEFAULT_MAX_VARIANT_DIAGNOSTICS_LEN,
        }
    }
}

impl I18nVariantRuntimePolicy {
    #[must_use]
    pub const fn with_variant_policy(mut self, policy: AssetVariantPolicy) -> Self {
        self.variant_policy = policy;
        self
    }

    #[must_use]
    pub const fn with_reject_catalog_with_audit_errors(mut self, reject: bool) -> Self {
        self.reject_catalog_with_audit_errors = reject;
        self
    }

    #[must_use]
    pub const fn with_treat_default_fallback_as_error(mut self, treat: bool) -> Self {
        self.treat_default_fallback_as_error = treat;
        self
    }

    #[must_use]
    pub const fn with_record_fallback_diagnostics(mut self, record: bool) -> Self {
        self.record_fallback_diagnostics = record;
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

    pub fn validate(&self) -> Result<(), I18nVariantRuntimeBridgeError> {
        if self.max_history_len == 0 {
            return Err(I18nVariantRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_history_len must be greater than 0"),
            });
        }
        if self.max_diagnostics_len == 0 {
            return Err(I18nVariantRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_diagnostics_len must be greater than 0"),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct I18nVariantCatalogPatch {
    pub new_default_locale: Option<String>,
    pub register_assets: BTreeMap<String, AssetVariantKind>,
    pub remove_logical_assets: BTreeSet<String>,
    pub upsert_variants: Vec<AssetVariantEntry>,
    pub remove_variants: BTreeSet<(String, String, String)>,
}

impl I18nVariantCatalogPatch {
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
    pub fn register_asset(
        mut self,
        logical_path: impl Into<String>,
        kind: AssetVariantKind,
    ) -> Self {
        self.register_assets.insert(logical_path.into(), kind);
        self
    }

    #[must_use]
    pub fn remove_logical_asset(mut self, logical_path: impl Into<String>) -> Self {
        self.remove_logical_assets.insert(logical_path.into());
        self
    }

    #[must_use]
    pub fn upsert_variant(mut self, entry: AssetVariantEntry) -> Self {
        self.upsert_variants.push(entry);
        self
    }

    #[must_use]
    pub fn upsert_variants(mut self, entries: impl IntoIterator<Item = AssetVariantEntry>) -> Self {
        self.upsert_variants.extend(entries);
        self
    }

    #[must_use]
    pub fn remove_variant(
        mut self,
        logical_path: impl Into<String>,
        locale_tag: impl Into<String>,
        mount_id: impl Into<String>,
    ) -> Self {
        self.remove_variants
            .insert((logical_path.into(), locale_tag.into(), mount_id.into()));
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nVariantDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl I18nVariantDiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, I18nVariantRuntimeBridgeError> {
        match raw {
            "info" => Ok(Self::Info),
            "warning" => Ok(Self::Warning),
            "error" => Ok(Self::Error),
            other => Err(parse_err(
                "enum",
                format!("unknown I18nVariantDiagnosticSeverity `{other}`"),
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
pub enum I18nVariantDiagnosticKind {
    CatalogMounted,
    CatalogHotReplaced,
    CatalogIncrementalPatched,
    CatalogRejected,
    LocaleSwitched,
    ConstraintsSwitched,
    RuntimeOverrideApplied,
    RuntimeOverrideRemoved,
    VariantFallbackHit,
    VariantDefaultFallbackHit,
    VariantMissing,
    ConstraintRuleMatched,
    PieSessionEntered,
    PieSessionRolledBack,
}

impl I18nVariantDiagnosticKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CatalogMounted => "catalog_mounted",
            Self::CatalogHotReplaced => "catalog_hot_replaced",
            Self::CatalogIncrementalPatched => "catalog_incremental_patched",
            Self::CatalogRejected => "catalog_rejected",
            Self::LocaleSwitched => "locale_switched",
            Self::ConstraintsSwitched => "constraints_switched",
            Self::RuntimeOverrideApplied => "runtime_override_applied",
            Self::RuntimeOverrideRemoved => "runtime_override_removed",
            Self::VariantFallbackHit => "variant_fallback_hit",
            Self::VariantDefaultFallbackHit => "variant_default_fallback_hit",
            Self::VariantMissing => "variant_missing",
            Self::ConstraintRuleMatched => "constraint_rule_matched",
            Self::PieSessionEntered => "pie_session_entered",
            Self::PieSessionRolledBack => "pie_session_rolled_back",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, I18nVariantRuntimeBridgeError> {
        match raw {
            "catalog_mounted" => Ok(Self::CatalogMounted),
            "catalog_hot_replaced" => Ok(Self::CatalogHotReplaced),
            "catalog_incremental_patched" => Ok(Self::CatalogIncrementalPatched),
            "catalog_rejected" => Ok(Self::CatalogRejected),
            "locale_switched" => Ok(Self::LocaleSwitched),
            "constraints_switched" => Ok(Self::ConstraintsSwitched),
            "runtime_override_applied" => Ok(Self::RuntimeOverrideApplied),
            "runtime_override_removed" => Ok(Self::RuntimeOverrideRemoved),
            "variant_fallback_hit" => Ok(Self::VariantFallbackHit),
            "variant_default_fallback_hit" => Ok(Self::VariantDefaultFallbackHit),
            "variant_missing" => Ok(Self::VariantMissing),
            "constraint_rule_matched" => Ok(Self::ConstraintRuleMatched),
            "pie_session_entered" => Ok(Self::PieSessionEntered),
            "pie_session_rolled_back" => Ok(Self::PieSessionRolledBack),
            other => Err(parse_err(
                "enum",
                format!("unknown I18nVariantDiagnosticKind `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::CatalogMounted => 0,
            Self::CatalogHotReplaced => 1,
            Self::CatalogIncrementalPatched => 2,
            Self::CatalogRejected => 3,
            Self::LocaleSwitched => 4,
            Self::ConstraintsSwitched => 5,
            Self::RuntimeOverrideApplied => 6,
            Self::RuntimeOverrideRemoved => 7,
            Self::VariantFallbackHit => 8,
            Self::VariantDefaultFallbackHit => 9,
            Self::VariantMissing => 10,
            Self::ConstraintRuleMatched => 11,
            Self::PieSessionEntered => 12,
            Self::PieSessionRolledBack => 13,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDiagnosticEntry {
    pub sequence: u64,
    pub severity: I18nVariantDiagnosticSeverity,
    pub kind: I18nVariantDiagnosticKind,
    pub logical_path: Option<String>,
    pub locale_tag: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nVariantChangeKind {
    CatalogMounted,
    LocaleSwitched,
    ConstraintsSwitched,
    CatalogHotReplaced,
    CatalogIncrementalPatched,
    ConstraintRulesUpdated,
    RuntimeOverrideChanged,
}

impl I18nVariantChangeKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CatalogMounted => "catalog_mounted",
            Self::LocaleSwitched => "locale_switched",
            Self::ConstraintsSwitched => "constraints_switched",
            Self::CatalogHotReplaced => "catalog_hot_replaced",
            Self::CatalogIncrementalPatched => "catalog_incremental_patched",
            Self::ConstraintRulesUpdated => "constraint_rules_updated",
            Self::RuntimeOverrideChanged => "runtime_override_changed",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, I18nVariantRuntimeBridgeError> {
        match raw {
            "catalog_mounted" => Ok(Self::CatalogMounted),
            "locale_switched" => Ok(Self::LocaleSwitched),
            "constraints_switched" => Ok(Self::ConstraintsSwitched),
            "catalog_hot_replaced" => Ok(Self::CatalogHotReplaced),
            "catalog_incremental_patched" => Ok(Self::CatalogIncrementalPatched),
            "constraint_rules_updated" => Ok(Self::ConstraintRulesUpdated),
            "runtime_override_changed" => Ok(Self::RuntimeOverrideChanged),
            other => Err(parse_err(
                "enum",
                format!("unknown I18nVariantChangeKind `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::CatalogMounted => 0,
            Self::LocaleSwitched => 1,
            Self::ConstraintsSwitched => 2,
            Self::CatalogHotReplaced => 3,
            Self::CatalogIncrementalPatched => 4,
            Self::ConstraintRulesUpdated => 5,
            Self::RuntimeOverrideChanged => 6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nVariantAssetDiffStatus {
    Added,
    Removed,
    Updated,
    BecameMissing,
    Recovered,
}

impl I18nVariantAssetDiffStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Updated => "updated",
            Self::BecameMissing => "became_missing",
            Self::Recovered => "recovered",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, I18nVariantRuntimeBridgeError> {
        match raw {
            "added" => Ok(Self::Added),
            "removed" => Ok(Self::Removed),
            "updated" => Ok(Self::Updated),
            "became_missing" => Ok(Self::BecameMissing),
            "recovered" => Ok(Self::Recovered),
            other => Err(parse_err(
                "enum",
                format!("unknown I18nVariantAssetDiffStatus `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Added => 0,
            Self::Removed => 1,
            Self::Updated => 2,
            Self::BecameMissing => 3,
            Self::Recovered => 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantAssetDiff {
    pub logical_path: String,
    pub status: I18nVariantAssetDiffStatus,
    pub previous_variant_path: Option<String>,
    pub current_variant_path: Option<String>,
    pub previous_locale: Option<String>,
    pub current_locale: Option<String>,
    pub previous_blake3_hex: Option<String>,
    pub current_blake3_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantResolutionOutcome {
    pub logical_path: String,
    pub kind: AssetVariantKind,
    pub requested_chain: Vec<String>,
    pub matched_locale: String,
    pub variant_path: String,
    pub used_fallback: bool,
    pub fallback_depth: usize,
    pub hit_default_locale: bool,
    pub platform: VariantPlatformProfile,
    pub quality: VariantQualityTier,
    pub matched_rule_id: Option<String>,
    pub used_runtime_override: bool,
    pub origin_mount_id: String,
    pub blake3_hex: String,
    pub byte_size: u64,
    pub resolution_digest_blake3: [u8; 32],
}

impl I18nVariantResolutionOutcome {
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
        hasher.write_bytes(I18N_VARIANT_BRIDGE_RESOLUTION_DIGEST_DOMAIN);
        hash_resolution_fields(&mut hasher, self);
        hasher.finalize()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantChangeReport {
    pub schema_version: u32,
    pub change_sequence: u64,
    pub runtime_generation: u64,
    pub change_kind: I18nVariantChangeKind,
    pub active_locale: String,
    pub fallback_chain: Vec<String>,
    pub constraints: VariantConstraintProfile,
    pub before_state_digest_hex: String,
    pub after_state_digest_hex: String,
    pub changed_assets: Vec<I18nVariantAssetDiff>,
    pub unchanged_count: usize,
    pub newly_missing_count: usize,
    pub fallback_hit_count: usize,
    pub audit_error_count: usize,
    pub audit_warning_count: usize,
    pub report_digest_blake3: [u8; 32],
}

impl I18nVariantChangeReport {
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
    ) -> Result<(), I18nVariantRuntimeBridgeError> {
        out.clear();
        write_change_report_ron(out, self);
        Ok(())
    }

    pub fn to_canonical_ron(&self) -> Result<String, I18nVariantRuntimeBridgeError> {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, I18nVariantRuntimeBridgeError> {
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

    pub fn from_json_str(raw: &str) -> Result<Self, I18nVariantRuntimeBridgeError> {
        check_size_limit(raw.len())?;
        let value = parse_json_value(raw)?;
        let report = decode_change_report_value(&value, "JSON")?;
        report.validate_integrity()?;
        Ok(report)
    }

    fn compute_digest_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_VARIANT_BRIDGE_REPORT_DIGEST_DOMAIN);
        hasher.write_u32(self.schema_version);
        hasher.write_u64(self.change_sequence);
        hasher.write_u64(self.runtime_generation);
        hasher.write_bytes(&[self.change_kind.tag()]);
        hasher.write_str(&self.active_locale);
        hasher.write_u64(self.fallback_chain.len() as u64);
        for loc in &self.fallback_chain {
            hasher.write_str(loc);
        }
        hasher.write_bytes(&[
            self.constraints.platform.tag(),
            self.constraints.quality.rank(),
        ]);
        hasher.write_str(&self.before_state_digest_hex);
        hasher.write_str(&self.after_state_digest_hex);
        hasher.write_u64(self.changed_assets.len() as u64);
        for diff in &self.changed_assets {
            hasher.write_str(&diff.logical_path);
            hasher.write_bytes(&[diff.status.tag()]);
            hash_opt_str(&mut hasher, diff.previous_variant_path.as_deref());
            hash_opt_str(&mut hasher, diff.current_variant_path.as_deref());
            hash_opt_str(&mut hasher, diff.previous_locale.as_deref());
            hash_opt_str(&mut hasher, diff.current_locale.as_deref());
            hash_opt_str(&mut hasher, diff.previous_blake3_hex.as_deref());
            hash_opt_str(&mut hasher, diff.current_blake3_hex.as_deref());
        }
        hasher.write_u64(self.unchanged_count as u64);
        hasher.write_u64(self.newly_missing_count as u64);
        hasher.write_u64(self.fallback_hit_count as u64);
        hasher.write_u64(self.audit_error_count as u64);
        hasher.write_u64(self.audit_warning_count as u64);
        hasher.finalize()
    }

    fn validate_integrity(&self) -> Result<(), I18nVariantRuntimeBridgeError> {
        if self.schema_version != I18N_VARIANT_BRIDGE_SCHEMA_VERSION {
            return Err(I18nVariantRuntimeBridgeError::UnsupportedSchemaVersion {
                expected: I18N_VARIANT_BRIDGE_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        let computed = self.compute_digest_blake3();
        if computed != self.report_digest_blake3 {
            return Err(I18nVariantRuntimeBridgeError::SelfDigestMismatch {
                expected_hex: hash_to_hex(&self.report_digest_blake3),
                actual_hex: hash_to_hex(&computed),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantHistoryEntry {
    pub change_sequence: u64,
    pub runtime_generation: u64,
    pub change_kind: I18nVariantChangeKind,
    pub active_locale: String,
    pub changed_asset_count: usize,
    pub state_digest_hex: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct I18nVariantRuntimeStats {
    pub total_resolutions: u64,
    pub exact_hits: u64,
    pub fallback_hits: u64,
    pub default_fallback_hits: u64,
    pub constraint_rule_hits: u64,
    pub runtime_override_hits: u64,
    pub missing_hits: u64,
    pub locale_switch_count: u64,
    pub catalog_update_count: u64,
    pub rejected_update_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantRuntimeSnapshot {
    pub schema_version: u32,
    pub runtime_generation: u64,
    pub event_sequence: u64,
    pub change_sequence: u64,
    pub active_locale: String,
    pub fallback_chain: Vec<String>,
    pub constraints: VariantConstraintProfile,
    pub policy: I18nVariantRuntimePolicy,
    pub catalog_digest_hex: String,
    pub default_locale: String,
    pub registered_asset_count: usize,
    pub constraint_rules: Vec<VariantConstraintRule>,
    pub runtime_overrides: Vec<I18nVariantRuntimeOverride>,
    pub resolved_assets: BTreeMap<String, I18nVariantResolutionOutcome>,
    pub missing_assets: Vec<String>,
    pub stats: I18nVariantRuntimeStats,
    pub history: Vec<I18nVariantHistoryEntry>,
    pub diagnostics: Vec<I18nVariantDiagnosticEntry>,
    pub state_digest_blake3: [u8; 32],
    pub snapshot_digest_blake3: [u8; 32],
}

impl I18nVariantRuntimeSnapshot {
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
    ) -> Result<(), I18nVariantRuntimeBridgeError> {
        out.clear();
        write_snapshot_ron(out, self);
        Ok(())
    }

    pub fn to_canonical_ron(&self) -> Result<String, I18nVariantRuntimeBridgeError> {
        let mut out = String::with_capacity(2048);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, I18nVariantRuntimeBridgeError> {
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

    pub fn from_json_str(raw: &str) -> Result<Self, I18nVariantRuntimeBridgeError> {
        check_size_limit(raw.len())?;
        let value = parse_json_value(raw)?;
        let snapshot = decode_snapshot_value(&value, "JSON")?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }

    fn compute_digest_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_VARIANT_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
        hasher.write_u32(self.schema_version);
        hasher.write_u64(self.runtime_generation);
        hasher.write_u64(self.event_sequence);
        hasher.write_u64(self.change_sequence);
        hasher.write_str(&self.active_locale);
        hasher.write_u64(self.fallback_chain.len() as u64);
        for loc in &self.fallback_chain {
            hasher.write_str(loc);
        }
        hasher.write_bytes(&[
            self.constraints.platform.tag(),
            self.constraints.quality.rank(),
        ]);
        hash_policy(&mut hasher, &self.policy);
        hasher.write_str(&self.catalog_digest_hex);
        hasher.write_str(&self.default_locale);
        hasher.write_u64(self.registered_asset_count as u64);
        hasher.write_u64(self.constraint_rules.len() as u64);
        for rule in &self.constraint_rules {
            hash_constraint_rule(&mut hasher, rule);
        }
        hasher.write_u64(self.runtime_overrides.len() as u64);
        for entry in &self.runtime_overrides {
            hash_runtime_override(&mut hasher, entry);
        }
        hasher.write_u64(self.resolved_assets.len() as u64);
        for (path, outcome) in &self.resolved_assets {
            hasher.write_str(path);
            hash_resolution_fields(&mut hasher, outcome);
            hasher.write_bytes(&outcome.resolution_digest_blake3);
        }
        hasher.write_u64(self.missing_assets.len() as u64);
        for path in &self.missing_assets {
            hasher.write_str(path);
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
        hasher.write_bytes(&self.state_digest_blake3);
        hasher.finalize()
    }

    fn validate_integrity(&self) -> Result<(), I18nVariantRuntimeBridgeError> {
        if self.schema_version != I18N_VARIANT_BRIDGE_SCHEMA_VERSION {
            return Err(I18nVariantRuntimeBridgeError::UnsupportedSchemaVersion {
                expected: I18N_VARIANT_BRIDGE_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        for outcome in self.resolved_assets.values() {
            if !outcome.verify_self_digest() {
                return Err(I18nVariantRuntimeBridgeError::SelfDigestMismatch {
                    expected_hex: hash_to_hex(&outcome.resolution_digest_blake3),
                    actual_hex: hash_to_hex(&outcome.compute_digest_blake3()),
                });
            }
        }
        let computed = self.compute_digest_blake3();
        if computed != self.snapshot_digest_blake3 {
            return Err(I18nVariantRuntimeBridgeError::SelfDigestMismatch {
                expected_hex: hash_to_hex(&self.snapshot_digest_blake3),
                actual_hex: hash_to_hex(&computed),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nVariantRuntimeBridgeError {
    AssetVariant(I18nAssetVariantError),
    TamperedCatalogDigest {
        expected_hex: String,
        actual_hex: String,
    },
    InvalidLocale {
        locale: String,
        reason: String,
    },
    InvalidConstraintRule {
        rule_id: String,
        reason: String,
    },
    DuplicateConstraintRule {
        rule_id: String,
    },
    InvalidPolicy {
        reason: String,
    },
    InvalidOverride {
        logical_path: String,
        reason: String,
    },
    CatalogAuditRejected {
        error_count: usize,
        warning_count: usize,
    },
    EmptyFallbackChain,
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

impl fmt::Display for I18nVariantRuntimeBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AssetVariant(err) => write!(f, "asset variant error: {err}"),
            Self::TamperedCatalogDigest {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "tampered catalog digest: expected {expected_hex}, actual {actual_hex}"
            ),
            Self::InvalidLocale { locale, reason } => {
                write!(f, "invalid locale `{locale}`: {reason}")
            }
            Self::InvalidConstraintRule { rule_id, reason } => {
                write!(f, "invalid constraint rule `{rule_id}`: {reason}")
            }
            Self::DuplicateConstraintRule { rule_id } => {
                write!(f, "duplicate constraint rule `{rule_id}`")
            }
            Self::InvalidPolicy { reason } => {
                write!(f, "invalid i18n variant runtime policy: {reason}")
            }
            Self::InvalidOverride {
                logical_path,
                reason,
            } => write!(f, "invalid runtime override for `{logical_path}`: {reason}"),
            Self::CatalogAuditRejected {
                error_count,
                warning_count,
            } => write!(
                f,
                "catalog rejected by audit gate ({error_count} errors, {warning_count} warnings)"
            ),
            Self::EmptyFallbackChain => write!(f, "fallback chain must not be empty"),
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

impl std::error::Error for I18nVariantRuntimeBridgeError {}

impl From<I18nAssetVariantError> for I18nVariantRuntimeBridgeError {
    fn from(value: I18nAssetVariantError) -> Self {
        Self::AssetVariant(value)
    }
}

#[derive(Debug, Clone)]
struct I18nVariantPieSnapshot {
    runtime_generation: u64,
    event_sequence: u64,
    change_sequence: u64,
    active_locale: String,
    fallback_chain: Vec<String>,
    constraints: VariantConstraintProfile,
    policy: I18nVariantRuntimePolicy,
    catalog: I18nAssetVariantCatalog,
    constraint_rules: BTreeMap<String, VariantConstraintRule>,
    runtime_overrides: BTreeMap<(String, String), I18nVariantRuntimeOverride>,
    stats: I18nVariantRuntimeStats,
    history: Vec<I18nVariantHistoryEntry>,
    diagnostics: Vec<I18nVariantDiagnosticEntry>,
    state_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct I18nVariantRuntimeBridge {
    runtime_generation: u64,
    event_sequence: u64,
    change_sequence: u64,
    active_locale: String,
    fallback_chain: Vec<String>,
    constraints: VariantConstraintProfile,
    policy: I18nVariantRuntimePolicy,
    catalog: I18nAssetVariantCatalog,
    constraint_rules: BTreeMap<String, VariantConstraintRule>,
    runtime_overrides: BTreeMap<(String, String), I18nVariantRuntimeOverride>,
    stats: I18nVariantRuntimeStats,
    history: Vec<I18nVariantHistoryEntry>,
    diagnostics: Vec<I18nVariantDiagnosticEntry>,
    state_digest_blake3: [u8; 32],
    pie_snapshot: Option<I18nVariantPieSnapshot>,
}

impl I18nVariantRuntimeBridge {
    pub fn new(
        catalog: I18nAssetVariantCatalog,
        active_locale: &str,
        constraints: VariantConstraintProfile,
        policy: I18nVariantRuntimePolicy,
    ) -> Result<Self, I18nVariantRuntimeBridgeError> {
        policy.validate()?;
        verify_catalog_integrity(&catalog)?;
        let normalized_locale = normalize_bridge_locale(active_locale)?;
        let fallback_chain = build_fallback_chain(&normalized_locale, &catalog.default_locale)?;
        if policy.reject_catalog_with_audit_errors {
            let report = run_catalog_audit(&catalog, &[normalized_locale.as_str()], &policy)?;
            if report.has_errors() {
                return Err(I18nVariantRuntimeBridgeError::CatalogAuditRejected {
                    error_count: report.severity_summary.error_count,
                    warning_count: report.severity_summary.warning_count,
                });
            }
        }

        let mut bridge = Self {
            runtime_generation: 1,
            event_sequence: 0,
            change_sequence: 1,
            active_locale: normalized_locale.clone(),
            fallback_chain,
            constraints,
            policy,
            catalog,
            constraint_rules: BTreeMap::new(),
            runtime_overrides: BTreeMap::new(),
            stats: I18nVariantRuntimeStats::default(),
            history: Vec::new(),
            diagnostics: Vec::new(),
            state_digest_blake3: [0_u8; 32],
            pie_snapshot: None,
        };
        bridge.push_diagnostic(
            I18nVariantDiagnosticSeverity::Info,
            I18nVariantDiagnosticKind::CatalogMounted,
            None,
            Some(normalized_locale),
            format!(
                "mounted variant catalog {} with {} logical assets",
                bridge.catalog.catalog_digest_hex(),
                bridge.catalog.logical_asset_paths().len()
            ),
        );
        bridge.recompute_state_digest();
        let initial_digest = bridge.state_digest_hex();
        let asset_count = bridge.catalog.logical_asset_paths().len();
        bridge.push_history(I18nVariantHistoryEntry {
            change_sequence: bridge.change_sequence,
            runtime_generation: bridge.runtime_generation,
            change_kind: I18nVariantChangeKind::CatalogMounted,
            active_locale: bridge.active_locale.clone(),
            changed_asset_count: asset_count,
            state_digest_hex: initial_digest,
        });
        bridge.recompute_state_digest();
        Ok(bridge)
    }

    pub fn from_catalog_ron(
        raw_ron: &str,
        active_locale: &str,
        constraints: VariantConstraintProfile,
        policy: I18nVariantRuntimePolicy,
    ) -> Result<Self, I18nVariantRuntimeBridgeError> {
        let catalog = I18nAssetVariantCatalog::from_ron_str(raw_ron)?;
        Self::new(catalog, active_locale, constraints, policy)
    }

    pub fn from_catalog_json(
        raw_json: &str,
        active_locale: &str,
        constraints: VariantConstraintProfile,
        policy: I18nVariantRuntimePolicy,
    ) -> Result<Self, I18nVariantRuntimeBridgeError> {
        let catalog = I18nAssetVariantCatalog::from_json_str(raw_json)?;
        Self::new(catalog, active_locale, constraints, policy)
    }

    #[must_use]
    pub const fn catalog(&self) -> &I18nAssetVariantCatalog {
        &self.catalog
    }

    #[must_use]
    pub fn active_locale(&self) -> &str {
        &self.active_locale
    }

    #[must_use]
    pub fn fallback_chain(&self) -> &[String] {
        &self.fallback_chain
    }

    #[must_use]
    pub const fn constraints(&self) -> VariantConstraintProfile {
        self.constraints
    }

    #[must_use]
    pub const fn policy(&self) -> &I18nVariantRuntimePolicy {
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
    pub const fn stats(&self) -> I18nVariantRuntimeStats {
        self.stats
    }

    #[must_use]
    pub fn history(&self) -> &[I18nVariantHistoryEntry] {
        &self.history
    }

    #[must_use]
    pub fn diagnostics(&self) -> &[I18nVariantDiagnosticEntry] {
        &self.diagnostics
    }

    #[must_use]
    pub fn constraint_rules(&self) -> Vec<&VariantConstraintRule> {
        self.constraint_rules.values().collect()
    }

    #[must_use]
    pub fn runtime_overrides(&self) -> Vec<&I18nVariantRuntimeOverride> {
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

    pub fn enter_pie_session(&mut self) -> Result<[u8; 32], I18nVariantRuntimeBridgeError> {
        if self.pie_snapshot.is_some() {
            return Err(I18nVariantRuntimeBridgeError::PieSessionAlreadyActive);
        }
        let pre_pie = self.state_digest_blake3;
        self.capture_pie_snapshot();
        self.push_diagnostic(
            I18nVariantDiagnosticSeverity::Info,
            I18nVariantDiagnosticKind::PieSessionEntered,
            None,
            Some(self.active_locale.clone()),
            format!("entered PIE session from state {}", hash_to_hex(&pre_pie)),
        );
        self.recompute_state_digest();
        Ok(pre_pie)
    }

    pub fn exit_pie_session(&mut self) -> Result<[u8; 32], I18nVariantRuntimeBridgeError> {
        if self.pie_snapshot.is_none() {
            return Err(I18nVariantRuntimeBridgeError::PieSessionNotActive);
        }
        self.restore_pie_snapshot();
        Ok(self.state_digest_blake3)
    }

    pub fn register_constraint_rules(
        &mut self,
        rules: impl IntoIterator<Item = VariantConstraintRule>,
    ) -> Result<I18nVariantChangeReport, I18nVariantRuntimeBridgeError> {
        let mut staged = self.constraint_rules.clone();
        let mut incoming_ids = BTreeSet::new();
        for rule in rules {
            validate_rule_id(&rule.rule_id)?;
            if !incoming_ids.insert(rule.rule_id.clone()) {
                return Err(I18nVariantRuntimeBridgeError::DuplicateConstraintRule {
                    rule_id: rule.rule_id,
                });
            }
            staged.insert(rule.rule_id.clone(), rule);
        }

        let before_digest = self.state_digest_hex();
        let (before_resolved, _) = self.resolve_all_registered();
        self.constraint_rules = staged;
        let report = self.finalize_change(
            I18nVariantChangeKind::ConstraintRulesUpdated,
            before_digest,
            &before_resolved,
            0,
            0,
        );
        Ok(report)
    }

    pub fn clear_constraint_rules(&mut self) -> I18nVariantChangeReport {
        let before_digest = self.state_digest_hex();
        let (before_resolved, _) = self.resolve_all_registered();
        self.constraint_rules.clear();
        self.finalize_change(
            I18nVariantChangeKind::ConstraintRulesUpdated,
            before_digest,
            &before_resolved,
            0,
            0,
        )
    }

    pub fn apply_runtime_override(
        &mut self,
        override_entry: I18nVariantRuntimeOverride,
    ) -> Result<I18nVariantChangeReport, I18nVariantRuntimeBridgeError> {
        let validated = I18nVariantRuntimeOverride::new(
            &override_entry.logical_path,
            override_entry.kind,
            &override_entry.locale_tag,
            &override_entry.variant_path,
            override_entry.blake3_hex,
            override_entry.byte_size,
            override_entry.reason,
        )?;
        let before_digest = self.state_digest_hex();
        let (before_resolved, _) = self.resolve_all_registered();
        let key = (validated.logical_path.clone(), validated.locale_tag.clone());
        self.push_diagnostic(
            I18nVariantDiagnosticSeverity::Info,
            I18nVariantDiagnosticKind::RuntimeOverrideApplied,
            Some(validated.logical_path.clone()),
            Some(validated.locale_tag.clone()),
            format!(
                "applied runtime override `{}` ({})",
                validated.variant_path, validated.reason
            ),
        );
        self.runtime_overrides.insert(key, validated);
        let report = self.finalize_change(
            I18nVariantChangeKind::RuntimeOverrideChanged,
            before_digest,
            &before_resolved,
            0,
            0,
        );
        Ok(report)
    }

    pub fn remove_runtime_override(
        &mut self,
        logical_path: &str,
        locale_tag: &str,
    ) -> Result<Option<I18nVariantChangeReport>, I18nVariantRuntimeBridgeError> {
        let normalized_path = validate_variant_virtual_path(logical_path)?;
        let normalized_locale = normalize_bridge_locale(locale_tag)?;
        let key = (normalized_path.clone(), normalized_locale.clone());
        if !self.runtime_overrides.contains_key(&key) {
            return Ok(None);
        }
        let before_digest = self.state_digest_hex();
        let (before_resolved, _) = self.resolve_all_registered();
        let _ = self.runtime_overrides.remove(&key);
        self.push_diagnostic(
            I18nVariantDiagnosticSeverity::Info,
            I18nVariantDiagnosticKind::RuntimeOverrideRemoved,
            Some(normalized_path),
            Some(normalized_locale),
            String::from("removed runtime override"),
        );
        let report = self.finalize_change(
            I18nVariantChangeKind::RuntimeOverrideChanged,
            before_digest,
            &before_resolved,
            0,
            0,
        );
        Ok(Some(report))
    }

    pub fn clear_runtime_overrides(&mut self) -> I18nVariantChangeReport {
        let before_digest = self.state_digest_hex();
        let (before_resolved, _) = self.resolve_all_registered();
        self.runtime_overrides.clear();
        self.finalize_change(
            I18nVariantChangeKind::RuntimeOverrideChanged,
            before_digest,
            &before_resolved,
            0,
            0,
        )
    }

    pub fn resolve_asset_readonly(
        &self,
        logical_path: &str,
    ) -> Result<I18nVariantResolutionOutcome, I18nVariantRuntimeBridgeError> {
        resolve_asset_from_state(
            &self.catalog,
            &self.fallback_chain,
            self.constraints,
            &self.policy,
            &self.constraint_rules,
            &self.runtime_overrides,
            logical_path,
        )
    }

    pub fn resolve_asset(
        &mut self,
        logical_path: &str,
    ) -> Result<I18nVariantResolutionOutcome, I18nVariantRuntimeBridgeError> {
        let normalized_path = validate_variant_virtual_path(logical_path)?;
        self.stats.total_resolutions = self.stats.total_resolutions.saturating_add(1);
        match self.resolve_asset_readonly(&normalized_path) {
            Ok(outcome) => {
                if outcome.used_runtime_override {
                    self.stats.runtime_override_hits =
                        self.stats.runtime_override_hits.saturating_add(1);
                }
                if outcome.matched_rule_id.is_some() {
                    self.stats.constraint_rule_hits =
                        self.stats.constraint_rule_hits.saturating_add(1);
                    if self.policy.record_fallback_diagnostics {
                        self.push_diagnostic(
                            I18nVariantDiagnosticSeverity::Info,
                            I18nVariantDiagnosticKind::ConstraintRuleMatched,
                            Some(outcome.logical_path.clone()),
                            Some(outcome.matched_locale.clone()),
                            format!(
                                "matched constraint rule `{}` -> `{}`",
                                outcome.matched_rule_id.as_deref().unwrap_or(""),
                                outcome.variant_path
                            ),
                        );
                    }
                }
                if !outcome.used_fallback {
                    self.stats.exact_hits = self.stats.exact_hits.saturating_add(1);
                } else if outcome.hit_default_locale {
                    self.stats.default_fallback_hits =
                        self.stats.default_fallback_hits.saturating_add(1);
                    self.stats.fallback_hits = self.stats.fallback_hits.saturating_add(1);
                    if self.policy.record_fallback_diagnostics {
                        let severity = if self.policy.treat_default_fallback_as_error {
                            I18nVariantDiagnosticSeverity::Error
                        } else {
                            I18nVariantDiagnosticSeverity::Warning
                        };
                        self.push_diagnostic(
                            severity,
                            I18nVariantDiagnosticKind::VariantDefaultFallbackHit,
                            Some(outcome.logical_path.clone()),
                            Some(outcome.matched_locale.clone()),
                            format!(
                                "fell back to default locale `{}` at depth {}",
                                outcome.matched_locale, outcome.fallback_depth
                            ),
                        );
                    }
                } else {
                    self.stats.fallback_hits = self.stats.fallback_hits.saturating_add(1);
                    if self.policy.record_fallback_diagnostics {
                        self.push_diagnostic(
                            I18nVariantDiagnosticSeverity::Info,
                            I18nVariantDiagnosticKind::VariantFallbackHit,
                            Some(outcome.logical_path.clone()),
                            Some(outcome.matched_locale.clone()),
                            format!(
                                "fell back to regional locale `{}` at depth {}",
                                outcome.matched_locale, outcome.fallback_depth
                            ),
                        );
                    }
                }
                self.recompute_state_digest();
                Ok(outcome)
            }
            Err(err) => {
                self.stats.missing_hits = self.stats.missing_hits.saturating_add(1);
                self.push_diagnostic(
                    I18nVariantDiagnosticSeverity::Error,
                    I18nVariantDiagnosticKind::VariantMissing,
                    Some(normalized_path),
                    Some(self.active_locale.clone()),
                    err.to_string(),
                );
                self.recompute_state_digest();
                Err(err)
            }
        }
    }

    pub fn resolve_batch(
        &mut self,
        logical_paths: &[&str],
    ) -> Result<
        BTreeMap<String, Result<I18nVariantResolutionOutcome, I18nVariantRuntimeBridgeError>>,
        I18nVariantRuntimeBridgeError,
    > {
        let mut sorted_paths = BTreeSet::new();
        for raw in logical_paths {
            sorted_paths.insert(validate_variant_virtual_path(raw)?);
        }
        let mut results = BTreeMap::new();
        for path in sorted_paths {
            let outcome = self.resolve_asset(&path);
            results.insert(path, outcome);
        }
        Ok(results)
    }

    #[must_use]
    pub fn resolve_all_registered(
        &self,
    ) -> (BTreeMap<String, I18nVariantResolutionOutcome>, Vec<String>) {
        let mut paths = self.catalog.logical_asset_paths();
        for (logical_path, _) in self.runtime_overrides.keys() {
            paths.insert(logical_path.clone());
        }
        let mut resolved = BTreeMap::new();
        let mut missing = Vec::new();
        for path in paths {
            match self.resolve_asset_readonly(&path) {
                Ok(outcome) => {
                    resolved.insert(path, outcome);
                }
                Err(_) => {
                    missing.push(path);
                }
            }
        }
        (resolved, missing)
    }

    pub fn switch_locale(
        &mut self,
        new_locale: &str,
        custom_fallback_chain: Option<&[&str]>,
    ) -> Result<I18nVariantChangeReport, I18nVariantRuntimeBridgeError> {
        let normalized_locale = normalize_bridge_locale(new_locale)?;
        let next_chain = match custom_fallback_chain {
            Some(chain) => normalize_custom_fallback_chain(&normalized_locale, chain)?,
            None => build_fallback_chain(&normalized_locale, &self.catalog.default_locale)?,
        };
        let before_digest = self.state_digest_hex();
        let (before_resolved, _) = self.resolve_all_registered();
        let previous_locale = self.active_locale.clone();
        self.active_locale = normalized_locale.clone();
        self.fallback_chain = next_chain;
        self.stats.locale_switch_count = self.stats.locale_switch_count.saturating_add(1);
        self.push_diagnostic(
            I18nVariantDiagnosticSeverity::Info,
            I18nVariantDiagnosticKind::LocaleSwitched,
            None,
            Some(normalized_locale.clone()),
            format!("switched locale `{previous_locale}` -> `{normalized_locale}`"),
        );
        let audit = run_catalog_audit(&self.catalog, &[self.active_locale.as_str()], &self.policy)?;
        let report = self.finalize_change(
            I18nVariantChangeKind::LocaleSwitched,
            before_digest,
            &before_resolved,
            audit.severity_summary.error_count,
            audit.severity_summary.warning_count,
        );
        Ok(report)
    }

    pub fn switch_constraints(
        &mut self,
        new_constraints: VariantConstraintProfile,
    ) -> I18nVariantChangeReport {
        let before_digest = self.state_digest_hex();
        let (before_resolved, _) = self.resolve_all_registered();
        let prev = self.constraints;
        self.constraints = new_constraints;
        self.push_diagnostic(
            I18nVariantDiagnosticSeverity::Info,
            I18nVariantDiagnosticKind::ConstraintsSwitched,
            None,
            Some(self.active_locale.clone()),
            format!(
                "switched constraints ({}/{}) -> ({}/{})",
                prev.platform.as_str(),
                prev.quality.as_str(),
                new_constraints.platform.as_str(),
                new_constraints.quality.as_str()
            ),
        );
        self.finalize_change(
            I18nVariantChangeKind::ConstraintsSwitched,
            before_digest,
            &before_resolved,
            0,
            0,
        )
    }

    pub fn hot_replace_catalog(
        &mut self,
        new_catalog: I18nAssetVariantCatalog,
    ) -> Result<I18nVariantChangeReport, I18nVariantRuntimeBridgeError> {
        if let Err(err) = verify_catalog_integrity(&new_catalog) {
            self.record_rejected_catalog_update(&err);
            return Err(err);
        }
        let audit = run_catalog_audit(&new_catalog, &[self.active_locale.as_str()], &self.policy)?;
        if self.policy.reject_catalog_with_audit_errors && audit.has_errors() {
            let err = I18nVariantRuntimeBridgeError::CatalogAuditRejected {
                error_count: audit.severity_summary.error_count,
                warning_count: audit.severity_summary.warning_count,
            };
            self.record_rejected_catalog_update(&err);
            return Err(err);
        }
        let next_chain = build_fallback_chain(&self.active_locale, &new_catalog.default_locale)?;
        let before_digest = self.state_digest_hex();
        let (before_resolved, _) = self.resolve_all_registered();
        let new_catalog_digest = new_catalog.catalog_digest_hex();
        self.catalog = new_catalog;
        self.fallback_chain = next_chain;
        self.stats.catalog_update_count = self.stats.catalog_update_count.saturating_add(1);
        self.push_diagnostic(
            I18nVariantDiagnosticSeverity::Info,
            I18nVariantDiagnosticKind::CatalogHotReplaced,
            None,
            Some(self.active_locale.clone()),
            format!("hot replaced catalog to digest {new_catalog_digest}"),
        );
        let report = self.finalize_change(
            I18nVariantChangeKind::CatalogHotReplaced,
            before_digest,
            &before_resolved,
            audit.severity_summary.error_count,
            audit.severity_summary.warning_count,
        );
        Ok(report)
    }

    pub fn hot_replace_catalog_from_ron(
        &mut self,
        raw_ron: &str,
    ) -> Result<I18nVariantChangeReport, I18nVariantRuntimeBridgeError> {
        match I18nAssetVariantCatalog::from_ron_str(raw_ron) {
            Ok(catalog) => self.hot_replace_catalog(catalog),
            Err(err) => {
                let bridge_err = I18nVariantRuntimeBridgeError::AssetVariant(err);
                self.record_rejected_catalog_update(&bridge_err);
                Err(bridge_err)
            }
        }
    }

    pub fn hot_replace_catalog_from_json(
        &mut self,
        raw_json: &str,
    ) -> Result<I18nVariantChangeReport, I18nVariantRuntimeBridgeError> {
        match I18nAssetVariantCatalog::from_json_str(raw_json) {
            Ok(catalog) => self.hot_replace_catalog(catalog),
            Err(err) => {
                let bridge_err = I18nVariantRuntimeBridgeError::AssetVariant(err);
                self.record_rejected_catalog_update(&bridge_err);
                Err(bridge_err)
            }
        }
    }

    pub fn apply_incremental_catalog_patch(
        &mut self,
        patch: I18nVariantCatalogPatch,
    ) -> Result<I18nVariantChangeReport, I18nVariantRuntimeBridgeError> {
        let shadow_catalog = match build_patched_catalog(&self.catalog, patch) {
            Ok(cat) => cat,
            Err(err) => {
                self.record_rejected_catalog_update(&err);
                return Err(err);
            }
        };
        let audit = run_catalog_audit(
            &shadow_catalog,
            &[self.active_locale.as_str()],
            &self.policy,
        )?;
        if self.policy.reject_catalog_with_audit_errors && audit.has_errors() {
            let err = I18nVariantRuntimeBridgeError::CatalogAuditRejected {
                error_count: audit.severity_summary.error_count,
                warning_count: audit.severity_summary.warning_count,
            };
            self.record_rejected_catalog_update(&err);
            return Err(err);
        }
        let next_chain = build_fallback_chain(&self.active_locale, &shadow_catalog.default_locale)?;
        let before_digest = self.state_digest_hex();
        let (before_resolved, _) = self.resolve_all_registered();
        let shadow_digest = shadow_catalog.catalog_digest_hex();
        self.catalog = shadow_catalog;
        self.fallback_chain = next_chain;
        self.stats.catalog_update_count = self.stats.catalog_update_count.saturating_add(1);
        self.push_diagnostic(
            I18nVariantDiagnosticSeverity::Info,
            I18nVariantDiagnosticKind::CatalogIncrementalPatched,
            None,
            Some(self.active_locale.clone()),
            format!("applied incremental catalog patch -> {shadow_digest}"),
        );
        let report = self.finalize_change(
            I18nVariantChangeKind::CatalogIncrementalPatched,
            before_digest,
            &before_resolved,
            audit.severity_summary.error_count,
            audit.severity_summary.warning_count,
        );
        Ok(report)
    }

    pub fn audit_active_catalog(
        &self,
        target_locales: &[&str],
    ) -> Result<I18nAssetVariantAuditReport, I18nVariantRuntimeBridgeError> {
        run_catalog_audit(&self.catalog, target_locales, &self.policy)
    }

    #[must_use]
    pub fn capture_snapshot(&self) -> I18nVariantRuntimeSnapshot {
        let (resolved_assets, missing_assets) = self.resolve_all_registered();
        let mut snapshot = I18nVariantRuntimeSnapshot {
            schema_version: I18N_VARIANT_BRIDGE_SCHEMA_VERSION,
            runtime_generation: self.runtime_generation,
            event_sequence: self.event_sequence,
            change_sequence: self.change_sequence,
            active_locale: self.active_locale.clone(),
            fallback_chain: self.fallback_chain.clone(),
            constraints: self.constraints,
            policy: self.policy.clone(),
            catalog_digest_hex: self.catalog.catalog_digest_hex(),
            default_locale: self.catalog.default_locale.clone(),
            registered_asset_count: self.catalog.registered_assets.len(),
            constraint_rules: self.constraint_rules.values().cloned().collect(),
            runtime_overrides: self.runtime_overrides.values().cloned().collect(),
            resolved_assets,
            missing_assets,
            stats: self.stats,
            history: self.history.clone(),
            diagnostics: self.diagnostics.clone(),
            state_digest_blake3: self.state_digest_blake3,
            snapshot_digest_blake3: [0_u8; 32],
        };
        snapshot.snapshot_digest_blake3 = snapshot.compute_digest_blake3();
        snapshot
    }

    fn finalize_change(
        &mut self,
        change_kind: I18nVariantChangeKind,
        before_state_digest_hex: String,
        before_resolved: &BTreeMap<String, I18nVariantResolutionOutcome>,
        audit_error_count: usize,
        audit_warning_count: usize,
    ) -> I18nVariantChangeReport {
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.change_sequence = self.change_sequence.saturating_add(1);
        let (after_resolved, after_missing) = self.resolve_all_registered();
        let (changed_assets, unchanged_count, newly_missing_count, fallback_hit_count) =
            compute_resolution_diffs(before_resolved, &after_resolved, &after_missing);

        self.recompute_state_digest();
        let after_state_digest_hex = self.state_digest_hex();
        self.push_history(I18nVariantHistoryEntry {
            change_sequence: self.change_sequence,
            runtime_generation: self.runtime_generation,
            change_kind,
            active_locale: self.active_locale.clone(),
            changed_asset_count: changed_assets.len(),
            state_digest_hex: after_state_digest_hex.clone(),
        });
        self.recompute_state_digest();
        let final_state_digest_hex = self.state_digest_hex();

        let mut report = I18nVariantChangeReport {
            schema_version: I18N_VARIANT_BRIDGE_SCHEMA_VERSION,
            change_sequence: self.change_sequence,
            runtime_generation: self.runtime_generation,
            change_kind,
            active_locale: self.active_locale.clone(),
            fallback_chain: self.fallback_chain.clone(),
            constraints: self.constraints,
            before_state_digest_hex,
            after_state_digest_hex: final_state_digest_hex,
            changed_assets,
            unchanged_count,
            newly_missing_count,
            fallback_hit_count,
            audit_error_count,
            audit_warning_count,
            report_digest_blake3: [0_u8; 32],
        };
        report.report_digest_blake3 = report.compute_digest_blake3();
        report
    }

    fn record_rejected_catalog_update(&mut self, err: &I18nVariantRuntimeBridgeError) {
        self.stats.rejected_update_count = self.stats.rejected_update_count.saturating_add(1);
        self.push_diagnostic(
            I18nVariantDiagnosticSeverity::Error,
            I18nVariantDiagnosticKind::CatalogRejected,
            None,
            Some(self.active_locale.clone()),
            err.to_string(),
        );
        self.recompute_state_digest();
    }

    fn push_diagnostic(
        &mut self,
        severity: I18nVariantDiagnosticSeverity,
        kind: I18nVariantDiagnosticKind,
        logical_path: Option<String>,
        locale_tag: Option<String>,
        detail: String,
    ) {
        self.event_sequence = self.event_sequence.saturating_add(1);
        self.diagnostics.push(I18nVariantDiagnosticEntry {
            sequence: self.event_sequence,
            severity,
            kind,
            logical_path,
            locale_tag,
            detail,
        });
        if self.diagnostics.len() > self.policy.max_diagnostics_len {
            let overflow = self.diagnostics.len() - self.policy.max_diagnostics_len;
            self.diagnostics.drain(0..overflow);
        }
    }

    fn push_history(&mut self, entry: I18nVariantHistoryEntry) {
        self.history.push(entry);
        if self.history.len() > self.policy.max_history_len {
            let overflow = self.history.len() - self.policy.max_history_len;
            self.history.drain(0..overflow);
        }
    }

    fn recompute_state_digest(&mut self) {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_VARIANT_BRIDGE_STATE_DIGEST_DOMAIN);
        hasher.write_u32(I18N_VARIANT_BRIDGE_SCHEMA_VERSION);
        hasher.write_u64(self.runtime_generation);
        hasher.write_u64(self.event_sequence);
        hasher.write_u64(self.change_sequence);
        hasher.write_str(&self.active_locale);
        hasher.write_u64(self.fallback_chain.len() as u64);
        for loc in &self.fallback_chain {
            hasher.write_str(loc);
        }
        hasher.write_bytes(&[
            self.constraints.platform.tag(),
            self.constraints.quality.rank(),
        ]);
        hash_policy(&mut hasher, &self.policy);
        hasher.write_bytes(&self.catalog.catalog_digest_blake3);
        hasher.write_u64(self.constraint_rules.len() as u64);
        for rule in self.constraint_rules.values() {
            hash_constraint_rule(&mut hasher, rule);
        }
        hasher.write_u64(self.runtime_overrides.len() as u64);
        for entry in self.runtime_overrides.values() {
            hash_runtime_override(&mut hasher, entry);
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

impl PieParticipant for I18nVariantRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        I18N_VARIANT_BRIDGE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(I18nVariantPieSnapshot {
            runtime_generation: self.runtime_generation,
            event_sequence: self.event_sequence,
            change_sequence: self.change_sequence,
            active_locale: self.active_locale.clone(),
            fallback_chain: self.fallback_chain.clone(),
            constraints: self.constraints,
            policy: self.policy.clone(),
            catalog: self.catalog.clone(),
            constraint_rules: self.constraint_rules.clone(),
            runtime_overrides: self.runtime_overrides.clone(),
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
            self.fallback_chain = saved.fallback_chain.clone();
            self.constraints = saved.constraints;
            self.policy = saved.policy.clone();
            self.catalog = saved.catalog.clone();
            self.constraint_rules = saved.constraint_rules.clone();
            self.runtime_overrides = saved.runtime_overrides.clone();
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
            self.fallback_chain = saved.fallback_chain;
            self.constraints = saved.constraints;
            self.policy = saved.policy;
            self.catalog = saved.catalog;
            self.constraint_rules = saved.constraint_rules;
            self.runtime_overrides = saved.runtime_overrides;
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

fn verify_catalog_integrity(
    catalog: &I18nAssetVariantCatalog,
) -> Result<(), I18nVariantRuntimeBridgeError> {
    if catalog.schema_version != I18N_ASSET_VARIANT_SCHEMA_VERSION {
        return Err(I18nVariantRuntimeBridgeError::UnsupportedSchemaVersion {
            expected: I18N_ASSET_VARIANT_SCHEMA_VERSION,
            actual: catalog.schema_version,
        });
    }
    if !catalog.verify_self_digest() {
        let mut scratch =
            I18nAssetVariantCatalog::builder().with_default_locale(&catalog.default_locale);
        for (path, kind) in &catalog.registered_assets {
            scratch = scratch.register_logical_asset(path, *kind);
        }
        for locales in catalog.variants.values() {
            for slot in locales.values() {
                scratch = scratch.add_variant(slot.active.clone());
                for shadowed in &slot.override_chain {
                    if let Ok(entry) = AssetVariantEntry::new(
                        &slot.active.logical_path,
                        slot.active.kind,
                        &slot.active.locale_tag,
                        &shadowed.variant_path,
                        shadowed.origin.clone(),
                        shadowed.blake3_hex.clone(),
                        shadowed.byte_size,
                    ) {
                        scratch = scratch.add_variant(entry);
                    }
                }
            }
        }
        let actual_hex = scratch
            .build()
            .map(|rebuilt| rebuilt.catalog_digest_hex())
            .unwrap_or_else(|_| String::from("invalid_catalog_structure"));
        return Err(I18nVariantRuntimeBridgeError::TamperedCatalogDigest {
            expected_hex: catalog.catalog_digest_hex(),
            actual_hex,
        });
    }
    Ok(())
}

fn validate_rule_id(rule_id: &str) -> Result<(), I18nVariantRuntimeBridgeError> {
    if rule_id.is_empty() {
        return Err(I18nVariantRuntimeBridgeError::InvalidConstraintRule {
            rule_id: rule_id.to_owned(),
            reason: String::from("rule_id must not be empty"),
        });
    }
    if rule_id.len() > MAX_RULE_ID_LEN {
        return Err(I18nVariantRuntimeBridgeError::InvalidConstraintRule {
            rule_id: rule_id.to_owned(),
            reason: format!("rule_id exceeds max length {MAX_RULE_ID_LEN}"),
        });
    }
    if rule_id
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(I18nVariantRuntimeBridgeError::InvalidConstraintRule {
            rule_id: rule_id.to_owned(),
            reason: String::from("rule_id must not contain whitespace or control chars"),
        });
    }
    Ok(())
}

fn normalize_bridge_locale(raw: &str) -> Result<String, I18nVariantRuntimeBridgeError> {
    normalize_locale_tag(raw).map_err(|err| I18nVariantRuntimeBridgeError::InvalidLocale {
        locale: raw.to_owned(),
        reason: err.to_string(),
    })
}

fn build_fallback_chain(
    active_locale: &str,
    default_locale: &str,
) -> Result<Vec<String>, I18nVariantRuntimeBridgeError> {
    build_locale_fallback_chain(active_locale, default_locale).map_err(|err| {
        I18nVariantRuntimeBridgeError::InvalidLocale {
            locale: active_locale.to_owned(),
            reason: err.to_string(),
        }
    })
}

fn normalize_custom_fallback_chain(
    active_locale: &str,
    custom_chain: &[&str],
) -> Result<Vec<String>, I18nVariantRuntimeBridgeError> {
    if custom_chain.is_empty() {
        return Err(I18nVariantRuntimeBridgeError::EmptyFallbackChain);
    }
    let mut normalized = Vec::with_capacity(custom_chain.len() + 1);
    normalized.push(active_locale.to_owned());
    for raw in custom_chain {
        let loc = normalize_bridge_locale(raw)?;
        if !normalized.contains(&loc) {
            normalized.push(loc);
        }
    }
    Ok(normalized)
}

fn run_catalog_audit(
    catalog: &I18nAssetVariantCatalog,
    target_locales: &[&str],
    policy: &I18nVariantRuntimePolicy,
) -> Result<I18nAssetVariantAuditReport, I18nVariantRuntimeBridgeError> {
    let options = AssetVariantAuditOptions {
        target_locales: target_locales.iter().map(|s| (*s).to_owned()).collect(),
        policy: policy.variant_policy,
        required_kinds: BTreeSet::new(),
        treat_default_fallback_as_error: policy.treat_default_fallback_as_error,
    };
    Ok(I18nAssetVariantResolver::new(catalog).audit(&options)?)
}

fn build_patched_catalog(
    current: &I18nAssetVariantCatalog,
    patch: I18nVariantCatalogPatch,
) -> Result<I18nAssetVariantCatalog, I18nVariantRuntimeBridgeError> {
    let default_locale = match patch.new_default_locale {
        Some(raw) => normalize_bridge_locale(&raw)?,
        None => current.default_locale.clone(),
    };

    let mut normalized_removals = BTreeSet::new();
    for raw_path in patch.remove_logical_assets {
        normalized_removals.insert(validate_variant_virtual_path(&raw_path)?);
    }

    let mut normalized_variant_removals = BTreeSet::new();
    for (raw_path, raw_locale, mount_id) in patch.remove_variants {
        let path = validate_variant_virtual_path(&raw_path)?;
        let locale = normalize_bridge_locale(&raw_locale)?;
        normalized_variant_removals.insert((path, locale, mount_id));
    }

    let mut upserted_keys = BTreeSet::new();
    let mut validated_upserts = Vec::with_capacity(patch.upsert_variants.len());
    for raw_entry in patch.upsert_variants {
        let entry = AssetVariantEntry::new(
            &raw_entry.logical_path,
            raw_entry.kind,
            &raw_entry.locale_tag,
            &raw_entry.variant_path,
            raw_entry.origin,
            raw_entry.blake3_hex,
            raw_entry.byte_size,
        )?;
        let key = (
            entry.logical_path.clone(),
            entry.locale_tag.clone(),
            entry.origin.mount_id.clone(),
        );
        upserted_keys.insert(key);
        validated_upserts.push(entry);
    }

    let mut builder = I18nAssetVariantCatalog::builder().with_default_locale(default_locale);

    for (path, kind) in &current.registered_assets {
        if !normalized_removals.contains(path) {
            builder = builder.register_logical_asset(path.clone(), *kind);
        }
    }
    for (raw_path, kind) in patch.register_assets {
        let path = validate_variant_virtual_path(&raw_path)?;
        if !normalized_removals.contains(&path) {
            builder = builder.register_logical_asset(path, kind);
        }
    }

    for (logical_path, locales) in &current.variants {
        if normalized_removals.contains(logical_path) {
            continue;
        }
        for (locale_tag, slot) in locales {
            let active_key = (
                logical_path.clone(),
                locale_tag.clone(),
                slot.active.origin.mount_id.clone(),
            );
            if !normalized_variant_removals.contains(&active_key)
                && !upserted_keys.contains(&active_key)
            {
                builder = builder.add_variant(slot.active.clone());
            }
            for shadowed in &slot.override_chain {
                let shadow_key = (
                    logical_path.clone(),
                    locale_tag.clone(),
                    shadowed.origin.mount_id.clone(),
                );
                if !normalized_variant_removals.contains(&shadow_key)
                    && !upserted_keys.contains(&shadow_key)
                {
                    let entry = AssetVariantEntry::new(
                        logical_path,
                        slot.active.kind,
                        locale_tag,
                        &shadowed.variant_path,
                        shadowed.origin.clone(),
                        shadowed.blake3_hex.clone(),
                        shadowed.byte_size,
                    )?;
                    builder = builder.add_variant(entry);
                }
            }
        }
    }

    for entry in validated_upserts {
        if !normalized_removals.contains(&entry.logical_path) {
            builder = builder.add_variant(entry);
        }
    }

    Ok(builder.build()?)
}

fn resolve_asset_from_state(
    catalog: &I18nAssetVariantCatalog,
    fallback_chain: &[String],
    constraints: VariantConstraintProfile,
    policy: &I18nVariantRuntimePolicy,
    constraint_rules: &BTreeMap<String, VariantConstraintRule>,
    runtime_overrides: &BTreeMap<(String, String), I18nVariantRuntimeOverride>,
    logical_path: &str,
) -> Result<I18nVariantResolutionOutcome, I18nVariantRuntimeBridgeError> {
    let normalized_path = validate_variant_virtual_path(logical_path)?;
    if fallback_chain.is_empty() {
        return Err(I18nVariantRuntimeBridgeError::EmptyFallbackChain);
    }

    let primary_lang = primary_language_subtag(&fallback_chain[0]);
    for (depth, candidate_locale) in fallback_chain.iter().enumerate() {
        if !locale_allowed_by_policy(policy.variant_policy, depth, candidate_locale, primary_lang) {
            continue;
        }
        if let Some(override_entry) =
            runtime_overrides.get(&(normalized_path.clone(), candidate_locale.clone()))
        {
            let used_fallback = depth > 0;
            let hit_default_locale = used_fallback && *candidate_locale == catalog.default_locale;
            let mut outcome = I18nVariantResolutionOutcome {
                logical_path: normalized_path,
                kind: override_entry.kind,
                requested_chain: fallback_chain.to_vec(),
                matched_locale: candidate_locale.clone(),
                variant_path: override_entry.variant_path.clone(),
                used_fallback,
                fallback_depth: depth,
                hit_default_locale,
                platform: constraints.platform,
                quality: constraints.quality,
                matched_rule_id: None,
                used_runtime_override: true,
                origin_mount_id: String::from("runtime.override"),
                blake3_hex: override_entry.blake3_hex.clone(),
                byte_size: override_entry.byte_size,
                resolution_digest_blake3: [0_u8; 32],
            };
            outcome.resolution_digest_blake3 = outcome.compute_digest_blake3();
            return Ok(outcome);
        }
    }

    let chain_refs: Vec<&str> = fallback_chain.iter().map(String::as_str).collect();
    let base_res = I18nAssetVariantResolver::new(catalog).resolve(
        &normalized_path,
        &chain_refs,
        policy.variant_policy,
    )?;

    let matched_rule = select_best_constraint_rule(
        constraint_rules,
        &normalized_path,
        &base_res.matched_locale,
        constraints,
    );

    let (variant_path, blake3_hex, byte_size, matched_rule_id) = match matched_rule {
        Some(rule) => (
            rule.variant_path.clone(),
            rule.blake3_hex.clone(),
            rule.byte_size,
            Some(rule.rule_id.clone()),
        ),
        None => (
            base_res.variant_path,
            base_res.blake3_hex,
            base_res.byte_size,
            None,
        ),
    };

    let mut outcome = I18nVariantResolutionOutcome {
        logical_path: base_res.logical_path,
        kind: base_res.kind,
        requested_chain: base_res.requested_chain,
        matched_locale: base_res.matched_locale,
        variant_path,
        used_fallback: base_res.used_fallback,
        fallback_depth: base_res.fallback_depth,
        hit_default_locale: base_res.hit_default_locale,
        platform: constraints.platform,
        quality: constraints.quality,
        matched_rule_id,
        used_runtime_override: false,
        origin_mount_id: base_res.origin.mount_id,
        blake3_hex,
        byte_size,
        resolution_digest_blake3: [0_u8; 32],
    };
    outcome.resolution_digest_blake3 = outcome.compute_digest_blake3();
    Ok(outcome)
}

fn select_best_constraint_rule<'a>(
    rules: &'a BTreeMap<String, VariantConstraintRule>,
    logical_path: &str,
    matched_locale: &str,
    constraints: VariantConstraintProfile,
) -> Option<&'a VariantConstraintRule> {
    let mut best: Option<&'a VariantConstraintRule> = None;
    for rule in rules.values() {
        if !rule.matches(logical_path, matched_locale, constraints) {
            continue;
        }
        match best {
            None => best = Some(rule),
            Some(current) => {
                let cmp = rule
                    .specificity_rank()
                    .cmp(&current.specificity_rank())
                    .then_with(|| current.rule_id.cmp(&rule.rule_id));
                if cmp.is_gt() {
                    best = Some(rule);
                }
            }
        }
    }
    best
}

fn locale_allowed_by_policy(
    policy: AssetVariantPolicy,
    depth: usize,
    candidate_locale: &str,
    primary_lang: &str,
) -> bool {
    match policy {
        AssetVariantPolicy::AllowFallback => true,
        AssetVariantPolicy::RequireExactLocale => depth == 0,
        AssetVariantPolicy::RequireLanguageMatch => {
            primary_language_subtag(candidate_locale) == primary_lang
        }
    }
}

fn primary_language_subtag(normalized_locale: &str) -> &str {
    normalized_locale
        .split('-')
        .next()
        .unwrap_or(normalized_locale)
}

fn compute_resolution_diffs(
    before: &BTreeMap<String, I18nVariantResolutionOutcome>,
    after: &BTreeMap<String, I18nVariantResolutionOutcome>,
    after_missing: &[String],
) -> (Vec<I18nVariantAssetDiff>, usize, usize, usize) {
    let missing_set: BTreeSet<&str> = after_missing.iter().map(String::as_str).collect();
    let mut all_paths = BTreeSet::new();
    for path in before.keys() {
        all_paths.insert(path.as_str());
    }
    for path in after.keys() {
        all_paths.insert(path.as_str());
    }
    for path in after_missing {
        all_paths.insert(path.as_str());
    }

    let mut diffs = Vec::new();
    let mut unchanged_count = 0usize;
    let mut newly_missing_count = 0usize;
    let mut fallback_hit_count = 0usize;

    for path in all_paths {
        let prev = before.get(path);
        let curr = after.get(path);
        if let Some(c) = curr
            && c.used_fallback
        {
            fallback_hit_count += 1;
        }
        match (prev, curr) {
            (Some(p), Some(c)) => {
                if p.variant_path == c.variant_path
                    && p.matched_locale == c.matched_locale
                    && p.blake3_hex == c.blake3_hex
                    && p.matched_rule_id == c.matched_rule_id
                    && p.used_runtime_override == c.used_runtime_override
                {
                    unchanged_count += 1;
                } else {
                    diffs.push(I18nVariantAssetDiff {
                        logical_path: path.to_owned(),
                        status: I18nVariantAssetDiffStatus::Updated,
                        previous_variant_path: Some(p.variant_path.clone()),
                        current_variant_path: Some(c.variant_path.clone()),
                        previous_locale: Some(p.matched_locale.clone()),
                        current_locale: Some(c.matched_locale.clone()),
                        previous_blake3_hex: Some(p.blake3_hex.clone()),
                        current_blake3_hex: Some(c.blake3_hex.clone()),
                    });
                }
            }
            (None, Some(c)) => {
                diffs.push(I18nVariantAssetDiff {
                    logical_path: path.to_owned(),
                    status: I18nVariantAssetDiffStatus::Added,
                    previous_variant_path: None,
                    current_variant_path: Some(c.variant_path.clone()),
                    previous_locale: None,
                    current_locale: Some(c.matched_locale.clone()),
                    previous_blake3_hex: None,
                    current_blake3_hex: Some(c.blake3_hex.clone()),
                });
            }
            (Some(p), None) => {
                let status = if missing_set.contains(path) {
                    newly_missing_count += 1;
                    I18nVariantAssetDiffStatus::BecameMissing
                } else {
                    I18nVariantAssetDiffStatus::Removed
                };
                diffs.push(I18nVariantAssetDiff {
                    logical_path: path.to_owned(),
                    status,
                    previous_variant_path: Some(p.variant_path.clone()),
                    current_variant_path: None,
                    previous_locale: Some(p.matched_locale.clone()),
                    current_locale: None,
                    previous_blake3_hex: Some(p.blake3_hex.clone()),
                    current_blake3_hex: None,
                });
            }
            (None, None) => {
                if missing_set.contains(path) {
                    newly_missing_count += 1;
                    diffs.push(I18nVariantAssetDiff {
                        logical_path: path.to_owned(),
                        status: I18nVariantAssetDiffStatus::BecameMissing,
                        previous_variant_path: None,
                        current_variant_path: None,
                        previous_locale: None,
                        current_locale: None,
                        previous_blake3_hex: None,
                        current_blake3_hex: None,
                    });
                }
            }
        }
    }

    (
        diffs,
        unchanged_count,
        newly_missing_count,
        fallback_hit_count,
    )
}

fn check_size_limit(bytes: usize) -> Result<(), I18nVariantRuntimeBridgeError> {
    if bytes > MAX_SERIALIZED_BYTES {
        return Err(I18nVariantRuntimeBridgeError::SizeLimitExceeded {
            bytes,
            max_bytes: MAX_SERIALIZED_BYTES,
        });
    }
    Ok(())
}

fn parse_err(format: &'static str, message: String) -> I18nVariantRuntimeBridgeError {
    I18nVariantRuntimeBridgeError::Deserialize { format, message }
}

fn asset_variant_kind_tag(kind: AssetVariantKind) -> u8 {
    match kind {
        AssetVariantKind::Texture => 1,
        AssetVariantKind::Audio => 2,
        AssetVariantKind::Layout => 3,
        AssetVariantKind::Narrative => 4,
        AssetVariantKind::Subtitle => 5,
    }
}

fn parse_asset_variant_kind(raw: &str) -> Result<AssetVariantKind, I18nVariantRuntimeBridgeError> {
    match raw {
        "Texture" => Ok(AssetVariantKind::Texture),
        "Audio" => Ok(AssetVariantKind::Audio),
        "Layout" => Ok(AssetVariantKind::Layout),
        "Narrative" => Ok(AssetVariantKind::Narrative),
        "Subtitle" => Ok(AssetVariantKind::Subtitle),
        other => Err(parse_err(
            "enum",
            format!("unknown AssetVariantKind `{other}`"),
        )),
    }
}

fn asset_variant_policy_tag(policy: AssetVariantPolicy) -> u8 {
    match policy {
        AssetVariantPolicy::AllowFallback => 0,
        AssetVariantPolicy::RequireExactLocale => 1,
        AssetVariantPolicy::RequireLanguageMatch => 2,
    }
}

fn parse_asset_variant_policy(
    raw: &str,
) -> Result<AssetVariantPolicy, I18nVariantRuntimeBridgeError> {
    match raw {
        "AllowFallback" => Ok(AssetVariantPolicy::AllowFallback),
        "RequireExactLocale" => Ok(AssetVariantPolicy::RequireExactLocale),
        "RequireLanguageMatch" => Ok(AssetVariantPolicy::RequireLanguageMatch),
        other => Err(parse_err(
            "enum",
            format!("unknown AssetVariantPolicy `{other}`"),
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

fn hash_policy(hasher: &mut Blake3Hasher, policy: &I18nVariantRuntimePolicy) {
    hasher.write_bytes(&[asset_variant_policy_tag(policy.variant_policy)]);
    hasher.write_bool(policy.reject_catalog_with_audit_errors);
    hasher.write_bool(policy.treat_default_fallback_as_error);
    hasher.write_bool(policy.record_fallback_diagnostics);
    hasher.write_u64(policy.max_history_len as u64);
    hasher.write_u64(policy.max_diagnostics_len as u64);
}

fn hash_constraint_rule(hasher: &mut Blake3Hasher, rule: &VariantConstraintRule) {
    hasher.write_str(&rule.rule_id);
    hasher.write_str(&rule.logical_path);
    hash_opt_str(hasher, rule.locale_tag.as_deref());
    match rule.platform {
        Some(p) => {
            hasher.write_bool(true);
            hasher.write_bytes(&[p.tag()]);
        }
        None => hasher.write_bool(false),
    }
    match rule.min_quality {
        Some(q) => {
            hasher.write_bool(true);
            hasher.write_bytes(&[q.rank()]);
        }
        None => hasher.write_bool(false),
    }
    match rule.max_quality {
        Some(q) => {
            hasher.write_bool(true);
            hasher.write_bytes(&[q.rank()]);
        }
        None => hasher.write_bool(false),
    }
    hasher.write_i32(rule.priority);
    hasher.write_str(&rule.variant_path);
    hasher.write_str(&rule.blake3_hex);
    hasher.write_u64(rule.byte_size);
}

fn hash_runtime_override(hasher: &mut Blake3Hasher, entry: &I18nVariantRuntimeOverride) {
    hasher.write_str(&entry.logical_path);
    hasher.write_bytes(&[asset_variant_kind_tag(entry.kind)]);
    hasher.write_str(&entry.locale_tag);
    hasher.write_str(&entry.variant_path);
    hasher.write_str(&entry.blake3_hex);
    hasher.write_u64(entry.byte_size);
    hasher.write_str(&entry.reason);
}

fn hash_resolution_fields(hasher: &mut Blake3Hasher, outcome: &I18nVariantResolutionOutcome) {
    hasher.write_str(&outcome.logical_path);
    hasher.write_bytes(&[asset_variant_kind_tag(outcome.kind)]);
    hasher.write_u64(outcome.requested_chain.len() as u64);
    for loc in &outcome.requested_chain {
        hasher.write_str(loc);
    }
    hasher.write_str(&outcome.matched_locale);
    hasher.write_str(&outcome.variant_path);
    hasher.write_bool(outcome.used_fallback);
    hasher.write_u64(outcome.fallback_depth as u64);
    hasher.write_bool(outcome.hit_default_locale);
    hasher.write_bytes(&[outcome.platform.tag(), outcome.quality.rank()]);
    hash_opt_str(hasher, outcome.matched_rule_id.as_deref());
    hasher.write_bool(outcome.used_runtime_override);
    hasher.write_str(&outcome.origin_mount_id);
    hasher.write_str(&outcome.blake3_hex);
    hasher.write_u64(outcome.byte_size);
}

fn hash_stats(hasher: &mut Blake3Hasher, stats: &I18nVariantRuntimeStats) {
    hasher.write_u64(stats.total_resolutions);
    hasher.write_u64(stats.exact_hits);
    hasher.write_u64(stats.fallback_hits);
    hasher.write_u64(stats.default_fallback_hits);
    hasher.write_u64(stats.constraint_rule_hits);
    hasher.write_u64(stats.runtime_override_hits);
    hasher.write_u64(stats.missing_hits);
    hasher.write_u64(stats.locale_switch_count);
    hasher.write_u64(stats.catalog_update_count);
    hasher.write_u64(stats.rejected_update_count);
}

fn hash_history_entry(hasher: &mut Blake3Hasher, entry: &I18nVariantHistoryEntry) {
    hasher.write_u64(entry.change_sequence);
    hasher.write_u64(entry.runtime_generation);
    hasher.write_bytes(&[entry.change_kind.tag()]);
    hasher.write_str(&entry.active_locale);
    hasher.write_u64(entry.changed_asset_count as u64);
    hasher.write_str(&entry.state_digest_hex);
}

fn hash_diagnostic_entry(hasher: &mut Blake3Hasher, diag: &I18nVariantDiagnosticEntry) {
    hasher.write_u64(diag.sequence);
    hasher.write_bytes(&[diag.severity.tag(), diag.kind.tag()]);
    hash_opt_str(hasher, diag.logical_path.as_deref());
    hash_opt_str(hasher, diag.locale_tag.as_deref());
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

    fn write_i32(&mut self, value: i32) {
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

fn write_change_report_ron(out: &mut String, report: &I18nVariantChangeReport) {
    out.push_str("I18nVariantChangeReport(\n");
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
    out.push_str(",\n    fallback_chain: ");
    write_ron_string_list(out, &report.fallback_chain, 1);
    out.push_str(",\n    constraints: VariantConstraintProfile(\n");
    out.push_str("        platform: ");
    write_escaped_string(out, report.constraints.platform.as_str());
    out.push_str(",\n        quality: ");
    write_escaped_string(out, report.constraints.quality.as_str());
    out.push_str(",\n    ),\n    before_state_digest_hex: ");
    write_escaped_string(out, &report.before_state_digest_hex);
    out.push_str(",\n    after_state_digest_hex: ");
    write_escaped_string(out, &report.after_state_digest_hex);
    out.push_str(",\n    changed_assets: ");
    if report.changed_assets.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for diff in &report.changed_assets {
            out.push_str("        I18nVariantAssetDiff(\n");
            out.push_str("            logical_path: ");
            write_escaped_string(out, &diff.logical_path);
            out.push_str(",\n            status: ");
            write_escaped_string(out, diff.status.as_str());
            out.push_str(",\n            previous_variant_path: ");
            write_ron_opt_str(out, diff.previous_variant_path.as_deref());
            out.push_str(",\n            current_variant_path: ");
            write_ron_opt_str(out, diff.current_variant_path.as_deref());
            out.push_str(",\n            previous_locale: ");
            write_ron_opt_str(out, diff.previous_locale.as_deref());
            out.push_str(",\n            current_locale: ");
            write_ron_opt_str(out, diff.current_locale.as_deref());
            out.push_str(",\n            previous_blake3_hex: ");
            write_ron_opt_str(out, diff.previous_blake3_hex.as_deref());
            out.push_str(",\n            current_blake3_hex: ");
            write_ron_opt_str(out, diff.current_blake3_hex.as_deref());
            out.push_str(",\n        ),\n");
        }
        out.push_str("    ],\n");
    }
    let _ = writeln!(out, "    unchanged_count: {},", report.unchanged_count);
    let _ = writeln!(
        out,
        "    newly_missing_count: {},",
        report.newly_missing_count
    );
    let _ = writeln!(
        out,
        "    fallback_hit_count: {},",
        report.fallback_hit_count
    );
    let _ = writeln!(out, "    audit_error_count: {},", report.audit_error_count);
    let _ = writeln!(
        out,
        "    audit_warning_count: {},",
        report.audit_warning_count
    );
    out.push_str("    report_digest_blake3: \"");
    write_lower_hex_into(out, &report.report_digest_blake3);
    out.push_str("\",\n)\n");
}

fn write_resolution_ron(out: &mut String, outcome: &I18nVariantResolutionOutcome, depth: usize) {
    out.push_str("I18nVariantResolutionOutcome(\n");
    write_ron_indent(out, depth + 1);
    out.push_str("logical_path: ");
    write_escaped_string(out, &outcome.logical_path);
    out.push_str(",\n");
    write_ron_indent(out, depth + 1);
    out.push_str("kind: ");
    write_escaped_string(out, outcome.kind.as_str());
    out.push_str(",\n");
    write_ron_indent(out, depth + 1);
    out.push_str("requested_chain: ");
    write_ron_string_list(out, &outcome.requested_chain, depth + 1);
    out.push_str(",\n");
    write_ron_indent(out, depth + 1);
    out.push_str("matched_locale: ");
    write_escaped_string(out, &outcome.matched_locale);
    out.push_str(",\n");
    write_ron_indent(out, depth + 1);
    out.push_str("variant_path: ");
    write_escaped_string(out, &outcome.variant_path);
    out.push_str(",\n");
    write_ron_indent(out, depth + 1);
    let _ = writeln!(out, "used_fallback: {},", outcome.used_fallback);
    write_ron_indent(out, depth + 1);
    let _ = writeln!(out, "fallback_depth: {},", outcome.fallback_depth);
    write_ron_indent(out, depth + 1);
    let _ = writeln!(out, "hit_default_locale: {},", outcome.hit_default_locale);
    write_ron_indent(out, depth + 1);
    out.push_str("platform: ");
    write_escaped_string(out, outcome.platform.as_str());
    out.push_str(",\n");
    write_ron_indent(out, depth + 1);
    out.push_str("quality: ");
    write_escaped_string(out, outcome.quality.as_str());
    out.push_str(",\n");
    write_ron_indent(out, depth + 1);
    out.push_str("matched_rule_id: ");
    write_ron_opt_str(out, outcome.matched_rule_id.as_deref());
    out.push_str(",\n");
    write_ron_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "used_runtime_override: {},",
        outcome.used_runtime_override
    );
    write_ron_indent(out, depth + 1);
    out.push_str("origin_mount_id: ");
    write_escaped_string(out, &outcome.origin_mount_id);
    out.push_str(",\n");
    write_ron_indent(out, depth + 1);
    out.push_str("blake3_hex: ");
    write_escaped_string(out, &outcome.blake3_hex);
    out.push_str(",\n");
    write_ron_indent(out, depth + 1);
    let _ = writeln!(out, "byte_size: {},", outcome.byte_size);
    write_ron_indent(out, depth + 1);
    out.push_str("resolution_digest_blake3: \"");
    write_lower_hex_into(out, &outcome.resolution_digest_blake3);
    out.push_str("\",\n");
    write_ron_indent(out, depth);
    out.push(')');
}

fn write_snapshot_ron(out: &mut String, snapshot: &I18nVariantRuntimeSnapshot) {
    out.push_str("I18nVariantRuntimeSnapshot(\n");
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
    out.push_str(",\n    fallback_chain: ");
    write_ron_string_list(out, &snapshot.fallback_chain, 1);
    out.push_str(",\n    constraints: VariantConstraintProfile(\n");
    out.push_str("        platform: ");
    write_escaped_string(out, snapshot.constraints.platform.as_str());
    out.push_str(",\n        quality: ");
    write_escaped_string(out, snapshot.constraints.quality.as_str());
    out.push_str(",\n    ),\n    policy: I18nVariantRuntimePolicy(\n");
    out.push_str("        variant_policy: ");
    write_escaped_string(out, snapshot.policy.variant_policy.as_str());
    let _ = writeln!(
        out,
        ",\n        reject_catalog_with_audit_errors: {},",
        snapshot.policy.reject_catalog_with_audit_errors
    );
    let _ = writeln!(
        out,
        "        treat_default_fallback_as_error: {},",
        snapshot.policy.treat_default_fallback_as_error
    );
    let _ = writeln!(
        out,
        "        record_fallback_diagnostics: {},",
        snapshot.policy.record_fallback_diagnostics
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
    out.push_str("    ),\n    catalog_digest_hex: ");
    write_escaped_string(out, &snapshot.catalog_digest_hex);
    out.push_str(",\n    default_locale: ");
    write_escaped_string(out, &snapshot.default_locale);
    let _ = writeln!(
        out,
        ",\n    registered_asset_count: {},",
        snapshot.registered_asset_count
    );

    out.push_str("    constraint_rules: ");
    if snapshot.constraint_rules.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for rule in &snapshot.constraint_rules {
            out.push_str("        VariantConstraintRule(\n");
            out.push_str("            rule_id: ");
            write_escaped_string(out, &rule.rule_id);
            out.push_str(",\n            logical_path: ");
            write_escaped_string(out, &rule.logical_path);
            out.push_str(",\n            locale_tag: ");
            write_ron_opt_str(out, rule.locale_tag.as_deref());
            out.push_str(",\n            platform: ");
            write_ron_opt_str(out, rule.platform.map(VariantPlatformProfile::as_str));
            out.push_str(",\n            min_quality: ");
            write_ron_opt_str(out, rule.min_quality.map(VariantQualityTier::as_str));
            out.push_str(",\n            max_quality: ");
            write_ron_opt_str(out, rule.max_quality.map(VariantQualityTier::as_str));
            let _ = writeln!(out, ",\n            priority: {},", rule.priority);
            out.push_str("            variant_path: ");
            write_escaped_string(out, &rule.variant_path);
            out.push_str(",\n            blake3_hex: ");
            write_escaped_string(out, &rule.blake3_hex);
            let _ = writeln!(out, ",\n            byte_size: {},", rule.byte_size);
            out.push_str("        ),\n");
        }
        out.push_str("    ],\n");
    }

    out.push_str("    runtime_overrides: ");
    if snapshot.runtime_overrides.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for entry in &snapshot.runtime_overrides {
            out.push_str("        I18nVariantRuntimeOverride(\n");
            out.push_str("            logical_path: ");
            write_escaped_string(out, &entry.logical_path);
            out.push_str(",\n            kind: ");
            write_escaped_string(out, entry.kind.as_str());
            out.push_str(",\n            locale_tag: ");
            write_escaped_string(out, &entry.locale_tag);
            out.push_str(",\n            variant_path: ");
            write_escaped_string(out, &entry.variant_path);
            out.push_str(",\n            blake3_hex: ");
            write_escaped_string(out, &entry.blake3_hex);
            let _ = writeln!(out, ",\n            byte_size: {},", entry.byte_size);
            out.push_str("            reason: ");
            write_escaped_string(out, &entry.reason);
            out.push_str(",\n        ),\n");
        }
        out.push_str("    ],\n");
    }

    out.push_str("    resolved_assets: ");
    if snapshot.resolved_assets.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (path, outcome) in &snapshot.resolved_assets {
            out.push_str("        ");
            write_escaped_string(out, path);
            out.push_str(": ");
            write_resolution_ron(out, outcome, 2);
            out.push_str(",\n");
        }
        out.push_str("    },\n");
    }

    out.push_str("    missing_assets: ");
    write_ron_string_list(out, &snapshot.missing_assets, 1);
    out.push_str(",\n    stats: I18nVariantRuntimeStats(\n");
    let _ = writeln!(
        out,
        "        total_resolutions: {},",
        snapshot.stats.total_resolutions
    );
    let _ = writeln!(out, "        exact_hits: {},", snapshot.stats.exact_hits);
    let _ = writeln!(
        out,
        "        fallback_hits: {},",
        snapshot.stats.fallback_hits
    );
    let _ = writeln!(
        out,
        "        default_fallback_hits: {},",
        snapshot.stats.default_fallback_hits
    );
    let _ = writeln!(
        out,
        "        constraint_rule_hits: {},",
        snapshot.stats.constraint_rule_hits
    );
    let _ = writeln!(
        out,
        "        runtime_override_hits: {},",
        snapshot.stats.runtime_override_hits
    );
    let _ = writeln!(
        out,
        "        missing_hits: {},",
        snapshot.stats.missing_hits
    );
    let _ = writeln!(
        out,
        "        locale_switch_count: {},",
        snapshot.stats.locale_switch_count
    );
    let _ = writeln!(
        out,
        "        catalog_update_count: {},",
        snapshot.stats.catalog_update_count
    );
    let _ = writeln!(
        out,
        "        rejected_update_count: {},",
        snapshot.stats.rejected_update_count
    );
    out.push_str("    ),\n    history: ");
    if snapshot.history.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for item in &snapshot.history {
            out.push_str("        I18nVariantHistoryEntry(\n");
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
            let _ = writeln!(
                out,
                ",\n            changed_asset_count: {},",
                item.changed_asset_count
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
            out.push_str("        I18nVariantDiagnosticEntry(\n");
            let _ = writeln!(out, "            sequence: {},", diag.sequence);
            out.push_str("            severity: ");
            write_escaped_string(out, diag.severity.as_str());
            out.push_str(",\n            kind: ");
            write_escaped_string(out, diag.kind.as_str());
            out.push_str(",\n            logical_path: ");
            write_ron_opt_str(out, diag.logical_path.as_deref());
            out.push_str(",\n            locale_tag: ");
            write_ron_opt_str(out, diag.locale_tag.as_deref());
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

fn write_change_report_json(writer: &mut JsonWriter<'_>, report: &I18nVariantChangeReport) {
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
    writer.field("fallback_chain", false);
    writer.begin_array();
    for (idx, loc) in report.fallback_chain.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(loc);
    }
    writer.end_array(report.fallback_chain.is_empty());
    writer.field("constraints", false);
    writer.begin_object();
    writer.field("platform", true);
    writer.write_str(report.constraints.platform.as_str());
    writer.field("quality", false);
    writer.write_str(report.constraints.quality.as_str());
    writer.end_object(false);
    writer.field("before_state_digest_hex", false);
    writer.write_str(&report.before_state_digest_hex);
    writer.field("after_state_digest_hex", false);
    writer.write_str(&report.after_state_digest_hex);
    writer.field("changed_assets", false);
    writer.begin_array();
    for (idx, diff) in report.changed_assets.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("logical_path", true);
        writer.write_str(&diff.logical_path);
        writer.field("status", false);
        writer.write_str(diff.status.as_str());
        writer.field("previous_variant_path", false);
        writer.write_opt_str(diff.previous_variant_path.as_deref());
        writer.field("current_variant_path", false);
        writer.write_opt_str(diff.current_variant_path.as_deref());
        writer.field("previous_locale", false);
        writer.write_opt_str(diff.previous_locale.as_deref());
        writer.field("current_locale", false);
        writer.write_opt_str(diff.current_locale.as_deref());
        writer.field("previous_blake3_hex", false);
        writer.write_opt_str(diff.previous_blake3_hex.as_deref());
        writer.field("current_blake3_hex", false);
        writer.write_opt_str(diff.current_blake3_hex.as_deref());
        writer.end_object(false);
    }
    writer.end_array(report.changed_assets.is_empty());
    writer.field("unchanged_count", false);
    writer.write_usize(report.unchanged_count);
    writer.field("newly_missing_count", false);
    writer.write_usize(report.newly_missing_count);
    writer.field("fallback_hit_count", false);
    writer.write_usize(report.fallback_hit_count);
    writer.field("audit_error_count", false);
    writer.write_usize(report.audit_error_count);
    writer.field("audit_warning_count", false);
    writer.write_usize(report.audit_warning_count);
    writer.field("report_digest_blake3", false);
    writer.write_hex32(&report.report_digest_blake3);
    writer.end_object(false);
}

fn write_resolution_json(writer: &mut JsonWriter<'_>, outcome: &I18nVariantResolutionOutcome) {
    writer.begin_object();
    writer.field("logical_path", true);
    writer.write_str(&outcome.logical_path);
    writer.field("kind", false);
    writer.write_str(outcome.kind.as_str());
    writer.field("requested_chain", false);
    writer.begin_array();
    for (idx, loc) in outcome.requested_chain.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(loc);
    }
    writer.end_array(outcome.requested_chain.is_empty());
    writer.field("matched_locale", false);
    writer.write_str(&outcome.matched_locale);
    writer.field("variant_path", false);
    writer.write_str(&outcome.variant_path);
    writer.field("used_fallback", false);
    writer.write_bool(outcome.used_fallback);
    writer.field("fallback_depth", false);
    writer.write_usize(outcome.fallback_depth);
    writer.field("hit_default_locale", false);
    writer.write_bool(outcome.hit_default_locale);
    writer.field("platform", false);
    writer.write_str(outcome.platform.as_str());
    writer.field("quality", false);
    writer.write_str(outcome.quality.as_str());
    writer.field("matched_rule_id", false);
    writer.write_opt_str(outcome.matched_rule_id.as_deref());
    writer.field("used_runtime_override", false);
    writer.write_bool(outcome.used_runtime_override);
    writer.field("origin_mount_id", false);
    writer.write_str(&outcome.origin_mount_id);
    writer.field("blake3_hex", false);
    writer.write_str(&outcome.blake3_hex);
    writer.field("byte_size", false);
    writer.write_u64(outcome.byte_size);
    writer.field("resolution_digest_blake3", false);
    writer.write_hex32(&outcome.resolution_digest_blake3);
    writer.end_object(false);
}

fn write_snapshot_json(writer: &mut JsonWriter<'_>, snapshot: &I18nVariantRuntimeSnapshot) {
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
    writer.field("fallback_chain", false);
    writer.begin_array();
    for (idx, loc) in snapshot.fallback_chain.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(loc);
    }
    writer.end_array(snapshot.fallback_chain.is_empty());
    writer.field("constraints", false);
    writer.begin_object();
    writer.field("platform", true);
    writer.write_str(snapshot.constraints.platform.as_str());
    writer.field("quality", false);
    writer.write_str(snapshot.constraints.quality.as_str());
    writer.end_object(false);
    writer.field("policy", false);
    writer.begin_object();
    writer.field("variant_policy", true);
    writer.write_str(snapshot.policy.variant_policy.as_str());
    writer.field("reject_catalog_with_audit_errors", false);
    writer.write_bool(snapshot.policy.reject_catalog_with_audit_errors);
    writer.field("treat_default_fallback_as_error", false);
    writer.write_bool(snapshot.policy.treat_default_fallback_as_error);
    writer.field("record_fallback_diagnostics", false);
    writer.write_bool(snapshot.policy.record_fallback_diagnostics);
    writer.field("max_history_len", false);
    writer.write_usize(snapshot.policy.max_history_len);
    writer.field("max_diagnostics_len", false);
    writer.write_usize(snapshot.policy.max_diagnostics_len);
    writer.end_object(false);
    writer.field("catalog_digest_hex", false);
    writer.write_str(&snapshot.catalog_digest_hex);
    writer.field("default_locale", false);
    writer.write_str(&snapshot.default_locale);
    writer.field("registered_asset_count", false);
    writer.write_usize(snapshot.registered_asset_count);

    writer.field("constraint_rules", false);
    writer.begin_array();
    for (idx, rule) in snapshot.constraint_rules.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("rule_id", true);
        writer.write_str(&rule.rule_id);
        writer.field("logical_path", false);
        writer.write_str(&rule.logical_path);
        writer.field("locale_tag", false);
        writer.write_opt_str(rule.locale_tag.as_deref());
        writer.field("platform", false);
        writer.write_opt_str(rule.platform.map(VariantPlatformProfile::as_str));
        writer.field("min_quality", false);
        writer.write_opt_str(rule.min_quality.map(VariantQualityTier::as_str));
        writer.field("max_quality", false);
        writer.write_opt_str(rule.max_quality.map(VariantQualityTier::as_str));
        writer.field("priority", false);
        writer.write_i32(rule.priority);
        writer.field("variant_path", false);
        writer.write_str(&rule.variant_path);
        writer.field("blake3_hex", false);
        writer.write_str(&rule.blake3_hex);
        writer.field("byte_size", false);
        writer.write_u64(rule.byte_size);
        writer.end_object(false);
    }
    writer.end_array(snapshot.constraint_rules.is_empty());

    writer.field("runtime_overrides", false);
    writer.begin_array();
    for (idx, entry) in snapshot.runtime_overrides.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("logical_path", true);
        writer.write_str(&entry.logical_path);
        writer.field("kind", false);
        writer.write_str(entry.kind.as_str());
        writer.field("locale_tag", false);
        writer.write_str(&entry.locale_tag);
        writer.field("variant_path", false);
        writer.write_str(&entry.variant_path);
        writer.field("blake3_hex", false);
        writer.write_str(&entry.blake3_hex);
        writer.field("byte_size", false);
        writer.write_u64(entry.byte_size);
        writer.field("reason", false);
        writer.write_str(&entry.reason);
        writer.end_object(false);
    }
    writer.end_array(snapshot.runtime_overrides.is_empty());

    writer.field("resolved_assets", false);
    writer.begin_object();
    for (idx, (path, outcome)) in snapshot.resolved_assets.iter().enumerate() {
        writer.field(path, idx == 0);
        write_resolution_json(writer, outcome);
    }
    writer.end_object(snapshot.resolved_assets.is_empty());

    writer.field("missing_assets", false);
    writer.begin_array();
    for (idx, path) in snapshot.missing_assets.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(path);
    }
    writer.end_array(snapshot.missing_assets.is_empty());

    writer.field("stats", false);
    writer.begin_object();
    writer.field("total_resolutions", true);
    writer.write_u64(snapshot.stats.total_resolutions);
    writer.field("exact_hits", false);
    writer.write_u64(snapshot.stats.exact_hits);
    writer.field("fallback_hits", false);
    writer.write_u64(snapshot.stats.fallback_hits);
    writer.field("default_fallback_hits", false);
    writer.write_u64(snapshot.stats.default_fallback_hits);
    writer.field("constraint_rule_hits", false);
    writer.write_u64(snapshot.stats.constraint_rule_hits);
    writer.field("runtime_override_hits", false);
    writer.write_u64(snapshot.stats.runtime_override_hits);
    writer.field("missing_hits", false);
    writer.write_u64(snapshot.stats.missing_hits);
    writer.field("locale_switch_count", false);
    writer.write_u64(snapshot.stats.locale_switch_count);
    writer.field("catalog_update_count", false);
    writer.write_u64(snapshot.stats.catalog_update_count);
    writer.field("rejected_update_count", false);
    writer.write_u64(snapshot.stats.rejected_update_count);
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
        writer.field("changed_asset_count", false);
        writer.write_usize(item.changed_asset_count);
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
        writer.field("logical_path", false);
        writer.write_opt_str(diag.logical_path.as_deref());
        writer.field("locale_tag", false);
        writer.write_opt_str(diag.locale_tag.as_deref());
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

    fn parse_value(&mut self) -> Result<ParsedValue, I18nVariantRuntimeBridgeError> {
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
            Some(b'"') => self.parse_string().map(ParsedValue::Str),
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
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            Some(ch) => Err(parse_err(
                "JSON",
                format!("unexpected token `{}` at byte {}", ch as char, self.pos),
            )),
            None => Err(parse_err("JSON", String::from("unexpected end of input"))),
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), I18nVariantRuntimeBridgeError> {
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

    fn parse_object(&mut self) -> Result<ParsedValue, I18nVariantRuntimeBridgeError> {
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
            let key = self.parse_string()?;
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

    fn parse_array(&mut self) -> Result<ParsedValue, I18nVariantRuntimeBridgeError> {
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

    fn parse_string(&mut self) -> Result<String, I18nVariantRuntimeBridgeError> {
        parse_quoted_string(self.bytes, &mut self.pos, "JSON")
    }

    fn parse_int(&mut self) -> Result<ParsedValue, I18nVariantRuntimeBridgeError> {
        parse_signed_int(self.bytes, &mut self.pos, "JSON")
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

    fn parse_value(&mut self) -> Result<ParsedValue, I18nVariantRuntimeBridgeError> {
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

    fn parse_ident(&mut self) -> Result<String, I18nVariantRuntimeBridgeError> {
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

    fn parse_struct_body(&mut self) -> Result<ParsedValue, I18nVariantRuntimeBridgeError> {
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

    fn parse_brace_map(&mut self) -> Result<ParsedValue, I18nVariantRuntimeBridgeError> {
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

    fn parse_array(&mut self) -> Result<ParsedValue, I18nVariantRuntimeBridgeError> {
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
) -> Result<String, I18nVariantRuntimeBridgeError> {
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
) -> Result<ParsedValue, I18nVariantRuntimeBridgeError> {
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

fn parse_json_value(raw: &str) -> Result<ParsedValue, I18nVariantRuntimeBridgeError> {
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

fn parse_ron_value(raw: &str) -> Result<ParsedValue, I18nVariantRuntimeBridgeError> {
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
) -> Result<&'a BTreeMap<String, ParsedValue>, I18nVariantRuntimeBridgeError> {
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
) -> Result<(), I18nVariantRuntimeBridgeError> {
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
) -> Result<&'a ParsedValue, I18nVariantRuntimeBridgeError> {
    map.get(key)
        .ok_or_else(|| parse_err(format, format!("missing field `{key}` in {context}")))
}

fn expect_str<'a>(
    value: &'a ParsedValue,
    field: &str,
    format: &'static str,
) -> Result<&'a str, I18nVariantRuntimeBridgeError> {
    match value {
        ParsedValue::Str(s) => Ok(s.as_str()),
        _ => Err(parse_err(format, format!("expected string for `{field}`"))),
    }
}

fn expect_opt_str(
    value: &ParsedValue,
    field: &str,
    format: &'static str,
) -> Result<Option<String>, I18nVariantRuntimeBridgeError> {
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
) -> Result<bool, I18nVariantRuntimeBridgeError> {
    match value {
        ParsedValue::Bool(b) => Ok(*b),
        _ => Err(parse_err(format, format!("expected bool for `{field}`"))),
    }
}

fn expect_u32(
    value: &ParsedValue,
    field: &str,
    format: &'static str,
) -> Result<u32, I18nVariantRuntimeBridgeError> {
    match value {
        ParsedValue::Int(n) => {
            u32::try_from(*n).map_err(|_| parse_err(format, format!("invalid u32 for `{field}`")))
        }
        _ => Err(parse_err(format, format!("expected integer for `{field}`"))),
    }
}

fn expect_i32(
    value: &ParsedValue,
    field: &str,
    format: &'static str,
) -> Result<i32, I18nVariantRuntimeBridgeError> {
    match value {
        ParsedValue::Int(n) => {
            i32::try_from(*n).map_err(|_| parse_err(format, format!("invalid i32 for `{field}`")))
        }
        _ => Err(parse_err(format, format!("expected integer for `{field}`"))),
    }
}

fn expect_u64(
    value: &ParsedValue,
    field: &str,
    format: &'static str,
) -> Result<u64, I18nVariantRuntimeBridgeError> {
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
) -> Result<usize, I18nVariantRuntimeBridgeError> {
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
) -> Result<&'a [ParsedValue], I18nVariantRuntimeBridgeError> {
    match value {
        ParsedValue::Array(items) => Ok(items.as_slice()),
        _ => Err(parse_err(format, format!("expected array for `{field}`"))),
    }
}

fn expect_hex32(
    value: &ParsedValue,
    field: &str,
    format: &'static str,
) -> Result<[u8; 32], I18nVariantRuntimeBridgeError> {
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
) -> Result<Vec<String>, I18nVariantRuntimeBridgeError> {
    let arr = expect_array(value, field, format)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(expect_str(item, field, format)?.to_owned());
    }
    Ok(out)
}

fn decode_constraints(
    value: &ParsedValue,
    format: &'static str,
) -> Result<VariantConstraintProfile, I18nVariantRuntimeBridgeError> {
    let map = expect_map(value, "VariantConstraintProfile", format)?;
    check_allowed_fields(
        map,
        &["platform", "quality"],
        "VariantConstraintProfile",
        format,
    )?;
    let platform = VariantPlatformProfile::parse_str(expect_str(
        req_field(map, "platform", "VariantConstraintProfile", format)?,
        "platform",
        format,
    )?)?;
    let quality = VariantQualityTier::parse_str(expect_str(
        req_field(map, "quality", "VariantConstraintProfile", format)?,
        "quality",
        format,
    )?)?;
    Ok(VariantConstraintProfile { platform, quality })
}

fn decode_change_report_value(
    value: &ParsedValue,
    format: &'static str,
) -> Result<I18nVariantChangeReport, I18nVariantRuntimeBridgeError> {
    let map = expect_map(value, "I18nVariantChangeReport", format)?;
    check_allowed_fields(
        map,
        &[
            "schema_version",
            "change_sequence",
            "runtime_generation",
            "change_kind",
            "active_locale",
            "fallback_chain",
            "constraints",
            "before_state_digest_hex",
            "after_state_digest_hex",
            "changed_assets",
            "unchanged_count",
            "newly_missing_count",
            "fallback_hit_count",
            "audit_error_count",
            "audit_warning_count",
            "report_digest_blake3",
        ],
        "I18nVariantChangeReport",
        format,
    )?;

    let diffs_arr = expect_array(
        req_field(map, "changed_assets", "I18nVariantChangeReport", format)?,
        "changed_assets",
        format,
    )?;
    let mut changed_assets = Vec::with_capacity(diffs_arr.len());
    for item in diffs_arr {
        let dmap = expect_map(item, "I18nVariantAssetDiff", format)?;
        check_allowed_fields(
            dmap,
            &[
                "logical_path",
                "status",
                "previous_variant_path",
                "current_variant_path",
                "previous_locale",
                "current_locale",
                "previous_blake3_hex",
                "current_blake3_hex",
            ],
            "I18nVariantAssetDiff",
            format,
        )?;
        changed_assets.push(I18nVariantAssetDiff {
            logical_path: expect_str(
                req_field(dmap, "logical_path", "I18nVariantAssetDiff", format)?,
                "logical_path",
                format,
            )?
            .to_owned(),
            status: I18nVariantAssetDiffStatus::parse_str(expect_str(
                req_field(dmap, "status", "I18nVariantAssetDiff", format)?,
                "status",
                format,
            )?)?,
            previous_variant_path: expect_opt_str(
                req_field(
                    dmap,
                    "previous_variant_path",
                    "I18nVariantAssetDiff",
                    format,
                )?,
                "previous_variant_path",
                format,
            )?,
            current_variant_path: expect_opt_str(
                req_field(dmap, "current_variant_path", "I18nVariantAssetDiff", format)?,
                "current_variant_path",
                format,
            )?,
            previous_locale: expect_opt_str(
                req_field(dmap, "previous_locale", "I18nVariantAssetDiff", format)?,
                "previous_locale",
                format,
            )?,
            current_locale: expect_opt_str(
                req_field(dmap, "current_locale", "I18nVariantAssetDiff", format)?,
                "current_locale",
                format,
            )?,
            previous_blake3_hex: expect_opt_str(
                req_field(dmap, "previous_blake3_hex", "I18nVariantAssetDiff", format)?,
                "previous_blake3_hex",
                format,
            )?,
            current_blake3_hex: expect_opt_str(
                req_field(dmap, "current_blake3_hex", "I18nVariantAssetDiff", format)?,
                "current_blake3_hex",
                format,
            )?,
        });
    }

    Ok(I18nVariantChangeReport {
        schema_version: expect_u32(
            req_field(map, "schema_version", "I18nVariantChangeReport", format)?,
            "schema_version",
            format,
        )?,
        change_sequence: expect_u64(
            req_field(map, "change_sequence", "I18nVariantChangeReport", format)?,
            "change_sequence",
            format,
        )?,
        runtime_generation: expect_u64(
            req_field(map, "runtime_generation", "I18nVariantChangeReport", format)?,
            "runtime_generation",
            format,
        )?,
        change_kind: I18nVariantChangeKind::parse_str(expect_str(
            req_field(map, "change_kind", "I18nVariantChangeReport", format)?,
            "change_kind",
            format,
        )?)?,
        active_locale: expect_str(
            req_field(map, "active_locale", "I18nVariantChangeReport", format)?,
            "active_locale",
            format,
        )?
        .to_owned(),
        fallback_chain: decode_string_array(
            req_field(map, "fallback_chain", "I18nVariantChangeReport", format)?,
            "fallback_chain",
            format,
        )?,
        constraints: decode_constraints(
            req_field(map, "constraints", "I18nVariantChangeReport", format)?,
            format,
        )?,
        before_state_digest_hex: expect_str(
            req_field(
                map,
                "before_state_digest_hex",
                "I18nVariantChangeReport",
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
                "I18nVariantChangeReport",
                format,
            )?,
            "after_state_digest_hex",
            format,
        )?
        .to_owned(),
        changed_assets,
        unchanged_count: expect_usize(
            req_field(map, "unchanged_count", "I18nVariantChangeReport", format)?,
            "unchanged_count",
            format,
        )?,
        newly_missing_count: expect_usize(
            req_field(
                map,
                "newly_missing_count",
                "I18nVariantChangeReport",
                format,
            )?,
            "newly_missing_count",
            format,
        )?,
        fallback_hit_count: expect_usize(
            req_field(map, "fallback_hit_count", "I18nVariantChangeReport", format)?,
            "fallback_hit_count",
            format,
        )?,
        audit_error_count: expect_usize(
            req_field(map, "audit_error_count", "I18nVariantChangeReport", format)?,
            "audit_error_count",
            format,
        )?,
        audit_warning_count: expect_usize(
            req_field(
                map,
                "audit_warning_count",
                "I18nVariantChangeReport",
                format,
            )?,
            "audit_warning_count",
            format,
        )?,
        report_digest_blake3: expect_hex32(
            req_field(
                map,
                "report_digest_blake3",
                "I18nVariantChangeReport",
                format,
            )?,
            "report_digest_blake3",
            format,
        )?,
    })
}

fn decode_resolution_value(
    value: &ParsedValue,
    format: &'static str,
) -> Result<I18nVariantResolutionOutcome, I18nVariantRuntimeBridgeError> {
    let map = expect_map(value, "I18nVariantResolutionOutcome", format)?;
    check_allowed_fields(
        map,
        &[
            "logical_path",
            "kind",
            "requested_chain",
            "matched_locale",
            "variant_path",
            "used_fallback",
            "fallback_depth",
            "hit_default_locale",
            "platform",
            "quality",
            "matched_rule_id",
            "used_runtime_override",
            "origin_mount_id",
            "blake3_hex",
            "byte_size",
            "resolution_digest_blake3",
        ],
        "I18nVariantResolutionOutcome",
        format,
    )?;
    Ok(I18nVariantResolutionOutcome {
        logical_path: expect_str(
            req_field(map, "logical_path", "I18nVariantResolutionOutcome", format)?,
            "logical_path",
            format,
        )?
        .to_owned(),
        kind: parse_asset_variant_kind(expect_str(
            req_field(map, "kind", "I18nVariantResolutionOutcome", format)?,
            "kind",
            format,
        )?)?,
        requested_chain: decode_string_array(
            req_field(
                map,
                "requested_chain",
                "I18nVariantResolutionOutcome",
                format,
            )?,
            "requested_chain",
            format,
        )?,
        matched_locale: expect_str(
            req_field(
                map,
                "matched_locale",
                "I18nVariantResolutionOutcome",
                format,
            )?,
            "matched_locale",
            format,
        )?
        .to_owned(),
        variant_path: expect_str(
            req_field(map, "variant_path", "I18nVariantResolutionOutcome", format)?,
            "variant_path",
            format,
        )?
        .to_owned(),
        used_fallback: expect_bool(
            req_field(map, "used_fallback", "I18nVariantResolutionOutcome", format)?,
            "used_fallback",
            format,
        )?,
        fallback_depth: expect_usize(
            req_field(
                map,
                "fallback_depth",
                "I18nVariantResolutionOutcome",
                format,
            )?,
            "fallback_depth",
            format,
        )?,
        hit_default_locale: expect_bool(
            req_field(
                map,
                "hit_default_locale",
                "I18nVariantResolutionOutcome",
                format,
            )?,
            "hit_default_locale",
            format,
        )?,
        platform: VariantPlatformProfile::parse_str(expect_str(
            req_field(map, "platform", "I18nVariantResolutionOutcome", format)?,
            "platform",
            format,
        )?)?,
        quality: VariantQualityTier::parse_str(expect_str(
            req_field(map, "quality", "I18nVariantResolutionOutcome", format)?,
            "quality",
            format,
        )?)?,
        matched_rule_id: expect_opt_str(
            req_field(
                map,
                "matched_rule_id",
                "I18nVariantResolutionOutcome",
                format,
            )?,
            "matched_rule_id",
            format,
        )?,
        used_runtime_override: expect_bool(
            req_field(
                map,
                "used_runtime_override",
                "I18nVariantResolutionOutcome",
                format,
            )?,
            "used_runtime_override",
            format,
        )?,
        origin_mount_id: expect_str(
            req_field(
                map,
                "origin_mount_id",
                "I18nVariantResolutionOutcome",
                format,
            )?,
            "origin_mount_id",
            format,
        )?
        .to_owned(),
        blake3_hex: expect_str(
            req_field(map, "blake3_hex", "I18nVariantResolutionOutcome", format)?,
            "blake3_hex",
            format,
        )?
        .to_owned(),
        byte_size: expect_u64(
            req_field(map, "byte_size", "I18nVariantResolutionOutcome", format)?,
            "byte_size",
            format,
        )?,
        resolution_digest_blake3: expect_hex32(
            req_field(
                map,
                "resolution_digest_blake3",
                "I18nVariantResolutionOutcome",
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
) -> Result<I18nVariantRuntimeSnapshot, I18nVariantRuntimeBridgeError> {
    let map = expect_map(value, "I18nVariantRuntimeSnapshot", format)?;
    check_allowed_fields(
        map,
        &[
            "schema_version",
            "runtime_generation",
            "event_sequence",
            "change_sequence",
            "active_locale",
            "fallback_chain",
            "constraints",
            "policy",
            "catalog_digest_hex",
            "default_locale",
            "registered_asset_count",
            "constraint_rules",
            "runtime_overrides",
            "resolved_assets",
            "missing_assets",
            "stats",
            "history",
            "diagnostics",
            "state_digest_blake3",
            "snapshot_digest_blake3",
        ],
        "I18nVariantRuntimeSnapshot",
        format,
    )?;

    let pmap = expect_map(
        req_field(map, "policy", "I18nVariantRuntimeSnapshot", format)?,
        "I18nVariantRuntimePolicy",
        format,
    )?;
    check_allowed_fields(
        pmap,
        &[
            "variant_policy",
            "reject_catalog_with_audit_errors",
            "treat_default_fallback_as_error",
            "record_fallback_diagnostics",
            "max_history_len",
            "max_diagnostics_len",
        ],
        "I18nVariantRuntimePolicy",
        format,
    )?;
    let policy = I18nVariantRuntimePolicy {
        variant_policy: parse_asset_variant_policy(expect_str(
            req_field(pmap, "variant_policy", "I18nVariantRuntimePolicy", format)?,
            "variant_policy",
            format,
        )?)?,
        reject_catalog_with_audit_errors: expect_bool(
            req_field(
                pmap,
                "reject_catalog_with_audit_errors",
                "I18nVariantRuntimePolicy",
                format,
            )?,
            "reject_catalog_with_audit_errors",
            format,
        )?,
        treat_default_fallback_as_error: expect_bool(
            req_field(
                pmap,
                "treat_default_fallback_as_error",
                "I18nVariantRuntimePolicy",
                format,
            )?,
            "treat_default_fallback_as_error",
            format,
        )?,
        record_fallback_diagnostics: expect_bool(
            req_field(
                pmap,
                "record_fallback_diagnostics",
                "I18nVariantRuntimePolicy",
                format,
            )?,
            "record_fallback_diagnostics",
            format,
        )?,
        max_history_len: expect_usize(
            req_field(pmap, "max_history_len", "I18nVariantRuntimePolicy", format)?,
            "max_history_len",
            format,
        )?,
        max_diagnostics_len: expect_usize(
            req_field(
                pmap,
                "max_diagnostics_len",
                "I18nVariantRuntimePolicy",
                format,
            )?,
            "max_diagnostics_len",
            format,
        )?,
    };

    let rules_arr = expect_array(
        req_field(
            map,
            "constraint_rules",
            "I18nVariantRuntimeSnapshot",
            format,
        )?,
        "constraint_rules",
        format,
    )?;
    let mut constraint_rules = Vec::with_capacity(rules_arr.len());
    for item in rules_arr {
        let rmap = expect_map(item, "VariantConstraintRule", format)?;
        check_allowed_fields(
            rmap,
            &[
                "rule_id",
                "logical_path",
                "locale_tag",
                "platform",
                "min_quality",
                "max_quality",
                "priority",
                "variant_path",
                "blake3_hex",
                "byte_size",
            ],
            "VariantConstraintRule",
            format,
        )?;
        let platform = match expect_opt_str(
            req_field(rmap, "platform", "VariantConstraintRule", format)?,
            "platform",
            format,
        )? {
            Some(s) => Some(VariantPlatformProfile::parse_str(&s)?),
            None => None,
        };
        let min_quality = match expect_opt_str(
            req_field(rmap, "min_quality", "VariantConstraintRule", format)?,
            "min_quality",
            format,
        )? {
            Some(s) => Some(VariantQualityTier::parse_str(&s)?),
            None => None,
        };
        let max_quality = match expect_opt_str(
            req_field(rmap, "max_quality", "VariantConstraintRule", format)?,
            "max_quality",
            format,
        )? {
            Some(s) => Some(VariantQualityTier::parse_str(&s)?),
            None => None,
        };
        constraint_rules.push(VariantConstraintRule {
            rule_id: expect_str(
                req_field(rmap, "rule_id", "VariantConstraintRule", format)?,
                "rule_id",
                format,
            )?
            .to_owned(),
            logical_path: expect_str(
                req_field(rmap, "logical_path", "VariantConstraintRule", format)?,
                "logical_path",
                format,
            )?
            .to_owned(),
            locale_tag: expect_opt_str(
                req_field(rmap, "locale_tag", "VariantConstraintRule", format)?,
                "locale_tag",
                format,
            )?,
            platform,
            min_quality,
            max_quality,
            priority: expect_i32(
                req_field(rmap, "priority", "VariantConstraintRule", format)?,
                "priority",
                format,
            )?,
            variant_path: expect_str(
                req_field(rmap, "variant_path", "VariantConstraintRule", format)?,
                "variant_path",
                format,
            )?
            .to_owned(),
            blake3_hex: expect_str(
                req_field(rmap, "blake3_hex", "VariantConstraintRule", format)?,
                "blake3_hex",
                format,
            )?
            .to_owned(),
            byte_size: expect_u64(
                req_field(rmap, "byte_size", "VariantConstraintRule", format)?,
                "byte_size",
                format,
            )?,
        });
    }

    let overrides_arr = expect_array(
        req_field(
            map,
            "runtime_overrides",
            "I18nVariantRuntimeSnapshot",
            format,
        )?,
        "runtime_overrides",
        format,
    )?;
    let mut runtime_overrides = Vec::with_capacity(overrides_arr.len());
    for item in overrides_arr {
        let omap = expect_map(item, "I18nVariantRuntimeOverride", format)?;
        check_allowed_fields(
            omap,
            &[
                "logical_path",
                "kind",
                "locale_tag",
                "variant_path",
                "blake3_hex",
                "byte_size",
                "reason",
            ],
            "I18nVariantRuntimeOverride",
            format,
        )?;
        runtime_overrides.push(I18nVariantRuntimeOverride {
            logical_path: expect_str(
                req_field(omap, "logical_path", "I18nVariantRuntimeOverride", format)?,
                "logical_path",
                format,
            )?
            .to_owned(),
            kind: parse_asset_variant_kind(expect_str(
                req_field(omap, "kind", "I18nVariantRuntimeOverride", format)?,
                "kind",
                format,
            )?)?,
            locale_tag: expect_str(
                req_field(omap, "locale_tag", "I18nVariantRuntimeOverride", format)?,
                "locale_tag",
                format,
            )?
            .to_owned(),
            variant_path: expect_str(
                req_field(omap, "variant_path", "I18nVariantRuntimeOverride", format)?,
                "variant_path",
                format,
            )?
            .to_owned(),
            blake3_hex: expect_str(
                req_field(omap, "blake3_hex", "I18nVariantRuntimeOverride", format)?,
                "blake3_hex",
                format,
            )?
            .to_owned(),
            byte_size: expect_u64(
                req_field(omap, "byte_size", "I18nVariantRuntimeOverride", format)?,
                "byte_size",
                format,
            )?,
            reason: expect_str(
                req_field(omap, "reason", "I18nVariantRuntimeOverride", format)?,
                "reason",
                format,
            )?
            .to_owned(),
        });
    }

    let res_map = expect_map(
        req_field(map, "resolved_assets", "I18nVariantRuntimeSnapshot", format)?,
        "resolved_assets",
        format,
    )?;
    let mut resolved_assets = BTreeMap::new();
    for (path, outcome_val) in res_map {
        resolved_assets.insert(path.clone(), decode_resolution_value(outcome_val, format)?);
    }

    let smap = expect_map(
        req_field(map, "stats", "I18nVariantRuntimeSnapshot", format)?,
        "I18nVariantRuntimeStats",
        format,
    )?;
    check_allowed_fields(
        smap,
        &[
            "total_resolutions",
            "exact_hits",
            "fallback_hits",
            "default_fallback_hits",
            "constraint_rule_hits",
            "runtime_override_hits",
            "missing_hits",
            "locale_switch_count",
            "catalog_update_count",
            "rejected_update_count",
        ],
        "I18nVariantRuntimeStats",
        format,
    )?;
    let stats = I18nVariantRuntimeStats {
        total_resolutions: expect_u64(
            req_field(smap, "total_resolutions", "I18nVariantRuntimeStats", format)?,
            "total_resolutions",
            format,
        )?,
        exact_hits: expect_u64(
            req_field(smap, "exact_hits", "I18nVariantRuntimeStats", format)?,
            "exact_hits",
            format,
        )?,
        fallback_hits: expect_u64(
            req_field(smap, "fallback_hits", "I18nVariantRuntimeStats", format)?,
            "fallback_hits",
            format,
        )?,
        default_fallback_hits: expect_u64(
            req_field(
                smap,
                "default_fallback_hits",
                "I18nVariantRuntimeStats",
                format,
            )?,
            "default_fallback_hits",
            format,
        )?,
        constraint_rule_hits: expect_u64(
            req_field(
                smap,
                "constraint_rule_hits",
                "I18nVariantRuntimeStats",
                format,
            )?,
            "constraint_rule_hits",
            format,
        )?,
        runtime_override_hits: expect_u64(
            req_field(
                smap,
                "runtime_override_hits",
                "I18nVariantRuntimeStats",
                format,
            )?,
            "runtime_override_hits",
            format,
        )?,
        missing_hits: expect_u64(
            req_field(smap, "missing_hits", "I18nVariantRuntimeStats", format)?,
            "missing_hits",
            format,
        )?,
        locale_switch_count: expect_u64(
            req_field(
                smap,
                "locale_switch_count",
                "I18nVariantRuntimeStats",
                format,
            )?,
            "locale_switch_count",
            format,
        )?,
        catalog_update_count: expect_u64(
            req_field(
                smap,
                "catalog_update_count",
                "I18nVariantRuntimeStats",
                format,
            )?,
            "catalog_update_count",
            format,
        )?,
        rejected_update_count: expect_u64(
            req_field(
                smap,
                "rejected_update_count",
                "I18nVariantRuntimeStats",
                format,
            )?,
            "rejected_update_count",
            format,
        )?,
    };

    let history_arr = expect_array(
        req_field(map, "history", "I18nVariantRuntimeSnapshot", format)?,
        "history",
        format,
    )?;
    let mut history = Vec::with_capacity(history_arr.len());
    for item in history_arr {
        let hmap = expect_map(item, "I18nVariantHistoryEntry", format)?;
        check_allowed_fields(
            hmap,
            &[
                "change_sequence",
                "runtime_generation",
                "change_kind",
                "active_locale",
                "changed_asset_count",
                "state_digest_hex",
            ],
            "I18nVariantHistoryEntry",
            format,
        )?;
        history.push(I18nVariantHistoryEntry {
            change_sequence: expect_u64(
                req_field(hmap, "change_sequence", "I18nVariantHistoryEntry", format)?,
                "change_sequence",
                format,
            )?,
            runtime_generation: expect_u64(
                req_field(
                    hmap,
                    "runtime_generation",
                    "I18nVariantHistoryEntry",
                    format,
                )?,
                "runtime_generation",
                format,
            )?,
            change_kind: I18nVariantChangeKind::parse_str(expect_str(
                req_field(hmap, "change_kind", "I18nVariantHistoryEntry", format)?,
                "change_kind",
                format,
            )?)?,
            active_locale: expect_str(
                req_field(hmap, "active_locale", "I18nVariantHistoryEntry", format)?,
                "active_locale",
                format,
            )?
            .to_owned(),
            changed_asset_count: expect_usize(
                req_field(
                    hmap,
                    "changed_asset_count",
                    "I18nVariantHistoryEntry",
                    format,
                )?,
                "changed_asset_count",
                format,
            )?,
            state_digest_hex: expect_str(
                req_field(hmap, "state_digest_hex", "I18nVariantHistoryEntry", format)?,
                "state_digest_hex",
                format,
            )?
            .to_owned(),
        });
    }

    let diag_arr = expect_array(
        req_field(map, "diagnostics", "I18nVariantRuntimeSnapshot", format)?,
        "diagnostics",
        format,
    )?;
    let mut diagnostics = Vec::with_capacity(diag_arr.len());
    for item in diag_arr {
        let dmap = expect_map(item, "I18nVariantDiagnosticEntry", format)?;
        check_allowed_fields(
            dmap,
            &[
                "sequence",
                "severity",
                "kind",
                "logical_path",
                "locale_tag",
                "detail",
            ],
            "I18nVariantDiagnosticEntry",
            format,
        )?;
        diagnostics.push(I18nVariantDiagnosticEntry {
            sequence: expect_u64(
                req_field(dmap, "sequence", "I18nVariantDiagnosticEntry", format)?,
                "sequence",
                format,
            )?,
            severity: I18nVariantDiagnosticSeverity::parse_str(expect_str(
                req_field(dmap, "severity", "I18nVariantDiagnosticEntry", format)?,
                "severity",
                format,
            )?)?,
            kind: I18nVariantDiagnosticKind::parse_str(expect_str(
                req_field(dmap, "kind", "I18nVariantDiagnosticEntry", format)?,
                "kind",
                format,
            )?)?,
            logical_path: expect_opt_str(
                req_field(dmap, "logical_path", "I18nVariantDiagnosticEntry", format)?,
                "logical_path",
                format,
            )?,
            locale_tag: expect_opt_str(
                req_field(dmap, "locale_tag", "I18nVariantDiagnosticEntry", format)?,
                "locale_tag",
                format,
            )?,
            detail: expect_str(
                req_field(dmap, "detail", "I18nVariantDiagnosticEntry", format)?,
                "detail",
                format,
            )?
            .to_owned(),
        });
    }

    Ok(I18nVariantRuntimeSnapshot {
        schema_version: expect_u32(
            req_field(map, "schema_version", "I18nVariantRuntimeSnapshot", format)?,
            "schema_version",
            format,
        )?,
        runtime_generation: expect_u64(
            req_field(
                map,
                "runtime_generation",
                "I18nVariantRuntimeSnapshot",
                format,
            )?,
            "runtime_generation",
            format,
        )?,
        event_sequence: expect_u64(
            req_field(map, "event_sequence", "I18nVariantRuntimeSnapshot", format)?,
            "event_sequence",
            format,
        )?,
        change_sequence: expect_u64(
            req_field(map, "change_sequence", "I18nVariantRuntimeSnapshot", format)?,
            "change_sequence",
            format,
        )?,
        active_locale: expect_str(
            req_field(map, "active_locale", "I18nVariantRuntimeSnapshot", format)?,
            "active_locale",
            format,
        )?
        .to_owned(),
        fallback_chain: decode_string_array(
            req_field(map, "fallback_chain", "I18nVariantRuntimeSnapshot", format)?,
            "fallback_chain",
            format,
        )?,
        constraints: decode_constraints(
            req_field(map, "constraints", "I18nVariantRuntimeSnapshot", format)?,
            format,
        )?,
        policy,
        catalog_digest_hex: expect_str(
            req_field(
                map,
                "catalog_digest_hex",
                "I18nVariantRuntimeSnapshot",
                format,
            )?,
            "catalog_digest_hex",
            format,
        )?
        .to_owned(),
        default_locale: expect_str(
            req_field(map, "default_locale", "I18nVariantRuntimeSnapshot", format)?,
            "default_locale",
            format,
        )?
        .to_owned(),
        registered_asset_count: expect_usize(
            req_field(
                map,
                "registered_asset_count",
                "I18nVariantRuntimeSnapshot",
                format,
            )?,
            "registered_asset_count",
            format,
        )?,
        constraint_rules,
        runtime_overrides,
        resolved_assets,
        missing_assets: decode_string_array(
            req_field(map, "missing_assets", "I18nVariantRuntimeSnapshot", format)?,
            "missing_assets",
            format,
        )?,
        stats,
        history,
        diagnostics,
        state_digest_blake3: expect_hex32(
            req_field(
                map,
                "state_digest_blake3",
                "I18nVariantRuntimeSnapshot",
                format,
            )?,
            "state_digest_blake3",
            format,
        )?,
        snapshot_digest_blake3: expect_hex32(
            req_field(
                map,
                "snapshot_digest_blake3",
                "I18nVariantRuntimeSnapshot",
                format,
            )?,
            "snapshot_digest_blake3",
            format,
        )?,
    })
}
