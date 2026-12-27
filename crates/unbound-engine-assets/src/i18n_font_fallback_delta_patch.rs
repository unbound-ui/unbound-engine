use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::i18n_font_fallback::{
    CodepointRange, FontAssetDescriptor, FontFallbackError, FontFallbackRegistry,
    FontFallbackRegistryBuilder, FontRole, FontScript, I18N_FONT_FALLBACK_SCHEMA_VERSION,
    MAX_FONT_LOCALE_LEN, UnicodeRangeSet, validate_font_id,
};
use crate::mod_i18n_overlay::{DEFAULT_FALLBACK_LOCALE, normalize_locale_tag};
use crate::uid::normalize_asset_path;

pub const I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION: u32 = 1;
pub const MAX_I18N_FONT_FALLBACK_DELTA_BYTES: usize = 16 * 1024 * 1024;
pub const I18N_FONT_FALLBACK_POLICY_MANIFEST_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-font-fallback-policy-manifest:v1\0";
pub const I18N_FONT_FALLBACK_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-font-fallback-delta-patch:v1\0";
pub const I18N_FONT_FALLBACK_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-font-fallback-delta-verification:v1\0";
pub const I18N_FONT_FALLBACK_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-font-fallback-delta-rollback:v1\0";
pub const I18N_FONT_FALLBACK_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-font-fallback-delta-diagnostic:v1\0";

const MIN_FONT_WEIGHT: u16 = 1;
const MAX_FONT_WEIGHT: u16 = 1000;

mod hex32_serde {
    use serde::{Deserializer, Serializer, de};

    use super::{decode_lower_hex_32, encode_lower_hex_into};

    pub(super) fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(bytes, &mut out);
        serializer.serialize_str(&out)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Hex32Visitor;

        impl de::Visitor<'_> for Hex32Visitor {
            type Value = [u8; 32];

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a 64-character lowercase hexadecimal 32-byte digest")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                decode_lower_hex_32(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(Hex32Visitor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FontFallbackDeltaError {
    UnsupportedSchemaVersion {
        expected: u32,
        actual: u32,
    },
    SizeLimitExceeded {
        bytes: usize,
        max_bytes: usize,
    },
    Deserialize {
        format: &'static str,
        message: String,
    },
    InvalidPatchVersion {
        version: u64,
    },
    InvalidFontId {
        font_id: String,
        reason: String,
    },
    InvalidAssetPath {
        font_id: String,
        raw_path: String,
        reason: String,
    },
    InvalidLocale {
        locale: String,
        reason: String,
    },
    InvalidCodepointRange {
        start: u32,
        end: u32,
        reason: String,
    },
    DuplicateDeltaKey {
        key: String,
    },
    DuplicateChainEntry {
        context: String,
        entry: String,
    },
    DanglingFontReference {
        context: String,
        font_id: String,
    },
    CyclicFallbackChain {
        locale_tag: String,
        target_locale: String,
        reason: String,
    },
    InvalidFontConstraint {
        font_id: String,
        reason: String,
    },
    InvalidPlatformConstraint {
        platform: FontPlatformTarget,
        reason: String,
    },
    InvalidCoveragePolicy {
        script: FontScript,
        reason: String,
    },
    CriticalScriptCoverageRegression {
        script: FontScript,
        base_coverage_bps: u32,
        target_coverage_bps: u32,
        min_required_bps: u32,
        base_covered_codepoints: u64,
        target_covered_codepoints: u64,
    },
    BaseManifestInvalid {
        reason: String,
    },
    BaseDefaultLocaleMismatch {
        expected: String,
        actual: String,
    },
    BaseDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    TargetDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    SelfDigestMismatch {
        subject: &'static str,
        expected_hex: String,
        actual_hex: String,
    },
    PreconditionDrift {
        subject: String,
        reason: String,
    },
    InvalidDeltaEntry {
        subject: String,
        reason: String,
    },
    NonCanonicalOrder {
        message: String,
    },
    StatsMismatch {
        reason: String,
    },
}

impl fmt::Display for FontFallbackDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported i18n font fallback delta schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "i18n font fallback delta payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Deserialize { format, message } => write!(
                f,
                "failed to deserialize i18n font fallback delta {format}: {message}"
            ),
            Self::InvalidPatchVersion { version } => {
                write!(f, "logical patch version must be >= 1, got {version}")
            }
            Self::InvalidFontId { font_id, reason } => {
                write!(f, "invalid font id `{font_id}`: {reason}")
            }
            Self::InvalidAssetPath {
                font_id,
                raw_path,
                reason,
            } => write!(
                f,
                "invalid font asset path `{raw_path}` for font `{font_id}`: {reason}"
            ),
            Self::InvalidLocale { locale, reason } => {
                write!(f, "invalid locale tag `{locale}`: {reason}")
            }
            Self::InvalidCodepointRange { start, end, reason } => write!(
                f,
                "invalid Unicode codepoint range U+{start:04X}..=U+{end:04X}: {reason}"
            ),
            Self::DuplicateDeltaKey { key } => {
                write!(f, "duplicate i18n font fallback delta key `{key}`")
            }
            Self::DuplicateChainEntry { context, entry } => {
                write!(f, "duplicate entry `{entry}` in {context}")
            }
            Self::DanglingFontReference { context, font_id } => {
                write!(f, "dangling font reference `{font_id}` in {context}")
            }
            Self::CyclicFallbackChain {
                locale_tag,
                target_locale,
                reason,
            } => write!(
                f,
                "invalid locale fallback chain for `{locale_tag}` targeting `{target_locale}`: {reason}"
            ),
            Self::InvalidFontConstraint { font_id, reason } => {
                write!(f, "invalid font constraint for `{font_id}`: {reason}")
            }
            Self::InvalidPlatformConstraint { platform, reason } => write!(
                f,
                "invalid platform constraint for `{}`: {reason}",
                platform.as_str()
            ),
            Self::InvalidCoveragePolicy { script, reason } => write!(
                f,
                "invalid script coverage policy for `{}`: {reason}",
                script.as_iso15924()
            ),
            Self::CriticalScriptCoverageRegression {
                script,
                base_coverage_bps,
                target_coverage_bps,
                min_required_bps,
                base_covered_codepoints,
                target_covered_codepoints,
            } => write!(
                f,
                "critical script `{}` glyph coverage regression: base {base_coverage_bps} bps ({base_covered_codepoints} codepoints) -> target {target_coverage_bps} bps ({target_covered_codepoints} codepoints), required >= {min_required_bps} bps",
                script.as_iso15924()
            ),
            Self::BaseManifestInvalid { reason } => {
                write!(f, "base font fallback policy manifest is invalid: {reason}")
            }
            Self::BaseDefaultLocaleMismatch { expected, actual } => write!(
                f,
                "base default_locale mismatch: expected `{expected}`, actual `{actual}`"
            ),
            Self::BaseDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "base policy manifest digest mismatch: expected {expected_hex}, actual {actual_hex}"
            ),
            Self::TargetDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "target policy manifest digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::SelfDigestMismatch {
                subject,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "{subject} digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::PreconditionDrift { subject, reason } => {
                write!(f, "precondition drift at `{subject}`: {reason}")
            }
            Self::InvalidDeltaEntry { subject, reason } => {
                write!(f, "invalid delta entry `{subject}`: {reason}")
            }
            Self::NonCanonicalOrder { message } => {
                write!(f, "non-canonical font fallback delta ordering: {message}")
            }
            Self::StatsMismatch { reason } => {
                write!(f, "font fallback delta stats mismatch: {reason}")
            }
        }
    }
}

impl std::error::Error for FontFallbackDeltaError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum FontPlatformTarget {
    Windows,
    Linux,
    MacOs,
    SteamDeck,
    Console,
    Mobile,
    Web,
}

impl FontPlatformTarget {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "Windows",
            Self::Linux => "Linux",
            Self::MacOs => "MacOs",
            Self::SteamDeck => "SteamDeck",
            Self::Console => "Console",
            Self::Mobile => "Mobile",
            Self::Web => "Web",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Windows" => Ok(Self::Windows),
            "Linux" => Ok(Self::Linux),
            "MacOs" => Ok(Self::MacOs),
            "SteamDeck" => Ok(Self::SteamDeck),
            "Console" => Ok(Self::Console),
            "Mobile" => Ok(Self::Mobile),
            "Web" => Ok(Self::Web),
            other => Err(format!("unknown FontPlatformTarget `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Windows => 1,
            Self::Linux => 2,
            Self::MacOs => 3,
            Self::SteamDeck => 4,
            Self::Console => 5,
            Self::Mobile => 6,
            Self::Web => 7,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum FontFallbackDeltaOpKind {
    Add,
    Modify,
    Remove,
}

impl FontFallbackDeltaOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Modify => "modify",
            Self::Remove => "remove",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "add" => Ok(Self::Add),
            "modify" => Ok(Self::Modify),
            "remove" => Ok(Self::Remove),
            other => Err(format!("unknown FontFallbackDeltaOpKind `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Modify => 2,
            Self::Remove => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum FontFallbackDeltaDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl FontFallbackDeltaDiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Error => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum FontFallbackDeltaDiagnosticCode {
    UnsupportedSchemaVersion,
    InvalidPatchVersion,
    BaseManifestInvalid,
    BaseDefaultLocaleMismatch,
    BaseDigestMismatch,
    TargetDigestMismatch,
    SelfDigestMismatch,
    InvalidFontId,
    InvalidAssetPath,
    InvalidLocale,
    InvalidCodepointRange,
    DuplicateDeltaKey,
    DuplicateChainEntry,
    DanglingFontReference,
    CyclicFallbackChain,
    InvalidFontConstraint,
    InvalidPlatformConstraint,
    InvalidCoveragePolicy,
    CriticalScriptCoverageRegression,
    NonCanonicalOrder,
    PreconditionDrift,
    StatsMismatch,
    InvalidDeltaEntry,
}

impl FontFallbackDeltaDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion => "UnsupportedSchemaVersion",
            Self::InvalidPatchVersion => "InvalidPatchVersion",
            Self::BaseManifestInvalid => "BaseManifestInvalid",
            Self::BaseDefaultLocaleMismatch => "BaseDefaultLocaleMismatch",
            Self::BaseDigestMismatch => "BaseDigestMismatch",
            Self::TargetDigestMismatch => "TargetDigestMismatch",
            Self::SelfDigestMismatch => "SelfDigestMismatch",
            Self::InvalidFontId => "InvalidFontId",
            Self::InvalidAssetPath => "InvalidAssetPath",
            Self::InvalidLocale => "InvalidLocale",
            Self::InvalidCodepointRange => "InvalidCodepointRange",
            Self::DuplicateDeltaKey => "DuplicateDeltaKey",
            Self::DuplicateChainEntry => "DuplicateChainEntry",
            Self::DanglingFontReference => "DanglingFontReference",
            Self::CyclicFallbackChain => "CyclicFallbackChain",
            Self::InvalidFontConstraint => "InvalidFontConstraint",
            Self::InvalidPlatformConstraint => "InvalidPlatformConstraint",
            Self::InvalidCoveragePolicy => "InvalidCoveragePolicy",
            Self::CriticalScriptCoverageRegression => "CriticalScriptCoverageRegression",
            Self::NonCanonicalOrder => "NonCanonicalOrder",
            Self::PreconditionDrift => "PreconditionDrift",
            Self::StatsMismatch => "StatsMismatch",
            Self::InvalidDeltaEntry => "InvalidDeltaEntry",
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::UnsupportedSchemaVersion => 1,
            Self::InvalidPatchVersion => 2,
            Self::BaseManifestInvalid => 3,
            Self::BaseDefaultLocaleMismatch => 4,
            Self::BaseDigestMismatch => 5,
            Self::TargetDigestMismatch => 6,
            Self::SelfDigestMismatch => 7,
            Self::InvalidFontId => 8,
            Self::InvalidAssetPath => 9,
            Self::InvalidLocale => 10,
            Self::InvalidCodepointRange => 11,
            Self::DuplicateDeltaKey => 12,
            Self::DuplicateChainEntry => 13,
            Self::DanglingFontReference => 14,
            Self::CyclicFallbackChain => 15,
            Self::InvalidFontConstraint => 16,
            Self::InvalidPlatformConstraint => 17,
            Self::InvalidCoveragePolicy => 18,
            Self::CriticalScriptCoverageRegression => 19,
            Self::NonCanonicalOrder => 20,
            Self::PreconditionDrift => 21,
            Self::StatsMismatch => 22,
            Self::InvalidDeltaEntry => 23,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontEntryPolicyConstraint {
    pub priority: u32,
    pub min_weight: u16,
    pub max_weight: u16,
    pub required_coverage: UnicodeRangeSet,
    pub allowed_platforms: BTreeSet<FontPlatformTarget>,
}

impl FontEntryPolicyConstraint {
    pub fn new(
        priority: u32,
        min_weight: u16,
        max_weight: u16,
        required_coverage: UnicodeRangeSet,
        allowed_platforms: impl IntoIterator<Item = FontPlatformTarget>,
    ) -> Result<Self, FontFallbackDeltaError> {
        let canonical_coverage = UnicodeRangeSet::from_ranges(required_coverage.ranges)
            .map_err(map_font_fallback_error)?;
        let constraint = Self {
            priority,
            min_weight,
            max_weight,
            required_coverage: canonical_coverage,
            allowed_platforms: allowed_platforms.into_iter().collect(),
        };
        validate_font_constraint_values(&constraint, "FontEntryPolicyConstraint")?;
        Ok(constraint)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontPlatformConstraint {
    pub required_fallback_font_ids: Vec<String>,
    pub forbidden_font_ids: BTreeSet<String>,
    pub max_chain_depth: usize,
    pub max_registered_fonts: Option<usize>,
}

impl FontPlatformConstraint {
    pub fn new(
        required_fallback_font_ids: impl IntoIterator<Item = impl Into<String>>,
        forbidden_font_ids: impl IntoIterator<Item = impl Into<String>>,
        max_chain_depth: usize,
        max_registered_fonts: Option<usize>,
    ) -> Result<Self, FontFallbackDeltaError> {
        let constraint = Self {
            required_fallback_font_ids: required_fallback_font_ids
                .into_iter()
                .map(Into::into)
                .collect(),
            forbidden_font_ids: forbidden_font_ids.into_iter().map(Into::into).collect(),
            max_chain_depth,
            max_registered_fonts,
        };
        validate_platform_constraint_values(FontPlatformTarget::Windows, &constraint)?;
        Ok(constraint)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontScriptCoveragePolicy {
    pub required_ranges: UnicodeRangeSet,
    pub min_coverage_bps: u32,
    pub critical: bool,
}

impl FontScriptCoveragePolicy {
    pub fn new(
        required_ranges: UnicodeRangeSet,
        min_coverage_bps: u32,
        critical: bool,
    ) -> Result<Self, FontFallbackDeltaError> {
        let canonical_ranges = UnicodeRangeSet::from_ranges(required_ranges.ranges)
            .map_err(map_font_fallback_error)?;
        let policy = Self {
            required_ranges: canonical_ranges,
            min_coverage_bps,
            critical,
        };
        validate_coverage_policy_values(FontScript::Latin, &policy)?;
        Ok(policy)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontFallbackPolicyManifest {
    pub schema_version: u32,
    pub registry: FontFallbackRegistry,
    pub default_fallback_font_id: Option<String>,
    pub locale_fallback_chains: BTreeMap<String, Vec<String>>,
    pub font_entry_constraints: BTreeMap<String, FontEntryPolicyConstraint>,
    pub platform_constraints: BTreeMap<FontPlatformTarget, FontPlatformConstraint>,
    pub script_coverage_policies: BTreeMap<FontScript, FontScriptCoveragePolicy>,
    #[serde(with = "hex32_serde")]
    pub manifest_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, Default)]
pub struct FontFallbackPolicyManifestBuilder {
    default_locale: Option<String>,
    fonts: Vec<FontAssetDescriptor>,
    locale_rules: Vec<(String, Vec<String>)>,
    script_fallbacks: Vec<(FontScript, Vec<String>)>,
    global_fallbacks: Vec<String>,
    default_fallback_font_id: Option<String>,
    locale_fallback_chains: Vec<(String, Vec<String>)>,
    font_entry_constraints: Vec<(String, FontEntryPolicyConstraint)>,
    platform_constraints: Vec<(FontPlatformTarget, FontPlatformConstraint)>,
    script_coverage_policies: Vec<(FontScript, FontScriptCoveragePolicy)>,
}

impl FontFallbackPolicyManifestBuilder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_default_locale(mut self, locale: impl Into<String>) -> Self {
        self.default_locale = Some(locale.into());
        self
    }

    #[must_use]
    pub fn add_font(mut self, descriptor: FontAssetDescriptor) -> Self {
        self.fonts.push(descriptor);
        self
    }

    #[must_use]
    pub fn add_fonts(mut self, descriptors: impl IntoIterator<Item = FontAssetDescriptor>) -> Self {
        self.fonts.extend(descriptors);
        self
    }

    #[must_use]
    pub fn add_locale_rule(
        mut self,
        locale: impl Into<String>,
        font_ids: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.locale_rules.push((
            locale.into(),
            font_ids.into_iter().map(Into::into).collect(),
        ));
        self
    }

    #[must_use]
    pub fn set_locale_rules(
        mut self,
        rules: impl IntoIterator<Item = (String, Vec<String>)>,
    ) -> Self {
        self.locale_rules.extend(rules);
        self
    }

    #[must_use]
    pub fn add_script_fallback(
        mut self,
        script: FontScript,
        font_ids: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.script_fallbacks
            .push((script, font_ids.into_iter().map(Into::into).collect()));
        self
    }

    #[must_use]
    pub fn set_script_fallbacks(
        mut self,
        fallbacks: impl IntoIterator<Item = (FontScript, Vec<String>)>,
    ) -> Self {
        self.script_fallbacks.extend(fallbacks);
        self
    }

    #[must_use]
    pub fn set_global_fallbacks(
        mut self,
        font_ids: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.global_fallbacks = font_ids.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn with_default_fallback_font(mut self, font_id: impl Into<String>) -> Self {
        self.default_fallback_font_id = Some(font_id.into());
        self
    }

    #[must_use]
    pub fn set_default_fallback_font(mut self, font_id: Option<String>) -> Self {
        self.default_fallback_font_id = font_id;
        self
    }

    #[must_use]
    pub fn set_locale_fallback_chain(
        mut self,
        locale_tag: impl Into<String>,
        chain: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.locale_fallback_chains.push((
            locale_tag.into(),
            chain.into_iter().map(Into::into).collect(),
        ));
        self
    }

    #[must_use]
    pub fn set_locale_fallback_chains(
        mut self,
        chains: impl IntoIterator<Item = (String, Vec<String>)>,
    ) -> Self {
        self.locale_fallback_chains.extend(chains);
        self
    }

    #[must_use]
    pub fn set_font_entry_constraint(
        mut self,
        font_id: impl Into<String>,
        constraint: FontEntryPolicyConstraint,
    ) -> Self {
        self.font_entry_constraints
            .push((font_id.into(), constraint));
        self
    }

    #[must_use]
    pub fn set_font_entry_constraints(
        mut self,
        constraints: impl IntoIterator<Item = (String, FontEntryPolicyConstraint)>,
    ) -> Self {
        self.font_entry_constraints.extend(constraints);
        self
    }

    #[must_use]
    pub fn set_platform_constraint(
        mut self,
        platform: FontPlatformTarget,
        constraint: FontPlatformConstraint,
    ) -> Self {
        self.platform_constraints.push((platform, constraint));
        self
    }

    #[must_use]
    pub fn set_platform_constraints(
        mut self,
        constraints: impl IntoIterator<Item = (FontPlatformTarget, FontPlatformConstraint)>,
    ) -> Self {
        self.platform_constraints.extend(constraints);
        self
    }

    #[must_use]
    pub fn set_script_coverage_policy(
        mut self,
        script: FontScript,
        policy: FontScriptCoveragePolicy,
    ) -> Self {
        self.script_coverage_policies.push((script, policy));
        self
    }

    #[must_use]
    pub fn set_script_coverage_policies(
        mut self,
        policies: impl IntoIterator<Item = (FontScript, FontScriptCoveragePolicy)>,
    ) -> Self {
        self.script_coverage_policies.extend(policies);
        self
    }

    pub fn build(self) -> Result<FontFallbackPolicyManifest, FontFallbackDeltaError> {
        let default_locale = normalize_delta_locale(
            self.default_locale
                .as_deref()
                .unwrap_or(DEFAULT_FALLBACK_LOCALE),
        )?;

        let mut seen_locale_rules = BTreeSet::new();
        let mut reg_builder = FontFallbackRegistryBuilder::new()
            .with_default_locale(default_locale)
            .add_fonts(self.fonts);

        for (raw_locale, ids) in self.locale_rules {
            let norm_locale = normalize_delta_locale(&raw_locale)?;
            if !seen_locale_rules.insert(norm_locale.clone()) {
                return Err(FontFallbackDeltaError::DuplicateDeltaKey {
                    key: format!("locale_rule:{norm_locale}"),
                });
            }
            validate_no_duplicate_font_ids(&format!("locale_rule `{norm_locale}`"), &ids)?;
            reg_builder = reg_builder.add_locale_rule(norm_locale, ids);
        }

        let mut seen_scripts = BTreeSet::new();
        for (script, ids) in self.script_fallbacks {
            if !seen_scripts.insert(script) {
                return Err(FontFallbackDeltaError::DuplicateDeltaKey {
                    key: format!("script_fallback:{}", script.as_iso15924()),
                });
            }
            validate_no_duplicate_font_ids(
                &format!("script_fallback `{}`", script.as_iso15924()),
                &ids,
            )?;
            reg_builder = reg_builder.add_script_fallback(script, ids);
        }

        validate_no_duplicate_font_ids("global_fallbacks", &self.global_fallbacks)?;
        reg_builder = reg_builder.set_global_fallbacks(self.global_fallbacks);

        let registry = reg_builder.build().map_err(map_font_fallback_error)?;

        let mut locale_fallback_chains = BTreeMap::new();
        for (raw_locale, raw_chain) in self.locale_fallback_chains {
            let norm_locale = normalize_delta_locale(&raw_locale)?;
            let mut norm_chain = Vec::with_capacity(raw_chain.len());
            for target in raw_chain {
                norm_chain.push(normalize_delta_locale(&target)?);
            }
            if locale_fallback_chains
                .insert(norm_locale.clone(), norm_chain)
                .is_some()
            {
                return Err(FontFallbackDeltaError::DuplicateDeltaKey {
                    key: format!("locale_fallback_chain:{norm_locale}"),
                });
            }
        }

        let mut font_entry_constraints = BTreeMap::new();
        for (font_id, constraint) in self.font_entry_constraints {
            validate_font_id(&font_id).map_err(map_font_fallback_error)?;
            if font_entry_constraints
                .insert(font_id.clone(), constraint)
                .is_some()
            {
                return Err(FontFallbackDeltaError::DuplicateDeltaKey {
                    key: format!("font_entry_constraint:{font_id}"),
                });
            }
        }

        let mut platform_constraints = BTreeMap::new();
        for (platform, constraint) in self.platform_constraints {
            if platform_constraints.insert(platform, constraint).is_some() {
                return Err(FontFallbackDeltaError::DuplicateDeltaKey {
                    key: format!("platform_constraint:{}", platform.as_str()),
                });
            }
        }

        let mut script_coverage_policies = BTreeMap::new();
        for (script, policy) in self.script_coverage_policies {
            if script_coverage_policies.insert(script, policy).is_some() {
                return Err(FontFallbackDeltaError::DuplicateDeltaKey {
                    key: format!("script_coverage_policy:{}", script.as_iso15924()),
                });
            }
        }

        let mut manifest = FontFallbackPolicyManifest {
            schema_version: I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION,
            registry,
            default_fallback_font_id: self.default_fallback_font_id,
            locale_fallback_chains,
            font_entry_constraints,
            platform_constraints,
            script_coverage_policies,
            manifest_digest_blake3: [0_u8; 32],
        };
        validate_manifest_semantics(&manifest)?;
        let mut scratch = Vec::with_capacity(512);
        manifest.manifest_digest_blake3 = manifest.compute_digest_blake3_into(&mut scratch);
        Ok(manifest)
    }
}

impl FontFallbackPolicyManifest {
    #[must_use]
    pub fn builder() -> FontFallbackPolicyManifestBuilder {
        FontFallbackPolicyManifestBuilder::new()
    }

    pub fn from_registry(registry: FontFallbackRegistry) -> Result<Self, FontFallbackDeltaError> {
        let mut manifest = Self {
            schema_version: I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION,
            registry,
            default_fallback_font_id: None,
            locale_fallback_chains: BTreeMap::new(),
            font_entry_constraints: BTreeMap::new(),
            platform_constraints: BTreeMap::new(),
            script_coverage_policies: BTreeMap::new(),
            manifest_digest_blake3: [0_u8; 32],
        };
        validate_manifest_semantics(&manifest)?;
        let mut scratch = Vec::with_capacity(512);
        manifest.manifest_digest_blake3 = manifest.compute_digest_blake3_into(&mut scratch);
        Ok(manifest)
    }

    #[must_use]
    pub fn effective_script_coverage(&self, script: FontScript) -> UnicodeRangeSet {
        let mut combined = UnicodeRangeSet::default();
        for desc in self.registry.fonts.values() {
            if desc.scripts.contains(&script) {
                combined = combined.union(&desc.coverage);
            }
        }
        if let Some(ids) = self.registry.script_fallbacks.get(&script) {
            for id in ids {
                if let Some(desc) = self.registry.fonts.get(id) {
                    combined = combined.union(&desc.coverage);
                }
            }
        }
        for id in &self.registry.global_fallbacks {
            if let Some(desc) = self.registry.fonts.get(id) {
                combined = combined.union(&desc.coverage);
            }
        }
        if let Some(default_id) = &self.default_fallback_font_id
            && let Some(desc) = self.registry.fonts.get(default_id)
        {
            combined = combined.union(&desc.coverage);
        }
        combined
    }

    #[must_use]
    pub fn script_coverage_against_ranges(
        &self,
        script: FontScript,
        required: &UnicodeRangeSet,
    ) -> (u64, u64, u32) {
        let effective = self.effective_script_coverage(script);
        let required_total = required.codepoint_count();
        let covered = count_intersection_codepoints(&effective, required);
        let bps = if required_total == 0 {
            10_000
        } else {
            ratio_bps(covered, required_total)
        };
        (covered, required_total, bps)
    }

    #[must_use]
    pub fn total_union_covered_codepoints(&self) -> u64 {
        let mut union = UnicodeRangeSet::default();
        for desc in self.registry.fonts.values() {
            union = union.union(&desc.coverage);
        }
        union.codepoint_count()
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_FONT_FALLBACK_POLICY_MANIFEST_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        out.extend_from_slice(&self.registry.config_digest_blake3);
        encode_opt_str(out, self.default_fallback_font_id.as_deref());

        encode_len(out, self.locale_fallback_chains.len());
        for (locale, chain) in &self.locale_fallback_chains {
            encode_str(out, locale);
            encode_len(out, chain.len());
            for target in chain {
                encode_str(out, target);
            }
        }

        encode_len(out, self.font_entry_constraints.len());
        for (font_id, constraint) in &self.font_entry_constraints {
            encode_str(out, font_id);
            encode_font_constraint(out, constraint);
        }

        encode_len(out, self.platform_constraints.len());
        for (&platform, constraint) in &self.platform_constraints {
            out.push(platform.discriminant());
            encode_platform_constraint(out, constraint);
        }

        encode_len(out, self.script_coverage_policies.len());
        for (&script, policy) in &self.script_coverage_policies {
            out.push(script_discriminant(script));
            encode_coverage_policy(out, policy);
        }
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        if !self.registry.verify_self_digest() {
            return false;
        }
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.manifest_digest_blake3
    }

    #[must_use]
    pub fn manifest_digest_hex(&self) -> String {
        format_hex32(&self.manifest_digest_blake3)
    }

    pub fn validate_integrity(&self) -> Result<(), FontFallbackDeltaError> {
        if self.schema_version != I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION {
            return Err(FontFallbackDeltaError::UnsupportedSchemaVersion {
                expected: I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        validate_manifest_semantics(self)?;
        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.manifest_digest_blake3 {
            return Err(FontFallbackDeltaError::SelfDigestMismatch {
                subject: "font fallback policy manifest",
                expected_hex: self.manifest_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, FontFallbackDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| FontFallbackDeltaError::Deserialize {
                format: "RON",
                message: err.to_string(),
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_manifest_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, FontFallbackDeltaError> {
        check_payload_size(raw)?;
        let value = parse_json_str(raw).map_err(|message| FontFallbackDeltaError::Deserialize {
            format: "JSON",
            message,
        })?;
        let parsed = decode_manifest_json(&value).map_err(|message| {
            FontFallbackDeltaError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontFallbackDeltaPreflightOptions {
    pub forbid_critical_script_coverage_regression: bool,
}

impl Default for FontFallbackDeltaPreflightOptions {
    fn default() -> Self {
        Self {
            forbid_critical_script_coverage_regression: true,
        }
    }
}

impl FontFallbackDeltaPreflightOptions {
    #[must_use]
    pub const fn for_rollback() -> Self {
        Self {
            forbid_critical_script_coverage_regression: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontFallbackDeltaDiagnostic {
    pub severity: FontFallbackDeltaDiagnosticSeverity,
    pub code: FontFallbackDeltaDiagnosticCode,
    pub subject: String,
    pub detail: String,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontFallbackDeltaDiagnosticSummary {
    pub info_count: usize,
    pub warning_count: usize,
    pub error_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontFallbackDeltaDiagnosticReport {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub observed_base_digest_blake3: [u8; 32],
    pub summary: FontFallbackDeltaDiagnosticSummary,
    pub diagnostics: Vec<FontFallbackDeltaDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl FontFallbackDeltaDiagnosticReport {
    #[must_use]
    pub const fn has_errors(&self) -> bool {
        self.summary.error_count > 0
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        format_hex32(&self.report_digest_blake3)
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_FONT_FALLBACK_DELTA_DIAGNOSTIC_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.patch_digest_blake3);
        out.extend_from_slice(&self.observed_base_digest_blake3);
        encode_len(out, self.summary.info_count);
        encode_len(out, self.summary.warning_count);
        encode_len(out, self.summary.error_count);
        encode_len(out, self.diagnostics.len());
        for diag in &self.diagnostics {
            out.push(diag.severity.discriminant());
            out.push(diag.code.discriminant());
            encode_str(out, &diag.subject);
            encode_str(out, &diag.detail);
        }
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_diagnostic_report_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontAssetDescriptorDelta {
    pub font_id: String,
    pub op: FontFallbackDeltaOpKind,
    pub base_descriptor: Option<FontAssetDescriptor>,
    pub target_descriptor: Option<FontAssetDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontLocaleRuleDelta {
    pub locale_tag: String,
    pub op: FontFallbackDeltaOpKind,
    pub base_font_ids: Option<Vec<String>>,
    pub target_font_ids: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontScriptFallbackDelta {
    pub script: FontScript,
    pub op: FontFallbackDeltaOpKind,
    pub base_font_ids: Option<Vec<String>>,
    pub target_font_ids: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontLocaleFallbackChainDelta {
    pub locale_tag: String,
    pub op: FontFallbackDeltaOpKind,
    pub base_chain: Option<Vec<String>>,
    pub target_chain: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontEntryConstraintDelta {
    pub font_id: String,
    pub op: FontFallbackDeltaOpKind,
    pub base_constraint: Option<FontEntryPolicyConstraint>,
    pub target_constraint: Option<FontEntryPolicyConstraint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontPlatformConstraintDelta {
    pub platform: FontPlatformTarget,
    pub op: FontFallbackDeltaOpKind,
    pub base_constraint: Option<FontPlatformConstraint>,
    pub target_constraint: Option<FontPlatformConstraint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontScriptCoveragePolicyDelta {
    pub script: FontScript,
    pub op: FontFallbackDeltaOpKind,
    pub base_policy: Option<FontScriptCoveragePolicy>,
    pub target_policy: Option<FontScriptCoveragePolicy>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontFallbackDeltaStats {
    pub fonts_added: usize,
    pub fonts_modified: usize,
    pub fonts_removed: usize,
    pub fonts_unchanged: usize,
    pub locale_rules_added: usize,
    pub locale_rules_modified: usize,
    pub locale_rules_removed: usize,
    pub locale_rules_unchanged: usize,
    pub script_fallbacks_added: usize,
    pub script_fallbacks_modified: usize,
    pub script_fallbacks_removed: usize,
    pub script_fallbacks_unchanged: usize,
    pub locale_fallback_chains_added: usize,
    pub locale_fallback_chains_modified: usize,
    pub locale_fallback_chains_removed: usize,
    pub locale_fallback_chains_unchanged: usize,
    pub font_constraints_added: usize,
    pub font_constraints_modified: usize,
    pub font_constraints_removed: usize,
    pub font_constraints_unchanged: usize,
    pub platform_constraints_added: usize,
    pub platform_constraints_modified: usize,
    pub platform_constraints_removed: usize,
    pub platform_constraints_unchanged: usize,
    pub script_coverage_policies_added: usize,
    pub script_coverage_policies_modified: usize,
    pub script_coverage_policies_removed: usize,
    pub script_coverage_policies_unchanged: usize,
    pub default_locale_changed: bool,
    pub default_fallback_font_changed: bool,
    pub global_fallbacks_changed: bool,
    pub base_total_covered_codepoints: u64,
    pub target_total_covered_codepoints: u64,
    pub net_covered_codepoint_delta: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontFallbackDeltaPatch {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    pub base_default_locale: String,
    pub target_default_locale: String,
    pub base_default_fallback_font_id: Option<String>,
    pub target_default_fallback_font_id: Option<String>,
    pub base_global_fallbacks: Vec<String>,
    pub target_global_fallbacks: Vec<String>,
    #[serde(with = "hex32_serde")]
    pub base_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_manifest_digest_blake3: [u8; 32],
    pub font_deltas: Vec<FontAssetDescriptorDelta>,
    pub locale_rule_deltas: Vec<FontLocaleRuleDelta>,
    pub script_fallback_deltas: Vec<FontScriptFallbackDelta>,
    pub locale_fallback_chain_deltas: Vec<FontLocaleFallbackChainDelta>,
    pub font_constraint_deltas: Vec<FontEntryConstraintDelta>,
    pub platform_constraint_deltas: Vec<FontPlatformConstraintDelta>,
    pub script_coverage_policy_deltas: Vec<FontScriptCoveragePolicyDelta>,
    pub stats: FontFallbackDeltaStats,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

impl FontFallbackDeltaPatch {
    #[must_use]
    pub fn is_no_op(&self) -> bool {
        self.base_default_locale == self.target_default_locale
            && self.base_default_fallback_font_id == self.target_default_fallback_font_id
            && self.base_global_fallbacks == self.target_global_fallbacks
            && self.font_deltas.is_empty()
            && self.locale_rule_deltas.is_empty()
            && self.script_fallback_deltas.is_empty()
            && self.locale_fallback_chain_deltas.is_empty()
            && self.font_constraint_deltas.is_empty()
            && self.platform_constraint_deltas.is_empty()
            && self.script_coverage_policy_deltas.is_empty()
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_FONT_FALLBACK_DELTA_PATCH_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        encode_str(out, &self.base_default_locale);
        encode_str(out, &self.target_default_locale);
        encode_opt_str(out, self.base_default_fallback_font_id.as_deref());
        encode_opt_str(out, self.target_default_fallback_font_id.as_deref());
        encode_str_slice(out, &self.base_global_fallbacks);
        encode_str_slice(out, &self.target_global_fallbacks);
        out.extend_from_slice(&self.base_manifest_digest_blake3);
        out.extend_from_slice(&self.target_manifest_digest_blake3);

        encode_len(out, self.font_deltas.len());
        for delta in &self.font_deltas {
            encode_str(out, &delta.font_id);
            out.push(delta.op.discriminant());
            encode_opt_font_descriptor(out, delta.base_descriptor.as_ref());
            encode_opt_font_descriptor(out, delta.target_descriptor.as_ref());
        }

        encode_len(out, self.locale_rule_deltas.len());
        for delta in &self.locale_rule_deltas {
            encode_str(out, &delta.locale_tag);
            out.push(delta.op.discriminant());
            encode_opt_str_vec(out, delta.base_font_ids.as_deref());
            encode_opt_str_vec(out, delta.target_font_ids.as_deref());
        }

        encode_len(out, self.script_fallback_deltas.len());
        for delta in &self.script_fallback_deltas {
            out.push(script_discriminant(delta.script));
            out.push(delta.op.discriminant());
            encode_opt_str_vec(out, delta.base_font_ids.as_deref());
            encode_opt_str_vec(out, delta.target_font_ids.as_deref());
        }

        encode_len(out, self.locale_fallback_chain_deltas.len());
        for delta in &self.locale_fallback_chain_deltas {
            encode_str(out, &delta.locale_tag);
            out.push(delta.op.discriminant());
            encode_opt_str_vec(out, delta.base_chain.as_deref());
            encode_opt_str_vec(out, delta.target_chain.as_deref());
        }

        encode_len(out, self.font_constraint_deltas.len());
        for delta in &self.font_constraint_deltas {
            encode_str(out, &delta.font_id);
            out.push(delta.op.discriminant());
            encode_opt_font_constraint(out, delta.base_constraint.as_ref());
            encode_opt_font_constraint(out, delta.target_constraint.as_ref());
        }

        encode_len(out, self.platform_constraint_deltas.len());
        for delta in &self.platform_constraint_deltas {
            out.push(delta.platform.discriminant());
            out.push(delta.op.discriminant());
            encode_opt_platform_constraint(out, delta.base_constraint.as_ref());
            encode_opt_platform_constraint(out, delta.target_constraint.as_ref());
        }

        encode_len(out, self.script_coverage_policy_deltas.len());
        for delta in &self.script_coverage_policy_deltas {
            out.push(script_discriminant(delta.script));
            out.push(delta.op.discriminant());
            encode_opt_coverage_policy(out, delta.base_policy.as_ref());
            encode_opt_coverage_policy(out, delta.target_policy.as_ref());
        }

        encode_delta_stats(out, &self.stats);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.patch_digest_blake3
    }

    #[must_use]
    pub fn patch_digest_hex(&self) -> String {
        format_hex32(&self.patch_digest_blake3)
    }

    #[must_use]
    pub fn base_manifest_digest_hex(&self) -> String {
        format_hex32(&self.base_manifest_digest_blake3)
    }

    #[must_use]
    pub fn target_manifest_digest_hex(&self) -> String {
        format_hex32(&self.target_manifest_digest_blake3)
    }

    pub fn validate_integrity(&self) -> Result<(), FontFallbackDeltaError> {
        if self.schema_version != I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION {
            return Err(FontFallbackDeltaError::UnsupportedSchemaVersion {
                expected: I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(FontFallbackDeltaError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        validate_canonical_locale(&self.base_default_locale)?;
        validate_canonical_locale(&self.target_default_locale)?;
        if let Some(id) = &self.base_default_fallback_font_id {
            validate_font_id(id).map_err(map_font_fallback_error)?;
        }
        if let Some(id) = &self.target_default_fallback_font_id {
            validate_font_id(id).map_err(map_font_fallback_error)?;
        }
        validate_no_duplicate_font_ids("patch.base_global_fallbacks", &self.base_global_fallbacks)?;
        validate_no_duplicate_font_ids(
            "patch.target_global_fallbacks",
            &self.target_global_fallbacks,
        )?;

        let mut prev_font: Option<&str> = None;
        let mut fonts_added = 0_usize;
        let mut fonts_modified = 0_usize;
        let mut fonts_removed = 0_usize;
        for delta in &self.font_deltas {
            validate_font_id(&delta.font_id).map_err(map_font_fallback_error)?;
            if let Some(prev) = prev_font {
                if delta.font_id.as_str() == prev {
                    return Err(FontFallbackDeltaError::DuplicateDeltaKey {
                        key: format!("font:{}", delta.font_id),
                    });
                }
                if delta.font_id.as_str() < prev {
                    return Err(FontFallbackDeltaError::NonCanonicalOrder {
                        message: format!(
                            "font_deltas key `{}` must be strictly greater than `{prev}`",
                            delta.font_id
                        ),
                    });
                }
            }
            prev_font = Some(delta.font_id.as_str());
            validate_font_delta_structure(delta)?;
            match delta.op {
                FontFallbackDeltaOpKind::Add => fonts_added += 1,
                FontFallbackDeltaOpKind::Modify => fonts_modified += 1,
                FontFallbackDeltaOpKind::Remove => fonts_removed += 1,
            }
        }

        let mut prev_lr: Option<&str> = None;
        let mut lr_added = 0_usize;
        let mut lr_modified = 0_usize;
        let mut lr_removed = 0_usize;
        for delta in &self.locale_rule_deltas {
            validate_canonical_locale(&delta.locale_tag)?;
            if let Some(prev) = prev_lr {
                if delta.locale_tag.as_str() == prev {
                    return Err(FontFallbackDeltaError::DuplicateDeltaKey {
                        key: format!("locale_rule:{}", delta.locale_tag),
                    });
                }
                if delta.locale_tag.as_str() < prev {
                    return Err(FontFallbackDeltaError::NonCanonicalOrder {
                        message: format!(
                            "locale_rule_deltas locale `{}` must be strictly greater than `{prev}`",
                            delta.locale_tag
                        ),
                    });
                }
            }
            prev_lr = Some(delta.locale_tag.as_str());
            validate_locale_rule_delta_structure(delta)?;
            match delta.op {
                FontFallbackDeltaOpKind::Add => lr_added += 1,
                FontFallbackDeltaOpKind::Modify => lr_modified += 1,
                FontFallbackDeltaOpKind::Remove => lr_removed += 1,
            }
        }

        let mut prev_sf: Option<FontScript> = None;
        let mut sf_added = 0_usize;
        let mut sf_modified = 0_usize;
        let mut sf_removed = 0_usize;
        for delta in &self.script_fallback_deltas {
            if let Some(prev) = prev_sf {
                if delta.script == prev {
                    return Err(FontFallbackDeltaError::DuplicateDeltaKey {
                        key: format!("script_fallback:{}", delta.script.as_iso15924()),
                    });
                }
                if delta.script < prev {
                    return Err(FontFallbackDeltaError::NonCanonicalOrder {
                        message: format!(
                            "script_fallback_deltas script `{}` must be strictly greater than `{}`",
                            delta.script.as_iso15924(),
                            prev.as_iso15924()
                        ),
                    });
                }
            }
            prev_sf = Some(delta.script);
            validate_script_fallback_delta_structure(delta)?;
            match delta.op {
                FontFallbackDeltaOpKind::Add => sf_added += 1,
                FontFallbackDeltaOpKind::Modify => sf_modified += 1,
                FontFallbackDeltaOpKind::Remove => sf_removed += 1,
            }
        }

        let mut prev_lfc: Option<&str> = None;
        let mut lfc_added = 0_usize;
        let mut lfc_modified = 0_usize;
        let mut lfc_removed = 0_usize;
        for delta in &self.locale_fallback_chain_deltas {
            validate_canonical_locale(&delta.locale_tag)?;
            if let Some(prev) = prev_lfc {
                if delta.locale_tag.as_str() == prev {
                    return Err(FontFallbackDeltaError::DuplicateDeltaKey {
                        key: format!("locale_fallback_chain:{}", delta.locale_tag),
                    });
                }
                if delta.locale_tag.as_str() < prev {
                    return Err(FontFallbackDeltaError::NonCanonicalOrder {
                        message: format!(
                            "locale_fallback_chain_deltas locale `{}` must be strictly greater than `{prev}`",
                            delta.locale_tag
                        ),
                    });
                }
            }
            prev_lfc = Some(delta.locale_tag.as_str());
            validate_locale_fallback_chain_delta_structure(delta)?;
            match delta.op {
                FontFallbackDeltaOpKind::Add => lfc_added += 1,
                FontFallbackDeltaOpKind::Modify => lfc_modified += 1,
                FontFallbackDeltaOpKind::Remove => lfc_removed += 1,
            }
        }

        let mut prev_fc: Option<&str> = None;
        let mut fc_added = 0_usize;
        let mut fc_modified = 0_usize;
        let mut fc_removed = 0_usize;
        for delta in &self.font_constraint_deltas {
            validate_font_id(&delta.font_id).map_err(map_font_fallback_error)?;
            if let Some(prev) = prev_fc {
                if delta.font_id.as_str() == prev {
                    return Err(FontFallbackDeltaError::DuplicateDeltaKey {
                        key: format!("font_constraint:{}", delta.font_id),
                    });
                }
                if delta.font_id.as_str() < prev {
                    return Err(FontFallbackDeltaError::NonCanonicalOrder {
                        message: format!(
                            "font_constraint_deltas font_id `{}` must be strictly greater than `{prev}`",
                            delta.font_id
                        ),
                    });
                }
            }
            prev_fc = Some(delta.font_id.as_str());
            validate_font_constraint_delta_structure(delta)?;
            match delta.op {
                FontFallbackDeltaOpKind::Add => fc_added += 1,
                FontFallbackDeltaOpKind::Modify => fc_modified += 1,
                FontFallbackDeltaOpKind::Remove => fc_removed += 1,
            }
        }

        let mut prev_pc: Option<FontPlatformTarget> = None;
        let mut pc_added = 0_usize;
        let mut pc_modified = 0_usize;
        let mut pc_removed = 0_usize;
        for delta in &self.platform_constraint_deltas {
            if let Some(prev) = prev_pc {
                if delta.platform == prev {
                    return Err(FontFallbackDeltaError::DuplicateDeltaKey {
                        key: format!("platform_constraint:{}", delta.platform.as_str()),
                    });
                }
                if delta.platform < prev {
                    return Err(FontFallbackDeltaError::NonCanonicalOrder {
                        message: format!(
                            "platform_constraint_deltas platform `{}` must be strictly greater than `{}`",
                            delta.platform.as_str(),
                            prev.as_str()
                        ),
                    });
                }
            }
            prev_pc = Some(delta.platform);
            validate_platform_constraint_delta_structure(delta)?;
            match delta.op {
                FontFallbackDeltaOpKind::Add => pc_added += 1,
                FontFallbackDeltaOpKind::Modify => pc_modified += 1,
                FontFallbackDeltaOpKind::Remove => pc_removed += 1,
            }
        }

        let mut prev_scp: Option<FontScript> = None;
        let mut scp_added = 0_usize;
        let mut scp_modified = 0_usize;
        let mut scp_removed = 0_usize;
        for delta in &self.script_coverage_policy_deltas {
            if let Some(prev) = prev_scp {
                if delta.script == prev {
                    return Err(FontFallbackDeltaError::DuplicateDeltaKey {
                        key: format!("script_coverage_policy:{}", delta.script.as_iso15924()),
                    });
                }
                if delta.script < prev {
                    return Err(FontFallbackDeltaError::NonCanonicalOrder {
                        message: format!(
                            "script_coverage_policy_deltas script `{}` must be strictly greater than `{}`",
                            delta.script.as_iso15924(),
                            prev.as_iso15924()
                        ),
                    });
                }
            }
            prev_scp = Some(delta.script);
            validate_coverage_policy_delta_structure(delta)?;
            match delta.op {
                FontFallbackDeltaOpKind::Add => scp_added += 1,
                FontFallbackDeltaOpKind::Modify => scp_modified += 1,
                FontFallbackDeltaOpKind::Remove => scp_removed += 1,
            }
        }

        let expected_net_codepoints = clamp_i128_to_i64(
            i128::from(self.stats.target_total_covered_codepoints)
                - i128::from(self.stats.base_total_covered_codepoints),
        );
        let expected_default_locale_changed =
            self.base_default_locale != self.target_default_locale;
        let expected_default_fb_changed =
            self.base_default_fallback_font_id != self.target_default_fallback_font_id;
        let expected_global_fb_changed = self.base_global_fallbacks != self.target_global_fallbacks;

        if self.stats.fonts_added != fonts_added
            || self.stats.fonts_modified != fonts_modified
            || self.stats.fonts_removed != fonts_removed
            || self.stats.locale_rules_added != lr_added
            || self.stats.locale_rules_modified != lr_modified
            || self.stats.locale_rules_removed != lr_removed
            || self.stats.script_fallbacks_added != sf_added
            || self.stats.script_fallbacks_modified != sf_modified
            || self.stats.script_fallbacks_removed != sf_removed
            || self.stats.locale_fallback_chains_added != lfc_added
            || self.stats.locale_fallback_chains_modified != lfc_modified
            || self.stats.locale_fallback_chains_removed != lfc_removed
            || self.stats.font_constraints_added != fc_added
            || self.stats.font_constraints_modified != fc_modified
            || self.stats.font_constraints_removed != fc_removed
            || self.stats.platform_constraints_added != pc_added
            || self.stats.platform_constraints_modified != pc_modified
            || self.stats.platform_constraints_removed != pc_removed
            || self.stats.script_coverage_policies_added != scp_added
            || self.stats.script_coverage_policies_modified != scp_modified
            || self.stats.script_coverage_policies_removed != scp_removed
            || self.stats.default_locale_changed != expected_default_locale_changed
            || self.stats.default_fallback_font_changed != expected_default_fb_changed
            || self.stats.global_fallbacks_changed != expected_global_fb_changed
            || self.stats.net_covered_codepoint_delta != expected_net_codepoints
        {
            return Err(FontFallbackDeltaError::StatsMismatch {
                reason: format!(
                    "stats mismatch: expected fonts=+{fonts_added}/~{fonts_modified}/-{fonts_removed}, locale_rules=+{lr_added}/~{lr_modified}/-{lr_removed}, script_fallbacks=+{sf_added}/~{sf_modified}/-{sf_removed}, chains=+{lfc_added}/~{lfc_modified}/-{lfc_removed}, font_constraints=+{fc_added}/~{fc_modified}/-{fc_removed}, platform_constraints=+{pc_added}/~{pc_modified}/-{pc_removed}, coverage_policies=+{scp_added}/~{scp_modified}/-{scp_removed}, net_codepoints={expected_net_codepoints}"
                ),
            });
        }

        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.patch_digest_blake3 {
            return Err(FontFallbackDeltaError::SelfDigestMismatch {
                subject: "font fallback delta patch",
                expected_hex: self.patch_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, FontFallbackDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| FontFallbackDeltaError::Deserialize {
                format: "RON",
                message: err.to_string(),
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_patch_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, FontFallbackDeltaError> {
        check_payload_size(raw)?;
        let value = parse_json_str(raw).map_err(|message| FontFallbackDeltaError::Deserialize {
            format: "JSON",
            message,
        })?;
        let parsed =
            decode_patch_json(&value).map_err(|message| FontFallbackDeltaError::Deserialize {
                format: "JSON",
                message,
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontFallbackDeltaVerificationReport {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub actual_base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub simulated_target_digest_blake3: [u8; 32],
    pub font_ops_verified: usize,
    pub locale_rule_ops_verified: usize,
    pub script_fallback_ops_verified: usize,
    pub locale_fallback_chain_ops_verified: usize,
    pub font_constraint_ops_verified: usize,
    pub platform_constraint_ops_verified: usize,
    pub script_coverage_policy_ops_verified: usize,
    pub stats: FontFallbackDeltaStats,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl FontFallbackDeltaVerificationReport {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_FONT_FALLBACK_DELTA_VERIFICATION_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.patch_digest_blake3);
        out.extend_from_slice(&self.actual_base_digest_blake3);
        out.extend_from_slice(&self.simulated_target_digest_blake3);
        encode_len(out, self.font_ops_verified);
        encode_len(out, self.locale_rule_ops_verified);
        encode_len(out, self.script_fallback_ops_verified);
        encode_len(out, self.locale_fallback_chain_ops_verified);
        encode_len(out, self.font_constraint_ops_verified);
        encode_len(out, self.platform_constraint_ops_verified);
        encode_len(out, self.script_coverage_policy_ops_verified);
        encode_delta_stats(out, &self.stats);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        format_hex32(&self.report_digest_blake3)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_verification_report_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontFallbackDeltaRollbackPlan {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub forward_patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub pre_apply_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub post_apply_manifest_digest_blake3: [u8; 32],
    pub inverse_patch: FontFallbackDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest_blake3: [u8; 32],
}

impl FontFallbackDeltaRollbackPlan {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_FONT_FALLBACK_DELTA_ROLLBACK_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.forward_patch_digest_blake3);
        out.extend_from_slice(&self.pre_apply_manifest_digest_blake3);
        out.extend_from_slice(&self.post_apply_manifest_digest_blake3);
        out.extend_from_slice(&self.inverse_patch.patch_digest_blake3);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.rollback_digest_blake3
    }

    #[must_use]
    pub fn rollback_digest_hex(&self) -> String {
        format_hex32(&self.rollback_digest_blake3)
    }

    pub fn validate_integrity(&self) -> Result<(), FontFallbackDeltaError> {
        if self.schema_version != I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION {
            return Err(FontFallbackDeltaError::UnsupportedSchemaVersion {
                expected: I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(FontFallbackDeltaError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        self.inverse_patch.validate_integrity()?;
        if self.inverse_patch.base_manifest_digest_blake3 != self.post_apply_manifest_digest_blake3
        {
            return Err(FontFallbackDeltaError::BaseDigestMismatch {
                expected_hex: format_hex32(&self.post_apply_manifest_digest_blake3),
                actual_hex: self.inverse_patch.base_manifest_digest_hex(),
            });
        }
        if self.inverse_patch.target_manifest_digest_blake3 != self.pre_apply_manifest_digest_blake3
        {
            return Err(FontFallbackDeltaError::TargetDigestMismatch {
                expected_hex: format_hex32(&self.pre_apply_manifest_digest_blake3),
                actual_hex: self.inverse_patch.target_manifest_digest_hex(),
            });
        }
        let mut scratch = Vec::with_capacity(256);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.rollback_digest_blake3 {
            return Err(FontFallbackDeltaError::SelfDigestMismatch {
                subject: "font fallback delta rollback plan",
                expected_hex: self.rollback_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, FontFallbackDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| FontFallbackDeltaError::Deserialize {
                format: "RON",
                message: err.to_string(),
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_rollback_plan_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, FontFallbackDeltaError> {
        check_payload_size(raw)?;
        let value = parse_json_str(raw).map_err(|message| FontFallbackDeltaError::Deserialize {
            format: "JSON",
            message,
        })?;
        let parsed = decode_rollback_plan_json(&value).map_err(|message| {
            FontFallbackDeltaError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontFallbackDeltaApplyOutcome {
    pub verification: FontFallbackDeltaVerificationReport,
    pub rollback: FontFallbackDeltaRollbackPlan,
}

pub fn plan_i18n_font_fallback_delta(
    base: &FontFallbackPolicyManifest,
    target: &FontFallbackPolicyManifest,
    logical_patch_version: u64,
) -> Result<FontFallbackDeltaPatch, FontFallbackDeltaError> {
    if logical_patch_version == 0 {
        return Err(FontFallbackDeltaError::InvalidPatchVersion {
            version: logical_patch_version,
        });
    }
    validate_manifest_baseline(base, "base")?;
    validate_manifest_baseline(target, "target")?;

    let mut all_font_ids = BTreeSet::new();
    for id in base.registry.fonts.keys() {
        all_font_ids.insert(id.as_str());
    }
    for id in target.registry.fonts.keys() {
        all_font_ids.insert(id.as_str());
    }

    let mut font_deltas = Vec::new();
    let mut fonts_added = 0_usize;
    let mut fonts_modified = 0_usize;
    let mut fonts_removed = 0_usize;
    let mut fonts_unchanged = 0_usize;
    for font_id in all_font_ids {
        match (
            base.registry.fonts.get(font_id),
            target.registry.fonts.get(font_id),
        ) {
            (None, Some(t)) => {
                fonts_added += 1;
                font_deltas.push(FontAssetDescriptorDelta {
                    font_id: font_id.to_owned(),
                    op: FontFallbackDeltaOpKind::Add,
                    base_descriptor: None,
                    target_descriptor: Some(t.clone()),
                });
            }
            (Some(b), Some(t)) => {
                if b == t {
                    fonts_unchanged += 1;
                } else {
                    fonts_modified += 1;
                    font_deltas.push(FontAssetDescriptorDelta {
                        font_id: font_id.to_owned(),
                        op: FontFallbackDeltaOpKind::Modify,
                        base_descriptor: Some(b.clone()),
                        target_descriptor: Some(t.clone()),
                    });
                }
            }
            (Some(b), None) => {
                fonts_removed += 1;
                font_deltas.push(FontAssetDescriptorDelta {
                    font_id: font_id.to_owned(),
                    op: FontFallbackDeltaOpKind::Remove,
                    base_descriptor: Some(b.clone()),
                    target_descriptor: None,
                });
            }
            (None, None) => {}
        }
    }

    let mut all_locale_rules = BTreeSet::new();
    for loc in base.registry.locale_rules.keys() {
        all_locale_rules.insert(loc.as_str());
    }
    for loc in target.registry.locale_rules.keys() {
        all_locale_rules.insert(loc.as_str());
    }
    let mut locale_rule_deltas = Vec::new();
    let mut locale_rules_added = 0_usize;
    let mut locale_rules_modified = 0_usize;
    let mut locale_rules_removed = 0_usize;
    let mut locale_rules_unchanged = 0_usize;
    for locale in all_locale_rules {
        match (
            base.registry.locale_rules.get(locale),
            target.registry.locale_rules.get(locale),
        ) {
            (None, Some(t)) => {
                locale_rules_added += 1;
                locale_rule_deltas.push(FontLocaleRuleDelta {
                    locale_tag: locale.to_owned(),
                    op: FontFallbackDeltaOpKind::Add,
                    base_font_ids: None,
                    target_font_ids: Some(t.clone()),
                });
            }
            (Some(b), Some(t)) => {
                if b == t {
                    locale_rules_unchanged += 1;
                } else {
                    locale_rules_modified += 1;
                    locale_rule_deltas.push(FontLocaleRuleDelta {
                        locale_tag: locale.to_owned(),
                        op: FontFallbackDeltaOpKind::Modify,
                        base_font_ids: Some(b.clone()),
                        target_font_ids: Some(t.clone()),
                    });
                }
            }
            (Some(b), None) => {
                locale_rules_removed += 1;
                locale_rule_deltas.push(FontLocaleRuleDelta {
                    locale_tag: locale.to_owned(),
                    op: FontFallbackDeltaOpKind::Remove,
                    base_font_ids: Some(b.clone()),
                    target_font_ids: None,
                });
            }
            (None, None) => {}
        }
    }

    let mut all_script_fbs = BTreeSet::new();
    for &script in base.registry.script_fallbacks.keys() {
        all_script_fbs.insert(script);
    }
    for &script in target.registry.script_fallbacks.keys() {
        all_script_fbs.insert(script);
    }
    let mut script_fallback_deltas = Vec::new();
    let mut script_fallbacks_added = 0_usize;
    let mut script_fallbacks_modified = 0_usize;
    let mut script_fallbacks_removed = 0_usize;
    let mut script_fallbacks_unchanged = 0_usize;
    for script in all_script_fbs {
        match (
            base.registry.script_fallbacks.get(&script),
            target.registry.script_fallbacks.get(&script),
        ) {
            (None, Some(t)) => {
                script_fallbacks_added += 1;
                script_fallback_deltas.push(FontScriptFallbackDelta {
                    script,
                    op: FontFallbackDeltaOpKind::Add,
                    base_font_ids: None,
                    target_font_ids: Some(t.clone()),
                });
            }
            (Some(b), Some(t)) => {
                if b == t {
                    script_fallbacks_unchanged += 1;
                } else {
                    script_fallbacks_modified += 1;
                    script_fallback_deltas.push(FontScriptFallbackDelta {
                        script,
                        op: FontFallbackDeltaOpKind::Modify,
                        base_font_ids: Some(b.clone()),
                        target_font_ids: Some(t.clone()),
                    });
                }
            }
            (Some(b), None) => {
                script_fallbacks_removed += 1;
                script_fallback_deltas.push(FontScriptFallbackDelta {
                    script,
                    op: FontFallbackDeltaOpKind::Remove,
                    base_font_ids: Some(b.clone()),
                    target_font_ids: None,
                });
            }
            (None, None) => {}
        }
    }

    let mut all_lfc_locales = BTreeSet::new();
    for loc in base.locale_fallback_chains.keys() {
        all_lfc_locales.insert(loc.as_str());
    }
    for loc in target.locale_fallback_chains.keys() {
        all_lfc_locales.insert(loc.as_str());
    }
    let mut locale_fallback_chain_deltas = Vec::new();
    let mut locale_fallback_chains_added = 0_usize;
    let mut locale_fallback_chains_modified = 0_usize;
    let mut locale_fallback_chains_removed = 0_usize;
    let mut locale_fallback_chains_unchanged = 0_usize;
    for locale in all_lfc_locales {
        match (
            base.locale_fallback_chains.get(locale),
            target.locale_fallback_chains.get(locale),
        ) {
            (None, Some(t)) => {
                locale_fallback_chains_added += 1;
                locale_fallback_chain_deltas.push(FontLocaleFallbackChainDelta {
                    locale_tag: locale.to_owned(),
                    op: FontFallbackDeltaOpKind::Add,
                    base_chain: None,
                    target_chain: Some(t.clone()),
                });
            }
            (Some(b), Some(t)) => {
                if b == t {
                    locale_fallback_chains_unchanged += 1;
                } else {
                    locale_fallback_chains_modified += 1;
                    locale_fallback_chain_deltas.push(FontLocaleFallbackChainDelta {
                        locale_tag: locale.to_owned(),
                        op: FontFallbackDeltaOpKind::Modify,
                        base_chain: Some(b.clone()),
                        target_chain: Some(t.clone()),
                    });
                }
            }
            (Some(b), None) => {
                locale_fallback_chains_removed += 1;
                locale_fallback_chain_deltas.push(FontLocaleFallbackChainDelta {
                    locale_tag: locale.to_owned(),
                    op: FontFallbackDeltaOpKind::Remove,
                    base_chain: Some(b.clone()),
                    target_chain: None,
                });
            }
            (None, None) => {}
        }
    }

    let mut all_fc_ids = BTreeSet::new();
    for id in base.font_entry_constraints.keys() {
        all_fc_ids.insert(id.as_str());
    }
    for id in target.font_entry_constraints.keys() {
        all_fc_ids.insert(id.as_str());
    }
    let mut font_constraint_deltas = Vec::new();
    let mut font_constraints_added = 0_usize;
    let mut font_constraints_modified = 0_usize;
    let mut font_constraints_removed = 0_usize;
    let mut font_constraints_unchanged = 0_usize;
    for font_id in all_fc_ids {
        match (
            base.font_entry_constraints.get(font_id),
            target.font_entry_constraints.get(font_id),
        ) {
            (None, Some(t)) => {
                font_constraints_added += 1;
                font_constraint_deltas.push(FontEntryConstraintDelta {
                    font_id: font_id.to_owned(),
                    op: FontFallbackDeltaOpKind::Add,
                    base_constraint: None,
                    target_constraint: Some(t.clone()),
                });
            }
            (Some(b), Some(t)) => {
                if b == t {
                    font_constraints_unchanged += 1;
                } else {
                    font_constraints_modified += 1;
                    font_constraint_deltas.push(FontEntryConstraintDelta {
                        font_id: font_id.to_owned(),
                        op: FontFallbackDeltaOpKind::Modify,
                        base_constraint: Some(b.clone()),
                        target_constraint: Some(t.clone()),
                    });
                }
            }
            (Some(b), None) => {
                font_constraints_removed += 1;
                font_constraint_deltas.push(FontEntryConstraintDelta {
                    font_id: font_id.to_owned(),
                    op: FontFallbackDeltaOpKind::Remove,
                    base_constraint: Some(b.clone()),
                    target_constraint: None,
                });
            }
            (None, None) => {}
        }
    }

    let mut all_platforms = BTreeSet::new();
    for &p in base.platform_constraints.keys() {
        all_platforms.insert(p);
    }
    for &p in target.platform_constraints.keys() {
        all_platforms.insert(p);
    }
    let mut platform_constraint_deltas = Vec::new();
    let mut platform_constraints_added = 0_usize;
    let mut platform_constraints_modified = 0_usize;
    let mut platform_constraints_removed = 0_usize;
    let mut platform_constraints_unchanged = 0_usize;
    for platform in all_platforms {
        match (
            base.platform_constraints.get(&platform),
            target.platform_constraints.get(&platform),
        ) {
            (None, Some(t)) => {
                platform_constraints_added += 1;
                platform_constraint_deltas.push(FontPlatformConstraintDelta {
                    platform,
                    op: FontFallbackDeltaOpKind::Add,
                    base_constraint: None,
                    target_constraint: Some(t.clone()),
                });
            }
            (Some(b), Some(t)) => {
                if b == t {
                    platform_constraints_unchanged += 1;
                } else {
                    platform_constraints_modified += 1;
                    platform_constraint_deltas.push(FontPlatformConstraintDelta {
                        platform,
                        op: FontFallbackDeltaOpKind::Modify,
                        base_constraint: Some(b.clone()),
                        target_constraint: Some(t.clone()),
                    });
                }
            }
            (Some(b), None) => {
                platform_constraints_removed += 1;
                platform_constraint_deltas.push(FontPlatformConstraintDelta {
                    platform,
                    op: FontFallbackDeltaOpKind::Remove,
                    base_constraint: Some(b.clone()),
                    target_constraint: None,
                });
            }
            (None, None) => {}
        }
    }

    let mut all_cov_scripts = BTreeSet::new();
    for &script in base.script_coverage_policies.keys() {
        all_cov_scripts.insert(script);
    }
    for &script in target.script_coverage_policies.keys() {
        all_cov_scripts.insert(script);
    }
    let mut script_coverage_policy_deltas = Vec::new();
    let mut script_coverage_policies_added = 0_usize;
    let mut script_coverage_policies_modified = 0_usize;
    let mut script_coverage_policies_removed = 0_usize;
    let mut script_coverage_policies_unchanged = 0_usize;
    for script in all_cov_scripts {
        match (
            base.script_coverage_policies.get(&script),
            target.script_coverage_policies.get(&script),
        ) {
            (None, Some(t)) => {
                script_coverage_policies_added += 1;
                script_coverage_policy_deltas.push(FontScriptCoveragePolicyDelta {
                    script,
                    op: FontFallbackDeltaOpKind::Add,
                    base_policy: None,
                    target_policy: Some(t.clone()),
                });
            }
            (Some(b), Some(t)) => {
                if b == t {
                    script_coverage_policies_unchanged += 1;
                } else {
                    script_coverage_policies_modified += 1;
                    script_coverage_policy_deltas.push(FontScriptCoveragePolicyDelta {
                        script,
                        op: FontFallbackDeltaOpKind::Modify,
                        base_policy: Some(b.clone()),
                        target_policy: Some(t.clone()),
                    });
                }
            }
            (Some(b), None) => {
                script_coverage_policies_removed += 1;
                script_coverage_policy_deltas.push(FontScriptCoveragePolicyDelta {
                    script,
                    op: FontFallbackDeltaOpKind::Remove,
                    base_policy: Some(b.clone()),
                    target_policy: None,
                });
            }
            (None, None) => {}
        }
    }

    let base_total_covered_codepoints = base.total_union_covered_codepoints();
    let target_total_covered_codepoints = target.total_union_covered_codepoints();

    let stats = FontFallbackDeltaStats {
        fonts_added,
        fonts_modified,
        fonts_removed,
        fonts_unchanged,
        locale_rules_added,
        locale_rules_modified,
        locale_rules_removed,
        locale_rules_unchanged,
        script_fallbacks_added,
        script_fallbacks_modified,
        script_fallbacks_removed,
        script_fallbacks_unchanged,
        locale_fallback_chains_added,
        locale_fallback_chains_modified,
        locale_fallback_chains_removed,
        locale_fallback_chains_unchanged,
        font_constraints_added,
        font_constraints_modified,
        font_constraints_removed,
        font_constraints_unchanged,
        platform_constraints_added,
        platform_constraints_modified,
        platform_constraints_removed,
        platform_constraints_unchanged,
        script_coverage_policies_added,
        script_coverage_policies_modified,
        script_coverage_policies_removed,
        script_coverage_policies_unchanged,
        default_locale_changed: base.registry.default_locale != target.registry.default_locale,
        default_fallback_font_changed: base.default_fallback_font_id
            != target.default_fallback_font_id,
        global_fallbacks_changed: base.registry.global_fallbacks
            != target.registry.global_fallbacks,
        base_total_covered_codepoints,
        target_total_covered_codepoints,
        net_covered_codepoint_delta: clamp_i128_to_i64(
            i128::from(target_total_covered_codepoints) - i128::from(base_total_covered_codepoints),
        ),
    };

    let mut patch = FontFallbackDeltaPatch {
        schema_version: I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION,
        logical_patch_version,
        base_default_locale: base.registry.default_locale.clone(),
        target_default_locale: target.registry.default_locale.clone(),
        base_default_fallback_font_id: base.default_fallback_font_id.clone(),
        target_default_fallback_font_id: target.default_fallback_font_id.clone(),
        base_global_fallbacks: base.registry.global_fallbacks.clone(),
        target_global_fallbacks: target.registry.global_fallbacks.clone(),
        base_manifest_digest_blake3: base.manifest_digest_blake3,
        target_manifest_digest_blake3: target.manifest_digest_blake3,
        font_deltas,
        locale_rule_deltas,
        script_fallback_deltas,
        locale_fallback_chain_deltas,
        font_constraint_deltas,
        platform_constraint_deltas,
        script_coverage_policy_deltas,
        stats,
        patch_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(512);
    patch.patch_digest_blake3 = patch.compute_digest_blake3_into(&mut scratch);
    Ok(patch)
}

pub fn verify_i18n_font_fallback_delta(
    current: &FontFallbackPolicyManifest,
    patch: &FontFallbackDeltaPatch,
) -> Result<FontFallbackDeltaVerificationReport, FontFallbackDeltaError> {
    verify_i18n_font_fallback_delta_with_options(
        current,
        patch,
        &FontFallbackDeltaPreflightOptions::default(),
    )
}

pub fn verify_i18n_font_fallback_delta_with_options(
    current: &FontFallbackPolicyManifest,
    patch: &FontFallbackDeltaPatch,
    options: &FontFallbackDeltaPreflightOptions,
) -> Result<FontFallbackDeltaVerificationReport, FontFallbackDeltaError> {
    let (_, report) = simulate_and_verify_delta(current, patch, options)?;
    Ok(report)
}

pub fn apply_i18n_font_fallback_delta(
    current: &mut FontFallbackPolicyManifest,
    patch: &FontFallbackDeltaPatch,
) -> Result<FontFallbackDeltaApplyOutcome, FontFallbackDeltaError> {
    apply_i18n_font_fallback_delta_with_options(
        current,
        patch,
        &FontFallbackDeltaPreflightOptions::default(),
    )
}

pub fn apply_i18n_font_fallback_delta_with_options(
    current: &mut FontFallbackPolicyManifest,
    patch: &FontFallbackDeltaPatch,
    options: &FontFallbackDeltaPreflightOptions,
) -> Result<FontFallbackDeltaApplyOutcome, FontFallbackDeltaError> {
    let (next_manifest, outcome) =
        apply_i18n_font_fallback_delta_cloned_with_options(current, patch, options)?;
    *current = next_manifest;
    Ok(outcome)
}

pub fn apply_i18n_font_fallback_delta_cloned(
    current: &FontFallbackPolicyManifest,
    patch: &FontFallbackDeltaPatch,
) -> Result<(FontFallbackPolicyManifest, FontFallbackDeltaApplyOutcome), FontFallbackDeltaError> {
    apply_i18n_font_fallback_delta_cloned_with_options(
        current,
        patch,
        &FontFallbackDeltaPreflightOptions::default(),
    )
}

pub fn apply_i18n_font_fallback_delta_cloned_with_options(
    current: &FontFallbackPolicyManifest,
    patch: &FontFallbackDeltaPatch,
    options: &FontFallbackDeltaPreflightOptions,
) -> Result<(FontFallbackPolicyManifest, FontFallbackDeltaApplyOutcome), FontFallbackDeltaError> {
    let (next_manifest, verification) = simulate_and_verify_delta(current, patch, options)?;
    let inverse_patch =
        plan_i18n_font_fallback_delta(&next_manifest, current, patch.logical_patch_version)?;
    let mut rollback = FontFallbackDeltaRollbackPlan {
        schema_version: I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        forward_patch_digest_blake3: patch.patch_digest_blake3,
        pre_apply_manifest_digest_blake3: current.manifest_digest_blake3,
        post_apply_manifest_digest_blake3: next_manifest.manifest_digest_blake3,
        inverse_patch,
        rollback_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    rollback.rollback_digest_blake3 = rollback.compute_digest_blake3_into(&mut scratch);

    Ok((
        next_manifest,
        FontFallbackDeltaApplyOutcome {
            verification,
            rollback,
        },
    ))
}

pub fn apply_i18n_font_fallback_delta_rollback(
    current: &mut FontFallbackPolicyManifest,
    rollback: &FontFallbackDeltaRollbackPlan,
) -> Result<FontFallbackDeltaVerificationReport, FontFallbackDeltaError> {
    let (restored, report) = apply_i18n_font_fallback_delta_rollback_cloned(current, rollback)?;
    *current = restored;
    Ok(report)
}

pub fn apply_i18n_font_fallback_delta_rollback_cloned(
    current: &FontFallbackPolicyManifest,
    rollback: &FontFallbackDeltaRollbackPlan,
) -> Result<
    (
        FontFallbackPolicyManifest,
        FontFallbackDeltaVerificationReport,
    ),
    FontFallbackDeltaError,
> {
    rollback.validate_integrity()?;
    if current.manifest_digest_blake3 != rollback.post_apply_manifest_digest_blake3 {
        return Err(FontFallbackDeltaError::BaseDigestMismatch {
            expected_hex: format_hex32(&rollback.post_apply_manifest_digest_blake3),
            actual_hex: current.manifest_digest_hex(),
        });
    }
    simulate_and_verify_delta(
        current,
        &rollback.inverse_patch,
        &FontFallbackDeltaPreflightOptions::for_rollback(),
    )
}

pub fn diagnose_i18n_font_fallback_delta(
    current: &FontFallbackPolicyManifest,
    patch: &FontFallbackDeltaPatch,
) -> FontFallbackDeltaDiagnosticReport {
    diagnose_i18n_font_fallback_delta_with_options(
        current,
        patch,
        &FontFallbackDeltaPreflightOptions::default(),
    )
}

pub fn diagnose_i18n_font_fallback_delta_with_options(
    current: &FontFallbackPolicyManifest,
    patch: &FontFallbackDeltaPatch,
    options: &FontFallbackDeltaPreflightOptions,
) -> FontFallbackDeltaDiagnosticReport {
    let mut diagnostics = Vec::new();

    if current.schema_version != I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION {
        diagnostics.push(FontFallbackDeltaDiagnostic {
            severity: FontFallbackDeltaDiagnosticSeverity::Error,
            code: FontFallbackDeltaDiagnosticCode::BaseManifestInvalid,
            subject: String::from("base.schema_version"),
            detail: format!(
                "unsupported base manifest schema version {} (expected {})",
                current.schema_version, I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if !current.verify_self_digest() {
        diagnostics.push(FontFallbackDeltaDiagnostic {
            severity: FontFallbackDeltaDiagnosticSeverity::Error,
            code: FontFallbackDeltaDiagnosticCode::BaseManifestInvalid,
            subject: String::from("base.manifest_digest_blake3"),
            detail: String::from("base policy manifest self-digest verification failed"),
        });
    }

    if patch.schema_version != I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION {
        diagnostics.push(FontFallbackDeltaDiagnostic {
            severity: FontFallbackDeltaDiagnosticSeverity::Error,
            code: FontFallbackDeltaDiagnosticCode::UnsupportedSchemaVersion,
            subject: String::from("patch.schema_version"),
            detail: format!(
                "unsupported delta patch schema version {} (expected {})",
                patch.schema_version, I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if patch.logical_patch_version == 0 {
        diagnostics.push(FontFallbackDeltaDiagnostic {
            severity: FontFallbackDeltaDiagnosticSeverity::Error,
            code: FontFallbackDeltaDiagnosticCode::InvalidPatchVersion,
            subject: String::from("patch.logical_patch_version"),
            detail: String::from("logical_patch_version must be >= 1"),
        });
    }

    if let Err(err) = validate_canonical_locale(&patch.base_default_locale) {
        push_error_diagnostic(&mut diagnostics, "patch.base_default_locale", &err);
    }
    if let Err(err) = validate_canonical_locale(&patch.target_default_locale) {
        push_error_diagnostic(&mut diagnostics, "patch.target_default_locale", &err);
    }
    if current.registry.default_locale != patch.base_default_locale {
        diagnostics.push(FontFallbackDeltaDiagnostic {
            severity: FontFallbackDeltaDiagnosticSeverity::Error,
            code: FontFallbackDeltaDiagnosticCode::BaseDefaultLocaleMismatch,
            subject: String::from("base.default_locale"),
            detail: format!(
                "expected base default_locale `{}`, observed `{}`",
                patch.base_default_locale, current.registry.default_locale
            ),
        });
    }
    if current.default_fallback_font_id != patch.base_default_fallback_font_id {
        diagnostics.push(FontFallbackDeltaDiagnostic {
            severity: FontFallbackDeltaDiagnosticSeverity::Error,
            code: FontFallbackDeltaDiagnosticCode::PreconditionDrift,
            subject: String::from("base.default_fallback_font_id"),
            detail: String::from("base default_fallback_font_id drifted from patch expectation"),
        });
    }
    if current.registry.global_fallbacks != patch.base_global_fallbacks {
        diagnostics.push(FontFallbackDeltaDiagnostic {
            severity: FontFallbackDeltaDiagnosticSeverity::Error,
            code: FontFallbackDeltaDiagnosticCode::PreconditionDrift,
            subject: String::from("base.global_fallbacks"),
            detail: String::from("base global_fallbacks drifted from patch expectation"),
        });
    }
    if current.manifest_digest_blake3 != patch.base_manifest_digest_blake3 {
        diagnostics.push(FontFallbackDeltaDiagnostic {
            severity: FontFallbackDeltaDiagnosticSeverity::Error,
            code: FontFallbackDeltaDiagnosticCode::BaseDigestMismatch,
            subject: String::from("base.manifest_digest_blake3"),
            detail: format!(
                "expected base digest {}, observed {}",
                patch.base_manifest_digest_hex(),
                current.manifest_digest_hex()
            ),
        });
    }

    let mut scratch = Vec::with_capacity(512);
    let computed_patch_digest = patch.compute_digest_blake3_into(&mut scratch);
    if computed_patch_digest != patch.patch_digest_blake3 {
        diagnostics.push(FontFallbackDeltaDiagnostic {
            severity: FontFallbackDeltaDiagnosticSeverity::Error,
            code: FontFallbackDeltaDiagnosticCode::SelfDigestMismatch,
            subject: String::from("patch.patch_digest_blake3"),
            detail: format!(
                "expected patch digest {}, computed {}",
                patch.patch_digest_hex(),
                format_hex32(&computed_patch_digest)
            ),
        });
    }

    diagnose_font_deltas(current, patch, &mut diagnostics);
    diagnose_locale_rule_deltas(current, patch, &mut diagnostics);
    diagnose_script_fallback_deltas(current, patch, &mut diagnostics);
    diagnose_locale_fallback_chain_deltas(current, patch, &mut diagnostics);
    diagnose_font_constraint_deltas(current, patch, &mut diagnostics);
    diagnose_platform_constraint_deltas(current, patch, &mut diagnostics);
    diagnose_coverage_policy_deltas(current, patch, &mut diagnostics);

    if diagnostics.is_empty()
        && let Err(err) = simulate_and_verify_delta(current, patch, options)
    {
        push_error_diagnostic(&mut diagnostics, "patch.simulation", &err);
    }

    diagnostics.sort();
    diagnostics.dedup();

    let mut summary = FontFallbackDeltaDiagnosticSummary::default();
    for diag in &diagnostics {
        match diag.severity {
            FontFallbackDeltaDiagnosticSeverity::Info => summary.info_count += 1,
            FontFallbackDeltaDiagnosticSeverity::Warning => summary.warning_count += 1,
            FontFallbackDeltaDiagnosticSeverity::Error => summary.error_count += 1,
        }
    }

    let mut report = FontFallbackDeltaDiagnosticReport {
        schema_version: I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        patch_digest_blake3: patch.patch_digest_blake3,
        observed_base_digest_blake3: current.manifest_digest_blake3,
        summary,
        diagnostics,
        report_digest_blake3: [0_u8; 32],
    };
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    report
}

fn diagnose_font_deltas(
    current: &FontFallbackPolicyManifest,
    patch: &FontFallbackDeltaPatch,
    diagnostics: &mut Vec<FontFallbackDeltaDiagnostic>,
) {
    let mut prev: Option<&str> = None;
    for delta in &patch.font_deltas {
        if let Err(err) = validate_font_id(&delta.font_id).map_err(map_font_fallback_error) {
            push_error_diagnostic(diagnostics, &delta.font_id, &err);
        }
        if let Some(p) = prev {
            if delta.font_id.as_str() == p {
                diagnostics.push(FontFallbackDeltaDiagnostic {
                    severity: FontFallbackDeltaDiagnosticSeverity::Error,
                    code: FontFallbackDeltaDiagnosticCode::DuplicateDeltaKey,
                    subject: delta.font_id.clone(),
                    detail: format!("duplicate font delta `{}`", delta.font_id),
                });
            } else if delta.font_id.as_str() < p {
                diagnostics.push(FontFallbackDeltaDiagnostic {
                    severity: FontFallbackDeltaDiagnosticSeverity::Error,
                    code: FontFallbackDeltaDiagnosticCode::NonCanonicalOrder,
                    subject: delta.font_id.clone(),
                    detail: format!(
                        "font delta `{}` must be strictly greater than `{p}`",
                        delta.font_id
                    ),
                });
            }
        }
        prev = Some(delta.font_id.as_str());
        if let Err(err) = validate_font_delta_structure(delta) {
            push_error_diagnostic(diagnostics, &delta.font_id, &err);
        }
        let existing = current.registry.fonts.get(&delta.font_id);
        check_precondition_diagnostic(
            diagnostics,
            &delta.font_id,
            "font descriptor",
            delta.op,
            existing,
            delta.base_descriptor.as_ref(),
        );
    }
}

fn diagnose_locale_rule_deltas(
    current: &FontFallbackPolicyManifest,
    patch: &FontFallbackDeltaPatch,
    diagnostics: &mut Vec<FontFallbackDeltaDiagnostic>,
) {
    let mut prev: Option<&str> = None;
    for delta in &patch.locale_rule_deltas {
        if let Err(err) = validate_canonical_locale(&delta.locale_tag) {
            push_error_diagnostic(diagnostics, &delta.locale_tag, &err);
        }
        if let Some(p) = prev {
            if delta.locale_tag.as_str() == p {
                diagnostics.push(FontFallbackDeltaDiagnostic {
                    severity: FontFallbackDeltaDiagnosticSeverity::Error,
                    code: FontFallbackDeltaDiagnosticCode::DuplicateDeltaKey,
                    subject: delta.locale_tag.clone(),
                    detail: format!("duplicate locale rule delta `{}`", delta.locale_tag),
                });
            } else if delta.locale_tag.as_str() < p {
                diagnostics.push(FontFallbackDeltaDiagnostic {
                    severity: FontFallbackDeltaDiagnosticSeverity::Error,
                    code: FontFallbackDeltaDiagnosticCode::NonCanonicalOrder,
                    subject: delta.locale_tag.clone(),
                    detail: format!(
                        "locale rule delta `{}` must be strictly greater than `{p}`",
                        delta.locale_tag
                    ),
                });
            }
        }
        prev = Some(delta.locale_tag.as_str());
        if let Err(err) = validate_locale_rule_delta_structure(delta) {
            push_error_diagnostic(diagnostics, &delta.locale_tag, &err);
        }
        let existing = current.registry.locale_rules.get(&delta.locale_tag);
        check_precondition_diagnostic(
            diagnostics,
            &delta.locale_tag,
            "locale rule",
            delta.op,
            existing,
            delta.base_font_ids.as_ref(),
        );
    }
}

fn diagnose_script_fallback_deltas(
    current: &FontFallbackPolicyManifest,
    patch: &FontFallbackDeltaPatch,
    diagnostics: &mut Vec<FontFallbackDeltaDiagnostic>,
) {
    let mut prev: Option<FontScript> = None;
    for delta in &patch.script_fallback_deltas {
        let subject = delta.script.as_iso15924();
        if let Some(p) = prev {
            if delta.script == p {
                diagnostics.push(FontFallbackDeltaDiagnostic {
                    severity: FontFallbackDeltaDiagnosticSeverity::Error,
                    code: FontFallbackDeltaDiagnosticCode::DuplicateDeltaKey,
                    subject: subject.to_owned(),
                    detail: format!("duplicate script fallback delta `{subject}`"),
                });
            } else if delta.script < p {
                diagnostics.push(FontFallbackDeltaDiagnostic {
                    severity: FontFallbackDeltaDiagnosticSeverity::Error,
                    code: FontFallbackDeltaDiagnosticCode::NonCanonicalOrder,
                    subject: subject.to_owned(),
                    detail: format!(
                        "script fallback delta `{subject}` must be strictly greater than `{}`",
                        p.as_iso15924()
                    ),
                });
            }
        }
        prev = Some(delta.script);
        if let Err(err) = validate_script_fallback_delta_structure(delta) {
            push_error_diagnostic(diagnostics, subject, &err);
        }
        let existing = current.registry.script_fallbacks.get(&delta.script);
        check_precondition_diagnostic(
            diagnostics,
            subject,
            "script fallback",
            delta.op,
            existing,
            delta.base_font_ids.as_ref(),
        );
    }
}

fn diagnose_locale_fallback_chain_deltas(
    current: &FontFallbackPolicyManifest,
    patch: &FontFallbackDeltaPatch,
    diagnostics: &mut Vec<FontFallbackDeltaDiagnostic>,
) {
    let mut prev: Option<&str> = None;
    for delta in &patch.locale_fallback_chain_deltas {
        if let Err(err) = validate_canonical_locale(&delta.locale_tag) {
            push_error_diagnostic(diagnostics, &delta.locale_tag, &err);
        }
        if let Some(p) = prev {
            if delta.locale_tag.as_str() == p {
                diagnostics.push(FontFallbackDeltaDiagnostic {
                    severity: FontFallbackDeltaDiagnosticSeverity::Error,
                    code: FontFallbackDeltaDiagnosticCode::DuplicateDeltaKey,
                    subject: delta.locale_tag.clone(),
                    detail: format!(
                        "duplicate locale fallback chain delta `{}`",
                        delta.locale_tag
                    ),
                });
            } else if delta.locale_tag.as_str() < p {
                diagnostics.push(FontFallbackDeltaDiagnostic {
                    severity: FontFallbackDeltaDiagnosticSeverity::Error,
                    code: FontFallbackDeltaDiagnosticCode::NonCanonicalOrder,
                    subject: delta.locale_tag.clone(),
                    detail: format!(
                        "locale fallback chain delta `{}` must be strictly greater than `{p}`",
                        delta.locale_tag
                    ),
                });
            }
        }
        prev = Some(delta.locale_tag.as_str());
        if let Err(err) = validate_locale_fallback_chain_delta_structure(delta) {
            push_error_diagnostic(diagnostics, &delta.locale_tag, &err);
        }
        let existing = current.locale_fallback_chains.get(&delta.locale_tag);
        check_precondition_diagnostic(
            diagnostics,
            &delta.locale_tag,
            "locale fallback chain",
            delta.op,
            existing,
            delta.base_chain.as_ref(),
        );
    }
}

fn diagnose_font_constraint_deltas(
    current: &FontFallbackPolicyManifest,
    patch: &FontFallbackDeltaPatch,
    diagnostics: &mut Vec<FontFallbackDeltaDiagnostic>,
) {
    let mut prev: Option<&str> = None;
    for delta in &patch.font_constraint_deltas {
        if let Err(err) = validate_font_id(&delta.font_id).map_err(map_font_fallback_error) {
            push_error_diagnostic(diagnostics, &delta.font_id, &err);
        }
        if let Some(p) = prev {
            if delta.font_id.as_str() == p {
                diagnostics.push(FontFallbackDeltaDiagnostic {
                    severity: FontFallbackDeltaDiagnosticSeverity::Error,
                    code: FontFallbackDeltaDiagnosticCode::DuplicateDeltaKey,
                    subject: delta.font_id.clone(),
                    detail: format!("duplicate font constraint delta `{}`", delta.font_id),
                });
            } else if delta.font_id.as_str() < p {
                diagnostics.push(FontFallbackDeltaDiagnostic {
                    severity: FontFallbackDeltaDiagnosticSeverity::Error,
                    code: FontFallbackDeltaDiagnosticCode::NonCanonicalOrder,
                    subject: delta.font_id.clone(),
                    detail: format!(
                        "font constraint delta `{}` must be strictly greater than `{p}`",
                        delta.font_id
                    ),
                });
            }
        }
        prev = Some(delta.font_id.as_str());
        if let Err(err) = validate_font_constraint_delta_structure(delta) {
            push_error_diagnostic(diagnostics, &delta.font_id, &err);
        }
        let existing = current.font_entry_constraints.get(&delta.font_id);
        check_precondition_diagnostic(
            diagnostics,
            &delta.font_id,
            "font constraint",
            delta.op,
            existing,
            delta.base_constraint.as_ref(),
        );
    }
}

fn diagnose_platform_constraint_deltas(
    current: &FontFallbackPolicyManifest,
    patch: &FontFallbackDeltaPatch,
    diagnostics: &mut Vec<FontFallbackDeltaDiagnostic>,
) {
    let mut prev: Option<FontPlatformTarget> = None;
    for delta in &patch.platform_constraint_deltas {
        let subject = delta.platform.as_str();
        if let Some(p) = prev {
            if delta.platform == p {
                diagnostics.push(FontFallbackDeltaDiagnostic {
                    severity: FontFallbackDeltaDiagnosticSeverity::Error,
                    code: FontFallbackDeltaDiagnosticCode::DuplicateDeltaKey,
                    subject: subject.to_owned(),
                    detail: format!("duplicate platform constraint delta `{subject}`"),
                });
            } else if delta.platform < p {
                diagnostics.push(FontFallbackDeltaDiagnostic {
                    severity: FontFallbackDeltaDiagnosticSeverity::Error,
                    code: FontFallbackDeltaDiagnosticCode::NonCanonicalOrder,
                    subject: subject.to_owned(),
                    detail: format!(
                        "platform constraint delta `{subject}` must be strictly greater than `{}`",
                        p.as_str()
                    ),
                });
            }
        }
        prev = Some(delta.platform);
        if let Err(err) = validate_platform_constraint_delta_structure(delta) {
            push_error_diagnostic(diagnostics, subject, &err);
        }
        let existing = current.platform_constraints.get(&delta.platform);
        check_precondition_diagnostic(
            diagnostics,
            subject,
            "platform constraint",
            delta.op,
            existing,
            delta.base_constraint.as_ref(),
        );
    }
}

fn diagnose_coverage_policy_deltas(
    current: &FontFallbackPolicyManifest,
    patch: &FontFallbackDeltaPatch,
    diagnostics: &mut Vec<FontFallbackDeltaDiagnostic>,
) {
    let mut prev: Option<FontScript> = None;
    for delta in &patch.script_coverage_policy_deltas {
        let subject = delta.script.as_iso15924();
        if let Some(p) = prev {
            if delta.script == p {
                diagnostics.push(FontFallbackDeltaDiagnostic {
                    severity: FontFallbackDeltaDiagnosticSeverity::Error,
                    code: FontFallbackDeltaDiagnosticCode::DuplicateDeltaKey,
                    subject: subject.to_owned(),
                    detail: format!("duplicate script coverage policy delta `{subject}`"),
                });
            } else if delta.script < p {
                diagnostics.push(FontFallbackDeltaDiagnostic {
                    severity: FontFallbackDeltaDiagnosticSeverity::Error,
                    code: FontFallbackDeltaDiagnosticCode::NonCanonicalOrder,
                    subject: subject.to_owned(),
                    detail: format!(
                        "script coverage policy delta `{subject}` must be strictly greater than `{}`",
                        p.as_iso15924()
                    ),
                });
            }
        }
        prev = Some(delta.script);
        if let Err(err) = validate_coverage_policy_delta_structure(delta) {
            push_error_diagnostic(diagnostics, subject, &err);
        }
        let existing = current.script_coverage_policies.get(&delta.script);
        check_precondition_diagnostic(
            diagnostics,
            subject,
            "script coverage policy",
            delta.op,
            existing,
            delta.base_policy.as_ref(),
        );
    }
}

fn check_precondition_diagnostic<T: PartialEq>(
    diagnostics: &mut Vec<FontFallbackDeltaDiagnostic>,
    subject: &str,
    kind_label: &str,
    op: FontFallbackDeltaOpKind,
    current_val: Option<&T>,
    expected_base: Option<&T>,
) {
    match op {
        FontFallbackDeltaOpKind::Add if current_val.is_some() => {
            diagnostics.push(FontFallbackDeltaDiagnostic {
                severity: FontFallbackDeltaDiagnosticSeverity::Error,
                code: FontFallbackDeltaDiagnosticCode::PreconditionDrift,
                subject: subject.to_owned(),
                detail: format!("{kind_label} already exists before Add operation"),
            });
        }
        FontFallbackDeltaOpKind::Modify => match (current_val, expected_base) {
            (None, _) => diagnostics.push(FontFallbackDeltaDiagnostic {
                severity: FontFallbackDeltaDiagnosticSeverity::Error,
                code: FontFallbackDeltaDiagnosticCode::PreconditionDrift,
                subject: subject.to_owned(),
                detail: format!("{kind_label} missing before Modify operation"),
            }),
            (Some(actual), Some(expected)) if actual != expected => {
                diagnostics.push(FontFallbackDeltaDiagnostic {
                    severity: FontFallbackDeltaDiagnosticSeverity::Error,
                    code: FontFallbackDeltaDiagnosticCode::PreconditionDrift,
                    subject: subject.to_owned(),
                    detail: format!("{kind_label} drifted from expected base before Modify"),
                });
            }
            _ => {}
        },
        FontFallbackDeltaOpKind::Remove => match (current_val, expected_base) {
            (None, _) => diagnostics.push(FontFallbackDeltaDiagnostic {
                severity: FontFallbackDeltaDiagnosticSeverity::Error,
                code: FontFallbackDeltaDiagnosticCode::PreconditionDrift,
                subject: subject.to_owned(),
                detail: format!("{kind_label} missing before Remove operation"),
            }),
            (Some(actual), Some(expected)) if actual != expected => {
                diagnostics.push(FontFallbackDeltaDiagnostic {
                    severity: FontFallbackDeltaDiagnosticSeverity::Error,
                    code: FontFallbackDeltaDiagnosticCode::PreconditionDrift,
                    subject: subject.to_owned(),
                    detail: format!("{kind_label} drifted from expected base before Remove"),
                });
            }
            _ => {}
        },
        _ => {}
    }
}

fn apply_map_delta<K: Ord + Clone, V: PartialEq + Clone>(
    staged: &mut BTreeMap<K, V>,
    key: &K,
    subject: &str,
    kind_label: &str,
    op: FontFallbackDeltaOpKind,
    base_val: Option<&V>,
    target_val: Option<&V>,
) -> Result<(), FontFallbackDeltaError> {
    match op {
        FontFallbackDeltaOpKind::Add => {
            if staged.contains_key(key) {
                return Err(FontFallbackDeltaError::PreconditionDrift {
                    subject: subject.to_owned(),
                    reason: format!("{kind_label} already exists before Add operation"),
                });
            }
            let target =
                target_val
                    .cloned()
                    .ok_or_else(|| FontFallbackDeltaError::InvalidDeltaEntry {
                        subject: subject.to_owned(),
                        reason: format!("Add {kind_label} delta missing target value"),
                    })?;
            staged.insert(key.clone(), target);
        }
        FontFallbackDeltaOpKind::Modify => {
            let existing =
                staged
                    .get(key)
                    .ok_or_else(|| FontFallbackDeltaError::PreconditionDrift {
                        subject: subject.to_owned(),
                        reason: format!("{kind_label} missing before Modify operation"),
                    })?;
            let expected = base_val.ok_or_else(|| FontFallbackDeltaError::InvalidDeltaEntry {
                subject: subject.to_owned(),
                reason: format!("Modify {kind_label} delta missing base value"),
            })?;
            if existing != expected {
                return Err(FontFallbackDeltaError::PreconditionDrift {
                    subject: subject.to_owned(),
                    reason: format!("{kind_label} drifted from expected base before Modify"),
                });
            }
            let target =
                target_val
                    .cloned()
                    .ok_or_else(|| FontFallbackDeltaError::InvalidDeltaEntry {
                        subject: subject.to_owned(),
                        reason: format!("Modify {kind_label} delta missing target value"),
                    })?;
            staged.insert(key.clone(), target);
        }
        FontFallbackDeltaOpKind::Remove => {
            let existing =
                staged
                    .get(key)
                    .ok_or_else(|| FontFallbackDeltaError::PreconditionDrift {
                        subject: subject.to_owned(),
                        reason: format!("{kind_label} missing before Remove operation"),
                    })?;
            let expected = base_val.ok_or_else(|| FontFallbackDeltaError::InvalidDeltaEntry {
                subject: subject.to_owned(),
                reason: format!("Remove {kind_label} delta missing base value"),
            })?;
            if existing != expected {
                return Err(FontFallbackDeltaError::PreconditionDrift {
                    subject: subject.to_owned(),
                    reason: format!("{kind_label} drifted from expected base before Remove"),
                });
            }
            staged.remove(key);
        }
    }
    Ok(())
}

fn simulate_and_verify_delta(
    current: &FontFallbackPolicyManifest,
    patch: &FontFallbackDeltaPatch,
    options: &FontFallbackDeltaPreflightOptions,
) -> Result<
    (
        FontFallbackPolicyManifest,
        FontFallbackDeltaVerificationReport,
    ),
    FontFallbackDeltaError,
> {
    validate_manifest_baseline(current, "current")?;
    patch.validate_integrity()?;

    if current.registry.default_locale != patch.base_default_locale {
        return Err(FontFallbackDeltaError::BaseDefaultLocaleMismatch {
            expected: patch.base_default_locale.clone(),
            actual: current.registry.default_locale.clone(),
        });
    }
    if current.default_fallback_font_id != patch.base_default_fallback_font_id {
        return Err(FontFallbackDeltaError::PreconditionDrift {
            subject: String::from("default_fallback_font_id"),
            reason: String::from("current default_fallback_font_id drifted from patch base"),
        });
    }
    if current.registry.global_fallbacks != patch.base_global_fallbacks {
        return Err(FontFallbackDeltaError::PreconditionDrift {
            subject: String::from("global_fallbacks"),
            reason: String::from("current global_fallbacks drifted from patch base"),
        });
    }
    if current.manifest_digest_blake3 != patch.base_manifest_digest_blake3 {
        return Err(FontFallbackDeltaError::BaseDigestMismatch {
            expected_hex: patch.base_manifest_digest_hex(),
            actual_hex: current.manifest_digest_hex(),
        });
    }

    let mut staged_fonts = current.registry.fonts.clone();
    for delta in &patch.font_deltas {
        apply_map_delta(
            &mut staged_fonts,
            &delta.font_id,
            &delta.font_id,
            "font descriptor",
            delta.op,
            delta.base_descriptor.as_ref(),
            delta.target_descriptor.as_ref(),
        )?;
    }

    let mut staged_locale_rules = current.registry.locale_rules.clone();
    for delta in &patch.locale_rule_deltas {
        apply_map_delta(
            &mut staged_locale_rules,
            &delta.locale_tag,
            &delta.locale_tag,
            "locale rule",
            delta.op,
            delta.base_font_ids.as_ref(),
            delta.target_font_ids.as_ref(),
        )?;
    }

    let mut staged_script_fallbacks = current.registry.script_fallbacks.clone();
    for delta in &patch.script_fallback_deltas {
        apply_map_delta(
            &mut staged_script_fallbacks,
            &delta.script,
            delta.script.as_iso15924(),
            "script fallback",
            delta.op,
            delta.base_font_ids.as_ref(),
            delta.target_font_ids.as_ref(),
        )?;
    }

    let mut staged_locale_chains = current.locale_fallback_chains.clone();
    for delta in &patch.locale_fallback_chain_deltas {
        apply_map_delta(
            &mut staged_locale_chains,
            &delta.locale_tag,
            &delta.locale_tag,
            "locale fallback chain",
            delta.op,
            delta.base_chain.as_ref(),
            delta.target_chain.as_ref(),
        )?;
    }

    let mut staged_font_constraints = current.font_entry_constraints.clone();
    for delta in &patch.font_constraint_deltas {
        apply_map_delta(
            &mut staged_font_constraints,
            &delta.font_id,
            &delta.font_id,
            "font constraint",
            delta.op,
            delta.base_constraint.as_ref(),
            delta.target_constraint.as_ref(),
        )?;
    }

    let mut staged_platform_constraints = current.platform_constraints.clone();
    for delta in &patch.platform_constraint_deltas {
        apply_map_delta(
            &mut staged_platform_constraints,
            &delta.platform,
            delta.platform.as_str(),
            "platform constraint",
            delta.op,
            delta.base_constraint.as_ref(),
            delta.target_constraint.as_ref(),
        )?;
    }

    let mut staged_coverage_policies = current.script_coverage_policies.clone();
    for delta in &patch.script_coverage_policy_deltas {
        apply_map_delta(
            &mut staged_coverage_policies,
            &delta.script,
            delta.script.as_iso15924(),
            "script coverage policy",
            delta.op,
            delta.base_policy.as_ref(),
            delta.target_policy.as_ref(),
        )?;
    }

    let next_manifest = FontFallbackPolicyManifest::builder()
        .with_default_locale(patch.target_default_locale.clone())
        .add_fonts(staged_fonts.into_values())
        .set_locale_rules(staged_locale_rules)
        .set_script_fallbacks(staged_script_fallbacks)
        .set_global_fallbacks(patch.target_global_fallbacks.clone())
        .set_default_fallback_font(patch.target_default_fallback_font_id.clone())
        .set_locale_fallback_chains(staged_locale_chains)
        .set_font_entry_constraints(staged_font_constraints)
        .set_platform_constraints(staged_platform_constraints)
        .set_script_coverage_policies(staged_coverage_policies)
        .build()?;

    if options.forbid_critical_script_coverage_regression {
        check_critical_script_coverage_regression(current, &next_manifest)?;
    }

    if next_manifest.manifest_digest_blake3 != patch.target_manifest_digest_blake3 {
        return Err(FontFallbackDeltaError::TargetDigestMismatch {
            expected_hex: patch.target_manifest_digest_hex(),
            actual_hex: next_manifest.manifest_digest_hex(),
        });
    }

    let mut report = FontFallbackDeltaVerificationReport {
        schema_version: I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        patch_digest_blake3: patch.patch_digest_blake3,
        actual_base_digest_blake3: current.manifest_digest_blake3,
        simulated_target_digest_blake3: next_manifest.manifest_digest_blake3,
        font_ops_verified: patch.font_deltas.len(),
        locale_rule_ops_verified: patch.locale_rule_deltas.len(),
        script_fallback_ops_verified: patch.script_fallback_deltas.len(),
        locale_fallback_chain_ops_verified: patch.locale_fallback_chain_deltas.len(),
        font_constraint_ops_verified: patch.font_constraint_deltas.len(),
        platform_constraint_ops_verified: patch.platform_constraint_deltas.len(),
        script_coverage_policy_ops_verified: patch.script_coverage_policy_deltas.len(),
        stats: patch.stats,
        report_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);

    Ok((next_manifest, report))
}

fn check_critical_script_coverage_regression(
    base: &FontFallbackPolicyManifest,
    target: &FontFallbackPolicyManifest,
) -> Result<(), FontFallbackDeltaError> {
    let mut critical_scripts = BTreeSet::new();
    for (&script, policy) in &base.script_coverage_policies {
        if policy.critical {
            critical_scripts.insert(script);
        }
    }
    for (&script, policy) in &target.script_coverage_policies {
        if policy.critical {
            critical_scripts.insert(script);
        }
    }

    for script in critical_scripts {
        let reference_policy = base
            .script_coverage_policies
            .get(&script)
            .or_else(|| target.script_coverage_policies.get(&script));
        let Some(policy) = reference_policy else {
            continue;
        };
        let (base_covered, _, base_bps) =
            base.script_coverage_against_ranges(script, &policy.required_ranges);
        let (target_covered, _, target_bps) =
            target.script_coverage_against_ranges(script, &policy.required_ranges);
        let min_required_bps = target
            .script_coverage_policies
            .get(&script)
            .map_or(policy.min_coverage_bps, |p| p.min_coverage_bps);

        if target_bps < min_required_bps || target_bps < base_bps || target_covered < base_covered {
            return Err(FontFallbackDeltaError::CriticalScriptCoverageRegression {
                script,
                base_coverage_bps: base_bps,
                target_coverage_bps: target_bps,
                min_required_bps,
                base_covered_codepoints: base_covered,
                target_covered_codepoints: target_covered,
            });
        }
    }
    Ok(())
}

fn push_error_diagnostic(
    diagnostics: &mut Vec<FontFallbackDeltaDiagnostic>,
    subject: &str,
    err: &FontFallbackDeltaError,
) {
    let code = match err {
        FontFallbackDeltaError::UnsupportedSchemaVersion { .. } => {
            FontFallbackDeltaDiagnosticCode::UnsupportedSchemaVersion
        }
        FontFallbackDeltaError::InvalidPatchVersion { .. } => {
            FontFallbackDeltaDiagnosticCode::InvalidPatchVersion
        }
        FontFallbackDeltaError::BaseManifestInvalid { .. } => {
            FontFallbackDeltaDiagnosticCode::BaseManifestInvalid
        }
        FontFallbackDeltaError::BaseDefaultLocaleMismatch { .. } => {
            FontFallbackDeltaDiagnosticCode::BaseDefaultLocaleMismatch
        }
        FontFallbackDeltaError::BaseDigestMismatch { .. } => {
            FontFallbackDeltaDiagnosticCode::BaseDigestMismatch
        }
        FontFallbackDeltaError::TargetDigestMismatch { .. } => {
            FontFallbackDeltaDiagnosticCode::TargetDigestMismatch
        }
        FontFallbackDeltaError::SelfDigestMismatch { .. } => {
            FontFallbackDeltaDiagnosticCode::SelfDigestMismatch
        }
        FontFallbackDeltaError::InvalidFontId { .. } => {
            FontFallbackDeltaDiagnosticCode::InvalidFontId
        }
        FontFallbackDeltaError::InvalidAssetPath { .. } => {
            FontFallbackDeltaDiagnosticCode::InvalidAssetPath
        }
        FontFallbackDeltaError::InvalidLocale { .. } => {
            FontFallbackDeltaDiagnosticCode::InvalidLocale
        }
        FontFallbackDeltaError::InvalidCodepointRange { .. } => {
            FontFallbackDeltaDiagnosticCode::InvalidCodepointRange
        }
        FontFallbackDeltaError::DuplicateDeltaKey { .. } => {
            FontFallbackDeltaDiagnosticCode::DuplicateDeltaKey
        }
        FontFallbackDeltaError::DuplicateChainEntry { .. } => {
            FontFallbackDeltaDiagnosticCode::DuplicateChainEntry
        }
        FontFallbackDeltaError::DanglingFontReference { .. } => {
            FontFallbackDeltaDiagnosticCode::DanglingFontReference
        }
        FontFallbackDeltaError::CyclicFallbackChain { .. } => {
            FontFallbackDeltaDiagnosticCode::CyclicFallbackChain
        }
        FontFallbackDeltaError::InvalidFontConstraint { .. } => {
            FontFallbackDeltaDiagnosticCode::InvalidFontConstraint
        }
        FontFallbackDeltaError::InvalidPlatformConstraint { .. } => {
            FontFallbackDeltaDiagnosticCode::InvalidPlatformConstraint
        }
        FontFallbackDeltaError::InvalidCoveragePolicy { .. } => {
            FontFallbackDeltaDiagnosticCode::InvalidCoveragePolicy
        }
        FontFallbackDeltaError::CriticalScriptCoverageRegression { .. } => {
            FontFallbackDeltaDiagnosticCode::CriticalScriptCoverageRegression
        }
        FontFallbackDeltaError::NonCanonicalOrder { .. } => {
            FontFallbackDeltaDiagnosticCode::NonCanonicalOrder
        }
        FontFallbackDeltaError::PreconditionDrift { .. } => {
            FontFallbackDeltaDiagnosticCode::PreconditionDrift
        }
        FontFallbackDeltaError::StatsMismatch { .. } => {
            FontFallbackDeltaDiagnosticCode::StatsMismatch
        }
        FontFallbackDeltaError::InvalidDeltaEntry { .. }
        | FontFallbackDeltaError::SizeLimitExceeded { .. }
        | FontFallbackDeltaError::Deserialize { .. } => {
            FontFallbackDeltaDiagnosticCode::InvalidDeltaEntry
        }
    };
    diagnostics.push(FontFallbackDeltaDiagnostic {
        severity: FontFallbackDeltaDiagnosticSeverity::Error,
        code,
        subject: subject.to_owned(),
        detail: err.to_string(),
    });
}

fn validate_manifest_baseline(
    manifest: &FontFallbackPolicyManifest,
    label: &str,
) -> Result<(), FontFallbackDeltaError> {
    if manifest.schema_version != I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION {
        return Err(FontFallbackDeltaError::BaseManifestInvalid {
            reason: format!(
                "{label} manifest schema version {} != expected {}",
                manifest.schema_version, I18N_FONT_FALLBACK_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if !manifest.verify_self_digest() {
        return Err(FontFallbackDeltaError::BaseManifestInvalid {
            reason: format!("{label} manifest self-digest mismatch"),
        });
    }
    validate_manifest_semantics(manifest)
}

fn validate_manifest_semantics(
    manifest: &FontFallbackPolicyManifest,
) -> Result<(), FontFallbackDeltaError> {
    if manifest.registry.schema_version != I18N_FONT_FALLBACK_SCHEMA_VERSION {
        return Err(FontFallbackDeltaError::BaseManifestInvalid {
            reason: format!(
                "embedded registry schema version {} != expected {}",
                manifest.registry.schema_version, I18N_FONT_FALLBACK_SCHEMA_VERSION
            ),
        });
    }
    if !manifest.registry.verify_self_digest() {
        return Err(FontFallbackDeltaError::BaseManifestInvalid {
            reason: String::from("embedded font fallback registry self-digest mismatch"),
        });
    }
    validate_canonical_locale(&manifest.registry.default_locale)?;

    let mut known_locales = BTreeSet::new();
    known_locales.insert(manifest.registry.default_locale.clone());

    for (key, desc) in &manifest.registry.fonts {
        validate_font_id(key).map_err(map_font_fallback_error)?;
        validate_font_descriptor_fields(desc, key)?;
        for loc in &desc.locales {
            known_locales.insert(loc.clone());
        }
    }

    for (locale, ids) in &manifest.registry.locale_rules {
        validate_canonical_locale(locale)?;
        known_locales.insert(locale.clone());
        validate_no_duplicate_font_ids(&format!("locale_rule `{locale}`"), ids)?;
        for id in ids {
            if !manifest.registry.fonts.contains_key(id) {
                return Err(FontFallbackDeltaError::DanglingFontReference {
                    context: format!("locale_rule `{locale}`"),
                    font_id: id.clone(),
                });
            }
        }
    }

    for (&script, ids) in &manifest.registry.script_fallbacks {
        validate_no_duplicate_font_ids(
            &format!("script_fallback `{}`", script.as_iso15924()),
            ids,
        )?;
        for id in ids {
            if !manifest.registry.fonts.contains_key(id) {
                return Err(FontFallbackDeltaError::DanglingFontReference {
                    context: format!("script_fallback `{}`", script.as_iso15924()),
                    font_id: id.clone(),
                });
            }
        }
    }

    validate_no_duplicate_font_ids("global_fallbacks", &manifest.registry.global_fallbacks)?;
    for id in &manifest.registry.global_fallbacks {
        if !manifest.registry.fonts.contains_key(id) {
            return Err(FontFallbackDeltaError::DanglingFontReference {
                context: String::from("global_fallbacks"),
                font_id: id.clone(),
            });
        }
    }

    if let Some(default_fb) = &manifest.default_fallback_font_id {
        validate_font_id(default_fb).map_err(map_font_fallback_error)?;
        if !manifest.registry.fonts.contains_key(default_fb) {
            return Err(FontFallbackDeltaError::DanglingFontReference {
                context: String::from("default_fallback_font_id"),
                font_id: default_fb.clone(),
            });
        }
    }

    for (locale, chain) in &manifest.locale_fallback_chains {
        validate_canonical_locale(locale)?;
        validate_locale_fallback_chain_entries(locale, chain)?;
    }

    for (locale, chain) in &manifest.locale_fallback_chains {
        for target in chain {
            if !known_locales.contains(target)
                && !manifest.locale_fallback_chains.contains_key(target)
            {
                return Err(FontFallbackDeltaError::CyclicFallbackChain {
                    locale_tag: locale.clone(),
                    target_locale: target.clone(),
                    reason: String::from(
                        "fallback target locale has neither font rules nor a chained fallback entry",
                    ),
                });
            }
        }
        detect_locale_fallback_cycle(locale, &manifest.locale_fallback_chains)?;
    }

    for (font_id, constraint) in &manifest.font_entry_constraints {
        validate_font_id(font_id).map_err(map_font_fallback_error)?;
        validate_font_constraint_values(constraint, font_id)?;
        let Some(desc) = manifest.registry.fonts.get(font_id) else {
            return Err(FontFallbackDeltaError::DanglingFontReference {
                context: format!("font_entry_constraints `{font_id}`"),
                font_id: font_id.clone(),
            });
        };
        if desc.weight < constraint.min_weight || desc.weight > constraint.max_weight {
            return Err(FontFallbackDeltaError::InvalidFontConstraint {
                font_id: font_id.clone(),
                reason: format!(
                    "font weight {} lies outside allowed range [{}..={}]",
                    desc.weight, constraint.min_weight, constraint.max_weight
                ),
            });
        }
        let required_count = constraint.required_coverage.codepoint_count();
        let covered_count =
            count_intersection_codepoints(&desc.coverage, &constraint.required_coverage);
        if covered_count < required_count {
            return Err(FontFallbackDeltaError::InvalidFontConstraint {
                font_id: font_id.clone(),
                reason: format!(
                    "font coverage covers {covered_count}/{required_count} required codepoints"
                ),
            });
        }
    }

    for (&platform, constraint) in &manifest.platform_constraints {
        validate_platform_constraint_values(platform, constraint)?;
        for req_id in &constraint.required_fallback_font_ids {
            if !manifest.registry.fonts.contains_key(req_id) {
                return Err(FontFallbackDeltaError::DanglingFontReference {
                    context: format!(
                        "platform_constraints `{}` required_fallback_font_ids",
                        platform.as_str()
                    ),
                    font_id: req_id.clone(),
                });
            }
        }
        if let Some(max_fonts) = constraint.max_registered_fonts
            && manifest.registry.fonts.len() > max_fonts
        {
            return Err(FontFallbackDeltaError::InvalidPlatformConstraint {
                platform,
                reason: format!(
                    "registered font count {} exceeds platform max_registered_fonts {max_fonts}",
                    manifest.registry.fonts.len()
                ),
            });
        }
    }

    for (&script, policy) in &manifest.script_coverage_policies {
        validate_coverage_policy_values(script, policy)?;
        let (covered, required, actual_bps) =
            manifest.script_coverage_against_ranges(script, &policy.required_ranges);
        if actual_bps < policy.min_coverage_bps {
            return Err(FontFallbackDeltaError::InvalidCoveragePolicy {
                script,
                reason: format!(
                    "effective coverage {actual_bps} bps ({covered}/{required} codepoints) is below min_coverage_bps {}",
                    policy.min_coverage_bps
                ),
            });
        }
    }

    Ok(())
}

fn validate_font_descriptor_fields(
    desc: &FontAssetDescriptor,
    expected_font_id: &str,
) -> Result<(), FontFallbackDeltaError> {
    if desc.font_id != expected_font_id {
        return Err(FontFallbackDeltaError::InvalidDeltaEntry {
            subject: expected_font_id.to_owned(),
            reason: format!(
                "descriptor font_id `{}` mismatches key `{expected_font_id}`",
                desc.font_id
            ),
        });
    }
    validate_font_id(&desc.font_id).map_err(map_font_fallback_error)?;
    let normalized_path = normalize_asset_path(&desc.asset_path).map_err(|err| {
        FontFallbackDeltaError::InvalidAssetPath {
            font_id: desc.font_id.clone(),
            raw_path: desc.asset_path.clone(),
            reason: err.to_string(),
        }
    })?;
    if normalized_path != desc.asset_path {
        return Err(FontFallbackDeltaError::InvalidAssetPath {
            font_id: desc.font_id.clone(),
            raw_path: desc.asset_path.clone(),
            reason: format!("expected canonical asset path `{normalized_path}`"),
        });
    }
    if desc.weight < MIN_FONT_WEIGHT || desc.weight > MAX_FONT_WEIGHT {
        return Err(FontFallbackDeltaError::InvalidFontConstraint {
            font_id: desc.font_id.clone(),
            reason: format!(
                "font weight {} must be within [{MIN_FONT_WEIGHT}..={MAX_FONT_WEIGHT}]",
                desc.weight
            ),
        });
    }
    for loc in &desc.locales {
        validate_canonical_locale(loc)?;
    }
    desc.coverage
        .validate_canonical()
        .map_err(map_font_fallback_error)?;
    Ok(())
}

fn validate_no_duplicate_font_ids(
    context: &str,
    ids: &[String],
) -> Result<(), FontFallbackDeltaError> {
    let mut seen = BTreeSet::new();
    for id in ids {
        validate_font_id(id).map_err(map_font_fallback_error)?;
        if !seen.insert(id.as_str()) {
            return Err(FontFallbackDeltaError::DuplicateChainEntry {
                context: context.to_owned(),
                entry: id.clone(),
            });
        }
    }
    Ok(())
}

fn validate_locale_fallback_chain_entries(
    locale_tag: &str,
    chain: &[String],
) -> Result<(), FontFallbackDeltaError> {
    if chain.is_empty() {
        return Err(FontFallbackDeltaError::CyclicFallbackChain {
            locale_tag: locale_tag.to_owned(),
            target_locale: String::new(),
            reason: String::from("locale fallback chain must not be empty"),
        });
    }
    let mut seen = BTreeSet::new();
    for target in chain {
        validate_canonical_locale(target)?;
        if target == locale_tag {
            return Err(FontFallbackDeltaError::CyclicFallbackChain {
                locale_tag: locale_tag.to_owned(),
                target_locale: target.clone(),
                reason: String::from("locale fallback chain must not reference itself"),
            });
        }
        if !seen.insert(target.as_str()) {
            return Err(FontFallbackDeltaError::DuplicateChainEntry {
                context: format!("locale_fallback_chain `{locale_tag}`"),
                entry: target.clone(),
            });
        }
    }
    Ok(())
}

fn detect_locale_fallback_cycle(
    start: &str,
    chains: &BTreeMap<String, Vec<String>>,
) -> Result<(), FontFallbackDeltaError> {
    let mut stack: Vec<(&str, Vec<&str>)> = vec![(start, vec![start])];
    while let Some((node, path)) = stack.pop() {
        if let Some(targets) = chains.get(node) {
            for target in targets {
                if path.contains(&target.as_str()) {
                    return Err(FontFallbackDeltaError::CyclicFallbackChain {
                        locale_tag: start.to_owned(),
                        target_locale: target.clone(),
                        reason: format!("cyclic locale fallback chain detected via `{node}`"),
                    });
                }
                let mut next_path = path.clone();
                next_path.push(target.as_str());
                stack.push((target.as_str(), next_path));
            }
        }
    }
    Ok(())
}

fn validate_font_constraint_values(
    constraint: &FontEntryPolicyConstraint,
    font_id: &str,
) -> Result<(), FontFallbackDeltaError> {
    if constraint.min_weight < MIN_FONT_WEIGHT
        || constraint.max_weight > MAX_FONT_WEIGHT
        || constraint.min_weight > constraint.max_weight
    {
        return Err(FontFallbackDeltaError::InvalidFontConstraint {
            font_id: font_id.to_owned(),
            reason: format!(
                "invalid weight bounds [{}..={}] (expected within [{MIN_FONT_WEIGHT}..={MAX_FONT_WEIGHT}])",
                constraint.min_weight, constraint.max_weight
            ),
        });
    }
    if constraint.allowed_platforms.is_empty() {
        return Err(FontFallbackDeltaError::InvalidFontConstraint {
            font_id: font_id.to_owned(),
            reason: String::from("allowed_platforms must not be empty"),
        });
    }
    constraint
        .required_coverage
        .validate_canonical()
        .map_err(map_font_fallback_error)?;
    Ok(())
}

fn validate_platform_constraint_values(
    platform: FontPlatformTarget,
    constraint: &FontPlatformConstraint,
) -> Result<(), FontFallbackDeltaError> {
    if constraint.max_chain_depth == 0 {
        return Err(FontFallbackDeltaError::InvalidPlatformConstraint {
            platform,
            reason: String::from("max_chain_depth must be >= 1"),
        });
    }
    if constraint.max_registered_fonts == Some(0) {
        return Err(FontFallbackDeltaError::InvalidPlatformConstraint {
            platform,
            reason: String::from("max_registered_fonts must be >= 1 when specified"),
        });
    }
    validate_no_duplicate_font_ids(
        &format!(
            "platform_constraint `{}` required_fallback_font_ids",
            platform.as_str()
        ),
        &constraint.required_fallback_font_ids,
    )?;
    for forbidden in &constraint.forbidden_font_ids {
        validate_font_id(forbidden).map_err(map_font_fallback_error)?;
        if constraint
            .required_fallback_font_ids
            .iter()
            .any(|req| req == forbidden)
        {
            return Err(FontFallbackDeltaError::InvalidPlatformConstraint {
                platform,
                reason: format!(
                    "font `{forbidden}` cannot be both required and forbidden on platform `{}`",
                    platform.as_str()
                ),
            });
        }
    }
    if constraint.required_fallback_font_ids.len() > constraint.max_chain_depth {
        return Err(FontFallbackDeltaError::InvalidPlatformConstraint {
            platform,
            reason: format!(
                "required_fallback_font_ids length {} exceeds max_chain_depth {}",
                constraint.required_fallback_font_ids.len(),
                constraint.max_chain_depth
            ),
        });
    }
    Ok(())
}

fn validate_coverage_policy_values(
    script: FontScript,
    policy: &FontScriptCoveragePolicy,
) -> Result<(), FontFallbackDeltaError> {
    policy
        .required_ranges
        .validate_canonical()
        .map_err(map_font_fallback_error)?;
    if policy.required_ranges.is_empty() {
        return Err(FontFallbackDeltaError::InvalidCoveragePolicy {
            script,
            reason: String::from("required_ranges must not be empty"),
        });
    }
    if policy.min_coverage_bps == 0 || policy.min_coverage_bps > 10_000 {
        return Err(FontFallbackDeltaError::InvalidCoveragePolicy {
            script,
            reason: format!(
                "min_coverage_bps {} must be in 1..=10000",
                policy.min_coverage_bps
            ),
        });
    }
    Ok(())
}

fn validate_font_delta_structure(
    delta: &FontAssetDescriptorDelta,
) -> Result<(), FontFallbackDeltaError> {
    match delta.op {
        FontFallbackDeltaOpKind::Add => {
            if delta.base_descriptor.is_some() || delta.target_descriptor.is_none() {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject: delta.font_id.clone(),
                    reason: String::from(
                        "Add font delta must have base_descriptor=None and target_descriptor=Some",
                    ),
                });
            }
            if let Some(target) = &delta.target_descriptor {
                validate_font_descriptor_fields(target, &delta.font_id)?;
            }
        }
        FontFallbackDeltaOpKind::Modify => {
            let (Some(base), Some(target)) = (&delta.base_descriptor, &delta.target_descriptor)
            else {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject: delta.font_id.clone(),
                    reason: String::from(
                        "Modify font delta must include both base_descriptor and target_descriptor",
                    ),
                });
            };
            validate_font_descriptor_fields(base, &delta.font_id)?;
            validate_font_descriptor_fields(target, &delta.font_id)?;
            if base == target {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject: delta.font_id.clone(),
                    reason: String::from(
                        "Modify font delta base_descriptor and target_descriptor must differ",
                    ),
                });
            }
        }
        FontFallbackDeltaOpKind::Remove => {
            if delta.base_descriptor.is_none() || delta.target_descriptor.is_some() {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject: delta.font_id.clone(),
                    reason: String::from(
                        "Remove font delta must have base_descriptor=Some and target_descriptor=None",
                    ),
                });
            }
            if let Some(base) = &delta.base_descriptor {
                validate_font_descriptor_fields(base, &delta.font_id)?;
            }
        }
    }
    Ok(())
}

fn validate_locale_rule_delta_structure(
    delta: &FontLocaleRuleDelta,
) -> Result<(), FontFallbackDeltaError> {
    let ctx = format!("locale_rule `{}`", delta.locale_tag);
    match delta.op {
        FontFallbackDeltaOpKind::Add => {
            if delta.base_font_ids.is_some() || delta.target_font_ids.is_none() {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject: delta.locale_tag.clone(),
                    reason: String::from(
                        "Add locale rule delta must have base_font_ids=None and target_font_ids=Some",
                    ),
                });
            }
            if let Some(target) = &delta.target_font_ids {
                validate_no_duplicate_font_ids(&ctx, target)?;
            }
        }
        FontFallbackDeltaOpKind::Modify => {
            let (Some(base), Some(target)) = (&delta.base_font_ids, &delta.target_font_ids) else {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject: delta.locale_tag.clone(),
                    reason: String::from(
                        "Modify locale rule delta must include both base_font_ids and target_font_ids",
                    ),
                });
            };
            validate_no_duplicate_font_ids(&ctx, base)?;
            validate_no_duplicate_font_ids(&ctx, target)?;
            if base == target {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject: delta.locale_tag.clone(),
                    reason: String::from(
                        "Modify locale rule delta base_font_ids and target_font_ids must differ",
                    ),
                });
            }
        }
        FontFallbackDeltaOpKind::Remove => {
            if delta.base_font_ids.is_none() || delta.target_font_ids.is_some() {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject: delta.locale_tag.clone(),
                    reason: String::from(
                        "Remove locale rule delta must have base_font_ids=Some and target_font_ids=None",
                    ),
                });
            }
            if let Some(base) = &delta.base_font_ids {
                validate_no_duplicate_font_ids(&ctx, base)?;
            }
        }
    }
    Ok(())
}

fn validate_script_fallback_delta_structure(
    delta: &FontScriptFallbackDelta,
) -> Result<(), FontFallbackDeltaError> {
    let subject = delta.script.as_iso15924().to_owned();
    let ctx = format!("script_fallback `{subject}`");
    match delta.op {
        FontFallbackDeltaOpKind::Add => {
            if delta.base_font_ids.is_some() || delta.target_font_ids.is_none() {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Add script fallback delta must have base_font_ids=None and target_font_ids=Some",
                    ),
                });
            }
            if let Some(target) = &delta.target_font_ids {
                validate_no_duplicate_font_ids(&ctx, target)?;
            }
        }
        FontFallbackDeltaOpKind::Modify => {
            let (Some(base), Some(target)) = (&delta.base_font_ids, &delta.target_font_ids) else {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify script fallback delta must include both base_font_ids and target_font_ids",
                    ),
                });
            };
            validate_no_duplicate_font_ids(&ctx, base)?;
            validate_no_duplicate_font_ids(&ctx, target)?;
            if base == target {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify script fallback delta base_font_ids and target_font_ids must differ",
                    ),
                });
            }
        }
        FontFallbackDeltaOpKind::Remove => {
            if delta.base_font_ids.is_none() || delta.target_font_ids.is_some() {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Remove script fallback delta must have base_font_ids=Some and target_font_ids=None",
                    ),
                });
            }
            if let Some(base) = &delta.base_font_ids {
                validate_no_duplicate_font_ids(&ctx, base)?;
            }
        }
    }
    Ok(())
}

fn validate_locale_fallback_chain_delta_structure(
    delta: &FontLocaleFallbackChainDelta,
) -> Result<(), FontFallbackDeltaError> {
    match delta.op {
        FontFallbackDeltaOpKind::Add => {
            if delta.base_chain.is_some() || delta.target_chain.is_none() {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject: delta.locale_tag.clone(),
                    reason: String::from(
                        "Add locale fallback chain delta must have base_chain=None and target_chain=Some",
                    ),
                });
            }
            if let Some(target) = &delta.target_chain {
                validate_locale_fallback_chain_entries(&delta.locale_tag, target)?;
            }
        }
        FontFallbackDeltaOpKind::Modify => {
            let (Some(base), Some(target)) = (&delta.base_chain, &delta.target_chain) else {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject: delta.locale_tag.clone(),
                    reason: String::from(
                        "Modify locale fallback chain delta must include both base_chain and target_chain",
                    ),
                });
            };
            validate_locale_fallback_chain_entries(&delta.locale_tag, base)?;
            validate_locale_fallback_chain_entries(&delta.locale_tag, target)?;
            if base == target {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject: delta.locale_tag.clone(),
                    reason: String::from(
                        "Modify locale fallback chain delta base_chain and target_chain must differ",
                    ),
                });
            }
        }
        FontFallbackDeltaOpKind::Remove => {
            if delta.base_chain.is_none() || delta.target_chain.is_some() {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject: delta.locale_tag.clone(),
                    reason: String::from(
                        "Remove locale fallback chain delta must have base_chain=Some and target_chain=None",
                    ),
                });
            }
            if let Some(base) = &delta.base_chain {
                validate_locale_fallback_chain_entries(&delta.locale_tag, base)?;
            }
        }
    }
    Ok(())
}

fn validate_font_constraint_delta_structure(
    delta: &FontEntryConstraintDelta,
) -> Result<(), FontFallbackDeltaError> {
    match delta.op {
        FontFallbackDeltaOpKind::Add => {
            if delta.base_constraint.is_some() || delta.target_constraint.is_none() {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject: delta.font_id.clone(),
                    reason: String::from(
                        "Add font constraint delta must have base_constraint=None and target_constraint=Some",
                    ),
                });
            }
            if let Some(target) = &delta.target_constraint {
                validate_font_constraint_values(target, &delta.font_id)?;
            }
        }
        FontFallbackDeltaOpKind::Modify => {
            let (Some(base), Some(target)) = (&delta.base_constraint, &delta.target_constraint)
            else {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject: delta.font_id.clone(),
                    reason: String::from(
                        "Modify font constraint delta must include both base_constraint and target_constraint",
                    ),
                });
            };
            validate_font_constraint_values(base, &delta.font_id)?;
            validate_font_constraint_values(target, &delta.font_id)?;
            if base == target {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject: delta.font_id.clone(),
                    reason: String::from(
                        "Modify font constraint delta base_constraint and target_constraint must differ",
                    ),
                });
            }
        }
        FontFallbackDeltaOpKind::Remove => {
            if delta.base_constraint.is_none() || delta.target_constraint.is_some() {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject: delta.font_id.clone(),
                    reason: String::from(
                        "Remove font constraint delta must have base_constraint=Some and target_constraint=None",
                    ),
                });
            }
            if let Some(base) = &delta.base_constraint {
                validate_font_constraint_values(base, &delta.font_id)?;
            }
        }
    }
    Ok(())
}

fn validate_platform_constraint_delta_structure(
    delta: &FontPlatformConstraintDelta,
) -> Result<(), FontFallbackDeltaError> {
    let subject = delta.platform.as_str().to_owned();
    match delta.op {
        FontFallbackDeltaOpKind::Add => {
            if delta.base_constraint.is_some() || delta.target_constraint.is_none() {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Add platform constraint delta must have base_constraint=None and target_constraint=Some",
                    ),
                });
            }
            if let Some(target) = &delta.target_constraint {
                validate_platform_constraint_values(delta.platform, target)?;
            }
        }
        FontFallbackDeltaOpKind::Modify => {
            let (Some(base), Some(target)) = (&delta.base_constraint, &delta.target_constraint)
            else {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify platform constraint delta must include both base_constraint and target_constraint",
                    ),
                });
            };
            validate_platform_constraint_values(delta.platform, base)?;
            validate_platform_constraint_values(delta.platform, target)?;
            if base == target {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify platform constraint delta base_constraint and target_constraint must differ",
                    ),
                });
            }
        }
        FontFallbackDeltaOpKind::Remove => {
            if delta.base_constraint.is_none() || delta.target_constraint.is_some() {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Remove platform constraint delta must have base_constraint=Some and target_constraint=None",
                    ),
                });
            }
            if let Some(base) = &delta.base_constraint {
                validate_platform_constraint_values(delta.platform, base)?;
            }
        }
    }
    Ok(())
}

fn validate_coverage_policy_delta_structure(
    delta: &FontScriptCoveragePolicyDelta,
) -> Result<(), FontFallbackDeltaError> {
    let subject = delta.script.as_iso15924().to_owned();
    match delta.op {
        FontFallbackDeltaOpKind::Add => {
            if delta.base_policy.is_some() || delta.target_policy.is_none() {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Add script coverage policy delta must have base_policy=None and target_policy=Some",
                    ),
                });
            }
            if let Some(target) = &delta.target_policy {
                validate_coverage_policy_values(delta.script, target)?;
            }
        }
        FontFallbackDeltaOpKind::Modify => {
            let (Some(base), Some(target)) = (&delta.base_policy, &delta.target_policy) else {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify script coverage policy delta must include both base_policy and target_policy",
                    ),
                });
            };
            validate_coverage_policy_values(delta.script, base)?;
            validate_coverage_policy_values(delta.script, target)?;
            if base == target {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify script coverage policy delta base_policy and target_policy must differ",
                    ),
                });
            }
        }
        FontFallbackDeltaOpKind::Remove => {
            if delta.base_policy.is_none() || delta.target_policy.is_some() {
                return Err(FontFallbackDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Remove script coverage policy delta must have base_policy=Some and target_policy=None",
                    ),
                });
            }
            if let Some(base) = &delta.base_policy {
                validate_coverage_policy_values(delta.script, base)?;
            }
        }
    }
    Ok(())
}

fn count_intersection_codepoints(a: &UnicodeRangeSet, b: &UnicodeRangeSet) -> u64 {
    let mut i = 0;
    let mut j = 0;
    let mut count = 0_u64;
    while i < a.ranges.len() && j < b.ranges.len() {
        let ra = a.ranges[i];
        let rb = b.ranges[j];
        let start = ra.start.max(rb.start);
        let end = ra.end.min(rb.end);
        if start <= end {
            count = count.saturating_add(CodepointRange { start, end }.scalar_count());
        }
        if ra.end < rb.end {
            i += 1;
        } else {
            j += 1;
        }
    }
    count
}

fn ratio_bps(numerator: u64, denominator: u64) -> u32 {
    if denominator == 0 {
        return 0;
    }
    let scaled = (u128::from(numerator) * 10_000) / u128::from(denominator);
    scaled.min(10_000) as u32
}

fn clamp_i128_to_i64(value: i128) -> i64 {
    value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn check_payload_size(raw: &str) -> Result<(), FontFallbackDeltaError> {
    if raw.len() > MAX_I18N_FONT_FALLBACK_DELTA_BYTES {
        return Err(FontFallbackDeltaError::SizeLimitExceeded {
            bytes: raw.len(),
            max_bytes: MAX_I18N_FONT_FALLBACK_DELTA_BYTES,
        });
    }
    Ok(())
}

fn normalize_delta_locale(raw: &str) -> Result<String, FontFallbackDeltaError> {
    if raw.trim().len() > MAX_FONT_LOCALE_LEN {
        return Err(FontFallbackDeltaError::InvalidLocale {
            locale: raw.to_owned(),
            reason: format!("locale tag exceeds max length {MAX_FONT_LOCALE_LEN}"),
        });
    }
    normalize_locale_tag(raw).map_err(|err| FontFallbackDeltaError::InvalidLocale {
        locale: raw.to_owned(),
        reason: err.to_string(),
    })
}

fn validate_canonical_locale(raw: &str) -> Result<(), FontFallbackDeltaError> {
    let normalized = normalize_delta_locale(raw)?;
    if normalized != raw {
        return Err(FontFallbackDeltaError::InvalidLocale {
            locale: raw.to_owned(),
            reason: format!("expected canonical BCP-47 locale `{normalized}`"),
        });
    }
    Ok(())
}

fn map_font_fallback_error(err: FontFallbackError) -> FontFallbackDeltaError {
    match err {
        FontFallbackError::InvalidFontId { font_id, reason } => {
            FontFallbackDeltaError::InvalidFontId { font_id, reason }
        }
        FontFallbackError::DuplicateFontId { font_id } => {
            FontFallbackDeltaError::DuplicateDeltaKey {
                key: format!("font:{font_id}"),
            }
        }
        FontFallbackError::InvalidAssetPath {
            font_id,
            raw_path,
            reason,
        } => FontFallbackDeltaError::InvalidAssetPath {
            font_id,
            raw_path,
            reason,
        },
        FontFallbackError::InvalidCodepointRange { start, end, reason } => {
            FontFallbackDeltaError::InvalidCodepointRange { start, end, reason }
        }
        FontFallbackError::InvalidLocale { locale, reason } => {
            FontFallbackDeltaError::InvalidLocale { locale, reason }
        }
        FontFallbackError::UnknownFontReference { context, font_id } => {
            FontFallbackDeltaError::DanglingFontReference { context, font_id }
        }
        FontFallbackError::NonCanonicalOrder { message } => {
            FontFallbackDeltaError::NonCanonicalOrder { message }
        }
        other => FontFallbackDeltaError::InvalidDeltaEntry {
            subject: String::from("font_fallback_registry"),
            reason: other.to_string(),
        },
    }
}

const fn script_discriminant(script: FontScript) -> u8 {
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

const fn role_discriminant(role: FontRole) -> u8 {
    match role {
        FontRole::Primary => 0,
        FontRole::ScriptFallback => 1,
        FontRole::SymbolFallback => 2,
        FontRole::LastResort => 3,
    }
}

fn parse_font_role(raw: &str) -> Result<FontRole, String> {
    match raw {
        "primary" => Ok(FontRole::Primary),
        "script_fallback" => Ok(FontRole::ScriptFallback),
        "symbol_fallback" => Ok(FontRole::SymbolFallback),
        "last_resort" => Ok(FontRole::LastResort),
        other => Err(format!("unknown FontRole `{other}`")),
    }
}

fn encode_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_len(out: &mut Vec<u8>, value: usize) {
    encode_u64(out, value as u64);
}

fn encode_str(out: &mut Vec<u8>, value: &str) {
    encode_len(out, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn encode_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(text) => {
            out.push(1);
            encode_str(out, text);
        }
        None => out.push(0),
    }
}

fn encode_str_slice(out: &mut Vec<u8>, items: &[String]) {
    encode_len(out, items.len());
    for item in items {
        encode_str(out, item);
    }
}

fn encode_opt_str_vec(out: &mut Vec<u8>, items: Option<&[String]>) {
    match items {
        Some(list) => {
            out.push(1);
            encode_str_slice(out, list);
        }
        None => out.push(0),
    }
}

fn encode_opt_hash32(out: &mut Vec<u8>, digest: Option<&[u8; 32]>) {
    match digest {
        Some(bytes) => {
            out.push(1);
            out.extend_from_slice(bytes);
        }
        None => out.push(0),
    }
}

fn encode_range_set(out: &mut Vec<u8>, set: &UnicodeRangeSet) {
    encode_len(out, set.ranges.len());
    for range in &set.ranges {
        encode_u32(out, range.start);
        encode_u32(out, range.end);
    }
}

fn encode_font_descriptor(out: &mut Vec<u8>, desc: &FontAssetDescriptor) {
    encode_str(out, &desc.font_id);
    encode_str(out, &desc.asset_path);
    encode_str(out, &desc.family_name);
    out.push(role_discriminant(desc.role));
    encode_u16(out, desc.weight);
    out.push(u8::from(desc.italic));
    encode_len(out, desc.scripts.len());
    for &script in &desc.scripts {
        out.push(script_discriminant(script));
    }
    encode_len(out, desc.locales.len());
    for loc in &desc.locales {
        encode_str(out, loc);
    }
    encode_range_set(out, &desc.coverage);
    encode_opt_hash32(out, desc.content_blake3.as_ref());
}

fn encode_opt_font_descriptor(out: &mut Vec<u8>, desc: Option<&FontAssetDescriptor>) {
    match desc {
        Some(v) => {
            out.push(1);
            encode_font_descriptor(out, v);
        }
        None => out.push(0),
    }
}

fn encode_font_constraint(out: &mut Vec<u8>, constraint: &FontEntryPolicyConstraint) {
    encode_u32(out, constraint.priority);
    encode_u16(out, constraint.min_weight);
    encode_u16(out, constraint.max_weight);
    encode_range_set(out, &constraint.required_coverage);
    encode_len(out, constraint.allowed_platforms.len());
    for &p in &constraint.allowed_platforms {
        out.push(p.discriminant());
    }
}

fn encode_opt_font_constraint(out: &mut Vec<u8>, constraint: Option<&FontEntryPolicyConstraint>) {
    match constraint {
        Some(v) => {
            out.push(1);
            encode_font_constraint(out, v);
        }
        None => out.push(0),
    }
}

fn encode_platform_constraint(out: &mut Vec<u8>, constraint: &FontPlatformConstraint) {
    encode_str_slice(out, &constraint.required_fallback_font_ids);
    encode_len(out, constraint.forbidden_font_ids.len());
    for id in &constraint.forbidden_font_ids {
        encode_str(out, id);
    }
    encode_len(out, constraint.max_chain_depth);
    match constraint.max_registered_fonts {
        Some(n) => {
            out.push(1);
            encode_len(out, n);
        }
        None => out.push(0),
    }
}

fn encode_opt_platform_constraint(out: &mut Vec<u8>, constraint: Option<&FontPlatformConstraint>) {
    match constraint {
        Some(v) => {
            out.push(1);
            encode_platform_constraint(out, v);
        }
        None => out.push(0),
    }
}

fn encode_coverage_policy(out: &mut Vec<u8>, policy: &FontScriptCoveragePolicy) {
    encode_range_set(out, &policy.required_ranges);
    encode_u32(out, policy.min_coverage_bps);
    out.push(u8::from(policy.critical));
}

fn encode_opt_coverage_policy(out: &mut Vec<u8>, policy: Option<&FontScriptCoveragePolicy>) {
    match policy {
        Some(v) => {
            out.push(1);
            encode_coverage_policy(out, v);
        }
        None => out.push(0),
    }
}

fn encode_delta_stats(out: &mut Vec<u8>, stats: &FontFallbackDeltaStats) {
    encode_len(out, stats.fonts_added);
    encode_len(out, stats.fonts_modified);
    encode_len(out, stats.fonts_removed);
    encode_len(out, stats.fonts_unchanged);
    encode_len(out, stats.locale_rules_added);
    encode_len(out, stats.locale_rules_modified);
    encode_len(out, stats.locale_rules_removed);
    encode_len(out, stats.locale_rules_unchanged);
    encode_len(out, stats.script_fallbacks_added);
    encode_len(out, stats.script_fallbacks_modified);
    encode_len(out, stats.script_fallbacks_removed);
    encode_len(out, stats.script_fallbacks_unchanged);
    encode_len(out, stats.locale_fallback_chains_added);
    encode_len(out, stats.locale_fallback_chains_modified);
    encode_len(out, stats.locale_fallback_chains_removed);
    encode_len(out, stats.locale_fallback_chains_unchanged);
    encode_len(out, stats.font_constraints_added);
    encode_len(out, stats.font_constraints_modified);
    encode_len(out, stats.font_constraints_removed);
    encode_len(out, stats.font_constraints_unchanged);
    encode_len(out, stats.platform_constraints_added);
    encode_len(out, stats.platform_constraints_modified);
    encode_len(out, stats.platform_constraints_removed);
    encode_len(out, stats.platform_constraints_unchanged);
    encode_len(out, stats.script_coverage_policies_added);
    encode_len(out, stats.script_coverage_policies_modified);
    encode_len(out, stats.script_coverage_policies_removed);
    encode_len(out, stats.script_coverage_policies_unchanged);
    out.push(u8::from(stats.default_locale_changed));
    out.push(u8::from(stats.default_fallback_font_changed));
    out.push(u8::from(stats.global_fallbacks_changed));
    encode_u64(out, stats.base_total_covered_codepoints);
    encode_u64(out, stats.target_total_covered_codepoints);
    encode_i64(out, stats.net_covered_codepoint_delta);
}

fn encode_canonical_ron_into<T: Serialize>(value: &T, out: &mut String) -> Result<(), AssetError> {
    out.clear();
    let config = PrettyConfig::new()
        .depth_limit(16)
        .struct_names(true)
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .new_line("\n");
    let raw = ron::ser::to_string_pretty(value, config).map_err(|err| AssetError::Serialize {
        message: err.to_string(),
    })?;
    for chunk in raw.split('\r') {
        out.push_str(chunk);
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

fn encode_lower_hex_into(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
}

fn format_hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    encode_lower_hex_into(bytes, &mut out);
    out
}

fn decode_lower_hex_32(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 {
        return Err(format!(
            "expected 64-character lowercase hex digest, got {} bytes",
            value.len()
        ));
    }
    let bytes = value.as_bytes();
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
        self.buf.push('"');
        for ch in text.chars() {
            match ch {
                '"' => self.buf.push_str("\\\""),
                '\\' => self.buf.push_str("\\\\"),
                '\u{08}' => self.buf.push_str("\\b"),
                '\u{0C}' => self.buf.push_str("\\f"),
                '\n' => self.buf.push_str("\\n"),
                '\r' => self.buf.push_str("\\r"),
                '\t' => self.buf.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.buf, "\\u{:04x}", c as u32);
                }
                c => self.buf.push(c),
            }
        }
        self.buf.push('"');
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

    fn write_u16(&mut self, value: u16) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_u32(&mut self, value: u32) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_u64(&mut self, value: u64) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_i64(&mut self, value: i64) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_usize(&mut self, value: usize) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_hex32(&mut self, bytes: &[u8; 32]) {
        self.buf.push('"');
        encode_lower_hex_into(bytes, self.buf);
        self.buf.push('"');
    }

    fn write_opt_hex32(&mut self, bytes: Option<&[u8; 32]>) {
        match bytes {
            Some(digest) => self.write_hex32(digest),
            None => self.buf.push_str("null"),
        }
    }
}

fn write_str_array_json(writer: &mut JsonWriter<'_>, items: &[String]) {
    writer.begin_array();
    for (idx, item) in items.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(item);
    }
    writer.end_array(items.is_empty());
}

fn write_opt_str_array_json(writer: &mut JsonWriter<'_>, items: Option<&[String]>) {
    match items {
        Some(list) => write_str_array_json(writer, list),
        None => writer.buf.push_str("null"),
    }
}

fn write_range_set_json(writer: &mut JsonWriter<'_>, set: &UnicodeRangeSet) {
    writer.begin_array();
    for (idx, range) in set.ranges.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("start", true);
        writer.write_u32(range.start);
        writer.field("end", false);
        writer.write_u32(range.end);
        writer.end_object(false);
    }
    writer.end_array(set.ranges.is_empty());
}

fn write_font_descriptor_json(writer: &mut JsonWriter<'_>, desc: &FontAssetDescriptor) {
    writer.begin_object();
    writer.field("font_id", true);
    writer.write_str(&desc.font_id);
    writer.field("asset_path", false);
    writer.write_str(&desc.asset_path);
    writer.field("family_name", false);
    writer.write_str(&desc.family_name);
    writer.field("role", false);
    writer.write_str(desc.role.as_str());
    writer.field("weight", false);
    writer.write_u16(desc.weight);
    writer.field("italic", false);
    writer.write_bool(desc.italic);
    writer.field("scripts", false);
    writer.begin_array();
    for (idx, &script) in desc.scripts.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(script.as_iso15924());
    }
    writer.end_array(desc.scripts.is_empty());
    writer.field("locales", false);
    writer.begin_array();
    for (idx, loc) in desc.locales.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(loc);
    }
    writer.end_array(desc.locales.is_empty());
    writer.field("coverage", false);
    write_range_set_json(writer, &desc.coverage);
    writer.field("content_blake3", false);
    writer.write_opt_hex32(desc.content_blake3.as_ref());
    writer.end_object(false);
}

fn write_font_constraint_json(writer: &mut JsonWriter<'_>, constraint: &FontEntryPolicyConstraint) {
    writer.begin_object();
    writer.field("priority", true);
    writer.write_u32(constraint.priority);
    writer.field("min_weight", false);
    writer.write_u16(constraint.min_weight);
    writer.field("max_weight", false);
    writer.write_u16(constraint.max_weight);
    writer.field("required_coverage", false);
    write_range_set_json(writer, &constraint.required_coverage);
    writer.field("allowed_platforms", false);
    writer.begin_array();
    for (idx, &platform) in constraint.allowed_platforms.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(platform.as_str());
    }
    writer.end_array(constraint.allowed_platforms.is_empty());
    writer.end_object(false);
}

fn write_platform_constraint_json(
    writer: &mut JsonWriter<'_>,
    constraint: &FontPlatformConstraint,
) {
    writer.begin_object();
    writer.field("required_fallback_font_ids", true);
    write_str_array_json(writer, &constraint.required_fallback_font_ids);
    writer.field("forbidden_font_ids", false);
    writer.begin_array();
    for (idx, id) in constraint.forbidden_font_ids.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(id);
    }
    writer.end_array(constraint.forbidden_font_ids.is_empty());
    writer.field("max_chain_depth", false);
    writer.write_usize(constraint.max_chain_depth);
    writer.field("max_registered_fonts", false);
    match constraint.max_registered_fonts {
        Some(n) => writer.write_usize(n),
        None => writer.buf.push_str("null"),
    }
    writer.end_object(false);
}

fn write_coverage_policy_json(writer: &mut JsonWriter<'_>, policy: &FontScriptCoveragePolicy) {
    writer.begin_object();
    writer.field("required_ranges", true);
    write_range_set_json(writer, &policy.required_ranges);
    writer.field("min_coverage_bps", false);
    writer.write_u32(policy.min_coverage_bps);
    writer.field("critical", false);
    writer.write_bool(policy.critical);
    writer.end_object(false);
}

fn write_registry_object_json(writer: &mut JsonWriter<'_>, registry: &FontFallbackRegistry) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(registry.schema_version);
    writer.field("default_locale", false);
    writer.write_str(&registry.default_locale);
    writer.field("fonts", false);
    writer.begin_array();
    for (idx, desc) in registry.fonts.values().enumerate() {
        writer.array_item(idx == 0);
        write_font_descriptor_json(writer, desc);
    }
    writer.end_array(registry.fonts.is_empty());
    writer.field("locale_rules", false);
    writer.begin_object();
    for (idx, (locale, ids)) in registry.locale_rules.iter().enumerate() {
        writer.field(locale, idx == 0);
        write_str_array_json(writer, ids);
    }
    writer.end_object(registry.locale_rules.is_empty());
    writer.field("script_fallbacks", false);
    writer.begin_object();
    for (idx, (&script, ids)) in registry.script_fallbacks.iter().enumerate() {
        writer.field(script.as_iso15924(), idx == 0);
        write_str_array_json(writer, ids);
    }
    writer.end_object(registry.script_fallbacks.is_empty());
    writer.field("global_fallbacks", false);
    write_str_array_json(writer, &registry.global_fallbacks);
    writer.field("config_digest_blake3", false);
    writer.write_hex32(&registry.config_digest_blake3);
    writer.end_object(false);
}

fn write_manifest_json(writer: &mut JsonWriter<'_>, manifest: &FontFallbackPolicyManifest) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(manifest.schema_version);
    writer.field("registry", false);
    write_registry_object_json(writer, &manifest.registry);
    writer.field("default_fallback_font_id", false);
    writer.write_opt_str(manifest.default_fallback_font_id.as_deref());

    writer.field("locale_fallback_chains", false);
    writer.begin_object();
    for (idx, (locale, chain)) in manifest.locale_fallback_chains.iter().enumerate() {
        writer.field(locale, idx == 0);
        write_str_array_json(writer, chain);
    }
    writer.end_object(manifest.locale_fallback_chains.is_empty());

    writer.field("font_entry_constraints", false);
    writer.begin_object();
    for (idx, (font_id, constraint)) in manifest.font_entry_constraints.iter().enumerate() {
        writer.field(font_id, idx == 0);
        write_font_constraint_json(writer, constraint);
    }
    writer.end_object(manifest.font_entry_constraints.is_empty());

    writer.field("platform_constraints", false);
    writer.begin_object();
    for (idx, (&platform, constraint)) in manifest.platform_constraints.iter().enumerate() {
        writer.field(platform.as_str(), idx == 0);
        write_platform_constraint_json(writer, constraint);
    }
    writer.end_object(manifest.platform_constraints.is_empty());

    writer.field("script_coverage_policies", false);
    writer.begin_object();
    for (idx, (&script, policy)) in manifest.script_coverage_policies.iter().enumerate() {
        writer.field(script.as_iso15924(), idx == 0);
        write_coverage_policy_json(writer, policy);
    }
    writer.end_object(manifest.script_coverage_policies.is_empty());

    writer.field("manifest_digest_blake3", false);
    writer.write_hex32(&manifest.manifest_digest_blake3);
    writer.end_object(false);
}

fn write_stats_json(writer: &mut JsonWriter<'_>, stats: &FontFallbackDeltaStats) {
    writer.begin_object();
    writer.field("fonts_added", true);
    writer.write_usize(stats.fonts_added);
    writer.field("fonts_modified", false);
    writer.write_usize(stats.fonts_modified);
    writer.field("fonts_removed", false);
    writer.write_usize(stats.fonts_removed);
    writer.field("fonts_unchanged", false);
    writer.write_usize(stats.fonts_unchanged);
    writer.field("locale_rules_added", false);
    writer.write_usize(stats.locale_rules_added);
    writer.field("locale_rules_modified", false);
    writer.write_usize(stats.locale_rules_modified);
    writer.field("locale_rules_removed", false);
    writer.write_usize(stats.locale_rules_removed);
    writer.field("locale_rules_unchanged", false);
    writer.write_usize(stats.locale_rules_unchanged);
    writer.field("script_fallbacks_added", false);
    writer.write_usize(stats.script_fallbacks_added);
    writer.field("script_fallbacks_modified", false);
    writer.write_usize(stats.script_fallbacks_modified);
    writer.field("script_fallbacks_removed", false);
    writer.write_usize(stats.script_fallbacks_removed);
    writer.field("script_fallbacks_unchanged", false);
    writer.write_usize(stats.script_fallbacks_unchanged);
    writer.field("locale_fallback_chains_added", false);
    writer.write_usize(stats.locale_fallback_chains_added);
    writer.field("locale_fallback_chains_modified", false);
    writer.write_usize(stats.locale_fallback_chains_modified);
    writer.field("locale_fallback_chains_removed", false);
    writer.write_usize(stats.locale_fallback_chains_removed);
    writer.field("locale_fallback_chains_unchanged", false);
    writer.write_usize(stats.locale_fallback_chains_unchanged);
    writer.field("font_constraints_added", false);
    writer.write_usize(stats.font_constraints_added);
    writer.field("font_constraints_modified", false);
    writer.write_usize(stats.font_constraints_modified);
    writer.field("font_constraints_removed", false);
    writer.write_usize(stats.font_constraints_removed);
    writer.field("font_constraints_unchanged", false);
    writer.write_usize(stats.font_constraints_unchanged);
    writer.field("platform_constraints_added", false);
    writer.write_usize(stats.platform_constraints_added);
    writer.field("platform_constraints_modified", false);
    writer.write_usize(stats.platform_constraints_modified);
    writer.field("platform_constraints_removed", false);
    writer.write_usize(stats.platform_constraints_removed);
    writer.field("platform_constraints_unchanged", false);
    writer.write_usize(stats.platform_constraints_unchanged);
    writer.field("script_coverage_policies_added", false);
    writer.write_usize(stats.script_coverage_policies_added);
    writer.field("script_coverage_policies_modified", false);
    writer.write_usize(stats.script_coverage_policies_modified);
    writer.field("script_coverage_policies_removed", false);
    writer.write_usize(stats.script_coverage_policies_removed);
    writer.field("script_coverage_policies_unchanged", false);
    writer.write_usize(stats.script_coverage_policies_unchanged);
    writer.field("default_locale_changed", false);
    writer.write_bool(stats.default_locale_changed);
    writer.field("default_fallback_font_changed", false);
    writer.write_bool(stats.default_fallback_font_changed);
    writer.field("global_fallbacks_changed", false);
    writer.write_bool(stats.global_fallbacks_changed);
    writer.field("base_total_covered_codepoints", false);
    writer.write_u64(stats.base_total_covered_codepoints);
    writer.field("target_total_covered_codepoints", false);
    writer.write_u64(stats.target_total_covered_codepoints);
    writer.field("net_covered_codepoint_delta", false);
    writer.write_i64(stats.net_covered_codepoint_delta);
    writer.end_object(false);
}

fn write_patch_json(writer: &mut JsonWriter<'_>, patch: &FontFallbackDeltaPatch) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(patch.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(patch.logical_patch_version);
    writer.field("base_default_locale", false);
    writer.write_str(&patch.base_default_locale);
    writer.field("target_default_locale", false);
    writer.write_str(&patch.target_default_locale);
    writer.field("base_default_fallback_font_id", false);
    writer.write_opt_str(patch.base_default_fallback_font_id.as_deref());
    writer.field("target_default_fallback_font_id", false);
    writer.write_opt_str(patch.target_default_fallback_font_id.as_deref());
    writer.field("base_global_fallbacks", false);
    write_str_array_json(writer, &patch.base_global_fallbacks);
    writer.field("target_global_fallbacks", false);
    write_str_array_json(writer, &patch.target_global_fallbacks);
    writer.field("base_manifest_digest_blake3", false);
    writer.write_hex32(&patch.base_manifest_digest_blake3);
    writer.field("target_manifest_digest_blake3", false);
    writer.write_hex32(&patch.target_manifest_digest_blake3);

    writer.field("font_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.font_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("font_id", true);
        writer.write_str(&delta.font_id);
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_descriptor", false);
        match &delta.base_descriptor {
            Some(desc) => write_font_descriptor_json(writer, desc),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_descriptor", false);
        match &delta.target_descriptor {
            Some(desc) => write_font_descriptor_json(writer, desc),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.font_deltas.is_empty());

    writer.field("locale_rule_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.locale_rule_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("locale_tag", true);
        writer.write_str(&delta.locale_tag);
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_font_ids", false);
        write_opt_str_array_json(writer, delta.base_font_ids.as_deref());
        writer.field("target_font_ids", false);
        write_opt_str_array_json(writer, delta.target_font_ids.as_deref());
        writer.end_object(false);
    }
    writer.end_array(patch.locale_rule_deltas.is_empty());

    writer.field("script_fallback_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.script_fallback_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("script", true);
        writer.write_str(delta.script.as_iso15924());
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_font_ids", false);
        write_opt_str_array_json(writer, delta.base_font_ids.as_deref());
        writer.field("target_font_ids", false);
        write_opt_str_array_json(writer, delta.target_font_ids.as_deref());
        writer.end_object(false);
    }
    writer.end_array(patch.script_fallback_deltas.is_empty());

    writer.field("locale_fallback_chain_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.locale_fallback_chain_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("locale_tag", true);
        writer.write_str(&delta.locale_tag);
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_chain", false);
        write_opt_str_array_json(writer, delta.base_chain.as_deref());
        writer.field("target_chain", false);
        write_opt_str_array_json(writer, delta.target_chain.as_deref());
        writer.end_object(false);
    }
    writer.end_array(patch.locale_fallback_chain_deltas.is_empty());

    writer.field("font_constraint_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.font_constraint_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("font_id", true);
        writer.write_str(&delta.font_id);
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_constraint", false);
        match &delta.base_constraint {
            Some(c) => write_font_constraint_json(writer, c),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_constraint", false);
        match &delta.target_constraint {
            Some(c) => write_font_constraint_json(writer, c),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.font_constraint_deltas.is_empty());

    writer.field("platform_constraint_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.platform_constraint_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("platform", true);
        writer.write_str(delta.platform.as_str());
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_constraint", false);
        match &delta.base_constraint {
            Some(c) => write_platform_constraint_json(writer, c),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_constraint", false);
        match &delta.target_constraint {
            Some(c) => write_platform_constraint_json(writer, c),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.platform_constraint_deltas.is_empty());

    writer.field("script_coverage_policy_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.script_coverage_policy_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("script", true);
        writer.write_str(delta.script.as_iso15924());
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_policy", false);
        match &delta.base_policy {
            Some(p) => write_coverage_policy_json(writer, p),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_policy", false);
        match &delta.target_policy {
            Some(p) => write_coverage_policy_json(writer, p),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.script_coverage_policy_deltas.is_empty());

    writer.field("stats", false);
    write_stats_json(writer, &patch.stats);
    writer.field("patch_digest_blake3", false);
    writer.write_hex32(&patch.patch_digest_blake3);
    writer.end_object(false);
}

fn write_verification_report_json(
    writer: &mut JsonWriter<'_>,
    report: &FontFallbackDeltaVerificationReport,
) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(report.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(report.logical_patch_version);
    writer.field("patch_digest_blake3", false);
    writer.write_hex32(&report.patch_digest_blake3);
    writer.field("actual_base_digest_blake3", false);
    writer.write_hex32(&report.actual_base_digest_blake3);
    writer.field("simulated_target_digest_blake3", false);
    writer.write_hex32(&report.simulated_target_digest_blake3);
    writer.field("font_ops_verified", false);
    writer.write_usize(report.font_ops_verified);
    writer.field("locale_rule_ops_verified", false);
    writer.write_usize(report.locale_rule_ops_verified);
    writer.field("script_fallback_ops_verified", false);
    writer.write_usize(report.script_fallback_ops_verified);
    writer.field("locale_fallback_chain_ops_verified", false);
    writer.write_usize(report.locale_fallback_chain_ops_verified);
    writer.field("font_constraint_ops_verified", false);
    writer.write_usize(report.font_constraint_ops_verified);
    writer.field("platform_constraint_ops_verified", false);
    writer.write_usize(report.platform_constraint_ops_verified);
    writer.field("script_coverage_policy_ops_verified", false);
    writer.write_usize(report.script_coverage_policy_ops_verified);
    writer.field("stats", false);
    write_stats_json(writer, &report.stats);
    writer.field("report_digest_blake3", false);
    writer.write_hex32(&report.report_digest_blake3);
    writer.end_object(false);
}

fn write_rollback_plan_json(writer: &mut JsonWriter<'_>, plan: &FontFallbackDeltaRollbackPlan) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(plan.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(plan.logical_patch_version);
    writer.field("forward_patch_digest_blake3", false);
    writer.write_hex32(&plan.forward_patch_digest_blake3);
    writer.field("pre_apply_manifest_digest_blake3", false);
    writer.write_hex32(&plan.pre_apply_manifest_digest_blake3);
    writer.field("post_apply_manifest_digest_blake3", false);
    writer.write_hex32(&plan.post_apply_manifest_digest_blake3);
    writer.field("inverse_patch", false);
    write_patch_json(writer, &plan.inverse_patch);
    writer.field("rollback_digest_blake3", false);
    writer.write_hex32(&plan.rollback_digest_blake3);
    writer.end_object(false);
}

fn write_diagnostic_report_json(
    writer: &mut JsonWriter<'_>,
    report: &FontFallbackDeltaDiagnosticReport,
) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(report.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(report.logical_patch_version);
    writer.field("patch_digest_blake3", false);
    writer.write_hex32(&report.patch_digest_blake3);
    writer.field("observed_base_digest_blake3", false);
    writer.write_hex32(&report.observed_base_digest_blake3);

    writer.field("summary", false);
    writer.begin_object();
    writer.field("info_count", true);
    writer.write_usize(report.summary.info_count);
    writer.field("warning_count", false);
    writer.write_usize(report.summary.warning_count);
    writer.field("error_count", false);
    writer.write_usize(report.summary.error_count);
    writer.end_object(false);

    writer.field("diagnostics", false);
    writer.begin_array();
    for (idx, diag) in report.diagnostics.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("severity", true);
        writer.write_str(diag.severity.as_str());
        writer.field("code", false);
        writer.write_str(diag.code.as_str());
        writer.field("subject", false);
        writer.write_str(&diag.subject);
        writer.field("detail", false);
        writer.write_str(&diag.detail);
        writer.end_object(false);
    }
    writer.end_array(report.diagnostics.is_empty());

    writer.field("report_digest_blake3", false);
    writer.write_hex32(&report.report_digest_blake3);
    writer.end_object(false);
}

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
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

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            Some(ch) => Err(format!(
                "unexpected token `{}` at byte {}",
                ch as char, self.pos
            )),
            None => Err(String::from("unexpected end of JSON input")),
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(format!("invalid JSON literal at byte {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` at byte {}", self.pos));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(format!("duplicate JSON object key `{key}`"));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(format!("expected `,` or `}}` at byte {}", self.pos)),
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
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
                _ => return Err(format!("expected `,` or `]` at byte {}", self.pos)),
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected string at byte {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| String::from("unterminated escape sequence"))?;
                    self.pos += 1;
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
                            let code = self.parse_hex4()?;
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| format!("invalid unicode escape \\u{code:04x}"))?;
                            out.push(ch);
                        }
                        other => {
                            return Err(format!("invalid JSON escape `\\{}`", other as char));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(format!("unescaped control character at byte {}", self.pos));
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| String::from("invalid UTF-8 in JSON string"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| String::from("unexpected EOF in string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(String::from("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err(String::from("truncated \\uXXXX escape"));
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| String::from("invalid hex escape"))?;
        self.pos += 4;
        u16::from_str_radix(slice, 16).map_err(|_| format!("invalid hex escape `{slice}`"))
    }

    fn parse_int(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err(format!("invalid integer at byte {start}"));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid UTF-8 in integer"))?;
        let num = slice
            .parse::<i128>()
            .map_err(|_| format!("integer out of range `{slice}`"))?;
        Ok(JsonValue::Int(num))
    }
}

fn parse_json_str(raw: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser::new(raw);
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing JSON bytes at offset {}", parser.pos));
    }
    Ok(value)
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, String> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(format!("expected JSON object for {context}")),
    }
}

fn check_allowed_fields(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in {context}"));
        }
    }
    Ok(())
}

fn req_field<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<&'a JsonValue, String> {
    map.get(key)
        .ok_or_else(|| format!("missing field `{key}` in {context}"))
}

fn expect_str<'a>(value: &'a JsonValue, field: &str) -> Result<&'a str, String> {
    match value {
        JsonValue::Str(s) => Ok(s.as_str()),
        _ => Err(format!("expected string for `{field}`")),
    }
}

fn expect_opt_str(value: &JsonValue, field: &str) -> Result<Option<String>, String> {
    match value {
        JsonValue::Null => Ok(None),
        JsonValue::Str(s) => Ok(Some(s.clone())),
        _ => Err(format!("expected string or null for `{field}`")),
    }
}

fn expect_bool(value: &JsonValue, field: &str) -> Result<bool, String> {
    match value {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(format!("expected boolean for `{field}`")),
    }
}

fn expect_u16(value: &JsonValue, field: &str) -> Result<u16, String> {
    match value {
        JsonValue::Int(n) => u16::try_from(*n).map_err(|_| format!("invalid u16 for `{field}`")),
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_u32(value: &JsonValue, field: &str) -> Result<u32, String> {
    match value {
        JsonValue::Int(n) => u32::try_from(*n).map_err(|_| format!("invalid u32 for `{field}`")),
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_u64(value: &JsonValue, field: &str) -> Result<u64, String> {
    match value {
        JsonValue::Int(n) => u64::try_from(*n).map_err(|_| format!("invalid u64 for `{field}`")),
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_i64(value: &JsonValue, field: &str) -> Result<i64, String> {
    match value {
        JsonValue::Int(n) => i64::try_from(*n).map_err(|_| format!("invalid i64 for `{field}`")),
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_usize(value: &JsonValue, field: &str) -> Result<usize, String> {
    match value {
        JsonValue::Int(n) => {
            usize::try_from(*n).map_err(|_| format!("invalid usize for `{field}`"))
        }
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_opt_usize(value: &JsonValue, field: &str) -> Result<Option<usize>, String> {
    match value {
        JsonValue::Null => Ok(None),
        other => expect_usize(other, field).map(Some),
    }
}

fn expect_hash32(value: &JsonValue, field: &str) -> Result<[u8; 32], String> {
    decode_lower_hex_32(expect_str(value, field)?)
}

fn expect_opt_hash32(value: &JsonValue, field: &str) -> Result<Option<[u8; 32]>, String> {
    match value {
        JsonValue::Null => Ok(None),
        other => expect_hash32(other, field).map(Some),
    }
}

fn expect_array<'a>(value: &'a JsonValue, field: &str) -> Result<&'a [JsonValue], String> {
    match value {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(format!("expected array for `{field}`")),
    }
}

fn decode_str_vec_json(value: &JsonValue, field: &str) -> Result<Vec<String>, String> {
    let arr = expect_array(value, field)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(expect_str(item, field)?.to_owned());
    }
    Ok(out)
}

fn decode_opt_str_vec_json(value: &JsonValue, field: &str) -> Result<Option<Vec<String>>, String> {
    match value {
        JsonValue::Null => Ok(None),
        other => decode_str_vec_json(other, field).map(Some),
    }
}

fn decode_range_set_json(value: &JsonValue, field: &str) -> Result<UnicodeRangeSet, String> {
    let arr = expect_array(value, field)?;
    let mut ranges = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = expect_object(item, "CodepointRange")?;
        check_allowed_fields(obj, &["start", "end"], "CodepointRange")?;
        let start = expect_u32(req_field(obj, "start", "CodepointRange")?, "start")?;
        let end = expect_u32(req_field(obj, "end", "CodepointRange")?, "end")?;
        ranges.push(CodepointRange { start, end });
    }
    Ok(UnicodeRangeSet { ranges })
}

fn decode_font_descriptor_json(value: &JsonValue) -> Result<FontAssetDescriptor, String> {
    let obj = expect_object(value, "FontAssetDescriptor")?;
    check_allowed_fields(
        obj,
        &[
            "font_id",
            "asset_path",
            "family_name",
            "role",
            "weight",
            "italic",
            "scripts",
            "locales",
            "coverage",
            "content_blake3",
        ],
        "FontAssetDescriptor",
    )?;
    let scripts_arr = expect_array(req_field(obj, "scripts", "FontAssetDescriptor")?, "scripts")?;
    let mut scripts = BTreeSet::new();
    for item in scripts_arr {
        let s = FontScript::from_iso15924(expect_str(item, "script")?)
            .map_err(|err| err.to_string())?;
        scripts.insert(s);
    }
    let locales_arr = expect_array(req_field(obj, "locales", "FontAssetDescriptor")?, "locales")?;
    let mut locales = BTreeSet::new();
    for item in locales_arr {
        locales.insert(expect_str(item, "locale")?.to_owned());
    }
    Ok(FontAssetDescriptor {
        font_id: expect_str(req_field(obj, "font_id", "FontAssetDescriptor")?, "font_id")?
            .to_owned(),
        asset_path: expect_str(
            req_field(obj, "asset_path", "FontAssetDescriptor")?,
            "asset_path",
        )?
        .to_owned(),
        family_name: expect_str(
            req_field(obj, "family_name", "FontAssetDescriptor")?,
            "family_name",
        )?
        .to_owned(),
        role: parse_font_role(expect_str(
            req_field(obj, "role", "FontAssetDescriptor")?,
            "role",
        )?)?,
        weight: expect_u16(req_field(obj, "weight", "FontAssetDescriptor")?, "weight")?,
        italic: expect_bool(req_field(obj, "italic", "FontAssetDescriptor")?, "italic")?,
        scripts,
        locales,
        coverage: decode_range_set_json(
            req_field(obj, "coverage", "FontAssetDescriptor")?,
            "coverage",
        )?,
        content_blake3: expect_opt_hash32(
            req_field(obj, "content_blake3", "FontAssetDescriptor")?,
            "content_blake3",
        )?,
    })
}

fn decode_font_constraint_json(value: &JsonValue) -> Result<FontEntryPolicyConstraint, String> {
    let obj = expect_object(value, "FontEntryPolicyConstraint")?;
    check_allowed_fields(
        obj,
        &[
            "priority",
            "min_weight",
            "max_weight",
            "required_coverage",
            "allowed_platforms",
        ],
        "FontEntryPolicyConstraint",
    )?;
    let platforms_arr = expect_array(
        req_field(obj, "allowed_platforms", "FontEntryPolicyConstraint")?,
        "allowed_platforms",
    )?;
    let mut allowed_platforms = BTreeSet::new();
    for item in platforms_arr {
        allowed_platforms.insert(FontPlatformTarget::parse_str(expect_str(
            item, "platform",
        )?)?);
    }
    Ok(FontEntryPolicyConstraint {
        priority: expect_u32(
            req_field(obj, "priority", "FontEntryPolicyConstraint")?,
            "priority",
        )?,
        min_weight: expect_u16(
            req_field(obj, "min_weight", "FontEntryPolicyConstraint")?,
            "min_weight",
        )?,
        max_weight: expect_u16(
            req_field(obj, "max_weight", "FontEntryPolicyConstraint")?,
            "max_weight",
        )?,
        required_coverage: decode_range_set_json(
            req_field(obj, "required_coverage", "FontEntryPolicyConstraint")?,
            "required_coverage",
        )?,
        allowed_platforms,
    })
}

fn decode_platform_constraint_json(value: &JsonValue) -> Result<FontPlatformConstraint, String> {
    let obj = expect_object(value, "FontPlatformConstraint")?;
    check_allowed_fields(
        obj,
        &[
            "required_fallback_font_ids",
            "forbidden_font_ids",
            "max_chain_depth",
            "max_registered_fonts",
        ],
        "FontPlatformConstraint",
    )?;
    let required_fallback_font_ids = decode_str_vec_json(
        req_field(obj, "required_fallback_font_ids", "FontPlatformConstraint")?,
        "required_fallback_font_ids",
    )?;
    let forbidden_arr = expect_array(
        req_field(obj, "forbidden_font_ids", "FontPlatformConstraint")?,
        "forbidden_font_ids",
    )?;
    let mut forbidden_font_ids = BTreeSet::new();
    for item in forbidden_arr {
        forbidden_font_ids.insert(expect_str(item, "forbidden_font_id")?.to_owned());
    }
    Ok(FontPlatformConstraint {
        required_fallback_font_ids,
        forbidden_font_ids,
        max_chain_depth: expect_usize(
            req_field(obj, "max_chain_depth", "FontPlatformConstraint")?,
            "max_chain_depth",
        )?,
        max_registered_fonts: expect_opt_usize(
            req_field(obj, "max_registered_fonts", "FontPlatformConstraint")?,
            "max_registered_fonts",
        )?,
    })
}

fn decode_coverage_policy_json(value: &JsonValue) -> Result<FontScriptCoveragePolicy, String> {
    let obj = expect_object(value, "FontScriptCoveragePolicy")?;
    check_allowed_fields(
        obj,
        &["required_ranges", "min_coverage_bps", "critical"],
        "FontScriptCoveragePolicy",
    )?;
    Ok(FontScriptCoveragePolicy {
        required_ranges: decode_range_set_json(
            req_field(obj, "required_ranges", "FontScriptCoveragePolicy")?,
            "required_ranges",
        )?,
        min_coverage_bps: expect_u32(
            req_field(obj, "min_coverage_bps", "FontScriptCoveragePolicy")?,
            "min_coverage_bps",
        )?,
        critical: expect_bool(
            req_field(obj, "critical", "FontScriptCoveragePolicy")?,
            "critical",
        )?,
    })
}

fn decode_registry_object_json(value: &JsonValue) -> Result<FontFallbackRegistry, String> {
    let obj = expect_object(value, "FontFallbackRegistry")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "default_locale",
            "fonts",
            "locale_rules",
            "script_fallbacks",
            "global_fallbacks",
            "config_digest_blake3",
        ],
        "FontFallbackRegistry",
    )?;
    let schema_version = expect_u32(
        req_field(obj, "schema_version", "FontFallbackRegistry")?,
        "schema_version",
    )?;
    let default_locale = expect_str(
        req_field(obj, "default_locale", "FontFallbackRegistry")?,
        "default_locale",
    )?
    .to_owned();
    let fonts_arr = expect_array(req_field(obj, "fonts", "FontFallbackRegistry")?, "fonts")?;
    let mut fonts = BTreeMap::new();
    for item in fonts_arr {
        let desc = decode_font_descriptor_json(item)?;
        if fonts.insert(desc.font_id.clone(), desc).is_some() {
            return Err(String::from("duplicate font_id in registry JSON"));
        }
    }
    let lr_obj = expect_object(
        req_field(obj, "locale_rules", "FontFallbackRegistry")?,
        "locale_rules",
    )?;
    let mut locale_rules = BTreeMap::new();
    for (loc, val) in lr_obj {
        locale_rules.insert(loc.clone(), decode_str_vec_json(val, "locale_rule")?);
    }
    let sf_obj = expect_object(
        req_field(obj, "script_fallbacks", "FontFallbackRegistry")?,
        "script_fallbacks",
    )?;
    let mut script_fallbacks = BTreeMap::new();
    for (script_str, val) in sf_obj {
        let script = FontScript::from_iso15924(script_str).map_err(|err| err.to_string())?;
        script_fallbacks.insert(script, decode_str_vec_json(val, "script_fallback")?);
    }
    let global_fallbacks = decode_str_vec_json(
        req_field(obj, "global_fallbacks", "FontFallbackRegistry")?,
        "global_fallbacks",
    )?;
    let config_digest_blake3 = expect_hash32(
        req_field(obj, "config_digest_blake3", "FontFallbackRegistry")?,
        "config_digest_blake3",
    )?;
    Ok(FontFallbackRegistry {
        schema_version,
        default_locale,
        fonts,
        locale_rules,
        script_fallbacks,
        global_fallbacks,
        config_digest_blake3,
    })
}

fn decode_manifest_json(value: &JsonValue) -> Result<FontFallbackPolicyManifest, String> {
    let obj = expect_object(value, "FontFallbackPolicyManifest")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "registry",
            "default_fallback_font_id",
            "locale_fallback_chains",
            "font_entry_constraints",
            "platform_constraints",
            "script_coverage_policies",
            "manifest_digest_blake3",
        ],
        "FontFallbackPolicyManifest",
    )?;
    let schema_version = expect_u32(
        req_field(obj, "schema_version", "FontFallbackPolicyManifest")?,
        "schema_version",
    )?;
    let registry =
        decode_registry_object_json(req_field(obj, "registry", "FontFallbackPolicyManifest")?)?;
    let default_fallback_font_id = expect_opt_str(
        req_field(
            obj,
            "default_fallback_font_id",
            "FontFallbackPolicyManifest",
        )?,
        "default_fallback_font_id",
    )?;

    let lfc_obj = expect_object(
        req_field(obj, "locale_fallback_chains", "FontFallbackPolicyManifest")?,
        "locale_fallback_chains",
    )?;
    let mut locale_fallback_chains = BTreeMap::new();
    for (loc, val) in lfc_obj {
        locale_fallback_chains.insert(loc.clone(), decode_str_vec_json(val, "fallback_chain")?);
    }

    let fc_obj = expect_object(
        req_field(obj, "font_entry_constraints", "FontFallbackPolicyManifest")?,
        "font_entry_constraints",
    )?;
    let mut font_entry_constraints = BTreeMap::new();
    for (font_id, val) in fc_obj {
        font_entry_constraints.insert(font_id.clone(), decode_font_constraint_json(val)?);
    }

    let pc_obj = expect_object(
        req_field(obj, "platform_constraints", "FontFallbackPolicyManifest")?,
        "platform_constraints",
    )?;
    let mut platform_constraints = BTreeMap::new();
    for (platform_str, val) in pc_obj {
        let platform = FontPlatformTarget::parse_str(platform_str)?;
        platform_constraints.insert(platform, decode_platform_constraint_json(val)?);
    }

    let scp_obj = expect_object(
        req_field(
            obj,
            "script_coverage_policies",
            "FontFallbackPolicyManifest",
        )?,
        "script_coverage_policies",
    )?;
    let mut script_coverage_policies = BTreeMap::new();
    for (script_str, val) in scp_obj {
        let script = FontScript::from_iso15924(script_str).map_err(|err| err.to_string())?;
        script_coverage_policies.insert(script, decode_coverage_policy_json(val)?);
    }

    let manifest_digest_blake3 = expect_hash32(
        req_field(obj, "manifest_digest_blake3", "FontFallbackPolicyManifest")?,
        "manifest_digest_blake3",
    )?;

    Ok(FontFallbackPolicyManifest {
        schema_version,
        registry,
        default_fallback_font_id,
        locale_fallback_chains,
        font_entry_constraints,
        platform_constraints,
        script_coverage_policies,
        manifest_digest_blake3,
    })
}

fn decode_stats_json(value: &JsonValue) -> Result<FontFallbackDeltaStats, String> {
    let obj = expect_object(value, "FontFallbackDeltaStats")?;
    check_allowed_fields(
        obj,
        &[
            "fonts_added",
            "fonts_modified",
            "fonts_removed",
            "fonts_unchanged",
            "locale_rules_added",
            "locale_rules_modified",
            "locale_rules_removed",
            "locale_rules_unchanged",
            "script_fallbacks_added",
            "script_fallbacks_modified",
            "script_fallbacks_removed",
            "script_fallbacks_unchanged",
            "locale_fallback_chains_added",
            "locale_fallback_chains_modified",
            "locale_fallback_chains_removed",
            "locale_fallback_chains_unchanged",
            "font_constraints_added",
            "font_constraints_modified",
            "font_constraints_removed",
            "font_constraints_unchanged",
            "platform_constraints_added",
            "platform_constraints_modified",
            "platform_constraints_removed",
            "platform_constraints_unchanged",
            "script_coverage_policies_added",
            "script_coverage_policies_modified",
            "script_coverage_policies_removed",
            "script_coverage_policies_unchanged",
            "default_locale_changed",
            "default_fallback_font_changed",
            "global_fallbacks_changed",
            "base_total_covered_codepoints",
            "target_total_covered_codepoints",
            "net_covered_codepoint_delta",
        ],
        "FontFallbackDeltaStats",
    )?;
    Ok(FontFallbackDeltaStats {
        fonts_added: expect_usize(
            req_field(obj, "fonts_added", "FontFallbackDeltaStats")?,
            "fonts_added",
        )?,
        fonts_modified: expect_usize(
            req_field(obj, "fonts_modified", "FontFallbackDeltaStats")?,
            "fonts_modified",
        )?,
        fonts_removed: expect_usize(
            req_field(obj, "fonts_removed", "FontFallbackDeltaStats")?,
            "fonts_removed",
        )?,
        fonts_unchanged: expect_usize(
            req_field(obj, "fonts_unchanged", "FontFallbackDeltaStats")?,
            "fonts_unchanged",
        )?,
        locale_rules_added: expect_usize(
            req_field(obj, "locale_rules_added", "FontFallbackDeltaStats")?,
            "locale_rules_added",
        )?,
        locale_rules_modified: expect_usize(
            req_field(obj, "locale_rules_modified", "FontFallbackDeltaStats")?,
            "locale_rules_modified",
        )?,
        locale_rules_removed: expect_usize(
            req_field(obj, "locale_rules_removed", "FontFallbackDeltaStats")?,
            "locale_rules_removed",
        )?,
        locale_rules_unchanged: expect_usize(
            req_field(obj, "locale_rules_unchanged", "FontFallbackDeltaStats")?,
            "locale_rules_unchanged",
        )?,
        script_fallbacks_added: expect_usize(
            req_field(obj, "script_fallbacks_added", "FontFallbackDeltaStats")?,
            "script_fallbacks_added",
        )?,
        script_fallbacks_modified: expect_usize(
            req_field(obj, "script_fallbacks_modified", "FontFallbackDeltaStats")?,
            "script_fallbacks_modified",
        )?,
        script_fallbacks_removed: expect_usize(
            req_field(obj, "script_fallbacks_removed", "FontFallbackDeltaStats")?,
            "script_fallbacks_removed",
        )?,
        script_fallbacks_unchanged: expect_usize(
            req_field(obj, "script_fallbacks_unchanged", "FontFallbackDeltaStats")?,
            "script_fallbacks_unchanged",
        )?,
        locale_fallback_chains_added: expect_usize(
            req_field(
                obj,
                "locale_fallback_chains_added",
                "FontFallbackDeltaStats",
            )?,
            "locale_fallback_chains_added",
        )?,
        locale_fallback_chains_modified: expect_usize(
            req_field(
                obj,
                "locale_fallback_chains_modified",
                "FontFallbackDeltaStats",
            )?,
            "locale_fallback_chains_modified",
        )?,
        locale_fallback_chains_removed: expect_usize(
            req_field(
                obj,
                "locale_fallback_chains_removed",
                "FontFallbackDeltaStats",
            )?,
            "locale_fallback_chains_removed",
        )?,
        locale_fallback_chains_unchanged: expect_usize(
            req_field(
                obj,
                "locale_fallback_chains_unchanged",
                "FontFallbackDeltaStats",
            )?,
            "locale_fallback_chains_unchanged",
        )?,
        font_constraints_added: expect_usize(
            req_field(obj, "font_constraints_added", "FontFallbackDeltaStats")?,
            "font_constraints_added",
        )?,
        font_constraints_modified: expect_usize(
            req_field(obj, "font_constraints_modified", "FontFallbackDeltaStats")?,
            "font_constraints_modified",
        )?,
        font_constraints_removed: expect_usize(
            req_field(obj, "font_constraints_removed", "FontFallbackDeltaStats")?,
            "font_constraints_removed",
        )?,
        font_constraints_unchanged: expect_usize(
            req_field(obj, "font_constraints_unchanged", "FontFallbackDeltaStats")?,
            "font_constraints_unchanged",
        )?,
        platform_constraints_added: expect_usize(
            req_field(obj, "platform_constraints_added", "FontFallbackDeltaStats")?,
            "platform_constraints_added",
        )?,
        platform_constraints_modified: expect_usize(
            req_field(
                obj,
                "platform_constraints_modified",
                "FontFallbackDeltaStats",
            )?,
            "platform_constraints_modified",
        )?,
        platform_constraints_removed: expect_usize(
            req_field(
                obj,
                "platform_constraints_removed",
                "FontFallbackDeltaStats",
            )?,
            "platform_constraints_removed",
        )?,
        platform_constraints_unchanged: expect_usize(
            req_field(
                obj,
                "platform_constraints_unchanged",
                "FontFallbackDeltaStats",
            )?,
            "platform_constraints_unchanged",
        )?,
        script_coverage_policies_added: expect_usize(
            req_field(
                obj,
                "script_coverage_policies_added",
                "FontFallbackDeltaStats",
            )?,
            "script_coverage_policies_added",
        )?,
        script_coverage_policies_modified: expect_usize(
            req_field(
                obj,
                "script_coverage_policies_modified",
                "FontFallbackDeltaStats",
            )?,
            "script_coverage_policies_modified",
        )?,
        script_coverage_policies_removed: expect_usize(
            req_field(
                obj,
                "script_coverage_policies_removed",
                "FontFallbackDeltaStats",
            )?,
            "script_coverage_policies_removed",
        )?,
        script_coverage_policies_unchanged: expect_usize(
            req_field(
                obj,
                "script_coverage_policies_unchanged",
                "FontFallbackDeltaStats",
            )?,
            "script_coverage_policies_unchanged",
        )?,
        default_locale_changed: expect_bool(
            req_field(obj, "default_locale_changed", "FontFallbackDeltaStats")?,
            "default_locale_changed",
        )?,
        default_fallback_font_changed: expect_bool(
            req_field(
                obj,
                "default_fallback_font_changed",
                "FontFallbackDeltaStats",
            )?,
            "default_fallback_font_changed",
        )?,
        global_fallbacks_changed: expect_bool(
            req_field(obj, "global_fallbacks_changed", "FontFallbackDeltaStats")?,
            "global_fallbacks_changed",
        )?,
        base_total_covered_codepoints: expect_u64(
            req_field(
                obj,
                "base_total_covered_codepoints",
                "FontFallbackDeltaStats",
            )?,
            "base_total_covered_codepoints",
        )?,
        target_total_covered_codepoints: expect_u64(
            req_field(
                obj,
                "target_total_covered_codepoints",
                "FontFallbackDeltaStats",
            )?,
            "target_total_covered_codepoints",
        )?,
        net_covered_codepoint_delta: expect_i64(
            req_field(obj, "net_covered_codepoint_delta", "FontFallbackDeltaStats")?,
            "net_covered_codepoint_delta",
        )?,
    })
}

fn decode_patch_json(value: &JsonValue) -> Result<FontFallbackDeltaPatch, String> {
    let obj = expect_object(value, "FontFallbackDeltaPatch")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "logical_patch_version",
            "base_default_locale",
            "target_default_locale",
            "base_default_fallback_font_id",
            "target_default_fallback_font_id",
            "base_global_fallbacks",
            "target_global_fallbacks",
            "base_manifest_digest_blake3",
            "target_manifest_digest_blake3",
            "font_deltas",
            "locale_rule_deltas",
            "script_fallback_deltas",
            "locale_fallback_chain_deltas",
            "font_constraint_deltas",
            "platform_constraint_deltas",
            "script_coverage_policy_deltas",
            "stats",
            "patch_digest_blake3",
        ],
        "FontFallbackDeltaPatch",
    )?;

    let raw_fonts = expect_array(
        req_field(obj, "font_deltas", "FontFallbackDeltaPatch")?,
        "font_deltas",
    )?;
    let mut font_deltas = Vec::with_capacity(raw_fonts.len());
    for item in raw_fonts {
        let d_obj = expect_object(item, "FontAssetDescriptorDelta")?;
        check_allowed_fields(
            d_obj,
            &["font_id", "op", "base_descriptor", "target_descriptor"],
            "FontAssetDescriptorDelta",
        )?;
        let base_descriptor = match req_field(d_obj, "base_descriptor", "FontAssetDescriptorDelta")?
        {
            JsonValue::Null => None,
            v => Some(decode_font_descriptor_json(v)?),
        };
        let target_descriptor =
            match req_field(d_obj, "target_descriptor", "FontAssetDescriptorDelta")? {
                JsonValue::Null => None,
                v => Some(decode_font_descriptor_json(v)?),
            };
        font_deltas.push(FontAssetDescriptorDelta {
            font_id: expect_str(
                req_field(d_obj, "font_id", "FontAssetDescriptorDelta")?,
                "font_id",
            )?
            .to_owned(),
            op: FontFallbackDeltaOpKind::parse_str(expect_str(
                req_field(d_obj, "op", "FontAssetDescriptorDelta")?,
                "op",
            )?)?,
            base_descriptor,
            target_descriptor,
        });
    }

    let raw_lr = expect_array(
        req_field(obj, "locale_rule_deltas", "FontFallbackDeltaPatch")?,
        "locale_rule_deltas",
    )?;
    let mut locale_rule_deltas = Vec::with_capacity(raw_lr.len());
    for item in raw_lr {
        let d_obj = expect_object(item, "FontLocaleRuleDelta")?;
        check_allowed_fields(
            d_obj,
            &["locale_tag", "op", "base_font_ids", "target_font_ids"],
            "FontLocaleRuleDelta",
        )?;
        locale_rule_deltas.push(FontLocaleRuleDelta {
            locale_tag: expect_str(
                req_field(d_obj, "locale_tag", "FontLocaleRuleDelta")?,
                "locale_tag",
            )?
            .to_owned(),
            op: FontFallbackDeltaOpKind::parse_str(expect_str(
                req_field(d_obj, "op", "FontLocaleRuleDelta")?,
                "op",
            )?)?,
            base_font_ids: decode_opt_str_vec_json(
                req_field(d_obj, "base_font_ids", "FontLocaleRuleDelta")?,
                "base_font_ids",
            )?,
            target_font_ids: decode_opt_str_vec_json(
                req_field(d_obj, "target_font_ids", "FontLocaleRuleDelta")?,
                "target_font_ids",
            )?,
        });
    }

    let raw_sf = expect_array(
        req_field(obj, "script_fallback_deltas", "FontFallbackDeltaPatch")?,
        "script_fallback_deltas",
    )?;
    let mut script_fallback_deltas = Vec::with_capacity(raw_sf.len());
    for item in raw_sf {
        let d_obj = expect_object(item, "FontScriptFallbackDelta")?;
        check_allowed_fields(
            d_obj,
            &["script", "op", "base_font_ids", "target_font_ids"],
            "FontScriptFallbackDelta",
        )?;
        script_fallback_deltas.push(FontScriptFallbackDelta {
            script: FontScript::from_iso15924(expect_str(
                req_field(d_obj, "script", "FontScriptFallbackDelta")?,
                "script",
            )?)
            .map_err(|err| err.to_string())?,
            op: FontFallbackDeltaOpKind::parse_str(expect_str(
                req_field(d_obj, "op", "FontScriptFallbackDelta")?,
                "op",
            )?)?,
            base_font_ids: decode_opt_str_vec_json(
                req_field(d_obj, "base_font_ids", "FontScriptFallbackDelta")?,
                "base_font_ids",
            )?,
            target_font_ids: decode_opt_str_vec_json(
                req_field(d_obj, "target_font_ids", "FontScriptFallbackDelta")?,
                "target_font_ids",
            )?,
        });
    }

    let raw_lfc = expect_array(
        req_field(
            obj,
            "locale_fallback_chain_deltas",
            "FontFallbackDeltaPatch",
        )?,
        "locale_fallback_chain_deltas",
    )?;
    let mut locale_fallback_chain_deltas = Vec::with_capacity(raw_lfc.len());
    for item in raw_lfc {
        let d_obj = expect_object(item, "FontLocaleFallbackChainDelta")?;
        check_allowed_fields(
            d_obj,
            &["locale_tag", "op", "base_chain", "target_chain"],
            "FontLocaleFallbackChainDelta",
        )?;
        locale_fallback_chain_deltas.push(FontLocaleFallbackChainDelta {
            locale_tag: expect_str(
                req_field(d_obj, "locale_tag", "FontLocaleFallbackChainDelta")?,
                "locale_tag",
            )?
            .to_owned(),
            op: FontFallbackDeltaOpKind::parse_str(expect_str(
                req_field(d_obj, "op", "FontLocaleFallbackChainDelta")?,
                "op",
            )?)?,
            base_chain: decode_opt_str_vec_json(
                req_field(d_obj, "base_chain", "FontLocaleFallbackChainDelta")?,
                "base_chain",
            )?,
            target_chain: decode_opt_str_vec_json(
                req_field(d_obj, "target_chain", "FontLocaleFallbackChainDelta")?,
                "target_chain",
            )?,
        });
    }

    let raw_fc = expect_array(
        req_field(obj, "font_constraint_deltas", "FontFallbackDeltaPatch")?,
        "font_constraint_deltas",
    )?;
    let mut font_constraint_deltas = Vec::with_capacity(raw_fc.len());
    for item in raw_fc {
        let d_obj = expect_object(item, "FontEntryConstraintDelta")?;
        check_allowed_fields(
            d_obj,
            &["font_id", "op", "base_constraint", "target_constraint"],
            "FontEntryConstraintDelta",
        )?;
        let base_constraint = match req_field(d_obj, "base_constraint", "FontEntryConstraintDelta")?
        {
            JsonValue::Null => None,
            v => Some(decode_font_constraint_json(v)?),
        };
        let target_constraint =
            match req_field(d_obj, "target_constraint", "FontEntryConstraintDelta")? {
                JsonValue::Null => None,
                v => Some(decode_font_constraint_json(v)?),
            };
        font_constraint_deltas.push(FontEntryConstraintDelta {
            font_id: expect_str(
                req_field(d_obj, "font_id", "FontEntryConstraintDelta")?,
                "font_id",
            )?
            .to_owned(),
            op: FontFallbackDeltaOpKind::parse_str(expect_str(
                req_field(d_obj, "op", "FontEntryConstraintDelta")?,
                "op",
            )?)?,
            base_constraint,
            target_constraint,
        });
    }

    let raw_pc = expect_array(
        req_field(obj, "platform_constraint_deltas", "FontFallbackDeltaPatch")?,
        "platform_constraint_deltas",
    )?;
    let mut platform_constraint_deltas = Vec::with_capacity(raw_pc.len());
    for item in raw_pc {
        let d_obj = expect_object(item, "FontPlatformConstraintDelta")?;
        check_allowed_fields(
            d_obj,
            &["platform", "op", "base_constraint", "target_constraint"],
            "FontPlatformConstraintDelta",
        )?;
        let base_constraint =
            match req_field(d_obj, "base_constraint", "FontPlatformConstraintDelta")? {
                JsonValue::Null => None,
                v => Some(decode_platform_constraint_json(v)?),
            };
        let target_constraint =
            match req_field(d_obj, "target_constraint", "FontPlatformConstraintDelta")? {
                JsonValue::Null => None,
                v => Some(decode_platform_constraint_json(v)?),
            };
        platform_constraint_deltas.push(FontPlatformConstraintDelta {
            platform: FontPlatformTarget::parse_str(expect_str(
                req_field(d_obj, "platform", "FontPlatformConstraintDelta")?,
                "platform",
            )?)?,
            op: FontFallbackDeltaOpKind::parse_str(expect_str(
                req_field(d_obj, "op", "FontPlatformConstraintDelta")?,
                "op",
            )?)?,
            base_constraint,
            target_constraint,
        });
    }

    let raw_scp = expect_array(
        req_field(
            obj,
            "script_coverage_policy_deltas",
            "FontFallbackDeltaPatch",
        )?,
        "script_coverage_policy_deltas",
    )?;
    let mut script_coverage_policy_deltas = Vec::with_capacity(raw_scp.len());
    for item in raw_scp {
        let d_obj = expect_object(item, "FontScriptCoveragePolicyDelta")?;
        check_allowed_fields(
            d_obj,
            &["script", "op", "base_policy", "target_policy"],
            "FontScriptCoveragePolicyDelta",
        )?;
        let base_policy = match req_field(d_obj, "base_policy", "FontScriptCoveragePolicyDelta")? {
            JsonValue::Null => None,
            v => Some(decode_coverage_policy_json(v)?),
        };
        let target_policy =
            match req_field(d_obj, "target_policy", "FontScriptCoveragePolicyDelta")? {
                JsonValue::Null => None,
                v => Some(decode_coverage_policy_json(v)?),
            };
        script_coverage_policy_deltas.push(FontScriptCoveragePolicyDelta {
            script: FontScript::from_iso15924(expect_str(
                req_field(d_obj, "script", "FontScriptCoveragePolicyDelta")?,
                "script",
            )?)
            .map_err(|err| err.to_string())?,
            op: FontFallbackDeltaOpKind::parse_str(expect_str(
                req_field(d_obj, "op", "FontScriptCoveragePolicyDelta")?,
                "op",
            )?)?,
            base_policy,
            target_policy,
        });
    }

    Ok(FontFallbackDeltaPatch {
        schema_version: expect_u32(
            req_field(obj, "schema_version", "FontFallbackDeltaPatch")?,
            "schema_version",
        )?,
        logical_patch_version: expect_u64(
            req_field(obj, "logical_patch_version", "FontFallbackDeltaPatch")?,
            "logical_patch_version",
        )?,
        base_default_locale: expect_str(
            req_field(obj, "base_default_locale", "FontFallbackDeltaPatch")?,
            "base_default_locale",
        )?
        .to_owned(),
        target_default_locale: expect_str(
            req_field(obj, "target_default_locale", "FontFallbackDeltaPatch")?,
            "target_default_locale",
        )?
        .to_owned(),
        base_default_fallback_font_id: expect_opt_str(
            req_field(
                obj,
                "base_default_fallback_font_id",
                "FontFallbackDeltaPatch",
            )?,
            "base_default_fallback_font_id",
        )?,
        target_default_fallback_font_id: expect_opt_str(
            req_field(
                obj,
                "target_default_fallback_font_id",
                "FontFallbackDeltaPatch",
            )?,
            "target_default_fallback_font_id",
        )?,
        base_global_fallbacks: decode_str_vec_json(
            req_field(obj, "base_global_fallbacks", "FontFallbackDeltaPatch")?,
            "base_global_fallbacks",
        )?,
        target_global_fallbacks: decode_str_vec_json(
            req_field(obj, "target_global_fallbacks", "FontFallbackDeltaPatch")?,
            "target_global_fallbacks",
        )?,
        base_manifest_digest_blake3: expect_hash32(
            req_field(obj, "base_manifest_digest_blake3", "FontFallbackDeltaPatch")?,
            "base_manifest_digest_blake3",
        )?,
        target_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "target_manifest_digest_blake3",
                "FontFallbackDeltaPatch",
            )?,
            "target_manifest_digest_blake3",
        )?,
        font_deltas,
        locale_rule_deltas,
        script_fallback_deltas,
        locale_fallback_chain_deltas,
        font_constraint_deltas,
        platform_constraint_deltas,
        script_coverage_policy_deltas,
        stats: decode_stats_json(req_field(obj, "stats", "FontFallbackDeltaPatch")?)?,
        patch_digest_blake3: expect_hash32(
            req_field(obj, "patch_digest_blake3", "FontFallbackDeltaPatch")?,
            "patch_digest_blake3",
        )?,
    })
}

fn decode_rollback_plan_json(value: &JsonValue) -> Result<FontFallbackDeltaRollbackPlan, String> {
    let obj = expect_object(value, "FontFallbackDeltaRollbackPlan")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "logical_patch_version",
            "forward_patch_digest_blake3",
            "pre_apply_manifest_digest_blake3",
            "post_apply_manifest_digest_blake3",
            "inverse_patch",
            "rollback_digest_blake3",
        ],
        "FontFallbackDeltaRollbackPlan",
    )?;
    Ok(FontFallbackDeltaRollbackPlan {
        schema_version: expect_u32(
            req_field(obj, "schema_version", "FontFallbackDeltaRollbackPlan")?,
            "schema_version",
        )?,
        logical_patch_version: expect_u64(
            req_field(
                obj,
                "logical_patch_version",
                "FontFallbackDeltaRollbackPlan",
            )?,
            "logical_patch_version",
        )?,
        forward_patch_digest_blake3: expect_hash32(
            req_field(
                obj,
                "forward_patch_digest_blake3",
                "FontFallbackDeltaRollbackPlan",
            )?,
            "forward_patch_digest_blake3",
        )?,
        pre_apply_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "pre_apply_manifest_digest_blake3",
                "FontFallbackDeltaRollbackPlan",
            )?,
            "pre_apply_manifest_digest_blake3",
        )?,
        post_apply_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "post_apply_manifest_digest_blake3",
                "FontFallbackDeltaRollbackPlan",
            )?,
            "post_apply_manifest_digest_blake3",
        )?,
        inverse_patch: decode_patch_json(req_field(
            obj,
            "inverse_patch",
            "FontFallbackDeltaRollbackPlan",
        )?)?,
        rollback_digest_blake3: expect_hash32(
            req_field(
                obj,
                "rollback_digest_blake3",
                "FontFallbackDeltaRollbackPlan",
            )?,
            "rollback_digest_blake3",
        )?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_latin_font() -> FontAssetDescriptor {
        FontAssetDescriptor::new(
            "font.latin.primary",
            "fonts/inter-regular.ttf",
            "Inter",
            FontRole::Primary,
            UnicodeRangeSet::latin_extended(),
        )
        .expect("latin font")
        .with_weight(400)
        .with_script(FontScript::Latin)
        .with_locale("en")
        .expect("en")
    }

    fn sample_cjk_font(coverage: UnicodeRangeSet) -> FontAssetDescriptor {
        FontAssetDescriptor::new(
            "font.cjk.hans",
            "fonts/noto-sans-sc.otf",
            "Noto Sans SC",
            FontRole::Primary,
            coverage,
        )
        .expect("cjk font")
        .with_weight(400)
        .with_script(FontScript::HanSimplified)
        .with_locale("zh-Hans")
        .expect("zh-Hans")
    }

    #[test]
    fn no_op_patch_has_zero_deltas_and_verifies() {
        let manifest = FontFallbackPolicyManifest::builder()
            .with_default_locale("en")
            .add_font(sample_latin_font())
            .add_locale_rule("en", ["font.latin.primary"])
            .with_default_fallback_font("font.latin.primary")
            .build()
            .expect("manifest");
        let patch = plan_i18n_font_fallback_delta(&manifest, &manifest, 1).expect("no-op patch");
        assert!(patch.is_no_op());
        assert!(patch.verify_self_digest());
        let report = verify_i18n_font_fallback_delta(&manifest, &patch).expect("verify no-op");
        assert!(report.verify_self_digest());
        assert_eq!(
            report.simulated_target_digest_blake3,
            manifest.manifest_digest_blake3
        );
    }

    #[test]
    fn interval_intersection_counts_overlap_accurately() {
        let a = UnicodeRangeSet::from_ranges([
            CodepointRange::new(0x0041, 0x005A).expect("A-Z"),
            CodepointRange::new(0x4E00, 0x4E0F).expect("cjk"),
        ])
        .expect("a");
        let b = UnicodeRangeSet::from_ranges([
            CodepointRange::new(0x0050, 0x0060).expect("P-`"),
            CodepointRange::new(0x4E08, 0x4E1F).expect("cjk2"),
        ])
        .expect("b");
        // [0x50..=0x5A] => 11, [0x4E08..=0x4E0F] => 8 => total 19
        assert_eq!(count_intersection_codepoints(&a, &b), 19);
    }

    #[test]
    fn critical_script_coverage_regression_is_rejected() {
        let full_cjk = UnicodeRangeSet::cjk_unified();
        let partial_cjk =
            UnicodeRangeSet::from_ranges([CodepointRange::new(0x4E00, 0x7FFF).expect("half cjk")])
                .expect("partial");

        let base = FontFallbackPolicyManifest::builder()
            .with_default_locale("en")
            .add_fonts([sample_latin_font(), sample_cjk_font(full_cjk.clone())])
            .add_locale_rule("en", ["font.latin.primary"])
            .add_locale_rule("zh-Hans", ["font.cjk.hans", "font.latin.primary"])
            .set_script_coverage_policy(
                FontScript::HanSimplified,
                FontScriptCoveragePolicy::new(full_cjk.clone(), 5_000, true).expect("policy"),
            )
            .build()
            .expect("base");

        let target = FontFallbackPolicyManifest::builder()
            .with_default_locale("en")
            .add_fonts([sample_latin_font(), sample_cjk_font(partial_cjk)])
            .add_locale_rule("en", ["font.latin.primary"])
            .add_locale_rule("zh-Hans", ["font.cjk.hans", "font.latin.primary"])
            .set_script_coverage_policy(
                FontScript::HanSimplified,
                FontScriptCoveragePolicy::new(full_cjk, 5_000, true).expect("policy"),
            )
            .build()
            .expect("target");

        let patch = plan_i18n_font_fallback_delta(&base, &target, 3).expect("plan");
        let mut live = base.clone();
        let err = apply_i18n_font_fallback_delta(&mut live, &patch)
            .expect_err("coverage regression must be rejected");
        assert!(matches!(
            err,
            FontFallbackDeltaError::CriticalScriptCoverageRegression {
                script: FontScript::HanSimplified,
                ..
            }
        ));
        assert_eq!(live, base);
    }
}
