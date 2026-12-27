use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_i18n_overlay::{
    DEFAULT_FALLBACK_LOCALE, ModI18nOverlaySnapshot, build_locale_fallback_chain,
    normalize_locale_tag, validate_i18n_key,
};
use crate::uid::normalize_asset_path;

pub const I18N_FONT_FALLBACK_SCHEMA_VERSION: u32 = 1;
pub const MAX_FONT_FALLBACK_CONFIG_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_FONT_ID_LEN: usize = 128;
pub const MAX_FONT_LOCALE_LEN: usize = 32;
pub const I18N_FONT_FALLBACK_CONFIG_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-font-fallback-config:v1\0";
pub const I18N_FONT_AUDIT_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-font-audit-report:v1\0";

const UNICODE_MAX_SCALAR: u32 = 0x10_FFFF;
const SURROGATE_START: u32 = 0xD800;
const SURROGATE_END: u32 = 0xDFFF;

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

mod opt_hex32_serde {
    use serde::{Deserialize, Deserializer, Serializer, de};

    use super::{decode_lower_hex_32, encode_lower_hex_into};

    pub(super) fn serialize<S>(bytes: &Option<[u8; 32]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match bytes {
            Some(digest) => {
                let mut out = String::with_capacity(64);
                encode_lower_hex_into(digest, &mut out);
                serializer.serialize_some(&out)
            }
            None => serializer.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Option<[u8; 32]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            Some(value) => decode_lower_hex_32(&value)
                .map(Some)
                .map_err(de::Error::custom),
            None => Ok(None),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FontFallbackError {
    InvalidFontId {
        font_id: String,
        reason: String,
    },
    DuplicateFontId {
        font_id: String,
    },
    InvalidAssetPath {
        font_id: String,
        raw_path: String,
        reason: String,
    },
    InvalidCodepointRange {
        start: u32,
        end: u32,
        reason: String,
    },
    InvalidLocale {
        locale: String,
        reason: String,
    },
    InvalidScriptTag {
        script: String,
        reason: String,
    },
    UnknownFontReference {
        context: String,
        font_id: String,
    },
    InvalidKey {
        key: String,
        reason: String,
    },
    UnsupportedSchemaVersion {
        expected: u32,
        actual: u32,
    },
    SizeLimitExceeded {
        bytes: usize,
        max_bytes: usize,
    },
    Deserialize {
        message: String,
    },
    SelfDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    NonCanonicalOrder {
        message: String,
    },
}

impl fmt::Display for FontFallbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFontId { font_id, reason } => {
                write!(f, "invalid font id `{font_id}`: {reason}")
            }
            Self::DuplicateFontId { font_id } => {
                write!(f, "duplicate font id `{font_id}` in fallback registry")
            }
            Self::InvalidAssetPath {
                font_id,
                raw_path,
                reason,
            } => write!(
                f,
                "invalid font asset path `{raw_path}` for font `{font_id}`: {reason}"
            ),
            Self::InvalidCodepointRange { start, end, reason } => {
                write!(
                    f,
                    "invalid Unicode codepoint range U+{start:04X}..=U+{end:04X}: {reason}"
                )
            }
            Self::InvalidLocale { locale, reason } => {
                write!(f, "invalid locale tag `{locale}`: {reason}")
            }
            Self::InvalidScriptTag { script, reason } => {
                write!(f, "invalid ISO-15924 script tag `{script}`: {reason}")
            }
            Self::UnknownFontReference { context, font_id } => {
                write!(f, "unknown font `{font_id}` referenced by {context}")
            }
            Self::InvalidKey { key, reason } => {
                write!(f, "invalid localization key `{key}`: {reason}")
            }
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported i18n font fallback schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "i18n font fallback payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Deserialize { message } => {
                write!(f, "failed to deserialize i18n font fallback RON: {message}")
            }
            Self::SelfDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "i18n font fallback digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::NonCanonicalOrder { message } => {
                write!(f, "non-canonical ordering in font fallback data: {message}")
            }
        }
    }
}

impl std::error::Error for FontFallbackError {}

pub fn validate_font_id(font_id: &str) -> Result<(), FontFallbackError> {
    if font_id.is_empty() {
        return Err(FontFallbackError::InvalidFontId {
            font_id: font_id.to_owned(),
            reason: String::from("font id must not be empty"),
        });
    }
    if font_id.len() > MAX_FONT_ID_LEN {
        return Err(FontFallbackError::InvalidFontId {
            font_id: font_id.to_owned(),
            reason: format!("font id exceeds max length {MAX_FONT_ID_LEN}"),
        });
    }
    let valid = font_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'));
    if !valid {
        return Err(FontFallbackError::InvalidFontId {
            font_id: font_id.to_owned(),
            reason: String::from(
                "font id must contain only ASCII alphanumeric, '.', '_', '-', '/'",
            ),
        });
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FontScript {
    Latin,
    HanSimplified,
    HanTraditional,
    Japanese,
    Korean,
    Arabic,
    Hebrew,
    Cyrillic,
    Greek,
    Devanagari,
    Thai,
    Symbols,
    Common,
}

impl FontScript {
    #[must_use]
    pub const fn as_iso15924(self) -> &'static str {
        match self {
            Self::Latin => "Latn",
            Self::HanSimplified => "Hans",
            Self::HanTraditional => "Hant",
            Self::Japanese => "Jpan",
            Self::Korean => "Kore",
            Self::Arabic => "Arab",
            Self::Hebrew => "Hebr",
            Self::Cyrillic => "Cyrl",
            Self::Greek => "Grek",
            Self::Devanagari => "Deva",
            Self::Thai => "Thai",
            Self::Symbols => "Zsym",
            Self::Common => "Zyyy",
        }
    }

    #[must_use]
    pub const fn is_rtl(self) -> bool {
        matches!(self, Self::Arabic | Self::Hebrew)
    }

    pub fn from_iso15924(raw: &str) -> Result<Self, FontFallbackError> {
        let trimmed = raw.trim();
        match trimmed.to_ascii_lowercase().as_str() {
            "latn" => Ok(Self::Latin),
            "hans" => Ok(Self::HanSimplified),
            "hant" => Ok(Self::HanTraditional),
            "jpan" | "hira" | "kana" => Ok(Self::Japanese),
            "kore" | "hang" => Ok(Self::Korean),
            "arab" => Ok(Self::Arabic),
            "hebr" => Ok(Self::Hebrew),
            "cyrl" => Ok(Self::Cyrillic),
            "grek" => Ok(Self::Greek),
            "deva" => Ok(Self::Devanagari),
            "thai" => Ok(Self::Thai),
            "zsym" | "zsye" => Ok(Self::Symbols),
            "zyyy" => Ok(Self::Common),
            _ => Err(FontFallbackError::InvalidScriptTag {
                script: raw.to_owned(),
                reason: String::from("unsupported ISO-15924 script tag"),
            }),
        }
    }

    pub fn infer_from_locale(locale: &str) -> Result<Self, FontFallbackError> {
        let normalized = normalize_locale_checked(locale)?;
        let parts: Vec<&str> = normalized.split('-').collect();

        // Explicit 4-letter ISO-15924 script subtag takes highest precedence.
        for subtag in parts.iter().skip(1) {
            if subtag.len() == 4
                && subtag.bytes().all(|b| b.is_ascii_alphabetic())
                && let Ok(script) = Self::from_iso15924(subtag)
            {
                return Ok(script);
            }
        }

        let primary = parts.first().copied().unwrap_or("en");
        let region = parts
            .iter()
            .skip(1)
            .find(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic()))
            .copied();

        let inferred = match primary {
            "zh" => match region {
                Some("TW" | "HK" | "MO") => Self::HanTraditional,
                _ => Self::HanSimplified,
            },
            "ja" => Self::Japanese,
            "ko" => Self::Korean,
            "ar" | "fa" | "ur" | "ps" | "ug" => Self::Arabic,
            "he" | "iw" | "yi" => Self::Hebrew,
            "ru" | "uk" | "bg" | "be" | "mk" | "kk" | "ky" | "mn" | "sr" => Self::Cyrillic,
            "el" => Self::Greek,
            "hi" | "mr" | "ne" | "sa" => Self::Devanagari,
            "th" => Self::Thai,
            _ => Self::Latin,
        };
        Ok(inferred)
    }

    #[must_use]
    pub const fn classify_char(ch: char) -> Self {
        let cp = ch as u32;
        match cp {
            0x0041..=0x005A | 0x0061..=0x007A | 0x00C0..=0x024F | 0x1E00..=0x1EFF => Self::Latin,
            0x0370..=0x03FF | 0x1F00..=0x1FFF => Self::Greek,
            0x0400..=0x052F | 0x2DE0..=0x2DFF | 0xA640..=0xA69F => Self::Cyrillic,
            0x0590..=0x05FF | 0xFB1D..=0xFB4F => Self::Hebrew,
            0x0600..=0x06FF
            | 0x0750..=0x077F
            | 0x08A0..=0x08FF
            | 0xFB50..=0xFDFF
            | 0xFE70..=0xFEFF => Self::Arabic,
            0x0900..=0x097F => Self::Devanagari,
            0x0E00..=0x0E7F => Self::Thai,
            0x3040..=0x30FF | 0x31F0..=0x31FF => Self::Japanese,
            0x1100..=0x11FF | 0x3130..=0x318F | 0xAC00..=0xD7AF => Self::Korean,
            0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF | 0x20000..=0x2A6DF => {
                Self::HanSimplified
            }
            0x2000..=0x2BFF | 0x1F300..=0x1FAFF => Self::Symbols,
            _ => Self::Common,
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Latin => 0,
            Self::HanSimplified => 1,
            Self::HanTraditional => 2,
            Self::Japanese => 3,
            Self::Korean => 4,
            Self::Arabic => 5,
            Self::Hebrew => 6,
            Self::Cyrillic => 7,
            Self::Greek => 8,
            Self::Devanagari => 9,
            Self::Thai => 10,
            Self::Symbols => 11,
            Self::Common => 12,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FontRole {
    Primary,
    ScriptFallback,
    SymbolFallback,
    LastResort,
}

impl FontRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::ScriptFallback => "script_fallback",
            Self::SymbolFallback => "symbol_fallback",
            Self::LastResort => "last_resort",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Primary => 0,
            Self::ScriptFallback => 1,
            Self::SymbolFallback => 2,
            Self::LastResort => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodepointRange {
    pub start: u32,
    pub end: u32,
}

impl CodepointRange {
    pub fn new(start: u32, end: u32) -> Result<Self, FontFallbackError> {
        if start > end {
            return Err(FontFallbackError::InvalidCodepointRange {
                start,
                end,
                reason: String::from("range start must not exceed end"),
            });
        }
        if end > UNICODE_MAX_SCALAR {
            return Err(FontFallbackError::InvalidCodepointRange {
                start,
                end,
                reason: String::from("codepoint exceeds U+10FFFF"),
            });
        }
        if start >= SURROGATE_START && end <= SURROGATE_END {
            return Err(FontFallbackError::InvalidCodepointRange {
                start,
                end,
                reason: String::from("range lies entirely within UTF-16 surrogate codepoints"),
            });
        }
        Ok(Self { start, end })
    }

    pub fn from_chars(start: char, end: char) -> Result<Self, FontFallbackError> {
        Self::new(start as u32, end as u32)
    }

    #[must_use]
    pub const fn single(ch: char) -> Self {
        let cp = ch as u32;
        Self { start: cp, end: cp }
    }

    #[must_use]
    pub const fn contains(self, cp: u32) -> bool {
        cp >= self.start && cp <= self.end && !(cp >= SURROGATE_START && cp <= SURROGATE_END)
    }

    #[must_use]
    pub const fn scalar_count(self) -> u64 {
        if self.end < self.start {
            return 0;
        }
        let total = (self.end as u64) - (self.start as u64) + 1;
        let overlap_start = if self.start > SURROGATE_START {
            self.start
        } else {
            SURROGATE_START
        };
        let overlap_end = if self.end < SURROGATE_END {
            self.end
        } else {
            SURROGATE_END
        };
        if overlap_start <= overlap_end {
            total - ((overlap_end as u64) - (overlap_start as u64) + 1)
        } else {
            total
        }
    }

    fn split_around_surrogates(self) -> (Option<Self>, Option<Self>) {
        if self.end < SURROGATE_START || self.start > SURROGATE_END {
            return (Some(self), None);
        }
        let lower = if self.start < SURROGATE_START {
            Some(Self {
                start: self.start,
                end: SURROGATE_START - 1,
            })
        } else {
            None
        };
        let upper = if self.end > SURROGATE_END {
            Some(Self {
                start: SURROGATE_END + 1,
                end: self.end,
            })
        } else {
            None
        };
        (lower, upper)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnicodeRangeSet {
    pub ranges: Vec<CodepointRange>,
}

impl UnicodeRangeSet {
    pub fn from_ranges(
        raw_ranges: impl IntoIterator<Item = CodepointRange>,
    ) -> Result<Self, FontFallbackError> {
        let mut expanded = Vec::new();
        for range in raw_ranges {
            let validated = CodepointRange::new(range.start, range.end)?;
            let (lower, upper) = validated.split_around_surrogates();
            if let Some(r) = lower {
                expanded.push(r);
            }
            if let Some(r) = upper {
                expanded.push(r);
            }
        }
        Ok(Self::from_validated_non_surrogate(expanded))
    }

    #[must_use]
    pub fn from_chars(chars: impl IntoIterator<Item = char>) -> Self {
        let raw: Vec<CodepointRange> = chars.into_iter().map(CodepointRange::single).collect();
        Self::from_validated_non_surrogate(raw)
    }

    fn from_validated_non_surrogate(mut ranges: Vec<CodepointRange>) -> Self {
        ranges.sort();
        let mut merged: Vec<CodepointRange> = Vec::with_capacity(ranges.len());
        for range in ranges {
            if let Some(last) = merged.last_mut() {
                let can_merge = if last.end == SURROGATE_START - 1 {
                    range.start <= last.end
                } else {
                    range.start <= last.end.saturating_add(1)
                };
                if can_merge {
                    if range.end > last.end {
                        last.end = range.end;
                    }
                    continue;
                }
            }
            merged.push(range);
        }
        Self { ranges: merged }
    }

    #[must_use]
    pub fn ranges(&self) -> &[CodepointRange] {
        &self.ranges
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    #[must_use]
    pub fn codepoint_count(&self) -> u64 {
        self.ranges.iter().map(|r| r.scalar_count()).sum()
    }

    #[must_use]
    pub fn contains_codepoint(&self, cp: u32) -> bool {
        if cp > UNICODE_MAX_SCALAR || (SURROGATE_START..=SURROGATE_END).contains(&cp) {
            return false;
        }
        self.ranges
            .binary_search_by(|range| {
                if cp < range.start {
                    std::cmp::Ordering::Greater
                } else if cp > range.end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }

    #[must_use]
    pub fn contains_char(&self, ch: char) -> bool {
        self.contains_codepoint(ch as u32)
    }

    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        let mut combined = Vec::with_capacity(self.ranges.len() + other.ranges.len());
        combined.extend_from_slice(&self.ranges);
        combined.extend_from_slice(&other.ranges);
        Self::from_validated_non_surrogate(combined)
    }

    pub fn validate_canonical(&self) -> Result<(), FontFallbackError> {
        let mut prev: Option<CodepointRange> = None;
        for &range in &self.ranges {
            let _ = CodepointRange::new(range.start, range.end)?;
            if range.start <= SURROGATE_END && range.end >= SURROGATE_START {
                return Err(FontFallbackError::InvalidCodepointRange {
                    start: range.start,
                    end: range.end,
                    reason: String::from("canonical range must not intersect surrogate codepoints"),
                });
            }
            if let Some(p) = prev {
                let min_next = if p.end == SURROGATE_START - 1 {
                    SURROGATE_END + 1
                } else {
                    p.end.saturating_add(2)
                };
                if range.start < min_next {
                    return Err(FontFallbackError::NonCanonicalOrder {
                        message: format!(
                            "codepoint ranges U+{:04X}..=U+{:04X} and U+{:04X}..=U+{:04X} are unsorted, overlapping, or unmerged",
                            p.start, p.end, range.start, range.end
                        ),
                    });
                }
            }
            prev = Some(range);
        }
        Ok(())
    }

    #[must_use]
    pub fn basic_latin() -> Self {
        Self::from_validated_non_surrogate(vec![CodepointRange {
            start: 0x0020,
            end: 0x007E,
        }])
    }

    #[must_use]
    pub fn latin_extended() -> Self {
        Self::from_validated_non_surrogate(vec![
            CodepointRange {
                start: 0x0020,
                end: 0x007E,
            },
            CodepointRange {
                start: 0x00A0,
                end: 0x024F,
            },
        ])
    }

    #[must_use]
    pub fn cjk_unified() -> Self {
        Self::from_validated_non_surrogate(vec![
            CodepointRange {
                start: 0x3000,
                end: 0x303F,
            },
            CodepointRange {
                start: 0x4E00,
                end: 0x9FFF,
            },
            CodepointRange {
                start: 0xFF00,
                end: 0xFFEF,
            },
        ])
    }

    #[must_use]
    pub fn japanese_kana() -> Self {
        Self::from_validated_non_surrogate(vec![CodepointRange {
            start: 0x3040,
            end: 0x30FF,
        }])
    }

    #[must_use]
    pub fn hangul_syllables() -> Self {
        Self::from_validated_non_surrogate(vec![CodepointRange {
            start: 0xAC00,
            end: 0xD7AF,
        }])
    }

    #[must_use]
    pub fn arabic_rtl() -> Self {
        Self::from_validated_non_surrogate(vec![
            CodepointRange {
                start: 0x0600,
                end: 0x06FF,
            },
            CodepointRange {
                start: 0x0750,
                end: 0x077F,
            },
            CodepointRange {
                start: 0x08A0,
                end: 0x08FF,
            },
        ])
    }

    #[must_use]
    pub fn hebrew_rtl() -> Self {
        Self::from_validated_non_surrogate(vec![CodepointRange {
            start: 0x0590,
            end: 0x05FF,
        }])
    }

    #[must_use]
    pub fn common_symbols() -> Self {
        Self::from_validated_non_surrogate(vec![
            CodepointRange {
                start: 0x2000,
                end: 0x206F,
            },
            CodepointRange {
                start: 0x2190,
                end: 0x21FF,
            },
            CodepointRange {
                start: 0x25A0,
                end: 0x27BF,
            },
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontAssetDescriptor {
    pub font_id: String,
    pub asset_path: String,
    pub family_name: String,
    pub role: FontRole,
    pub weight: u16,
    pub italic: bool,
    pub scripts: BTreeSet<FontScript>,
    pub locales: BTreeSet<String>,
    pub coverage: UnicodeRangeSet,
    #[serde(with = "opt_hex32_serde")]
    pub content_blake3: Option<[u8; 32]>,
}

impl FontAssetDescriptor {
    pub fn new(
        font_id: impl Into<String>,
        asset_path: impl Into<String>,
        family_name: impl Into<String>,
        role: FontRole,
        coverage: UnicodeRangeSet,
    ) -> Result<Self, FontFallbackError> {
        let font_id = font_id.into();
        validate_font_id(&font_id)?;
        let raw_path = asset_path.into();
        let normalized_path =
            normalize_asset_path(&raw_path).map_err(|err| FontFallbackError::InvalidAssetPath {
                font_id: font_id.clone(),
                raw_path,
                reason: err.to_string(),
            })?;
        let canonical_coverage = UnicodeRangeSet::from_ranges(coverage.ranges)?;
        Ok(Self {
            font_id,
            asset_path: normalized_path,
            family_name: family_name.into(),
            role,
            weight: 400,
            italic: false,
            scripts: BTreeSet::new(),
            locales: BTreeSet::new(),
            coverage: canonical_coverage,
            content_blake3: None,
        })
    }

    #[must_use]
    pub fn with_weight(mut self, weight: u16) -> Self {
        self.weight = weight;
        self
    }

    #[must_use]
    pub fn with_italic(mut self, italic: bool) -> Self {
        self.italic = italic;
        self
    }

    #[must_use]
    pub fn with_script(mut self, script: FontScript) -> Self {
        self.scripts.insert(script);
        self
    }

    #[must_use]
    pub fn with_scripts(mut self, scripts: impl IntoIterator<Item = FontScript>) -> Self {
        self.scripts.extend(scripts);
        self
    }

    pub fn with_locale(mut self, locale: &str) -> Result<Self, FontFallbackError> {
        let normalized = normalize_locale_checked(locale)?;
        self.locales.insert(normalized);
        Ok(self)
    }

    pub fn with_locales<'a>(
        mut self,
        locales: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, FontFallbackError> {
        for locale in locales {
            let normalized = normalize_locale_checked(locale)?;
            self.locales.insert(normalized);
        }
        Ok(self)
    }

    #[must_use]
    pub fn with_content_blake3(mut self, digest: [u8; 32]) -> Self {
        self.content_blake3 = Some(digest);
        self
    }

    fn normalize_and_validate(self) -> Result<Self, FontFallbackError> {
        validate_font_id(&self.font_id)?;
        let normalized_path = normalize_asset_path(&self.asset_path).map_err(|err| {
            FontFallbackError::InvalidAssetPath {
                font_id: self.font_id.clone(),
                raw_path: self.asset_path.clone(),
                reason: err.to_string(),
            }
        })?;
        let mut normalized_locales = BTreeSet::new();
        for locale in &self.locales {
            normalized_locales.insert(normalize_locale_checked(locale)?);
        }
        let canonical_coverage = UnicodeRangeSet::from_ranges(self.coverage.ranges)?;
        Ok(Self {
            font_id: self.font_id,
            asset_path: normalized_path,
            family_name: self.family_name,
            role: self.role,
            weight: self.weight,
            italic: self.italic,
            scripts: self.scripts,
            locales: normalized_locales,
            coverage: canonical_coverage,
            content_blake3: self.content_blake3,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum FontMatchSource {
    LocaleExact { locale: String },
    LocaleFallback { locale: String },
    ScriptFallback { script: FontScript },
    LocaleDeclared { locale: String },
    ScriptDeclared { script: FontScript },
    GlobalFallback,
}

impl FontMatchSource {
    #[must_use]
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::LocaleExact { .. } => "locale_exact",
            Self::LocaleFallback { .. } => "locale_fallback",
            Self::ScriptFallback { .. } => "script_fallback",
            Self::LocaleDeclared { .. } => "locale_declared",
            Self::ScriptDeclared { .. } => "script_declared",
            Self::GlobalFallback => "global_fallback",
        }
    }

    fn detail_str(&self) -> Option<&str> {
        match self {
            Self::LocaleExact { locale }
            | Self::LocaleFallback { locale }
            | Self::LocaleDeclared { locale } => Some(locale.as_str()),
            Self::ScriptFallback { script } | Self::ScriptDeclared { script } => {
                Some(script.as_iso15924())
            }
            Self::GlobalFallback => None,
        }
    }

    const fn digest_tag(&self) -> u8 {
        match self {
            Self::LocaleExact { .. } => 0,
            Self::LocaleFallback { .. } => 1,
            Self::ScriptFallback { .. } => 2,
            Self::LocaleDeclared { .. } => 3,
            Self::ScriptDeclared { .. } => 4,
            Self::GlobalFallback => 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedFontEntry {
    pub priority_rank: usize,
    pub font_id: String,
    pub asset_path: String,
    pub role: FontRole,
    pub source: FontMatchSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedFontChain {
    pub requested_locale: String,
    pub normalized_locale: String,
    pub inferred_script: FontScript,
    pub is_rtl: bool,
    pub locale_fallback_chain: Vec<String>,
    pub entries: Vec<ResolvedFontEntry>,
}

impl ResolvedFontChain {
    #[must_use]
    pub fn font_ids(&self) -> Vec<&str> {
        self.entries.iter().map(|e| e.font_id.as_str()).collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TofuSeverity {
    None,
    Info,
    Warning,
    Critical,
}

impl TofuSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Info => 1,
            Self::Warning => 2,
            Self::Critical => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FontAuditOptions {
    pub ignore_whitespace_and_control: bool,
    pub strip_named_placeholders: bool,
    pub critical_missing_ratio_bps: u32,
    pub critical_key_prefixes: BTreeSet<String>,
    pub max_sample_keys_per_codepoint: usize,
}

impl Default for FontAuditOptions {
    fn default() -> Self {
        Self {
            ignore_whitespace_and_control: true,
            strip_named_placeholders: false,
            critical_missing_ratio_bps: 500,
            critical_key_prefixes: BTreeSet::new(),
            max_sample_keys_per_codepoint: 8,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlyphHitStat {
    pub font_id: String,
    pub priority_rank: usize,
    pub source: FontMatchSource,
    pub hit_occurrences: u64,
    pub unique_codepoints: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissingGlyphRecord {
    pub codepoint: u32,
    pub codepoint_hex: String,
    pub script: FontScript,
    pub occurrence_count: u64,
    pub affected_key_count: usize,
    pub sample_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyCoverageAudit {
    pub key: String,
    pub total_glyphs: u64,
    pub missing_glyphs: u64,
    pub missing_codepoints: Vec<u32>,
    pub severity: TofuSeverity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontCoverageAuditReport {
    pub schema_version: u32,
    #[serde(with = "hex32_serde")]
    pub registry_digest_blake3: [u8; 32],
    pub resolved_chain: ResolvedFontChain,
    pub total_keys_audited: usize,
    pub affected_key_count: usize,
    pub total_glyph_occurrences: u64,
    pub covered_glyph_occurrences: u64,
    pub missing_glyph_occurrences: u64,
    pub fallback_glyph_occurrences: u64,
    pub unique_codepoints_audited: usize,
    pub unique_missing_codepoints: usize,
    pub coverage_bps: u32,
    pub severity: TofuSeverity,
    pub font_hit_stats: Vec<GlyphHitStat>,
    pub missing_glyphs: Vec<MissingGlyphRecord>,
    pub affected_keys: Vec<KeyCoverageAudit>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl FontCoverageAuditReport {
    #[must_use]
    pub fn has_tofu_risk(&self) -> bool {
        self.missing_glyph_occurrences > 0
    }

    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.missing_glyph_occurrences == 0
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.report_digest_blake3, &mut out);
        out
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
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

    pub fn from_ron_str(raw: &str) -> Result<Self, FontFallbackError> {
        if raw.len() > MAX_FONT_FALLBACK_CONFIG_BYTES {
            return Err(FontFallbackError::SizeLimitExceeded {
                bytes: raw.len(),
                max_bytes: MAX_FONT_FALLBACK_CONFIG_BYTES,
            });
        }
        let parsed = ron::from_str::<Self>(raw).map_err(|err| FontFallbackError::Deserialize {
            message: err.to_string(),
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_audit_report_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    fn validate_integrity(&self) -> Result<(), FontFallbackError> {
        if self.schema_version != I18N_FONT_FALLBACK_SCHEMA_VERSION {
            return Err(FontFallbackError::UnsupportedSchemaVersion {
                expected: I18N_FONT_FALLBACK_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }

        for pair in self.missing_glyphs.windows(2) {
            if pair[1].codepoint <= pair[0].codepoint {
                return Err(FontFallbackError::NonCanonicalOrder {
                    message: String::from("missing_glyphs must be strictly sorted by codepoint"),
                });
            }
        }
        for pair in self.affected_keys.windows(2) {
            if pair[1].key <= pair[0].key {
                return Err(FontFallbackError::NonCanonicalOrder {
                    message: String::from("affected_keys must be strictly sorted by key"),
                });
            }
        }

        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.report_digest_blake3 {
            let mut expected_hex = String::with_capacity(64);
            let mut actual_hex = String::with_capacity(64);
            encode_lower_hex_into(&self.report_digest_blake3, &mut expected_hex);
            encode_lower_hex_into(&computed, &mut actual_hex);
            return Err(FontFallbackError::SelfDigestMismatch {
                expected_hex,
                actual_hex,
            });
        }
        Ok(())
    }

    fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        scratch.extend_from_slice(I18N_FONT_AUDIT_REPORT_DIGEST_DOMAIN);
        encode_u32(scratch, self.schema_version);
        scratch.extend_from_slice(&self.registry_digest_blake3);
        encode_resolved_chain(scratch, &self.resolved_chain);
        encode_len(scratch, self.total_keys_audited);
        encode_len(scratch, self.affected_key_count);
        encode_u64(scratch, self.total_glyph_occurrences);
        encode_u64(scratch, self.covered_glyph_occurrences);
        encode_u64(scratch, self.missing_glyph_occurrences);
        encode_u64(scratch, self.fallback_glyph_occurrences);
        encode_len(scratch, self.unique_codepoints_audited);
        encode_len(scratch, self.unique_missing_codepoints);
        encode_u32(scratch, self.coverage_bps);
        scratch.push(self.severity.digest_tag());

        encode_len(scratch, self.font_hit_stats.len());
        for stat in &self.font_hit_stats {
            encode_str(scratch, &stat.font_id);
            encode_len(scratch, stat.priority_rank);
            encode_match_source(scratch, &stat.source);
            encode_u64(scratch, stat.hit_occurrences);
            encode_len(scratch, stat.unique_codepoints);
        }

        encode_len(scratch, self.missing_glyphs.len());
        for rec in &self.missing_glyphs {
            encode_u32(scratch, rec.codepoint);
            encode_str(scratch, &rec.codepoint_hex);
            scratch.push(rec.script.digest_tag());
            encode_u64(scratch, rec.occurrence_count);
            encode_len(scratch, rec.affected_key_count);
            encode_len(scratch, rec.sample_keys.len());
            for key in &rec.sample_keys {
                encode_str(scratch, key);
            }
        }

        encode_len(scratch, self.affected_keys.len());
        for item in &self.affected_keys {
            encode_str(scratch, &item.key);
            encode_u64(scratch, item.total_glyphs);
            encode_u64(scratch, item.missing_glyphs);
            encode_len(scratch, item.missing_codepoints.len());
            for &cp in &item.missing_codepoints {
                encode_u32(scratch, cp);
            }
            scratch.push(item.severity.digest_tag());
        }

        *blake3::hash(scratch).as_bytes()
    }
}

#[derive(Debug, Clone, Default)]
pub struct FontFallbackRegistryBuilder {
    default_locale: Option<String>,
    fonts: Vec<FontAssetDescriptor>,
    locale_rules: Vec<(String, Vec<String>)>,
    script_fallbacks: Vec<(FontScript, Vec<String>)>,
    global_fallbacks: Vec<String>,
}

impl FontFallbackRegistryBuilder {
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
    pub fn set_global_fallbacks(
        mut self,
        font_ids: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.global_fallbacks = font_ids.into_iter().map(Into::into).collect();
        self
    }

    pub fn build(self) -> Result<FontFallbackRegistry, FontFallbackError> {
        let default_locale = normalize_locale_checked(
            self.default_locale
                .as_deref()
                .unwrap_or(DEFAULT_FALLBACK_LOCALE),
        )?;

        let mut fonts = BTreeMap::new();
        for descriptor in self.fonts {
            let normalized = descriptor.normalize_and_validate()?;
            if fonts.contains_key(&normalized.font_id) {
                return Err(FontFallbackError::DuplicateFontId {
                    font_id: normalized.font_id,
                });
            }
            fonts.insert(normalized.font_id.clone(), normalized);
        }

        let mut locale_rules: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (raw_locale, ids) in self.locale_rules {
            let locale = normalize_locale_checked(&raw_locale)?;
            let entry = locale_rules.entry(locale.clone()).or_default();
            for font_id in ids {
                validate_font_id(&font_id)?;
                if !fonts.contains_key(&font_id) {
                    return Err(FontFallbackError::UnknownFontReference {
                        context: format!("locale rule `{locale}`"),
                        font_id,
                    });
                }
                if !entry.contains(&font_id) {
                    entry.push(font_id);
                }
            }
        }

        let mut script_fallbacks: BTreeMap<FontScript, Vec<String>> = BTreeMap::new();
        for (script, ids) in self.script_fallbacks {
            let entry = script_fallbacks.entry(script).or_default();
            for font_id in ids {
                validate_font_id(&font_id)?;
                if !fonts.contains_key(&font_id) {
                    return Err(FontFallbackError::UnknownFontReference {
                        context: format!("script fallback `{}`", script.as_iso15924()),
                        font_id,
                    });
                }
                if !entry.contains(&font_id) {
                    entry.push(font_id);
                }
            }
        }

        let mut global_fallbacks = Vec::new();
        for font_id in self.global_fallbacks {
            validate_font_id(&font_id)?;
            if !fonts.contains_key(&font_id) {
                return Err(FontFallbackError::UnknownFontReference {
                    context: String::from("global_fallbacks"),
                    font_id,
                });
            }
            if !global_fallbacks.contains(&font_id) {
                global_fallbacks.push(font_id);
            }
        }

        let mut registry = FontFallbackRegistry {
            schema_version: I18N_FONT_FALLBACK_SCHEMA_VERSION,
            default_locale,
            fonts,
            locale_rules,
            script_fallbacks,
            global_fallbacks,
            config_digest_blake3: [0_u8; 32],
        };
        let mut scratch = Vec::with_capacity(512);
        registry.config_digest_blake3 = registry.compute_digest_blake3_into(&mut scratch);
        Ok(registry)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontFallbackRegistry {
    pub schema_version: u32,
    pub default_locale: String,
    pub fonts: BTreeMap<String, FontAssetDescriptor>,
    pub locale_rules: BTreeMap<String, Vec<String>>,
    pub script_fallbacks: BTreeMap<FontScript, Vec<String>>,
    pub global_fallbacks: Vec<String>,
    #[serde(with = "hex32_serde")]
    pub config_digest_blake3: [u8; 32],
}

impl FontFallbackRegistry {
    #[must_use]
    pub fn builder() -> FontFallbackRegistryBuilder {
        FontFallbackRegistryBuilder::new()
    }

    #[must_use]
    pub fn config_digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.config_digest_blake3, &mut out);
        out
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.config_digest_blake3
    }

    pub fn resolve_chain(&self, locale: &str) -> Result<ResolvedFontChain, FontFallbackError> {
        let normalized_locale = normalize_locale_checked(locale)?;
        let locale_fallback_chain =
            build_locale_fallback_chain(&normalized_locale, &self.default_locale).map_err(
                |err| FontFallbackError::InvalidLocale {
                    locale: locale.to_owned(),
                    reason: err.to_string(),
                },
            )?;
        let inferred_script = FontScript::infer_from_locale(&normalized_locale)?;

        let mut seen = BTreeSet::new();
        let mut entries = Vec::new();

        // 1. Explicit locale rules along the BCP-47 fallback chain.
        for (idx, candidate_locale) in locale_fallback_chain.iter().enumerate() {
            if let Some(font_ids) = self.locale_rules.get(candidate_locale) {
                for font_id in font_ids {
                    if let Some(desc) = self.fonts.get(font_id)
                        && seen.insert(desc.font_id.clone())
                    {
                        let source = if idx == 0 {
                            FontMatchSource::LocaleExact {
                                locale: candidate_locale.clone(),
                            }
                        } else {
                            FontMatchSource::LocaleFallback {
                                locale: candidate_locale.clone(),
                            }
                        };
                        entries.push(ResolvedFontEntry {
                            priority_rank: entries.len(),
                            font_id: desc.font_id.clone(),
                            asset_path: desc.asset_path.clone(),
                            role: desc.role,
                            source,
                        });
                    }
                }
            }
        }

        // 2. Explicit script fallback rules for inferred script.
        if let Some(font_ids) = self.script_fallbacks.get(&inferred_script) {
            for font_id in font_ids {
                if let Some(desc) = self.fonts.get(font_id)
                    && seen.insert(desc.font_id.clone())
                {
                    entries.push(ResolvedFontEntry {
                        priority_rank: entries.len(),
                        font_id: desc.font_id.clone(),
                        asset_path: desc.asset_path.clone(),
                        role: desc.role,
                        source: FontMatchSource::ScriptFallback {
                            script: inferred_script,
                        },
                    });
                }
            }
        }

        // 3. Descriptor-declared locales along the fallback chain (ordered by role, then font_id).
        for candidate_locale in &locale_fallback_chain {
            let mut declared: Vec<&FontAssetDescriptor> = self
                .fonts
                .values()
                .filter(|desc| {
                    desc.locales.contains(candidate_locale) && !seen.contains(&desc.font_id)
                })
                .collect();
            declared.sort_by(|a, b| (a.role, &a.font_id).cmp(&(b.role, &b.font_id)));
            for desc in declared {
                if seen.insert(desc.font_id.clone()) {
                    entries.push(ResolvedFontEntry {
                        priority_rank: entries.len(),
                        font_id: desc.font_id.clone(),
                        asset_path: desc.asset_path.clone(),
                        role: desc.role,
                        source: FontMatchSource::LocaleDeclared {
                            locale: candidate_locale.clone(),
                        },
                    });
                }
            }
        }

        // 4. Descriptor-declared script match (ordered by role, then font_id).
        let mut script_declared: Vec<&FontAssetDescriptor> = self
            .fonts
            .values()
            .filter(|desc| desc.scripts.contains(&inferred_script) && !seen.contains(&desc.font_id))
            .collect();
        script_declared.sort_by(|a, b| (a.role, &a.font_id).cmp(&(b.role, &b.font_id)));
        for desc in script_declared {
            if seen.insert(desc.font_id.clone()) {
                entries.push(ResolvedFontEntry {
                    priority_rank: entries.len(),
                    font_id: desc.font_id.clone(),
                    asset_path: desc.asset_path.clone(),
                    role: desc.role,
                    source: FontMatchSource::ScriptDeclared {
                        script: inferred_script,
                    },
                });
            }
        }

        // 5. Global fallbacks (symbols, last resort).
        for font_id in &self.global_fallbacks {
            if let Some(desc) = self.fonts.get(font_id)
                && seen.insert(desc.font_id.clone())
            {
                entries.push(ResolvedFontEntry {
                    priority_rank: entries.len(),
                    font_id: desc.font_id.clone(),
                    asset_path: desc.asset_path.clone(),
                    role: desc.role,
                    source: FontMatchSource::GlobalFallback,
                });
            }
        }

        Ok(ResolvedFontChain {
            requested_locale: locale.to_owned(),
            normalized_locale,
            inferred_script,
            is_rtl: inferred_script.is_rtl(),
            locale_fallback_chain,
            entries,
        })
    }

    pub fn audit_text(
        &self,
        locale: &str,
        key: &str,
        text: &str,
        options: &FontAuditOptions,
    ) -> Result<FontCoverageAuditReport, FontFallbackError> {
        self.audit_entries(locale, [(key, text)], options)
    }

    pub fn audit_overlay_snapshot(
        &self,
        locale: &str,
        snapshot: &ModI18nOverlaySnapshot,
        options: &FontAuditOptions,
    ) -> Result<FontCoverageAuditReport, FontFallbackError> {
        let normalized = normalize_locale_checked(locale)?;
        let mut all_keys: BTreeSet<&str> = BTreeSet::new();
        for key_map in snapshot.entries.values() {
            for key in key_map.keys() {
                all_keys.insert(key.as_str());
            }
        }
        let mut corpus: BTreeMap<String, String> = BTreeMap::new();
        for key in all_keys {
            if let Ok(Some(resolved)) = snapshot.resolve(&normalized, key) {
                corpus.insert(key.to_owned(), resolved.value);
            }
        }
        self.audit_entries(&normalized, corpus, options)
    }

    pub fn audit_entries<K, V>(
        &self,
        locale: &str,
        entries: impl IntoIterator<Item = (K, V)>,
        options: &FontAuditOptions,
    ) -> Result<FontCoverageAuditReport, FontFallbackError>
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let resolved_chain = self.resolve_chain(locale)?;

        // Canonicalize input entries by key so audit output is invariant to caller iteration order.
        let mut canonical_entries: BTreeMap<String, String> = BTreeMap::new();
        for (raw_key, raw_value) in entries {
            let key = raw_key.as_ref();
            validate_i18n_key(key).map_err(|err| FontFallbackError::InvalidKey {
                key: key.to_owned(),
                reason: err.to_string(),
            })?;
            canonical_entries.insert(key.to_owned(), raw_value.as_ref().to_owned());
        }

        let chain_descriptors: Vec<(&ResolvedFontEntry, &FontAssetDescriptor)> = resolved_chain
            .entries
            .iter()
            .filter_map(|entry| self.fonts.get(&entry.font_id).map(|desc| (entry, desc)))
            .collect();

        let mut total_glyph_occurrences: u64 = 0;
        let mut covered_glyph_occurrences: u64 = 0;
        let mut missing_glyph_occurrences: u64 = 0;
        let mut fallback_glyph_occurrences: u64 = 0;
        let mut unique_audited: BTreeSet<u32> = BTreeSet::new();
        let mut font_hits: Vec<(u64, BTreeSet<u32>)> =
            vec![(0_u64, BTreeSet::new()); chain_descriptors.len()];

        // codepoint -> (occurrence_count, affected_keys)
        let mut missing_map: BTreeMap<u32, (u64, BTreeSet<String>)> = BTreeMap::new();
        let mut affected_keys: Vec<KeyCoverageAudit> = Vec::new();
        let mut any_critical_key = false;

        for (key, text) in &canonical_entries {
            let mut key_total: u64 = 0;
            let mut key_missing: u64 = 0;
            let mut key_missing_cps: BTreeSet<u32> = BTreeSet::new();

            let stripped;
            let inspected = if options.strip_named_placeholders {
                stripped = strip_named_placeholder_tokens(text);
                stripped.as_str()
            } else {
                text.as_str()
            };

            for ch in inspected.chars() {
                if options.ignore_whitespace_and_control && is_ignorable_glyph_char(ch) {
                    continue;
                }
                let cp = ch as u32;
                key_total += 1;
                total_glyph_occurrences += 1;
                unique_audited.insert(cp);

                let mut matched_rank = None;
                for (idx, (_, desc)) in chain_descriptors.iter().enumerate() {
                    if desc.coverage.contains_codepoint(cp) {
                        matched_rank = Some(idx);
                        break;
                    }
                }

                if let Some(rank_idx) = matched_rank {
                    covered_glyph_occurrences += 1;
                    if rank_idx > 0 {
                        fallback_glyph_occurrences += 1;
                    }
                    font_hits[rank_idx].0 += 1;
                    font_hits[rank_idx].1.insert(cp);
                } else {
                    key_missing += 1;
                    missing_glyph_occurrences += 1;
                    key_missing_cps.insert(cp);
                    let entry = missing_map
                        .entry(cp)
                        .or_insert_with(|| (0_u64, BTreeSet::new()));
                    entry.0 += 1;
                    entry.1.insert(key.clone());
                }
            }

            if key_missing > 0 {
                let is_critical_prefix = options
                    .critical_key_prefixes
                    .iter()
                    .any(|prefix| key.starts_with(prefix));
                let key_missing_bps = ratio_bps(key_missing, key_total);
                let key_severity = if is_critical_prefix
                    || resolved_chain.entries.is_empty()
                    || key_missing_bps >= options.critical_missing_ratio_bps
                {
                    any_critical_key = true;
                    TofuSeverity::Critical
                } else {
                    TofuSeverity::Warning
                };

                affected_keys.push(KeyCoverageAudit {
                    key: key.clone(),
                    total_glyphs: key_total,
                    missing_glyphs: key_missing,
                    missing_codepoints: key_missing_cps.into_iter().collect(),
                    severity: key_severity,
                });
            }
        }

        let coverage_bps = if total_glyph_occurrences == 0 {
            10_000
        } else {
            ratio_bps(covered_glyph_occurrences, total_glyph_occurrences)
        };
        let missing_ratio_bps = if total_glyph_occurrences == 0 {
            0
        } else {
            ratio_bps(missing_glyph_occurrences, total_glyph_occurrences)
        };

        let severity = if missing_glyph_occurrences == 0 {
            if fallback_glyph_occurrences > 0 {
                TofuSeverity::Info
            } else {
                TofuSeverity::None
            }
        } else if any_critical_key
            || resolved_chain.entries.is_empty()
            || missing_ratio_bps >= options.critical_missing_ratio_bps
        {
            TofuSeverity::Critical
        } else {
            TofuSeverity::Warning
        };

        let font_hit_stats: Vec<GlyphHitStat> = chain_descriptors
            .iter()
            .zip(font_hits)
            .map(|((entry, _), (hits, unique_cps))| GlyphHitStat {
                font_id: entry.font_id.clone(),
                priority_rank: entry.priority_rank,
                source: entry.source.clone(),
                hit_occurrences: hits,
                unique_codepoints: unique_cps.len(),
            })
            .collect();

        let missing_glyphs: Vec<MissingGlyphRecord> = missing_map
            .into_iter()
            .map(|(cp, (count, keys))| {
                let ch = char::from_u32(cp).unwrap_or('\u{FFFD}');
                let sample_keys: Vec<String> = keys
                    .iter()
                    .take(options.max_sample_keys_per_codepoint)
                    .cloned()
                    .collect();
                MissingGlyphRecord {
                    codepoint: cp,
                    codepoint_hex: format!("U+{cp:04X}"),
                    script: FontScript::classify_char(ch),
                    occurrence_count: count,
                    affected_key_count: keys.len(),
                    sample_keys,
                }
            })
            .collect();

        let mut report = FontCoverageAuditReport {
            schema_version: I18N_FONT_FALLBACK_SCHEMA_VERSION,
            registry_digest_blake3: self.config_digest_blake3,
            resolved_chain,
            total_keys_audited: canonical_entries.len(),
            affected_key_count: affected_keys.len(),
            total_glyph_occurrences,
            covered_glyph_occurrences,
            missing_glyph_occurrences,
            fallback_glyph_occurrences,
            unique_codepoints_audited: unique_audited.len(),
            unique_missing_codepoints: missing_glyphs.len(),
            coverage_bps,
            severity,
            font_hit_stats,
            missing_glyphs,
            affected_keys,
            report_digest_blake3: [0_u8; 32],
        };

        let mut scratch = Vec::with_capacity(512);
        report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
        Ok(report)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, FontFallbackError> {
        if raw.len() > MAX_FONT_FALLBACK_CONFIG_BYTES {
            return Err(FontFallbackError::SizeLimitExceeded {
                bytes: raw.len(),
                max_bytes: MAX_FONT_FALLBACK_CONFIG_BYTES,
            });
        }
        let parsed = ron::from_str::<Self>(raw).map_err(|err| FontFallbackError::Deserialize {
            message: err.to_string(),
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_registry_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    fn validate_integrity(&self) -> Result<(), FontFallbackError> {
        if self.schema_version != I18N_FONT_FALLBACK_SCHEMA_VERSION {
            return Err(FontFallbackError::UnsupportedSchemaVersion {
                expected: I18N_FONT_FALLBACK_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        let normalized_default = normalize_locale_checked(&self.default_locale)?;
        if normalized_default != self.default_locale {
            return Err(FontFallbackError::NonCanonicalOrder {
                message: format!(
                    "default_locale `{}` is not normalized (`{normalized_default}`)",
                    self.default_locale
                ),
            });
        }

        for (key, desc) in &self.fonts {
            validate_font_id(key)?;
            if key != &desc.font_id {
                return Err(FontFallbackError::NonCanonicalOrder {
                    message: format!("font map key `{key}` mismatches font_id `{}`", desc.font_id),
                });
            }
            let normalized_path = normalize_asset_path(&desc.asset_path).map_err(|err| {
                FontFallbackError::InvalidAssetPath {
                    font_id: desc.font_id.clone(),
                    raw_path: desc.asset_path.clone(),
                    reason: err.to_string(),
                }
            })?;
            if normalized_path != desc.asset_path {
                return Err(FontFallbackError::NonCanonicalOrder {
                    message: format!(
                        "asset_path `{}` for font `{}` is not normalized",
                        desc.asset_path, desc.font_id
                    ),
                });
            }
            for loc in &desc.locales {
                let norm = normalize_locale_checked(loc)?;
                if &norm != loc {
                    return Err(FontFallbackError::NonCanonicalOrder {
                        message: format!(
                            "locale `{loc}` in font `{}` is not normalized",
                            desc.font_id
                        ),
                    });
                }
            }
            desc.coverage.validate_canonical()?;
        }

        for (locale, ids) in &self.locale_rules {
            let norm = normalize_locale_checked(locale)?;
            if &norm != locale {
                return Err(FontFallbackError::NonCanonicalOrder {
                    message: format!("locale rule key `{locale}` is not normalized"),
                });
            }
            for id in ids {
                if !self.fonts.contains_key(id) {
                    return Err(FontFallbackError::UnknownFontReference {
                        context: format!("locale rule `{locale}`"),
                        font_id: id.clone(),
                    });
                }
            }
        }

        for (script, ids) in &self.script_fallbacks {
            for id in ids {
                if !self.fonts.contains_key(id) {
                    return Err(FontFallbackError::UnknownFontReference {
                        context: format!("script fallback `{}`", script.as_iso15924()),
                        font_id: id.clone(),
                    });
                }
            }
        }

        for id in &self.global_fallbacks {
            if !self.fonts.contains_key(id) {
                return Err(FontFallbackError::UnknownFontReference {
                    context: String::from("global_fallbacks"),
                    font_id: id.clone(),
                });
            }
        }

        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.config_digest_blake3 {
            let mut expected_hex = String::with_capacity(64);
            let mut actual_hex = String::with_capacity(64);
            encode_lower_hex_into(&self.config_digest_blake3, &mut expected_hex);
            encode_lower_hex_into(&computed, &mut actual_hex);
            return Err(FontFallbackError::SelfDigestMismatch {
                expected_hex,
                actual_hex,
            });
        }

        Ok(())
    }

    fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        scratch.extend_from_slice(I18N_FONT_FALLBACK_CONFIG_DIGEST_DOMAIN);
        encode_u32(scratch, self.schema_version);
        encode_str(scratch, &self.default_locale);

        encode_len(scratch, self.fonts.len());
        for (font_id, desc) in &self.fonts {
            encode_str(scratch, font_id);
            encode_str(scratch, &desc.asset_path);
            encode_str(scratch, &desc.family_name);
            scratch.push(desc.role.digest_tag());
            encode_u16(scratch, desc.weight);
            scratch.push(u8::from(desc.italic));

            encode_len(scratch, desc.scripts.len());
            for &script in &desc.scripts {
                scratch.push(script.digest_tag());
            }

            encode_len(scratch, desc.locales.len());
            for loc in &desc.locales {
                encode_str(scratch, loc);
            }

            encode_len(scratch, desc.coverage.ranges.len());
            for range in &desc.coverage.ranges {
                encode_u32(scratch, range.start);
                encode_u32(scratch, range.end);
            }

            encode_opt_hash32(scratch, desc.content_blake3.as_ref());
        }

        encode_len(scratch, self.locale_rules.len());
        for (locale, ids) in &self.locale_rules {
            encode_str(scratch, locale);
            encode_len(scratch, ids.len());
            for id in ids {
                encode_str(scratch, id);
            }
        }

        encode_len(scratch, self.script_fallbacks.len());
        for (script, ids) in &self.script_fallbacks {
            scratch.push(script.digest_tag());
            encode_len(scratch, ids.len());
            for id in ids {
                encode_str(scratch, id);
            }
        }

        encode_len(scratch, self.global_fallbacks.len());
        for id in &self.global_fallbacks {
            encode_str(scratch, id);
        }

        *blake3::hash(scratch).as_bytes()
    }
}

fn normalize_locale_checked(raw: &str) -> Result<String, FontFallbackError> {
    if raw.trim().len() > MAX_FONT_LOCALE_LEN {
        return Err(FontFallbackError::InvalidLocale {
            locale: raw.to_owned(),
            reason: format!("locale tag exceeds max length {MAX_FONT_LOCALE_LEN}"),
        });
    }
    normalize_locale_tag(raw).map_err(|err| FontFallbackError::InvalidLocale {
        locale: raw.to_owned(),
        reason: err.to_string(),
    })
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

fn strip_named_placeholder_tokens(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '{' => {
                if i + 1 < chars.len() && chars[i + 1] == '{' {
                    out.push('{');
                    i += 2;
                    continue;
                }
                let mut end = i + 1;
                while end < chars.len() && chars[end] != '}' && chars[end] != '{' {
                    end += 1;
                }
                if end < chars.len() && chars[end] == '}' {
                    i = end + 1;
                } else {
                    out.push(chars[i]);
                    i += 1;
                }
            }
            '}' => {
                if i + 1 < chars.len() && chars[i + 1] == '}' {
                    out.push('}');
                    i += 2;
                } else {
                    out.push('}');
                    i += 1;
                }
            }
            ch => {
                out.push(ch);
                i += 1;
            }
        }
    }
    out
}

fn ratio_bps(numerator: u64, denominator: u64) -> u32 {
    if denominator == 0 {
        return 0;
    }
    let scaled = (u128::from(numerator) * 10_000) / u128::from(denominator);
    scaled.min(10_000) as u32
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

fn encode_len(out: &mut Vec<u8>, value: usize) {
    encode_u64(out, value as u64);
}

fn encode_str(out: &mut Vec<u8>, value: &str) {
    encode_len(out, value.len());
    out.extend_from_slice(value.as_bytes());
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

fn encode_match_source(out: &mut Vec<u8>, source: &FontMatchSource) {
    out.push(source.digest_tag());
    if let Some(detail) = source.detail_str() {
        out.push(1);
        encode_str(out, detail);
    } else {
        out.push(0);
    }
}

fn encode_resolved_chain(out: &mut Vec<u8>, chain: &ResolvedFontChain) {
    encode_str(out, &chain.requested_locale);
    encode_str(out, &chain.normalized_locale);
    out.push(chain.inferred_script.digest_tag());
    out.push(u8::from(chain.is_rtl));
    encode_len(out, chain.locale_fallback_chain.len());
    for loc in &chain.locale_fallback_chain {
        encode_str(out, loc);
    }
    encode_len(out, chain.entries.len());
    for entry in &chain.entries {
        encode_len(out, entry.priority_rank);
        encode_str(out, &entry.font_id);
        encode_str(out, &entry.asset_path);
        out.push(entry.role.digest_tag());
        encode_match_source(out, &entry.source);
    }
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

fn write_match_source_json(writer: &mut JsonWriter<'_>, source: &FontMatchSource) {
    writer.begin_object();
    writer.field("kind", true);
    writer.write_str(source.kind_str());
    writer.field("detail", false);
    writer.write_opt_str(source.detail_str());
    writer.end_object(false);
}

fn write_resolved_chain_json(writer: &mut JsonWriter<'_>, chain: &ResolvedFontChain) {
    writer.begin_object();
    writer.field("requested_locale", true);
    writer.write_str(&chain.requested_locale);
    writer.field("normalized_locale", false);
    writer.write_str(&chain.normalized_locale);
    writer.field("inferred_script", false);
    writer.write_str(chain.inferred_script.as_iso15924());
    writer.field("is_rtl", false);
    writer.write_bool(chain.is_rtl);
    writer.field("locale_fallback_chain", false);
    writer.begin_array();
    for (idx, loc) in chain.locale_fallback_chain.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(loc);
    }
    writer.end_array(chain.locale_fallback_chain.is_empty());
    writer.field("entries", false);
    writer.begin_array();
    for (idx, entry) in chain.entries.iter().enumerate() {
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
        writer.field("source", false);
        write_match_source_json(writer, &entry.source);
        writer.end_object(false);
    }
    writer.end_array(chain.entries.is_empty());
    writer.end_object(false);
}

fn write_registry_json(writer: &mut JsonWriter<'_>, registry: &FontFallbackRegistry) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(registry.schema_version);
    writer.field("default_locale", false);
    writer.write_str(&registry.default_locale);
    writer.field("config_digest_blake3", false);
    writer.write_hex32(&registry.config_digest_blake3);

    writer.field("fonts", false);
    writer.begin_array();
    for (idx, desc) in registry.fonts.values().enumerate() {
        writer.array_item(idx == 0);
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
        writer.write_u32(u32::from(desc.weight));
        writer.field("italic", false);
        writer.write_bool(desc.italic);
        writer.field("scripts", false);
        writer.begin_array();
        for (s_idx, script) in desc.scripts.iter().enumerate() {
            writer.array_item(s_idx == 0);
            writer.write_str(script.as_iso15924());
        }
        writer.end_array(desc.scripts.is_empty());
        writer.field("locales", false);
        writer.begin_array();
        for (l_idx, loc) in desc.locales.iter().enumerate() {
            writer.array_item(l_idx == 0);
            writer.write_str(loc);
        }
        writer.end_array(desc.locales.is_empty());
        writer.field("coverage_ranges", false);
        writer.begin_array();
        for (r_idx, range) in desc.coverage.ranges.iter().enumerate() {
            writer.array_item(r_idx == 0);
            writer.begin_object();
            writer.field("start", true);
            writer.write_u32(range.start);
            writer.field("end", false);
            writer.write_u32(range.end);
            writer.end_object(false);
        }
        writer.end_array(desc.coverage.ranges.is_empty());
        writer.field("content_blake3", false);
        writer.write_opt_hex32(desc.content_blake3.as_ref());
        writer.end_object(false);
    }
    writer.end_array(registry.fonts.is_empty());

    writer.field("locale_rules", false);
    writer.begin_object();
    for (idx, (locale, ids)) in registry.locale_rules.iter().enumerate() {
        writer.field(locale, idx == 0);
        writer.begin_array();
        for (id_idx, id) in ids.iter().enumerate() {
            writer.array_item(id_idx == 0);
            writer.write_str(id);
        }
        writer.end_array(ids.is_empty());
    }
    writer.end_object(registry.locale_rules.is_empty());

    writer.field("script_fallbacks", false);
    writer.begin_object();
    for (idx, (script, ids)) in registry.script_fallbacks.iter().enumerate() {
        writer.field(script.as_iso15924(), idx == 0);
        writer.begin_array();
        for (id_idx, id) in ids.iter().enumerate() {
            writer.array_item(id_idx == 0);
            writer.write_str(id);
        }
        writer.end_array(ids.is_empty());
    }
    writer.end_object(registry.script_fallbacks.is_empty());

    writer.field("global_fallbacks", false);
    writer.begin_array();
    for (idx, id) in registry.global_fallbacks.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(id);
    }
    writer.end_array(registry.global_fallbacks.is_empty());
    writer.end_object(false);
}

fn write_audit_report_json(writer: &mut JsonWriter<'_>, report: &FontCoverageAuditReport) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(report.schema_version);
    writer.field("registry_digest_blake3", false);
    writer.write_hex32(&report.registry_digest_blake3);
    writer.field("report_digest_blake3", false);
    writer.write_hex32(&report.report_digest_blake3);
    writer.field("severity", false);
    writer.write_str(report.severity.as_str());
    writer.field("coverage_bps", false);
    writer.write_u32(report.coverage_bps);
    writer.field("total_keys_audited", false);
    writer.write_usize(report.total_keys_audited);
    writer.field("affected_key_count", false);
    writer.write_usize(report.affected_key_count);
    writer.field("total_glyph_occurrences", false);
    writer.write_u64(report.total_glyph_occurrences);
    writer.field("covered_glyph_occurrences", false);
    writer.write_u64(report.covered_glyph_occurrences);
    writer.field("missing_glyph_occurrences", false);
    writer.write_u64(report.missing_glyph_occurrences);
    writer.field("fallback_glyph_occurrences", false);
    writer.write_u64(report.fallback_glyph_occurrences);
    writer.field("unique_codepoints_audited", false);
    writer.write_usize(report.unique_codepoints_audited);
    writer.field("unique_missing_codepoints", false);
    writer.write_usize(report.unique_missing_codepoints);

    writer.field("resolved_chain", false);
    write_resolved_chain_json(writer, &report.resolved_chain);

    writer.field("font_hit_stats", false);
    writer.begin_array();
    for (idx, stat) in report.font_hit_stats.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("font_id", true);
        writer.write_str(&stat.font_id);
        writer.field("priority_rank", false);
        writer.write_usize(stat.priority_rank);
        writer.field("source", false);
        write_match_source_json(writer, &stat.source);
        writer.field("hit_occurrences", false);
        writer.write_u64(stat.hit_occurrences);
        writer.field("unique_codepoints", false);
        writer.write_usize(stat.unique_codepoints);
        writer.end_object(false);
    }
    writer.end_array(report.font_hit_stats.is_empty());

    writer.field("missing_glyphs", false);
    writer.begin_array();
    for (idx, rec) in report.missing_glyphs.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("codepoint", true);
        writer.write_u32(rec.codepoint);
        writer.field("codepoint_hex", false);
        writer.write_str(&rec.codepoint_hex);
        writer.field("script", false);
        writer.write_str(rec.script.as_iso15924());
        writer.field("occurrence_count", false);
        writer.write_u64(rec.occurrence_count);
        writer.field("affected_key_count", false);
        writer.write_usize(rec.affected_key_count);
        writer.field("sample_keys", false);
        writer.begin_array();
        for (k_idx, key) in rec.sample_keys.iter().enumerate() {
            writer.array_item(k_idx == 0);
            writer.write_str(key);
        }
        writer.end_array(rec.sample_keys.is_empty());
        writer.end_object(false);
    }
    writer.end_array(report.missing_glyphs.is_empty());

    writer.field("affected_keys", false);
    writer.begin_array();
    for (idx, item) in report.affected_keys.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("key", true);
        writer.write_str(&item.key);
        writer.field("total_glyphs", false);
        writer.write_u64(item.total_glyphs);
        writer.field("missing_glyphs", false);
        writer.write_u64(item.missing_glyphs);
        writer.field("missing_codepoints", false);
        writer.begin_array();
        for (c_idx, &cp) in item.missing_codepoints.iter().enumerate() {
            writer.array_item(c_idx == 0);
            writer.write_u32(cp);
        }
        writer.end_array(item.missing_codepoints.is_empty());
        writer.field("severity", false);
        writer.write_str(item.severity.as_str());
        writer.end_object(false);
    }
    writer.end_array(report.affected_keys.is_empty());
    writer.end_object(false);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unicode_range_set_normalizes_overlaps_adjacency_and_surrogates() {
        let set = UnicodeRangeSet::from_ranges([
            CodepointRange::new(0x0045, 0x0050).expect("valid range"),
            CodepointRange::new(0x0041, 0x0046).expect("valid range"),
            CodepointRange::new(0x0051, 0x005A).expect("adjacent range"),
            CodepointRange::new(0xD7F0, 0xE010).expect("spans surrogates"),
        ])
        .expect("normalized set");

        assert_eq!(
            set.ranges(),
            &[
                CodepointRange {
                    start: 0x0041,
                    end: 0x005A,
                },
                CodepointRange {
                    start: 0xD7F0,
                    end: 0xD7FF,
                },
                CodepointRange {
                    start: 0xE000,
                    end: 0xE010,
                },
            ]
        );
        assert!(set.contains_char('A'));
        assert!(set.contains_char('Z'));
        assert!(!set.contains_codepoint(0xD800));
        assert!(!set.contains_codepoint(0xDFFF));
        assert!(set.contains_codepoint(0xD7FF));
        assert!(set.contains_codepoint(0xE000));
        assert!(set.validate_canonical().is_ok());

        let err = CodepointRange::new(0xD800, 0xD8FF).expect_err("surrogate-only rejected");
        assert!(matches!(
            err,
            FontFallbackError::InvalidCodepointRange { .. }
        ));
    }

    #[test]
    fn script_inference_handles_bcp47_subtags_and_rtl() {
        assert_eq!(
            FontScript::infer_from_locale("zh_tw").expect("zh-TW"),
            FontScript::HanTraditional
        );
        assert_eq!(
            FontScript::infer_from_locale("zh-Hans-CN").expect("zh-Hans-CN"),
            FontScript::HanSimplified
        );
        assert_eq!(
            FontScript::infer_from_locale("ar-SA").expect("ar-SA"),
            FontScript::Arabic
        );
        assert!(
            FontScript::infer_from_locale("he-IL")
                .expect("he-IL")
                .is_rtl()
        );
        assert_eq!(
            FontScript::infer_from_locale("sr-Latn-RS").expect("sr-Latn-RS"),
            FontScript::Latin
        );
    }

    #[test]
    fn strip_placeholders_preserves_escaped_braces() {
        let stripped = strip_named_placeholder_tokens("HP {{raw}}: {value}/{max}");
        assert_eq!(stripped, "HP {raw}: /");
    }

    #[test]
    fn registry_and_report_ron_roundtrip_and_digest_verification() {
        let latin = FontAssetDescriptor::new(
            "font.latin.regular",
            "fonts/inter-regular.ttf",
            "Inter",
            FontRole::Primary,
            UnicodeRangeSet::basic_latin(),
        )
        .expect("latin font")
        .with_script(FontScript::Latin)
        .with_locale("en")
        .expect("locale");

        let cjk = FontAssetDescriptor::new(
            "font.cjk.hans",
            "fonts/noto-sans-sc.otf",
            "Noto Sans SC",
            FontRole::ScriptFallback,
            UnicodeRangeSet::cjk_unified(),
        )
        .expect("cjk font")
        .with_script(FontScript::HanSimplified);

        let registry = FontFallbackRegistry::builder()
            .add_fonts([cjk, latin])
            .add_locale_rule("zh-CN", ["font.cjk.hans", "font.latin.regular"])
            .add_locale_rule("en", ["font.latin.regular"])
            .build()
            .expect("build registry");

        assert!(registry.verify_self_digest());

        let ron_text = registry.to_canonical_ron().expect("serialize registry RON");
        assert!(!ron_text.contains('\r'));
        assert!(ron_text.ends_with('\n'));
        let parsed = FontFallbackRegistry::from_ron_str(&ron_text).expect("parse registry RON");
        assert_eq!(parsed, registry);

        let report = registry
            .audit_text(
                "zh-CN",
                "ui.title",
                "你好 World",
                &FontAuditOptions::default(),
            )
            .expect("audit text");
        assert_eq!(report.severity, TofuSeverity::Info);
        assert_eq!(report.missing_glyph_occurrences, 0);
        assert_eq!(report.coverage_bps, 10_000);
        assert!(report.verify_self_digest());

        let report_ron = report.to_canonical_ron().expect("serialize report RON");
        let parsed_report =
            FontCoverageAuditReport::from_ron_str(&report_ron).expect("parse report RON");
        assert_eq!(parsed_report, report);
    }
}
