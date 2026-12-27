//! Deterministic CLDR integer plural rules and BiDi/RTL isolation & horizontal mirroring helpers.
//!
//! This module provides pure, allocation-conscious, cross-platform deterministic primitives for:
//! - CLDR integer plural categorization across East Asian, Western European, French, Slavic, and
//!   Arabic language families.
//! - Deterministic [`PluralMessageSet`] selection and `{count}` placeholder rendering with
//!   structured fallback diagnostics.
//! - BiDi/RTL direction resolution from locale tags and first-strong characters, plus Unicode
//!   isolate wrapping (`FSI`/`LRI`/`RLI` + `PDI`) to prevent mixed-direction reordering.
//! - Deterministic horizontal span mirroring for RTL UI layouts.
//! - Canonical audit reporting with domain-separated BLAKE3 digests and deterministic LF JSON
//!   serialization.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use unbound_engine_core::Blake3Hasher;

use crate::localization::PluralForms;

/// Schema version for serialized [`PluralBidiAuditReport`] JSON payloads.
pub const I18N_PLURAL_BIDI_REPORT_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix mixed into [`PluralBidiAuditReport`] BLAKE3 digests.
pub const I18N_PLURAL_BIDI_DIGEST_DOMAIN: &str = "unbound-engine-ui.i18n-plural-bidi.v1";

/// Unicode Left-to-Right Isolate (`U+2066`).
pub const BIDI_LRI: char = '\u{2066}';
/// Unicode Right-to-Left Isolate (`U+2067`).
pub const BIDI_RLI: char = '\u{2067}';
/// Unicode First Strong Isolate (`U+2068`).
pub const BIDI_FSI: char = '\u{2068}';
/// Unicode Pop Directional Isolate (`U+2069`).
pub const BIDI_PDI: char = '\u{2069}';

/// CLDR cardinal plural category for integer counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PluralCategory {
    /// Explicit zero form (used by e.g. Arabic).
    Zero,
    /// Singular form.
    One,
    /// Dual form (used by e.g. Arabic).
    Two,
    /// Paucal / few form (used by e.g. Russian, Ukrainian, Polish, Arabic).
    Few,
    /// Large / many form (used by e.g. Russian, Ukrainian, Polish, Arabic).
    Many,
    /// Default fallback category required for every locale.
    Other,
}

impl PluralCategory {
    /// Canonical ordered list of all CLDR plural categories.
    pub const ALL: [Self; 6] = [
        Self::Zero,
        Self::One,
        Self::Two,
        Self::Few,
        Self::Many,
        Self::Other,
    ];

    /// Returns the lowercase CLDR keyword for this category.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zero => "zero",
            Self::One => "one",
            Self::Two => "two",
            Self::Few => "few",
            Self::Many => "many",
            Self::Other => "other",
        }
    }

    /// Returns a stable integer discriminant for hashing and canonical ordering.
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Zero => 1,
            Self::One => 2,
            Self::Two => 3,
            Self::Few => 4,
            Self::Many => 5,
            Self::Other => 6,
        }
    }
}

/// Supported CLDR integer plural rule families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PluralRuleFamily {
    /// Languages without grammatical plural distinction (`zh`, `ja`, `ko`, etc.).
    Invariant,
    /// Western European `n == 1 => One, else Other` (`en`, `de`, `es`, `it`, etc.).
    Germanic,
    /// French `n == 0 || n == 1 => One, else Other` (`fr`).
    French,
    /// East Slavic (`ru`, `uk`, `be`) integer cardinal rules (`One`, `Few`, `Many`).
    EastSlavic,
    /// Polish (`pl`) integer cardinal rules (`One`, `Few`, `Many`).
    Polish,
    /// Arabic (`ar`) six-category integer cardinal rules (`Zero`, `One`, `Two`, `Few`, `Many`, `Other`).
    Arabic,
}

impl PluralRuleFamily {
    /// Returns the canonical identifier string for this plural rule family.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invariant => "invariant",
            Self::Germanic => "germanic",
            Self::French => "french",
            Self::EastSlavic => "east_slavic",
            Self::Polish => "polish",
            Self::Arabic => "arabic",
        }
    }

    /// Returns the required integer plural categories produced by this rule family.
    #[must_use]
    pub const fn required_categories(self) -> &'static [PluralCategory] {
        match self {
            Self::Invariant => &[PluralCategory::Other],
            Self::Germanic | Self::French => &[PluralCategory::One, PluralCategory::Other],
            Self::EastSlavic | Self::Polish => &[
                PluralCategory::One,
                PluralCategory::Few,
                PluralCategory::Many,
            ],
            Self::Arabic => &[
                PluralCategory::Zero,
                PluralCategory::One,
                PluralCategory::Two,
                PluralCategory::Few,
                PluralCategory::Many,
                PluralCategory::Other,
            ],
        }
    }

    /// Classifies an unsigned integer count according to this CLDR rule family.
    #[must_use]
    pub const fn classify_u64(self, n: u64) -> PluralCategory {
        match self {
            Self::Invariant => PluralCategory::Other,
            Self::Germanic => {
                if n == 1 {
                    PluralCategory::One
                } else {
                    PluralCategory::Other
                }
            }
            Self::French => {
                if n == 0 || n == 1 {
                    PluralCategory::One
                } else {
                    PluralCategory::Other
                }
            }
            Self::EastSlavic => {
                let mod10 = n % 10;
                let mod100 = n % 100;
                if mod10 == 1 && mod100 != 11 {
                    PluralCategory::One
                } else if matches!(mod10, 2..=4) && !matches!(mod100, 12..=14) {
                    PluralCategory::Few
                } else {
                    PluralCategory::Many
                }
            }
            Self::Polish => {
                let mod10 = n % 10;
                let mod100 = n % 100;
                if n == 1 {
                    PluralCategory::One
                } else if matches!(mod10, 2..=4) && !matches!(mod100, 12..=14) {
                    PluralCategory::Few
                } else {
                    PluralCategory::Many
                }
            }
            Self::Arabic => {
                if n == 0 {
                    PluralCategory::Zero
                } else if n == 1 {
                    PluralCategory::One
                } else if n == 2 {
                    PluralCategory::Two
                } else {
                    let mod100 = n % 100;
                    if matches!(mod100, 3..=10) {
                        PluralCategory::Few
                    } else if matches!(mod100, 11..=99) {
                        PluralCategory::Many
                    } else {
                        PluralCategory::Other
                    }
                }
            }
        }
    }
}

/// Extracts and lowercases the primary language subtag from a BCP-47 locale tag.
///
/// Accepts both `-` and `_` separators and trims surrounding whitespace.
#[must_use]
pub fn normalize_language_subtag(locale_tag: &str) -> String {
    let trimmed = locale_tag.trim();
    let primary = trimmed.split(['-', '_']).next().unwrap_or("");
    primary.to_ascii_lowercase()
}

/// Resolves the CLDR integer [`PluralRuleFamily`] for a BCP-47 locale tag.
#[must_use]
pub fn plural_rule_family_for_tag(locale_tag: &str) -> PluralRuleFamily {
    let lang = normalize_language_subtag(locale_tag);
    match lang.as_str() {
        "zh" | "ja" | "ko" | "vi" | "th" | "id" | "ms" | "lo" | "km" | "my" => {
            PluralRuleFamily::Invariant
        }
        "fr" => PluralRuleFamily::French,
        "ru" | "uk" | "be" => PluralRuleFamily::EastSlavic,
        "pl" => PluralRuleFamily::Polish,
        "ar" => PluralRuleFamily::Arabic,
        "en" | "de" | "es" | "it" | "nl" | "sv" | "da" | "no" | "nb" | "nn" | "fi" | "el"
        | "he" | "iw" | "pt" => PluralRuleFamily::Germanic,
        _ => PluralRuleFamily::Germanic,
    }
}

/// Classifies an integer `count` into its CLDR [`PluralCategory`] for `locale_tag`.
///
/// Uses pure integer arithmetic over `count.unsigned_abs()` so negative values and `i64::MIN`
/// are handled deterministically without overflow or floating-point operations.
#[must_use]
pub fn classify_cldr_plural_int(locale_tag: &str, count: i64) -> PluralCategory {
    let family = plural_rule_family_for_tag(locale_tag);
    family.classify_u64(count.unsigned_abs())
}

/// Returns the required CLDR integer plural categories for `locale_tag`.
#[must_use]
pub fn required_plural_categories(locale_tag: &str) -> &'static [PluralCategory] {
    plural_rule_family_for_tag(locale_tag).required_categories()
}

/// Structured reason describing why a plural template fell back during selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PluralFallbackReason {
    /// The locale's requested plural category was missing, so `Other` was used instead.
    MissingRequestedCategory,
    /// Neither the requested category nor the `Other` fallback template was present.
    MissingOtherTemplate,
}

impl PluralFallbackReason {
    /// Returns a stable diagnostic code for this fallback reason.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingRequestedCategory => "W_I18N_PLURAL_FALLBACK_OTHER",
            Self::MissingOtherTemplate => "E_I18N_PLURAL_MISSING_OTHER",
        }
    }

    /// Returns the snake_case identifier for JSON serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingRequestedCategory => "missing_requested_category",
            Self::MissingOtherTemplate => "missing_other_template",
        }
    }

    /// Returns a stable integer discriminant for hashing.
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::MissingRequestedCategory => 1,
            Self::MissingOtherTemplate => 2,
        }
    }
}

/// Structured diagnostic emitted when a [`PluralMessageSet`] cannot satisfy the exact category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluralDiagnostic {
    /// Canonical locale tag evaluated.
    pub locale_tag: String,
    /// Localization key associated with the message set.
    pub key: String,
    /// Integer count that triggered the fallback.
    pub count: i64,
    /// Category computed by the CLDR classifier.
    pub requested_category: PluralCategory,
    /// Category actually used after fallback, or `None` if `Other` was also missing.
    pub resolved_category: Option<PluralCategory>,
    /// Machine-readable fallback reason.
    pub reason: PluralFallbackReason,
    /// Human-readable deterministic explanation.
    pub detail: String,
}

impl PluralDiagnostic {
    /// Returns the stable diagnostic code string.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.reason.code()
    }
}

/// Result of selecting and rendering a pluralized message template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluralRenderOutcome {
    /// Rendered output text.
    pub text: String,
    /// Category requested by the CLDR classifier.
    pub requested_category: PluralCategory,
    /// Category actually rendered, or `None` when no template existed.
    pub resolved_category: Option<PluralCategory>,
    /// `true` when rendering fell back from `requested_category`.
    pub used_fallback: bool,
    /// Structured fallback diagnostic, present whenever `used_fallback` is `true`.
    pub diagnostic: Option<PluralDiagnostic>,
}

/// Deterministic collection of templates keyed by CLDR [`PluralCategory`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PluralMessageSet {
    templates: BTreeMap<PluralCategory, String>,
}

impl PluralMessageSet {
    /// Creates an empty [`PluralMessageSet`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            templates: BTreeMap::new(),
        }
    }

    /// Creates a [`PluralMessageSet`] pre-populated with a required `Other` template.
    #[must_use]
    pub fn with_other(other: impl Into<String>) -> Self {
        let mut set = Self::new();
        set.insert(PluralCategory::Other, other);
        set
    }

    /// Builds a [`PluralMessageSet`] from a legacy [`PluralForms`] definition.
    #[must_use]
    pub fn from_plural_forms(forms: &PluralForms) -> Self {
        let mut set = Self::with_other(forms.other.clone());
        set.insert(PluralCategory::One, forms.one.clone());
        if let Some(zero) = &forms.zero {
            set.insert(PluralCategory::Zero, zero.clone());
        }
        set
    }

    /// Inserts or replaces the template for `category`, returning `self` for chaining.
    #[must_use]
    pub fn with_category(mut self, category: PluralCategory, template: impl Into<String>) -> Self {
        self.insert(category, template);
        self
    }

    /// Inserts or replaces the template for `category`.
    pub fn insert(&mut self, category: PluralCategory, template: impl Into<String>) {
        self.templates.insert(category, template.into());
    }

    /// Returns the template registered for `category`, if any.
    #[must_use]
    pub fn get(&self, category: PluralCategory) -> Option<&str> {
        self.templates.get(&category).map(String::as_str)
    }

    /// Returns the canonical map of registered category templates.
    #[must_use]
    pub const fn templates(&self) -> &BTreeMap<PluralCategory, String> {
        &self.templates
    }

    /// Renders the message for `(locale_tag, count)` into a newly allocated [`String`].
    ///
    /// Replaces `{count}` and `{count:int}` placeholders deterministically and safely falls back
    /// to [`PluralCategory::Other`] with a structured [`PluralDiagnostic`] when the requested
    /// category branch is absent.
    #[must_use]
    pub fn render(&self, locale_tag: &str, key: &str, count: i64) -> PluralRenderOutcome {
        let mut text = String::new();
        let (requested_category, resolved_category, diagnostic) =
            self.render_internal(locale_tag, key, count, None, &mut text);
        let used_fallback = diagnostic.is_some();
        PluralRenderOutcome {
            text,
            requested_category,
            resolved_category,
            used_fallback,
            diagnostic,
        }
    }

    /// Renders the message for `(locale_tag, count)` into a reusable caller buffer `out`.
    ///
    /// Clears `out` before writing and returns a [`PluralDiagnostic`] if fallback occurred.
    pub fn render_into(
        &self,
        locale_tag: &str,
        key: &str,
        count: i64,
        out: &mut String,
    ) -> Option<PluralDiagnostic> {
        let (_, _, diagnostic) = self.render_internal(locale_tag, key, count, None, out);
        diagnostic
    }

    /// Renders the message for `(locale_tag, count)` with BiDi isolation around substituted
    /// `{count}` values into a reusable caller buffer `out`.
    pub fn render_with_bidi_into(
        &self,
        locale_tag: &str,
        key: &str,
        count: i64,
        mode: BidiIsolateMode,
        out: &mut String,
    ) -> Option<PluralDiagnostic> {
        let (_, _, diagnostic) = self.render_internal(locale_tag, key, count, Some(mode), out);
        diagnostic
    }

    fn render_internal(
        &self,
        locale_tag: &str,
        key: &str,
        count: i64,
        bidi_mode: Option<BidiIsolateMode>,
        out: &mut String,
    ) -> (
        PluralCategory,
        Option<PluralCategory>,
        Option<PluralDiagnostic>,
    ) {
        out.clear();
        let requested = classify_cldr_plural_int(locale_tag, count);
        let (resolved, template, diagnostic) = if let Some(exact) = self.get(requested) {
            (Some(requested), Some(exact), None)
        } else if let Some(other) = self.get(PluralCategory::Other) {
            let diag = PluralDiagnostic {
                locale_tag: canonicalize_locale_tag(locale_tag),
                key: key.to_owned(),
                count,
                requested_category: requested,
                resolved_category: Some(PluralCategory::Other),
                reason: PluralFallbackReason::MissingRequestedCategory,
                detail: format!(
                    "missing plural branch '{}' for locale '{}' (count={count}); fell back to 'other'",
                    requested.as_str(),
                    canonicalize_locale_tag(locale_tag),
                ),
            };
            (Some(PluralCategory::Other), Some(other), Some(diag))
        } else {
            let diag = PluralDiagnostic {
                locale_tag: canonicalize_locale_tag(locale_tag),
                key: key.to_owned(),
                count,
                requested_category: requested,
                resolved_category: None,
                reason: PluralFallbackReason::MissingOtherTemplate,
                detail: format!(
                    "missing plural branch '{}' and required 'other' fallback for locale '{}' (count={count})",
                    requested.as_str(),
                    canonicalize_locale_tag(locale_tag),
                ),
            };
            (None, None, Some(diag))
        };

        if let Some(tpl) = template {
            let mut count_buf = String::new();
            let _ = write!(count_buf, "{count}");
            render_count_template_into(tpl, &count_buf, bidi_mode, out);
        }

        (requested, resolved, diagnostic)
    }
}

/// Requested or configured text layout direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum TextDirection {
    /// Force Left-to-Right layout and paragraph direction.
    Ltr,
    /// Force Right-to-Left layout and paragraph direction.
    Rtl,
    /// Automatically resolve direction from locale tag and first-strong characters.
    #[default]
    Auto,
}

impl TextDirection {
    /// Returns the lowercase identifier for this direction setting.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ltr => "ltr",
            Self::Rtl => "rtl",
            Self::Auto => "auto",
        }
    }

    /// Returns a stable integer discriminant for hashing.
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Ltr => 1,
            Self::Rtl => 2,
            Self::Auto => 3,
        }
    }
}

/// Concrete resolved paragraph/layout direction (never ambiguous).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolvedTextDirection {
    /// Left-to-Right.
    Ltr,
    /// Right-to-Left.
    Rtl,
}

impl ResolvedTextDirection {
    /// Returns the lowercase identifier (`"ltr"` or `"rtl"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ltr => "ltr",
            Self::Rtl => "rtl",
        }
    }

    /// Returns `true` when resolved direction is Right-to-Left.
    #[must_use]
    pub const fn is_rtl(self) -> bool {
        matches!(self, Self::Rtl)
    }

    /// Returns a stable integer discriminant for hashing.
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Ltr => 1,
            Self::Rtl => 2,
        }
    }
}

/// Unicode BiDi isolate wrapping strategy for interpolated variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum BidiIsolateMode {
    /// Wrap with `FSI` (`U+2068`) .. `PDI` (`U+2069`).
    #[default]
    FirstStrong,
    /// Wrap with `LRI` (`U+2066`) .. `PDI` (`U+2069`).
    LeftToRight,
    /// Wrap with `RLI` (`U+2067`) .. `PDI` (`U+2069`).
    RightToLeft,
    /// Choose `LRI` for strong-LTR or ASCII-numeric values, `RLI` for strong-RTL values,
    /// and `FSI` otherwise.
    Auto,
}

impl BidiIsolateMode {
    /// Returns the lowercase identifier for this isolate mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FirstStrong => "fsi",
            Self::LeftToRight => "lri",
            Self::RightToLeft => "rli",
            Self::Auto => "auto",
        }
    }
}

/// Returns `true` if `locale_tag` denotes a Right-to-Left language or RTL script subtag.
#[must_use]
pub fn is_rtl_locale_tag(locale_tag: &str) -> bool {
    let trimmed = locale_tag.trim();
    if trimmed.is_empty() {
        return false;
    }

    let mut subtags = trimmed.split(['-', '_']);
    let primary = subtags.next().unwrap_or("").to_ascii_lowercase();
    if matches!(
        primary.as_str(),
        "ar" | "he" | "iw" | "fa" | "ur" | "ps" | "sd" | "ug" | "yi" | "dv" | "ckb" | "syr"
    ) {
        return true;
    }

    for subtag in subtags {
        if subtag.eq_ignore_ascii_case("arab")
            || subtag.eq_ignore_ascii_case("hebr")
            || subtag.eq_ignore_ascii_case("syrc")
            || subtag.eq_ignore_ascii_case("thaa")
        {
            return true;
        }
    }

    false
}

/// Detects the direction of the first strong BiDi character in `text`.
///
/// Returns `None` if `text` contains only neutral, whitespace, numeric, or formatting characters.
#[must_use]
pub fn detect_first_strong_direction(text: &str) -> Option<ResolvedTextDirection> {
    for ch in text.chars() {
        if is_bidi_format_control(ch) {
            continue;
        }
        if is_strong_rtl_char(ch) {
            return Some(ResolvedTextDirection::Rtl);
        }
        if is_strong_ltr_char(ch) {
            return Some(ResolvedTextDirection::Ltr);
        }
    }
    None
}

/// Resolves the concrete [`ResolvedTextDirection`] from `hint`, `locale_tag`, and `text`.
///
/// Resolution priority:
/// 1. Explicit [`TextDirection::Ltr`] / [`TextDirection::Rtl`] overrides everything.
/// 2. For [`TextDirection::Auto`], an RTL `locale_tag` resolves to [`ResolvedTextDirection::Rtl`].
/// 3. Otherwise, the first strong character in `text` determines direction if present.
/// 4. Defaults to [`ResolvedTextDirection::Ltr`].
#[must_use]
pub fn resolve_text_direction(
    locale_tag: &str,
    text: &str,
    hint: TextDirection,
) -> ResolvedTextDirection {
    match hint {
        TextDirection::Ltr => ResolvedTextDirection::Ltr,
        TextDirection::Rtl => ResolvedTextDirection::Rtl,
        TextDirection::Auto => {
            if is_rtl_locale_tag(locale_tag) {
                ResolvedTextDirection::Rtl
            } else if let Some(strong) = detect_first_strong_direction(text) {
                strong
            } else {
                ResolvedTextDirection::Ltr
            }
        }
    }
}

/// Wraps `segment` with Unicode BiDi isolate control characters according to `mode`.
#[must_use]
pub fn isolate_bidi_segment(segment: &str, mode: BidiIsolateMode) -> String {
    let mut out = String::with_capacity(segment.len() + 6);
    isolate_bidi_segment_into(segment, mode, &mut out);
    out
}

/// Wraps `segment` with Unicode BiDi isolate control characters into a reusable buffer `out`.
///
/// Clears `out` before writing so repeated calls with the same buffer are byte-identical.
pub fn isolate_bidi_segment_into(segment: &str, mode: BidiIsolateMode, out: &mut String) {
    out.clear();
    push_bidi_isolated(out, segment, mode);
}

/// Renders `template` substituting `{name}` / `{name:int}` arguments with BiDi isolate wrappers.
///
/// In RTL contexts, wrapping mixed-direction arguments (such as ASCII numbers or Latin player
/// names) with `LRI`/`FSI` + `PDI` prevents Unicode BiDi reordering glitches. Escaped braces
/// (`{{` and `}}`) are unescaped to literal `{` and `}`.
#[must_use]
pub fn render_template_with_bidi_isolates(
    template: &str,
    args: &[(&str, &str)],
    base_direction: ResolvedTextDirection,
    mode: BidiIsolateMode,
) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    render_template_with_bidi_isolates_into(template, args, base_direction, mode, &mut out);
    out
}

/// Renders `template` with BiDi-isolated arguments into a reusable buffer `out`.
///
/// Clears `out` before writing.
pub fn render_template_with_bidi_isolates_into(
    template: &str,
    args: &[(&str, &str)],
    base_direction: ResolvedTextDirection,
    mode: BidiIsolateMode,
    out: &mut String,
) {
    out.clear();
    let bytes = template.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let ch = template[i..].chars().next().unwrap_or('\0');
        let ch_len = ch.len_utf8();

        if ch == '{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                out.push('{');
                i += 2;
                continue;
            }
            if let Some(rel_end) = template[i + 1..].find('}') {
                let spec = &template[i + 1..i + 1 + rel_end];
                let arg_name = spec.split(':').next().unwrap_or(spec).trim();
                if let Some((_, value)) = args.iter().find(|(k, _)| *k == arg_name) {
                    if should_isolate_argument(value, base_direction, mode) {
                        push_bidi_isolated(out, value, mode);
                    } else {
                        out.push_str(value);
                    }
                    i += 1 + rel_end + 1;
                    continue;
                }
            }
            out.push('{');
            i += 1;
            continue;
        }

        if ch == '}' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
            out.push('}');
            i += 2;
            continue;
        }

        out.push(ch);
        i += ch_len;
    }
}

/// Deterministic integer horizontal span (`x`, `width`) for UI layout mirroring.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct HorizontalSpan {
    /// Leading horizontal offset from the container's left edge.
    pub x: i64,
    /// Non-negative span width.
    pub width: i64,
}

impl HorizontalSpan {
    /// Creates a new [`HorizontalSpan`] clamping negative widths to `0`.
    #[must_use]
    pub const fn new(x: i64, width: i64) -> Self {
        Self {
            x,
            width: if width < 0 { 0 } else { width },
        }
    }

    /// Returns the exclusive right edge (`x + width`) using saturating arithmetic.
    #[must_use]
    pub const fn end(self) -> i64 {
        self.x.saturating_add(self.width)
    }
}

/// Mirrors a [`HorizontalSpan`] horizontally inside a container of `container_width` when
/// `direction` is [`ResolvedTextDirection::Rtl`].
///
/// Uses pure saturating integer arithmetic with zero floating-point or stateful nondeterminism.
/// Applying this function twice in RTL mode is an exact involution for in-bounds spans.
#[must_use]
pub const fn mirror_span_horizontal(
    container_width: i64,
    span: HorizontalSpan,
    direction: ResolvedTextDirection,
) -> HorizontalSpan {
    let clamped_width = if span.width < 0 { 0 } else { span.width };
    match direction {
        ResolvedTextDirection::Ltr => HorizontalSpan {
            x: span.x,
            width: clamped_width,
        },
        ResolvedTextDirection::Rtl => {
            let right_edge = span.x.saturating_add(clamped_width);
            HorizontalSpan {
                x: container_width.saturating_sub(right_edge),
                width: clamped_width,
            }
        }
    }
}

/// Mirrors a floating-point horizontal span `(x, width)` inside `container_width` for RTL layouts.
///
/// Sanitizes non-finite inputs to `0.0`, clamps negative widths to `0.0`, and normalizes `-0.0`
/// to `+0.0` for deterministic cross-platform output.
#[must_use]
pub fn mirror_span_horizontal_f32(
    container_width: f32,
    x: f32,
    width: f32,
    direction: ResolvedTextDirection,
) -> (f32, f32) {
    let cw = sanitize_finite_f32(container_width);
    let sx = sanitize_finite_f32(x);
    let sw = sanitize_finite_f32(width).max(0.0);
    match direction {
        ResolvedTextDirection::Ltr => (normalize_zero_f32(sx), normalize_zero_f32(sw)),
        ResolvedTextDirection::Rtl => {
            let mirrored_x = normalize_zero_f32(cw - (sx + sw));
            (mirrored_x, normalize_zero_f32(sw))
        }
    }
}

/// Input entry describing a locale's plural message set and sample counts to audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluralBidiAuditEntry {
    /// BCP-47 locale tag (normalized during auditing).
    pub locale_tag: String,
    /// Localization key identifier.
    pub key: String,
    /// Plural templates registered for this key and locale.
    pub messages: PluralMessageSet,
    /// Sample integer counts to evaluate deterministically (sorted by `BTreeSet`).
    pub sample_counts: BTreeSet<i64>,
    /// Direction hint configured for this entry.
    pub direction_hint: TextDirection,
}

impl PluralBidiAuditEntry {
    /// Creates a new [`PluralBidiAuditEntry`] with the given sample counts.
    #[must_use]
    pub fn new(
        locale_tag: impl Into<String>,
        key: impl Into<String>,
        messages: PluralMessageSet,
        sample_counts: impl IntoIterator<Item = i64>,
        direction_hint: TextDirection,
    ) -> Self {
        Self {
            locale_tag: locale_tag.into(),
            key: key.into(),
            messages,
            sample_counts: sample_counts.into_iter().collect(),
            direction_hint,
        }
    }
}

/// Canonical audit summary covering CLDR plural fallback diagnostics and BiDi directionality.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluralBidiAuditReport {
    /// Schema version of this report.
    pub schema_version: u32,
    /// Sorted unique canonical locale tags audited.
    pub locales: BTreeSet<String>,
    /// Number of audited entries.
    pub entry_count: usize,
    /// Total `(entry, sample_count)` evaluations performed.
    pub sample_evaluation_count: usize,
    /// Count of audited locales resolved to RTL.
    pub rtl_locale_count: usize,
    /// Total fallback diagnostics recorded.
    pub fallback_count: usize,
    /// Resolved base direction per canonical locale tag.
    pub direction_by_locale: BTreeMap<String, ResolvedTextDirection>,
    /// Histogram of requested CLDR plural categories across all sample evaluations.
    pub category_counts: BTreeMap<PluralCategory, usize>,
    /// Canonically sorted fallback diagnostics.
    pub diagnostics: Vec<PluralDiagnostic>,
    /// Domain-separated BLAKE3 digest over the canonical report contents.
    pub digest_blake3: [u8; 32],
}

impl PluralBidiAuditReport {
    /// Returns `true` when zero fallback diagnostics were recorded.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.diagnostics.is_empty()
    }

    /// Returns the lowercase 64-character hexadecimal representation of [`Self::digest_blake3`].
    #[must_use]
    pub fn digest_hex(&self) -> String {
        unbound_engine_core::hash_to_hex(&self.digest_blake3)
    }

    /// Serializes this report into deterministic LF-only JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        format_plural_bidi_audit_json(self)
    }

    /// Serializes this report into a reusable buffer `out` as deterministic LF-only JSON.
    pub fn to_json_into(&self, out: &mut String) {
        format_plural_bidi_audit_json_into(self, out);
    }

    fn compute_digest(&mut self) {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(I18N_PLURAL_BIDI_DIGEST_DOMAIN);
        hasher.write_u32(self.schema_version);
        hasher.write_u64(self.locales.len() as u64);
        for locale in &self.locales {
            hasher.write_str(locale);
        }
        hasher.write_u64(self.entry_count as u64);
        hasher.write_u64(self.sample_evaluation_count as u64);
        hasher.write_u64(self.rtl_locale_count as u64);
        hasher.write_u64(self.fallback_count as u64);

        hasher.write_u64(self.direction_by_locale.len() as u64);
        for (locale, dir) in &self.direction_by_locale {
            hasher.write_str(locale);
            hasher.write_u32(dir.discriminant());
        }

        hasher.write_u64(self.category_counts.len() as u64);
        for (cat, count) in &self.category_counts {
            hasher.write_u32(cat.discriminant());
            hasher.write_u64(*count as u64);
        }

        hasher.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            hasher.write_str(&diag.locale_tag);
            hasher.write_str(&diag.key);
            hasher.write_i64(diag.count);
            hasher.write_u32(diag.requested_category.discriminant());
            hasher.write_u32(
                diag.resolved_category
                    .map_or(0, PluralCategory::discriminant),
            );
            hasher.write_u32(diag.reason.discriminant());
            hasher.write_str(&diag.detail);
        }

        self.digest_blake3 = hasher.finalize();
    }
}

/// Runs a deterministic CLDR plural & BiDi audit over `entries`.
///
/// Order-independent: shuffling `entries` produces byte-identical digests, diagnostics, and JSON.
#[must_use]
pub fn audit_plural_bidi(entries: &[PluralBidiAuditEntry]) -> PluralBidiAuditReport {
    let mut ordered_indices: Vec<(String, &str, usize)> = entries
        .iter()
        .enumerate()
        .map(|(idx, entry)| {
            (
                canonicalize_locale_tag(&entry.locale_tag),
                entry.key.as_str(),
                idx,
            )
        })
        .collect();
    ordered_indices.sort_by(|a, b| (a.0.as_str(), a.1).cmp(&(b.0.as_str(), b.1)));

    let mut locales = BTreeSet::new();
    let mut direction_by_locale: BTreeMap<String, ResolvedTextDirection> = BTreeMap::new();
    let mut category_counts: BTreeMap<PluralCategory, usize> = BTreeMap::new();
    let mut diagnostics: Vec<PluralDiagnostic> = Vec::new();
    let mut sample_evaluation_count = 0usize;
    let mut scratch = String::new();

    for (canonical_locale, _, idx) in ordered_indices {
        let entry = &entries[idx];
        locales.insert(canonical_locale.clone());

        let probe_text = entry
            .messages
            .get(PluralCategory::Other)
            .or_else(|| entry.messages.templates().values().next().map(String::as_str))
            .unwrap_or("");
        let resolved_dir = resolve_text_direction(&canonical_locale, probe_text, entry.direction_hint);
        direction_by_locale
            .entry(canonical_locale.clone())
            .and_modify(|existing| {
                if resolved_dir.is_rtl() {
                    *existing = ResolvedTextDirection::Rtl;
                }
            })
            .or_insert(resolved_dir);

        for &count in &entry.sample_counts {
            sample_evaluation_count += 1;
            let requested = classify_cldr_plural_int(&canonical_locale, count);
            *category_counts.entry(requested).or_insert(0) += 1;
            if let Some(diag) = entry
                .messages
                .render_into(&canonical_locale, &entry.key, count, &mut scratch)
            {
                diagnostics.push(diag);
            }
        }
    }

    diagnostics.sort_by(|a, b| {
        (
            a.locale_tag.as_str(),
            a.key.as_str(),
            a.count,
            a.requested_category,
            a.reason,
            a.detail.as_str(),
        )
            .cmp(&(
                b.locale_tag.as_str(),
                b.key.as_str(),
                b.count,
                b.requested_category,
                b.reason,
                b.detail.as_str(),
            ))
    });

    let rtl_locale_count = direction_by_locale
        .values()
        .filter(|dir| dir.is_rtl())
        .count();
    let fallback_count = diagnostics.len();

    let mut report = PluralBidiAuditReport {
        schema_version: I18N_PLURAL_BIDI_REPORT_SCHEMA_VERSION,
        locales,
        entry_count: entries.len(),
        sample_evaluation_count,
        rtl_locale_count,
        fallback_count,
        direction_by_locale,
        category_counts,
        diagnostics,
        digest_blake3: [0u8; 32],
    };
    report.compute_digest();
    report
}

/// Runs [`audit_plural_bidi`] and exports the report as deterministic LF-only JSON.
#[must_use]
pub fn export_plural_bidi_audit_json(entries: &[PluralBidiAuditEntry]) -> String {
    let mut out = String::new();
    export_plural_bidi_audit_json_into(entries, &mut out);
    out
}

/// Runs [`audit_plural_bidi`] and writes deterministic LF-only JSON into a reusable buffer `out`.
pub fn export_plural_bidi_audit_json_into(entries: &[PluralBidiAuditEntry], out: &mut String) {
    let report = audit_plural_bidi(entries);
    format_plural_bidi_audit_json_into(&report, out);
}

/// Formats an existing [`PluralBidiAuditReport`] into deterministic LF-only JSON.
#[must_use]
pub fn format_plural_bidi_audit_json(report: &PluralBidiAuditReport) -> String {
    let mut out = String::new();
    format_plural_bidi_audit_json_into(report, &mut out);
    out
}

/// Formats an existing [`PluralBidiAuditReport`] into a reusable buffer `out` as deterministic
/// LF-only JSON. Clears `out` before writing.
pub fn format_plural_bidi_audit_json_into(report: &PluralBidiAuditReport, out: &mut String) {
    out.clear();
    out.push_str("{\n");

    out.push_str("  \"schema_version\": ");
    push_usize_into(out, report.schema_version as usize);
    out.push_str(",\n");

    out.push_str("  \"digest_blake3\": ");
    push_json_hex_32(out, &report.digest_blake3);
    out.push_str(",\n");

    out.push_str("  \"summary\": {\n");
    out.push_str("    \"is_clean\": ");
    out.push_str(if report.is_clean() { "true" } else { "false" });
    out.push_str(",\n");
    out.push_str("    \"entry_count\": ");
    push_usize_into(out, report.entry_count);
    out.push_str(",\n");
    out.push_str("    \"sample_evaluation_count\": ");
    push_usize_into(out, report.sample_evaluation_count);
    out.push_str(",\n");
    out.push_str("    \"rtl_locale_count\": ");
    push_usize_into(out, report.rtl_locale_count);
    out.push_str(",\n");
    out.push_str("    \"fallback_count\": ");
    push_usize_into(out, report.fallback_count);
    out.push_str("\n  },\n");

    out.push_str("  \"locales\": [");
    if !report.locales.is_empty() {
        out.push('\n');
        for (idx, locale) in report.locales.iter().enumerate() {
            out.push_str("    ");
            push_json_str(out, locale);
            if idx + 1 < report.locales.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("],\n");

    out.push_str("  \"direction_by_locale\": {");
    if !report.direction_by_locale.is_empty() {
        out.push('\n');
        for (idx, (locale, dir)) in report.direction_by_locale.iter().enumerate() {
            out.push_str("    ");
            push_json_str(out, locale);
            out.push_str(": ");
            push_json_str(out, dir.as_str());
            if idx + 1 < report.direction_by_locale.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("},\n");

    out.push_str("  \"category_counts\": {\n");
    for (idx, cat) in PluralCategory::ALL.iter().enumerate() {
        let count = report.category_counts.get(cat).copied().unwrap_or(0);
        out.push_str("    ");
        push_json_str(out, cat.as_str());
        out.push_str(": ");
        push_usize_into(out, count);
        if idx + 1 < PluralCategory::ALL.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  },\n");

    out.push_str("  \"diagnostics\": [");
    if !report.diagnostics.is_empty() {
        out.push('\n');
        for (idx, diag) in report.diagnostics.iter().enumerate() {
            out.push_str("    {\n      \"code\": ");
            push_json_str(out, diag.code());
            out.push_str(",\n      \"reason\": ");
            push_json_str(out, diag.reason.as_str());
            out.push_str(",\n      \"locale\": ");
            push_json_str(out, &diag.locale_tag);
            out.push_str(",\n      \"key\": ");
            push_json_str(out, &diag.key);
            out.push_str(",\n      \"count\": ");
            push_i64_into(out, diag.count);
            out.push_str(",\n      \"requested_category\": ");
            push_json_str(out, diag.requested_category.as_str());
            out.push_str(",\n      \"resolved_category\": ");
            match diag.resolved_category {
                Some(cat) => push_json_str(out, cat.as_str()),
                None => out.push_str("null"),
            }
            out.push_str(",\n      \"detail\": ");
            push_json_str(out, &diag.detail);
            out.push_str("\n    }");
            if idx + 1 < report.diagnostics.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
}

fn canonicalize_locale_tag(locale_tag: &str) -> String {
    let trimmed = locale_tag.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(trimmed.len());
    for (idx, part) in trimmed.split(['-', '_']).enumerate() {
        if idx > 0 {
            out.push('-');
        }
        if idx == 0 {
            out.push_str(&part.to_ascii_lowercase());
        } else if part.len() == 2 && part.chars().all(|c| c.is_ascii_alphabetic()) {
            out.push_str(&part.to_ascii_uppercase());
        } else if part.len() == 4 && part.chars().all(|c| c.is_ascii_alphabetic()) {
            let mut chars = part.chars();
            if let Some(first) = chars.next() {
                out.push(first.to_ascii_uppercase());
                for rest in chars {
                    out.push(rest.to_ascii_lowercase());
                }
            }
        } else {
            out.push_str(&part.to_ascii_lowercase());
        }
    }
    out
}

fn render_count_template_into(
    template: &str,
    count_str: &str,
    bidi_mode: Option<BidiIsolateMode>,
    out: &mut String,
) {
    let bytes = template.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let ch = template[i..].chars().next().unwrap_or('\0');
        let ch_len = ch.len_utf8();

        if ch == '{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                out.push('{');
                i += 2;
                continue;
            }
            if let Some(rel_end) = template[i + 1..].find('}') {
                let spec = &template[i + 1..i + 1 + rel_end];
                if spec == "count" || spec == "count:int" {
                    if let Some(mode) = bidi_mode {
                        push_bidi_isolated(out, count_str, mode);
                    } else {
                        out.push_str(count_str);
                    }
                    i += 1 + rel_end + 1;
                    continue;
                }
            }
            out.push('{');
            i += 1;
            continue;
        }

        if ch == '}' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
            out.push('}');
            i += 2;
            continue;
        }

        out.push(ch);
        i += ch_len;
    }
}

fn should_isolate_argument(
    value: &str,
    base_direction: ResolvedTextDirection,
    mode: BidiIsolateMode,
) -> bool {
    if value.is_empty() {
        return false;
    }
    match mode {
        BidiIsolateMode::FirstStrong
        | BidiIsolateMode::LeftToRight
        | BidiIsolateMode::RightToLeft => true,
        BidiIsolateMode::Auto => {
            if base_direction.is_rtl() {
                true
            } else {
                matches!(
                    detect_first_strong_direction(value),
                    Some(ResolvedTextDirection::Rtl)
                )
            }
        }
    }
}

fn push_bidi_isolated(out: &mut String, segment: &str, mode: BidiIsolateMode) {
    let open = match mode {
        BidiIsolateMode::FirstStrong => BIDI_FSI,
        BidiIsolateMode::LeftToRight => BIDI_LRI,
        BidiIsolateMode::RightToLeft => BIDI_RLI,
        BidiIsolateMode::Auto => match detect_first_strong_direction(segment) {
            Some(ResolvedTextDirection::Ltr) => BIDI_LRI,
            Some(ResolvedTextDirection::Rtl) => BIDI_RLI,
            None => {
                if segment.chars().any(|c| c.is_ascii_digit()) {
                    BIDI_LRI
                } else {
                    BIDI_FSI
                }
            }
        },
    };
    out.push(open);
    out.push_str(segment);
    out.push(BIDI_PDI);
}

const fn is_bidi_format_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
    )
}

const fn is_strong_rtl_char(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x0590..=0x05FF // Hebrew
        | 0x0600..=0x06FF // Arabic (includes ALM U+061C)
        | 0x0700..=0x074F // Syriac
        | 0x0750..=0x077F // Arabic Supplement
        | 0x0780..=0x07BF // Thaana
        | 0x07C0..=0x07FF // NKo
        | 0x0800..=0x085F // Samaritan & Mandaic
        | 0x08A0..=0x08FF // Arabic Extended-A
        | 0x200F // Right-to-Left Mark (RLM)
        | 0xFB1D..=0xFB4F // Hebrew Presentation Forms
        | 0xFB50..=0xFDFF // Arabic Presentation Forms-A
        | 0xFE70..=0xFEFF // Arabic Presentation Forms-B
    )
}

fn is_strong_ltr_char(ch: char) -> bool {
    if ch == '\u{200E}' {
        return true;
    }
    if ch.is_ascii_alphabetic() {
        return true;
    }
    let cp = ch as u32;
    if matches!(
        cp,
        0x3040..=0x30FF // Hiragana & Katakana
        | 0x3400..=0x4DBF // CJK Extension A
        | 0x4E00..=0x9FFF // CJK Unified Ideographs
        | 0xAC00..=0xD7AF // Hangul Syllables
        | 0xF900..=0xFAFF // CJK Compatibility Ideographs
    ) {
        return true;
    }
    !is_strong_rtl_char(ch) && ch.is_alphabetic()
}

fn sanitize_finite_f32(value: f32) -> f32 {
    if value.is_finite() { value } else { 0.0 }
}

fn normalize_zero_f32(value: f32) -> f32 {
    if value == 0.0 { 0.0 } else { value }
}

fn push_json_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let hex = b"0123456789abcdef";
                out.push_str("\\u00");
                out.push(hex[((code >> 4) & 0xF) as usize] as char);
                out.push(hex[(code & 0xF) as usize] as char);
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

fn push_json_hex_32(out: &mut String, bytes: &[u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out.push('"');
}

fn push_usize_into(out: &mut String, mut value: usize) {
    if value == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 24];
    let mut pos = buf.len();
    while value > 0 {
        pos -= 1;
        buf[pos] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    if let Ok(text) = std::str::from_utf8(&buf[pos..]) {
        out.push_str(text);
    }
}

fn push_i64_into(out: &mut String, value: i64) {
    if value < 0 {
        out.push('-');
    }
    let mut mag = value.unsigned_abs();
    if mag == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 24];
    let mut pos = buf.len();
    while mag > 0 {
        pos -= 1;
        buf[pos] = b'0' + (mag % 10) as u8;
        mag /= 10;
    }
    if let Ok(text) = std::str::from_utf8(&buf[pos..]) {
        out.push_str(text);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BIDI_FSI, BIDI_LRI, BIDI_PDI, BIDI_RLI, BidiIsolateMode, HorizontalSpan,
        I18N_PLURAL_BIDI_REPORT_SCHEMA_VERSION, PluralBidiAuditEntry, PluralCategory,
        PluralFallbackReason, PluralMessageSet, PluralRuleFamily, ResolvedTextDirection,
        TextDirection, audit_plural_bidi, classify_cldr_plural_int, detect_first_strong_direction,
        export_plural_bidi_audit_json, export_plural_bidi_audit_json_into, is_rtl_locale_tag,
        isolate_bidi_segment, isolate_bidi_segment_into, mirror_span_horizontal,
        mirror_span_horizontal_f32, plural_rule_family_for_tag,
        render_template_with_bidi_isolates, resolve_text_direction,
    };

    #[test]
    fn cldr_plural_classifier_covers_major_language_families() {
        let samples = [0, 1, 2, 3, 4, 5, 11, 21, 100, 102];

        // East Asian invariant: always Other.
        for locale in ["zh-CN", "ja-JP", "ko-KR"] {
            assert_eq!(
                plural_rule_family_for_tag(locale),
                PluralRuleFamily::Invariant
            );
            for count in samples {
                assert_eq!(
                    classify_cldr_plural_int(locale, count),
                    PluralCategory::Other
                );
            }
        }

        // Western European (en/de/es/it): 1 => One, else Other.
        for locale in ["en-US", "de-DE", "es-ES", "it-IT"] {
            assert_eq!(
                plural_rule_family_for_tag(locale),
                PluralRuleFamily::Germanic
            );
            assert_eq!(classify_cldr_plural_int(locale, 0), PluralCategory::Other);
            assert_eq!(classify_cldr_plural_int(locale, 1), PluralCategory::One);
            assert_eq!(classify_cldr_plural_int(locale, 2), PluralCategory::Other);
            assert_eq!(classify_cldr_plural_int(locale, 21), PluralCategory::Other);
        }

        // French: 0 and 1 => One, else Other.
        assert_eq!(plural_rule_family_for_tag("fr-FR"), PluralRuleFamily::French);
        assert_eq!(classify_cldr_plural_int("fr-FR", 0), PluralCategory::One);
        assert_eq!(classify_cldr_plural_int("fr-FR", 1), PluralCategory::One);
        assert_eq!(classify_cldr_plural_int("fr-FR", 2), PluralCategory::Other);

        // East Slavic (ru/uk): 1/21 => One, 2/3/4/102 => Few, 0/5/11/100 => Many.
        for locale in ["ru-RU", "uk-UA"] {
            assert_eq!(
                plural_rule_family_for_tag(locale),
                PluralRuleFamily::EastSlavic
            );
            assert_eq!(classify_cldr_plural_int(locale, 0), PluralCategory::Many);
            assert_eq!(classify_cldr_plural_int(locale, 1), PluralCategory::One);
            assert_eq!(classify_cldr_plural_int(locale, 2), PluralCategory::Few);
            assert_eq!(classify_cldr_plural_int(locale, 3), PluralCategory::Few);
            assert_eq!(classify_cldr_plural_int(locale, 4), PluralCategory::Few);
            assert_eq!(classify_cldr_plural_int(locale, 5), PluralCategory::Many);
            assert_eq!(classify_cldr_plural_int(locale, 11), PluralCategory::Many);
            assert_eq!(classify_cldr_plural_int(locale, 21), PluralCategory::One);
            assert_eq!(classify_cldr_plural_int(locale, 100), PluralCategory::Many);
            assert_eq!(classify_cldr_plural_int(locale, 102), PluralCategory::Few);
        }

        // Polish (pl): 1 => One, 2/3/4/102 => Few, 0/5/11/21/100 => Many.
        assert_eq!(plural_rule_family_for_tag("pl-PL"), PluralRuleFamily::Polish);
        assert_eq!(classify_cldr_plural_int("pl-PL", 1), PluralCategory::One);
        assert_eq!(classify_cldr_plural_int("pl-PL", 2), PluralCategory::Few);
        assert_eq!(classify_cldr_plural_int("pl-PL", 21), PluralCategory::Many);
        assert_eq!(classify_cldr_plural_int("pl-PL", 102), PluralCategory::Few);

        // Arabic (ar): 0=>Zero, 1=>One, 2=>Two, 3..10=>Few, 11..99=>Many, 100/102=>Other.
        assert_eq!(plural_rule_family_for_tag("ar-SA"), PluralRuleFamily::Arabic);
        assert_eq!(classify_cldr_plural_int("ar-SA", 0), PluralCategory::Zero);
        assert_eq!(classify_cldr_plural_int("ar-SA", 1), PluralCategory::One);
        assert_eq!(classify_cldr_plural_int("ar-SA", 2), PluralCategory::Two);
        assert_eq!(classify_cldr_plural_int("ar-SA", 3), PluralCategory::Few);
        assert_eq!(classify_cldr_plural_int("ar-SA", 11), PluralCategory::Many);
        assert_eq!(classify_cldr_plural_int("ar-SA", 21), PluralCategory::Many);
        assert_eq!(classify_cldr_plural_int("ar-SA", 100), PluralCategory::Other);
        assert_eq!(classify_cldr_plural_int("ar-SA", 102), PluralCategory::Other);

        // Negative & extreme i64::MIN remain safe and deterministic.
        assert_eq!(classify_cldr_plural_int("en-US", -1), PluralCategory::One);
        assert_eq!(
            classify_cldr_plural_int("ar-SA", i64::MIN),
            PluralCategory::Many
        );
    }

    #[test]
    fn plural_message_set_falls_back_to_other_with_diagnostic() {
        let set = PluralMessageSet::with_other("{count} items")
            .with_category(PluralCategory::One, "{count} item");

        let exact = set.render("en-US", "inv.items", 1);
        assert_eq!(exact.text, "1 item");
        assert!(!exact.used_fallback);
        assert!(exact.diagnostic.is_none());

        let fallback = set.render("ru-RU", "inv.items", 3);
        assert_eq!(fallback.text, "3 items");
        assert!(fallback.used_fallback);
        assert_eq!(fallback.requested_category, PluralCategory::Few);
        assert_eq!(fallback.resolved_category, Some(PluralCategory::Other));
        let diag = fallback.diagnostic.expect("fallback diagnostic expected");
        assert_eq!(diag.reason, PluralFallbackReason::MissingRequestedCategory);
        assert_eq!(diag.code(), "W_I18N_PLURAL_FALLBACK_OTHER");

        let empty = PluralMessageSet::new();
        let missing = empty.render("en-US", "inv.empty", 2);
        assert_eq!(missing.text, "");
        assert_eq!(missing.resolved_category, None);
        assert_eq!(
            missing.diagnostic.expect("missing other").reason,
            PluralFallbackReason::MissingOtherTemplate
        );
    }

    #[test]
    fn bidi_detection_isolation_and_horizontal_mirroring_are_deterministic() {
        assert!(is_rtl_locale_tag("ar-SA"));
        assert!(is_rtl_locale_tag("he-IL"));
        assert!(is_rtl_locale_tag("fa_IR"));
        assert!(is_rtl_locale_tag("ks-Arab-IN"));
        assert!(!is_rtl_locale_tag("en-US"));
        assert!(!is_rtl_locale_tag("zh-CN"));

        assert_eq!(
            detect_first_strong_direction("123 مرحبا"),
            Some(ResolvedTextDirection::Rtl)
        );
        assert_eq!(
            detect_first_strong_direction("42 Hero"),
            Some(ResolvedTextDirection::Ltr)
        );
        assert_eq!(detect_first_strong_direction("12345 !!!"), None);

        assert_eq!(
            resolve_text_direction("ar-SA", "42 Hero", TextDirection::Auto),
            ResolvedTextDirection::Rtl
        );
        assert_eq!(
            resolve_text_direction("", "שלום 123", TextDirection::Auto),
            ResolvedTextDirection::Rtl
        );
        assert_eq!(
            resolve_text_direction("ar-SA", "مرحبا", TextDirection::Ltr),
            ResolvedTextDirection::Ltr
        );

        let fsi = isolate_bidi_segment("Player_01", BidiIsolateMode::FirstStrong);
        assert_eq!(fsi, format!("{BIDI_FSI}Player_01{BIDI_PDI}"));

        let mut scratch = String::from("dirty");
        isolate_bidi_segment_into("42", BidiIsolateMode::Auto, &mut scratch);
        assert_eq!(scratch, format!("{BIDI_LRI}42{BIDI_PDI}"));
        isolate_bidi_segment_into("أحمد", BidiIsolateMode::Auto, &mut scratch);
        assert_eq!(scratch, format!("{BIDI_RLI}أحمد{BIDI_PDI}"));

        let rendered = render_template_with_bidi_isolates(
            "مرحبا {player}، نقاطك: {score:int}",
            &[("player", "Alex_99"), ("score", "1500")],
            ResolvedTextDirection::Rtl,
            BidiIsolateMode::Auto,
        );
        assert_eq!(
            rendered,
            format!("مرحبا {BIDI_LRI}Alex_99{BIDI_PDI}، نقاطك: {BIDI_LRI}1500{BIDI_PDI}")
        );

        let span = HorizontalSpan::new(120, 240);
        let ltr = mirror_span_horizontal(1280, span, ResolvedTextDirection::Ltr);
        assert_eq!(ltr, span);
        let rtl = mirror_span_horizontal(1280, span, ResolvedTextDirection::Rtl);
        assert_eq!(rtl, HorizontalSpan::new(920, 240));
        assert_eq!(
            mirror_span_horizontal(1280, rtl, ResolvedTextDirection::Rtl),
            span
        );

        let (mx, mw) = mirror_span_horizontal_f32(100.0, 100.0, 0.0, ResolvedTextDirection::Rtl);
        assert_eq!(mx, 0.0);
        assert!(!mx.is_sign_negative());
        assert_eq!(mw, 0.0);
    }

    #[test]
    fn audit_report_and_json_are_order_and_buffer_independent() {
        let e1 = PluralBidiAuditEntry::new(
            "ar-SA",
            "hud.gems",
            PluralMessageSet::with_other("{count} جوهرة")
                .with_category(PluralCategory::Zero, "لا توجد جواهر"),
            [0, 1, 2, 3, 11, 100],
            TextDirection::Auto,
        );
        let e2 = PluralBidiAuditEntry::new(
            "ru-RU",
            "hud.gems",
            PluralMessageSet::with_other("{count} камней")
                .with_category(PluralCategory::One, "{count} камень"),
            [1, 2, 5, 21],
            TextDirection::Auto,
        );

        let r_ab = audit_plural_bidi(&[e1.clone(), e2.clone()]);
        let r_ba = audit_plural_bidi(&[e2.clone(), e1.clone()]);
        assert_eq!(r_ab.schema_version, I18N_PLURAL_BIDI_REPORT_SCHEMA_VERSION);
        assert_eq!(r_ab, r_ba);
        assert_eq!(r_ab.digest_blake3, r_ba.digest_blake3);
        assert_eq!(r_ab.rtl_locale_count, 1);

        let json_ab = export_plural_bidi_audit_json(&[e1.clone(), e2.clone()]);
        let mut reuse = String::from("stale-prefix");
        export_plural_bidi_audit_json_into(&[e2, e1], &mut reuse);
        assert_eq!(json_ab, reuse);
        assert!(!json_ab.contains('\r'));
        assert!(json_ab.ends_with('\n'));
    }
}
