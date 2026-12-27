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
    EXIT_I18N_GLOSSARY_TERM_STORE_CORRUPTED, EXIT_I18N_GLOSSARY_TERM_STORE_FAILED,
    EXIT_I18N_GLOSSARY_TERM_STORE_NOT_FOUND, EXIT_OK, HubError,
};

pub const I18N_GLOSSARY_TERM_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const I18N_GLOSSARY_TERM_SCHEMA_VERSION: u32 = 1;
pub const I18N_GLOSSARY_TERM_STORE_DIR_NAME: &str = "i18n_glossary_terms";
pub const I18N_GLOSSARY_TERM_ACTIVE_FILE_NAME: &str = "active_glossary_term_snapshot.ron";
pub const I18N_GLOSSARY_TERM_HISTORY_DIR_NAME: &str = "history";
pub const I18N_GLOSSARY_TERM_QUARANTINE_DIR_NAME: &str = "quarantine";
pub const I18N_GLOSSARY_TERM_FILE_EXTENSION: &str = ".glossary_terms.ron";
pub const I18N_GLOSSARY_TERM_BACKUP_SUFFIX: &str = ".bak";
pub const I18N_GLOSSARY_TERM_TEMP_SUFFIX: &str = ".tmp";
pub const I18N_GLOSSARY_TERM_QUARANTINE_SUFFIX: &str = ".quarantine";

pub const I18N_GLOSSARY_TERM_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-glossary-term-payload:v1\0";
pub const I18N_GLOSSARY_TERM_ENVELOPE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-glossary-term-envelope:v1\0";
pub const I18N_GLOSSARY_TERM_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-glossary-term-diff:v1\0";
pub const I18N_GLOSSARY_TERM_CLI_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:i18n-glossary-term-store-cli:v1\0";

pub const I18N_GLOSSARY_TERM_MAX_TERMS: usize = 4096;
pub const I18N_GLOSSARY_TERM_MAX_RULES: usize = 512;
pub const I18N_GLOSSARY_TERM_MAX_LOCALES_PER_TERM: usize = 64;
pub const I18N_GLOSSARY_TERM_DEFAULT_MAX_HISTORY: usize = 16;
pub const I18N_GLOSSARY_TERM_MAX_HISTORY_LIMIT: usize = 256;
pub const I18N_GLOSSARY_TERM_DEFAULT_MAX_QUARANTINE: usize = 32;
pub const I18N_GLOSSARY_TERM_MAX_QUARANTINE_LIMIT: usize = 256;
pub const I18N_GLOSSARY_TERM_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_I18N_GLOSSARY_TERM_RON_DEPTH: usize = 64;

const IDENTIFIER_MIN_LEN: usize = 2;
const IDENTIFIER_MAX_LEN: usize = 64;
const MAX_SOURCE_TEXT_LEN: usize = 256;
const MAX_TRANSLATION_LEN: usize = 512;
const MAX_FORBIDDEN_PER_LOCALE: usize = 64;
const MAX_FORBIDDEN_TERM_LEN: usize = 128;
const MAX_AMBIGUOUS_TERMS: usize = 32;
const MAX_AMBIGUOUS_TERM_LEN: usize = 128;
const MAX_DOMAIN_TAGS_PER_ITEM: usize = 16;
const MAX_DOMAIN_TAG_LEN: usize = 64;
const MAX_NOTES_LEN: usize = 512;
const MAX_RULE_DESC_LEN: usize = 512;
const MAX_REVIEWER_ID_LEN: usize = 128;
const MAX_FINDINGS_COUNT: usize = 128;
const MAX_FINDING_LEN: usize = 512;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const DIGEST_HEX_LEN: usize = 64;

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nGlossaryTermStoreOutputFormat {
    Text,
    Json,
    Ron,
}

impl I18nGlossaryTermStoreOutputFormat {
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
pub enum I18nGlossaryTermStoreIntegrityStatus {
    Healthy,
    Empty,
    Corrupted,
}

impl I18nGlossaryTermStoreIntegrityStatus {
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
pub enum I18nGlossaryLockPolicy {
    StrictLocked,
    Preferred,
    DoNotTranslate,
    ContextualReview,
}

impl I18nGlossaryLockPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictLocked => "StrictLocked",
            Self::Preferred => "Preferred",
            Self::DoNotTranslate => "DoNotTranslate",
            Self::ContextualReview => "ContextualReview",
        }
    }

    #[must_use]
    pub const fn digest_tag(self) -> u8 {
        match self {
            Self::StrictLocked => 1,
            Self::Preferred => 2,
            Self::DoNotTranslate => 3,
            Self::ContextualReview => 4,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "StrictLocked" => Ok(Self::StrictLocked),
            "Preferred" => Ok(Self::Preferred),
            "DoNotTranslate" => Ok(Self::DoNotTranslate),
            "ContextualReview" => Ok(Self::ContextualReview),
            other => Err(format!("unknown I18nGlossaryLockPolicy `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nGlossaryRuleKind {
    ExactMatch,
    ForbidTerms,
    PreservePlaceholders,
    CaseSensitivity,
    DoNotTranslateMatch,
    DisambiguateAmbiguous,
}

impl I18nGlossaryRuleKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExactMatch => "ExactMatch",
            Self::ForbidTerms => "ForbidTerms",
            Self::PreservePlaceholders => "PreservePlaceholders",
            Self::CaseSensitivity => "CaseSensitivity",
            Self::DoNotTranslateMatch => "DoNotTranslateMatch",
            Self::DisambiguateAmbiguous => "DisambiguateAmbiguous",
        }
    }

    #[must_use]
    pub const fn digest_tag(self) -> u8 {
        match self {
            Self::ExactMatch => 1,
            Self::ForbidTerms => 2,
            Self::PreservePlaceholders => 3,
            Self::CaseSensitivity => 4,
            Self::DoNotTranslateMatch => 5,
            Self::DisambiguateAmbiguous => 6,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "ExactMatch" => Ok(Self::ExactMatch),
            "ForbidTerms" => Ok(Self::ForbidTerms),
            "PreservePlaceholders" => Ok(Self::PreservePlaceholders),
            "CaseSensitivity" => Ok(Self::CaseSensitivity),
            "DoNotTranslateMatch" => Ok(Self::DoNotTranslateMatch),
            "DisambiguateAmbiguous" => Ok(Self::DisambiguateAmbiguous),
            other => Err(format!("unknown I18nGlossaryRuleKind `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nGlossaryRuleSeverity {
    Info,
    Warning,
    Error,
    Blocking,
}

impl I18nGlossaryRuleSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
            Self::Blocking => "Blocking",
        }
    }

    #[must_use]
    pub const fn digest_tag(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Error => 3,
            Self::Blocking => 4,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Info" => Ok(Self::Info),
            "Warning" => Ok(Self::Warning),
            "Error" => Ok(Self::Error),
            "Blocking" => Ok(Self::Blocking),
            other => Err(format!("unknown I18nGlossaryRuleSeverity `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nGlossaryComplianceVerdict {
    Compliant,
    CompliantWithWarnings,
    RequireReview,
    Rejected,
}

impl I18nGlossaryComplianceVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compliant => "Compliant",
            Self::CompliantWithWarnings => "CompliantWithWarnings",
            Self::RequireReview => "RequireReview",
            Self::Rejected => "Rejected",
        }
    }

    #[must_use]
    pub const fn is_publishable(self) -> bool {
        matches!(self, Self::Compliant | Self::CompliantWithWarnings)
    }

    #[must_use]
    pub const fn digest_tag(self) -> u8 {
        match self {
            Self::Compliant => 1,
            Self::CompliantWithWarnings => 2,
            Self::RequireReview => 3,
            Self::Rejected => 4,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Compliant" => Ok(Self::Compliant),
            "CompliantWithWarnings" => Ok(Self::CompliantWithWarnings),
            "RequireReview" => Ok(Self::RequireReview),
            "Rejected" => Ok(Self::Rejected),
            other => Err(format!("unknown I18nGlossaryComplianceVerdict `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nGlossaryDiffKind {
    Added,
    Removed,
    Modified,
}

impl I18nGlossaryDiffKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Modified => "Modified",
        }
    }

    #[must_use]
    pub const fn digest_tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermEntry {
    pub term_id: String,
    pub source_locale: String,
    pub source_text: String,
    pub target_translations: BTreeMap<String, String>,
    pub lock_policy: I18nGlossaryLockPolicy,
    pub forbidden_terms: BTreeMap<String, BTreeSet<String>>,
    pub ambiguous_terms: BTreeSet<String>,
    pub domain_tags: BTreeSet<String>,
    pub notes: String,
}

impl I18nGlossaryTermEntry {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        term_id: impl Into<String>,
        source_locale: impl AsRef<str>,
        source_text: impl Into<String>,
        target_translations: BTreeMap<String, String>,
        lock_policy: I18nGlossaryLockPolicy,
        forbidden_terms: BTreeMap<String, BTreeSet<String>>,
        ambiguous_terms: BTreeSet<String>,
        domain_tags: BTreeSet<String>,
        notes: impl Into<String>,
    ) -> Result<Self, String> {
        let term_id = term_id.into();
        let source_locale = validate_glossary_locale("source_locale", source_locale.as_ref())?;

        let mut normalized_translations = BTreeMap::new();
        for (locale, text) in target_translations {
            let norm_loc = validate_glossary_locale("target_translations.locale", &locale)?;
            let norm_text = text.trim().to_owned();
            if normalized_translations
                .insert(norm_loc, norm_text)
                .is_some()
            {
                return Err(format!(
                    "glossary term `{term_id}` has duplicate target locale after canonicalization: `{locale}`"
                ));
            }
        }

        let mut normalized_forbidden: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (locale, phrases) in forbidden_terms {
            let norm_loc = validate_glossary_locale("forbidden_terms.locale", &locale)?;
            let entry = normalized_forbidden.entry(norm_loc).or_default();
            for phrase in phrases {
                entry.insert(phrase.trim().to_owned());
            }
        }

        let entry = Self {
            term_id,
            source_locale,
            source_text: source_text.into().trim().to_owned(),
            target_translations: normalized_translations,
            lock_policy,
            forbidden_terms: normalized_forbidden,
            ambiguous_terms: ambiguous_terms
                .into_iter()
                .map(|s| s.trim().to_owned())
                .collect(),
            domain_tags: domain_tags
                .into_iter()
                .map(|s| s.trim().to_owned())
                .collect(),
            notes: notes.into().trim().to_owned(),
        };
        entry.validate()?;
        Ok(entry)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_i18n_glossary_identifier("term_id", &self.term_id)?;
        let norm_source = validate_glossary_locale("source_locale", &self.source_locale)?;
        if norm_source != self.source_locale {
            return Err(format!(
                "invalid locale `{}` in `source_locale`: expected canonical locale `{norm_source}`",
                self.source_locale
            ));
        }
        validate_trimmed_non_empty(
            &self.source_text,
            MAX_SOURCE_TEXT_LEN,
            "source_text",
            &self.term_id,
        )?;

        if self.target_translations.len() > I18N_GLOSSARY_TERM_MAX_LOCALES_PER_TERM {
            return Err(format!(
                "target_translations count {} exceeds limit {I18N_GLOSSARY_TERM_MAX_LOCALES_PER_TERM}",
                self.target_translations.len()
            ));
        }
        for (locale, translation) in &self.target_translations {
            let norm_loc = validate_glossary_locale("target_translations.locale", locale)?;
            if norm_loc != *locale {
                return Err(format!(
                    "invalid locale `{locale}` in `target_translations.locale`: expected canonical locale `{norm_loc}`"
                ));
            }
            validate_trimmed_non_empty(
                translation,
                MAX_TRANSLATION_LEN,
                &format!("translation for `{locale}`"),
                &self.term_id,
            )?;
            if self.lock_policy == I18nGlossaryLockPolicy::DoNotTranslate
                && translation != &self.source_text
            {
                return Err(format!(
                    "glossary term `{}` DoNotTranslate requires translation for `{locale}` to equal source_text `{}` (found `{translation}`)",
                    self.term_id, self.source_text
                ));
            }
        }

        if self.forbidden_terms.len() > I18N_GLOSSARY_TERM_MAX_LOCALES_PER_TERM {
            return Err(format!(
                "forbidden_terms locale count {} exceeds limit {I18N_GLOSSARY_TERM_MAX_LOCALES_PER_TERM}",
                self.forbidden_terms.len()
            ));
        }
        for (locale, phrases) in &self.forbidden_terms {
            let norm_loc = validate_glossary_locale("forbidden_terms.locale", locale)?;
            if norm_loc != *locale {
                return Err(format!(
                    "invalid locale `{locale}` in `forbidden_terms.locale`: expected canonical locale `{norm_loc}`"
                ));
            }
            if phrases.len() > MAX_FORBIDDEN_PER_LOCALE {
                return Err(format!(
                    "forbidden_terms for `{locale}` count {} exceeds limit {MAX_FORBIDDEN_PER_LOCALE}",
                    phrases.len()
                ));
            }
            for phrase in phrases {
                validate_trimmed_non_empty(
                    phrase,
                    MAX_FORBIDDEN_TERM_LEN,
                    &format!("forbidden term for `{locale}`"),
                    &self.term_id,
                )?;
            }
            if let Some(translation) = self.target_translations.get(locale) {
                let translation_lower = translation.to_lowercase();
                for phrase in phrases {
                    if translation.contains(phrase.as_str())
                        || translation_lower.contains(&phrase.to_lowercase())
                    {
                        return Err(format!(
                            "glossary term `{}` translation for `{locale}` contains forbidden term `{phrase}`",
                            self.term_id
                        ));
                    }
                }
            }
        }

        if self.ambiguous_terms.len() > MAX_AMBIGUOUS_TERMS {
            return Err(format!(
                "ambiguous_terms count {} exceeds limit {MAX_AMBIGUOUS_TERMS}",
                self.ambiguous_terms.len()
            ));
        }
        for item in &self.ambiguous_terms {
            validate_trimmed_non_empty(
                item,
                MAX_AMBIGUOUS_TERM_LEN,
                "ambiguous term",
                &self.term_id,
            )?;
        }

        validate_domain_tags(&self.domain_tags, "term.domain_tags")?;

        if self.notes.len() > MAX_NOTES_LEN
            || self.notes.chars().any(char::is_control)
            || self.notes.trim() != self.notes
        {
            return Err(format!(
                "glossary term `{}` notes must be trimmed, <= {MAX_NOTES_LEN} bytes, and contain no control characters",
                self.term_id
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryConsistencyRule {
    pub rule_id: String,
    pub kind: I18nGlossaryRuleKind,
    pub severity: I18nGlossaryRuleSeverity,
    pub enabled: bool,
    pub target_locales: BTreeSet<String>,
    pub domain_tags: BTreeSet<String>,
    pub description: String,
}

impl I18nGlossaryConsistencyRule {
    pub fn new(
        rule_id: impl Into<String>,
        kind: I18nGlossaryRuleKind,
        severity: I18nGlossaryRuleSeverity,
        enabled: bool,
        target_locales: BTreeSet<String>,
        domain_tags: BTreeSet<String>,
        description: impl Into<String>,
    ) -> Result<Self, String> {
        let mut norm_locales = BTreeSet::new();
        for loc in target_locales {
            norm_locales.insert(validate_glossary_locale("rule.target_locales", &loc)?);
        }
        let rule = Self {
            rule_id: rule_id.into(),
            kind,
            severity,
            enabled,
            target_locales: norm_locales,
            domain_tags: domain_tags
                .into_iter()
                .map(|s| s.trim().to_owned())
                .collect(),
            description: description.into().trim().to_owned(),
        };
        rule.validate()?;
        Ok(rule)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_i18n_glossary_identifier("rule_id", &self.rule_id)?;
        if self.target_locales.len() > I18N_GLOSSARY_TERM_MAX_LOCALES_PER_TERM {
            return Err(format!(
                "rule.target_locales count {} exceeds limit {I18N_GLOSSARY_TERM_MAX_LOCALES_PER_TERM}",
                self.target_locales.len()
            ));
        }
        for loc in &self.target_locales {
            let norm = validate_glossary_locale("rule.target_locales", loc)?;
            if norm != *loc {
                return Err(format!(
                    "invalid locale `{loc}` in `rule.target_locales`: expected canonical locale `{norm}`"
                ));
            }
        }
        validate_domain_tags(&self.domain_tags, "rule.domain_tags")?;
        validate_trimmed_non_empty(
            &self.description,
            MAX_RULE_DESC_LEN,
            "description",
            &self.rule_id,
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryComplianceReview {
    pub reviewer_id: String,
    pub review_epoch: u64,
    pub verdict: I18nGlossaryComplianceVerdict,
    pub info_count: u32,
    pub warning_count: u32,
    pub error_count: u32,
    pub blocking_count: u32,
    pub findings: Vec<String>,
}

impl I18nGlossaryComplianceReview {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        reviewer_id: impl Into<String>,
        review_epoch: u64,
        verdict: I18nGlossaryComplianceVerdict,
        info_count: u32,
        warning_count: u32,
        error_count: u32,
        blocking_count: u32,
        findings: Vec<String>,
    ) -> Result<Self, String> {
        let review = Self {
            reviewer_id: reviewer_id.into().trim().to_owned(),
            review_epoch,
            verdict,
            info_count,
            warning_count,
            error_count,
            blocking_count,
            findings: findings.into_iter().map(|s| s.trim().to_owned()).collect(),
        };
        review.validate()?;
        Ok(review)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.reviewer_id.is_empty()
            || self.reviewer_id.len() > MAX_REVIEWER_ID_LEN
            || self.reviewer_id.chars().any(char::is_control)
            || self.reviewer_id.trim() != self.reviewer_id
        {
            return Err(format!(
                "compliance_review reviewer_id must be trimmed, non-empty, <= {MAX_REVIEWER_ID_LEN} bytes, and contain no control characters"
            ));
        }
        if self.findings.len() > MAX_FINDINGS_COUNT {
            return Err(format!(
                "compliance_review.findings count {} exceeds limit {MAX_FINDINGS_COUNT}",
                self.findings.len()
            ));
        }
        for finding in &self.findings {
            if finding.is_empty()
                || finding.len() > MAX_FINDING_LEN
                || finding.chars().any(char::is_control)
                || finding.trim() != finding
            {
                return Err(format!(
                    "compliance_review finding must be trimmed, non-empty, <= {MAX_FINDING_LEN} bytes, and contain no control characters"
                ));
            }
        }
        if self.blocking_count > 0 && self.verdict != I18nGlossaryComplianceVerdict::Rejected {
            return Err(format!(
                "blocking_count ({}) > 0 requires verdict `Rejected`, found `{}`",
                self.blocking_count,
                self.verdict.as_str()
            ));
        }
        if self.error_count > 0 && self.verdict.is_publishable() {
            return Err(format!(
                "error_count ({}) > 0 forbids `{}` verdict",
                self.error_count,
                self.verdict.as_str()
            ));
        }
        if self.warning_count > 0 && self.verdict == I18nGlossaryComplianceVerdict::Compliant {
            return Err(format!(
                "warning_count ({}) > 0 forbids `Compliant` verdict",
                self.warning_count
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermSnapshot {
    pub schema_version: u32,
    pub snapshot_seq: u64,
    pub glossary_id: String,
    pub base_locale: String,
    pub terms: BTreeMap<String, I18nGlossaryTermEntry>,
    pub rules: BTreeMap<String, I18nGlossaryConsistencyRule>,
    pub compliance_review: I18nGlossaryComplianceReview,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
}

impl I18nGlossaryTermSnapshot {
    pub fn new(
        snapshot_seq: u64,
        glossary_id: impl Into<String>,
        base_locale: impl AsRef<str>,
        terms: Vec<I18nGlossaryTermEntry>,
        rules: Vec<I18nGlossaryConsistencyRule>,
        compliance_review: I18nGlossaryComplianceReview,
    ) -> Result<Self, String> {
        Self::with_metadata(
            snapshot_seq,
            glossary_id,
            base_locale,
            terms,
            rules,
            compliance_review,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_metadata(
        snapshot_seq: u64,
        glossary_id: impl Into<String>,
        base_locale: impl AsRef<str>,
        terms: Vec<I18nGlossaryTermEntry>,
        rules: Vec<I18nGlossaryConsistencyRule>,
        compliance_review: I18nGlossaryComplianceReview,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        if snapshot_seq == 0 {
            return Err(String::from("snapshot_seq must be >= 1"));
        }
        let base_locale = validate_glossary_locale("base_locale", base_locale.as_ref())?;
        if terms.len() > I18N_GLOSSARY_TERM_MAX_TERMS {
            return Err(format!(
                "terms count {} exceeds limit {I18N_GLOSSARY_TERM_MAX_TERMS}",
                terms.len()
            ));
        }
        let mut terms_map = BTreeMap::new();
        for term in terms {
            term.validate()?;
            let tid = term.term_id.clone();
            if terms_map.insert(tid.clone(), term).is_some() {
                return Err(format!("duplicate term_id `{tid}` in snapshot"));
            }
        }
        if rules.len() > I18N_GLOSSARY_TERM_MAX_RULES {
            return Err(format!(
                "rules count {} exceeds limit {I18N_GLOSSARY_TERM_MAX_RULES}",
                rules.len()
            ));
        }
        let mut rules_map = BTreeMap::new();
        for rule in rules {
            rule.validate()?;
            let rid = rule.rule_id.clone();
            if rules_map.insert(rid.clone(), rule).is_some() {
                return Err(format!("duplicate rule_id `{rid}` in snapshot"));
            }
        }

        let mut snapshot = Self {
            schema_version: I18N_GLOSSARY_TERM_SCHEMA_VERSION,
            snapshot_seq,
            glossary_id: glossary_id.into(),
            base_locale,
            terms: terms_map,
            rules: rules_map,
            compliance_review,
            tags,
            metadata,
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.validate_fields()?;
        snapshot.payload_blake3_hex = snapshot.compute_payload_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        Ok(snapshot)
    }

    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_GLOSSARY_TERM_PAYLOAD_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.glossary_id);
        hash_str(&mut hasher, &self.base_locale);

        hash_len(&mut hasher, self.terms.len());
        for (key, term) in &self.terms {
            hash_str(&mut hasher, key);
            hash_term_entry(&mut hasher, term);
        }

        hash_len(&mut hasher, self.rules.len());
        for (key, rule) in &self.rules {
            hash_str(&mut hasher, key);
            hash_consistency_rule(&mut hasher, rule);
        }

        hash_compliance_review(&mut hasher, &self.compliance_review);
        hash_to_hex(&hasher.finalize())
    }

    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let payload_hex = self.compute_payload_blake3_hex();
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_GLOSSARY_TERM_ENVELOPE_DIGEST_DOMAIN);
        hasher.write_bytes(&self.schema_version.to_le_bytes());
        hasher.write_bytes(&self.snapshot_seq.to_le_bytes());
        hash_str(&mut hasher, &self.glossary_id);
        hash_str(&mut hasher, &payload_hex);

        hash_str_set(&mut hasher, &self.tags);
        hash_len(&mut hasher, self.metadata.len());
        for (k, v) in &self.metadata {
            hash_str(&mut hasher, k);
            hash_str(&mut hasher, v);
        }
        hash_to_hex(&hasher.finalize())
    }

    pub fn validate(&self) -> Result<(), String> {
        self.validate_fields()?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(format!(
                "integrity mismatch in snapshot seq {} (`{}`) payload_blake3_hex: expected {expected_payload}, actual {}",
                self.snapshot_seq, self.glossary_id, self.payload_blake3_hex
            ));
        }

        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(format!(
                "integrity mismatch in snapshot seq {} (`{}`) content_blake3_hex: expected {expected_content}, actual {}",
                self.snapshot_seq, self.glossary_id, self.content_blake3_hex
            ));
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.schema_version != I18N_GLOSSARY_TERM_SCHEMA_VERSION {
            return Err(format!(
                "unsupported i18n_glossary_term_snapshot schema_version {} (expected {I18N_GLOSSARY_TERM_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if self.snapshot_seq == 0 {
            return Err(String::from("invalid snapshot sequence 0 (must be >= 1)"));
        }
        validate_i18n_glossary_identifier("glossary_id", &self.glossary_id)?;

        let norm_base = validate_glossary_locale("base_locale", &self.base_locale)?;
        if norm_base != self.base_locale {
            return Err(format!(
                "invalid locale `{}` in `base_locale`: expected canonical locale `{norm_base}`",
                self.base_locale
            ));
        }

        if self.terms.len() > I18N_GLOSSARY_TERM_MAX_TERMS {
            return Err(format!(
                "terms count {} exceeds limit {I18N_GLOSSARY_TERM_MAX_TERMS}",
                self.terms.len()
            ));
        }
        for (key, term) in &self.terms {
            term.validate()?;
            if key != &term.term_id {
                return Err(format!(
                    "term map key `{key}` does not match entry.term_id `{}`",
                    term.term_id
                ));
            }
        }

        let mut by_source: BTreeMap<(&str, &str), Vec<&I18nGlossaryTermEntry>> = BTreeMap::new();
        for term in self.terms.values() {
            let group = by_source
                .entry((term.source_locale.as_str(), term.source_text.as_str()))
                .or_default();
            for existing in group.iter() {
                if domains_overlap(&existing.domain_tags, &term.domain_tags) {
                    if existing.lock_policy != term.lock_policy {
                        return Err(format!(
                            "glossary term conflict between `{}` and `{}` for ({}, `{}`): conflicting lock_policy `{}` vs `{}`",
                            existing.term_id,
                            term.term_id,
                            term.source_locale,
                            term.source_text,
                            existing.lock_policy.as_str(),
                            term.lock_policy.as_str()
                        ));
                    }
                    for (loc, existing_tr) in &existing.target_translations {
                        if let Some(other_tr) = term.target_translations.get(loc)
                            && existing_tr != other_tr
                        {
                            return Err(format!(
                                "glossary term conflict between `{}` and `{}` for ({}, `{}`): conflicting `{loc}` translation `{existing_tr}` vs `{other_tr}`",
                                existing.term_id,
                                term.term_id,
                                term.source_locale,
                                term.source_text
                            ));
                        }
                    }
                }
            }
            group.push(term);
        }

        if self.rules.len() > I18N_GLOSSARY_TERM_MAX_RULES {
            return Err(format!(
                "rules count {} exceeds limit {I18N_GLOSSARY_TERM_MAX_RULES}",
                self.rules.len()
            ));
        }
        for (key, rule) in &self.rules {
            rule.validate()?;
            if key != &rule.rule_id {
                return Err(format!(
                    "rule map key `{key}` does not match rule.rule_id `{}`",
                    rule.rule_id
                ));
            }
        }

        self.compliance_review.validate()?;
        validate_tags(&self.tags)?;
        validate_metadata(&self.metadata)?;
        Ok(())
    }

    #[must_use]
    pub fn enabled_rule_count(&self) -> usize {
        self.rules.values().filter(|rule| rule.enabled).count()
    }

    #[must_use]
    pub fn summary(&self) -> I18nGlossaryTermSnapshotSummary {
        I18nGlossaryTermSnapshotSummary {
            snapshot_seq: self.snapshot_seq,
            glossary_id: self.glossary_id.clone(),
            base_locale: self.base_locale.clone(),
            term_count: self.terms.len(),
            rule_count: self.rules.len(),
            enabled_rule_count: self.enabled_rule_count(),
            verdict: self.compliance_review.verdict,
            publishable: self.compliance_review.verdict.is_publishable(),
            info_count: self.compliance_review.info_count,
            warning_count: self.compliance_review.warning_count,
            error_count: self.compliance_review.error_count,
            blocking_count: self.compliance_review.blocking_count,
            finding_count: self.compliance_review.findings.len(),
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "(");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(out, "    snapshot_seq: {},", self.snapshot_seq);
        let _ = writeln!(out, "    glossary_id: {},", ron_string(&self.glossary_id));
        let _ = writeln!(out, "    base_locale: {},", ron_string(&self.base_locale));

        if self.terms.is_empty() {
            let _ = writeln!(out, "    terms: {{}},");
        } else {
            let _ = writeln!(out, "    terms: {{");
            for (key, term) in &self.terms {
                let _ = writeln!(out, "        {}: (", ron_string(key));
                let _ = writeln!(out, "            term_id: {},", ron_string(&term.term_id));
                let _ = writeln!(
                    out,
                    "            source_locale: {},",
                    ron_string(&term.source_locale)
                );
                let _ = writeln!(
                    out,
                    "            source_text: {},",
                    ron_string(&term.source_text)
                );
                if term.target_translations.is_empty() {
                    let _ = writeln!(out, "            target_translations: {{}},");
                } else {
                    let _ = writeln!(out, "            target_translations: {{");
                    for (loc, tr) in &term.target_translations {
                        let _ = writeln!(
                            out,
                            "                {}: {},",
                            ron_string(loc),
                            ron_string(tr)
                        );
                    }
                    let _ = writeln!(out, "            }},");
                }
                let _ = writeln!(
                    out,
                    "            lock_policy: {},",
                    term.lock_policy.as_str()
                );
                if term.forbidden_terms.is_empty() {
                    let _ = writeln!(out, "            forbidden_terms: {{}},");
                } else {
                    let _ = writeln!(out, "            forbidden_terms: {{");
                    for (loc, phrases) in &term.forbidden_terms {
                        if phrases.is_empty() {
                            let _ = writeln!(out, "                {}: [],", ron_string(loc));
                        } else {
                            let _ = writeln!(out, "                {}: [", ron_string(loc));
                            for phrase in phrases {
                                let _ =
                                    writeln!(out, "                    {},", ron_string(phrase));
                            }
                            let _ = writeln!(out, "                ],");
                        }
                    }
                    let _ = writeln!(out, "            }},");
                }
                write_ron_str_set(
                    &mut out,
                    "            ",
                    "ambiguous_terms",
                    &term.ambiguous_terms,
                );
                write_ron_str_set(&mut out, "            ", "domain_tags", &term.domain_tags);
                let _ = writeln!(out, "            notes: {},", ron_string(&term.notes));
                let _ = writeln!(out, "        ),");
            }
            let _ = writeln!(out, "    }},");
        }

        if self.rules.is_empty() {
            let _ = writeln!(out, "    rules: {{}},");
        } else {
            let _ = writeln!(out, "    rules: {{");
            for (key, rule) in &self.rules {
                let _ = writeln!(out, "        {}: (", ron_string(key));
                let _ = writeln!(out, "            rule_id: {},", ron_string(&rule.rule_id));
                let _ = writeln!(out, "            kind: {},", rule.kind.as_str());
                let _ = writeln!(out, "            severity: {},", rule.severity.as_str());
                let _ = writeln!(out, "            enabled: {},", rule.enabled);
                write_ron_str_set(
                    &mut out,
                    "            ",
                    "target_locales",
                    &rule.target_locales,
                );
                write_ron_str_set(&mut out, "            ", "domain_tags", &rule.domain_tags);
                let _ = writeln!(
                    out,
                    "            description: {},",
                    ron_string(&rule.description)
                );
                let _ = writeln!(out, "        ),");
            }
            let _ = writeln!(out, "    }},");
        }

        let _ = writeln!(out, "    compliance_review: (");
        let _ = writeln!(
            out,
            "        reviewer_id: {},",
            ron_string(&self.compliance_review.reviewer_id)
        );
        let _ = writeln!(
            out,
            "        review_epoch: {},",
            self.compliance_review.review_epoch
        );
        let _ = writeln!(
            out,
            "        verdict: {},",
            self.compliance_review.verdict.as_str()
        );
        let _ = writeln!(
            out,
            "        info_count: {},",
            self.compliance_review.info_count
        );
        let _ = writeln!(
            out,
            "        warning_count: {},",
            self.compliance_review.warning_count
        );
        let _ = writeln!(
            out,
            "        error_count: {},",
            self.compliance_review.error_count
        );
        let _ = writeln!(
            out,
            "        blocking_count: {},",
            self.compliance_review.blocking_count
        );
        if self.compliance_review.findings.is_empty() {
            let _ = writeln!(out, "        findings: [],");
        } else {
            let _ = writeln!(out, "        findings: [");
            for finding in &self.compliance_review.findings {
                let _ = writeln!(out, "            {},", ron_string(finding));
            }
            let _ = writeln!(out, "        ],");
        }
        let _ = writeln!(out, "    ),");

        write_ron_str_set(&mut out, "    ", "tags", &self.tags);
        if self.metadata.is_empty() {
            let _ = writeln!(out, "    metadata: {{}},");
        } else {
            let _ = writeln!(out, "    metadata: {{");
            for (k, v) in &self.metadata {
                let _ = writeln!(out, "        {}: {},", ron_string(k), ron_string(v));
            }
            let _ = writeln!(out, "    }},");
        }
        let _ = writeln!(
            out,
            "    payload_blake3_hex: {},",
            ron_string(&self.payload_blake3_hex)
        );
        let _ = writeln!(
            out,
            "    content_blake3_hex: {},",
            ron_string(&self.content_blake3_hex)
        );
        out.push_str(")\n");
        out
    }

    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        let mut terms_obj = BTreeMap::new();
        for (key, term) in &self.terms {
            terms_obj.insert(key.clone(), term_entry_to_json(term));
        }

        let mut rules_obj = BTreeMap::new();
        for (key, rule) in &self.rules {
            rules_obj.insert(key.clone(), consistency_rule_to_json(rule));
        }

        let mut review_obj = BTreeMap::new();
        review_obj.insert(
            "blocking_count".to_owned(),
            JsonValue::U64(u64::from(self.compliance_review.blocking_count)),
        );
        review_obj.insert(
            "error_count".to_owned(),
            JsonValue::U64(u64::from(self.compliance_review.error_count)),
        );
        review_obj.insert(
            "findings".to_owned(),
            JsonValue::Array(
                self.compliance_review
                    .findings
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        review_obj.insert(
            "info_count".to_owned(),
            JsonValue::U64(u64::from(self.compliance_review.info_count)),
        );
        review_obj.insert(
            "review_epoch".to_owned(),
            JsonValue::U64(self.compliance_review.review_epoch),
        );
        review_obj.insert(
            "reviewer_id".to_owned(),
            JsonValue::String(self.compliance_review.reviewer_id.clone()),
        );
        review_obj.insert(
            "verdict".to_owned(),
            JsonValue::String(self.compliance_review.verdict.as_str().to_owned()),
        );
        review_obj.insert(
            "warning_count".to_owned(),
            JsonValue::U64(u64::from(self.compliance_review.warning_count)),
        );

        let mut meta_obj = BTreeMap::new();
        for (k, v) in &self.metadata {
            meta_obj.insert(k.clone(), JsonValue::String(v.clone()));
        }

        let mut root = BTreeMap::new();
        root.insert(
            "base_locale".to_owned(),
            JsonValue::String(self.base_locale.clone()),
        );
        root.insert(
            "compliance_review".to_owned(),
            JsonValue::Object(review_obj),
        );
        root.insert(
            "content_blake3_hex".to_owned(),
            JsonValue::String(self.content_blake3_hex.clone()),
        );
        root.insert(
            "glossary_id".to_owned(),
            JsonValue::String(self.glossary_id.clone()),
        );
        root.insert("metadata".to_owned(), JsonValue::Object(meta_obj));
        root.insert(
            "payload_blake3_hex".to_owned(),
            JsonValue::String(self.payload_blake3_hex.clone()),
        );
        root.insert("rules".to_owned(), JsonValue::Object(rules_obj));
        root.insert(
            "schema_version".to_owned(),
            JsonValue::U64(u64::from(self.schema_version)),
        );
        root.insert("snapshot_seq".to_owned(), JsonValue::U64(self.snapshot_seq));
        root.insert(
            "tags".to_owned(),
            JsonValue::Array(self.tags.iter().cloned().map(JsonValue::String).collect()),
        );
        root.insert("terms".to_owned(), JsonValue::Object(terms_obj));
        JsonValue::Object(root).to_pretty_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermSnapshotSummary {
    pub snapshot_seq: u64,
    pub glossary_id: String,
    pub base_locale: String,
    pub term_count: usize,
    pub rule_count: usize,
    pub enabled_rule_count: usize,
    pub verdict: I18nGlossaryComplianceVerdict,
    pub publishable: bool,
    pub info_count: u32,
    pub warning_count: u32,
    pub error_count: u32,
    pub blocking_count: u32,
    pub finding_count: usize,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermDiff {
    pub term_id: String,
    pub kind: I18nGlossaryDiffKind,
    pub before: Option<I18nGlossaryTermEntry>,
    pub after: Option<I18nGlossaryTermEntry>,
    pub added_locales: BTreeSet<String>,
    pub removed_locales: BTreeSet<String>,
    pub modified_locales: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryRuleDiff {
    pub rule_id: String,
    pub kind: I18nGlossaryDiffKind,
    pub before: Option<I18nGlossaryConsistencyRule>,
    pub after: Option<I18nGlossaryConsistencyRule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermSnapshotDiff {
    pub from_seq: u64,
    pub to_seq: u64,
    pub from_glossary_id: String,
    pub to_glossary_id: String,
    pub from_payload_blake3_hex: String,
    pub to_payload_blake3_hex: String,
    pub from_verdict: I18nGlossaryComplianceVerdict,
    pub to_verdict: I18nGlossaryComplianceVerdict,
    pub added_term_count: usize,
    pub removed_term_count: usize,
    pub modified_term_count: usize,
    pub unchanged_term_count: usize,
    pub added_rule_count: usize,
    pub removed_rule_count: usize,
    pub modified_rule_count: usize,
    pub unchanged_rule_count: usize,
    pub term_diffs: Vec<I18nGlossaryTermDiff>,
    pub rule_diffs: Vec<I18nGlossaryRuleDiff>,
    pub diff_blake3_hex: String,
}

impl I18nGlossaryTermSnapshotDiff {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.term_diffs.is_empty()
            && self.rule_diffs.is_empty()
            && self.from_verdict == self.to_verdict
    }

    #[must_use]
    pub fn has_verdict_regression(&self) -> bool {
        self.to_verdict > self.from_verdict
            || (self.from_verdict.is_publishable() && !self.to_verdict.is_publishable())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermStoreHistoryItem {
    pub file_name: String,
    pub file_seq: u64,
    pub valid: bool,
    pub summary: Option<I18nGlossaryTermSnapshotSummary>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermStoreInspectOptions {
    pub store_dir: PathBuf,
    pub format: I18nGlossaryTermStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermStoreInspectReport {
    pub store_dir: String,
    pub integrity_status: I18nGlossaryTermStoreIntegrityStatus,
    pub active_present: bool,
    pub active_valid: bool,
    pub active_summary: Option<I18nGlossaryTermSnapshotSummary>,
    pub active_error: Option<String>,
    pub backup_present: bool,
    pub backup_valid: bool,
    pub backup_error: Option<String>,
    pub history_items: Vec<I18nGlossaryTermStoreHistoryItem>,
    pub valid_history_count: usize,
    pub corrupted_history_count: usize,
    pub quarantine_files: Vec<String>,
    pub residual_tmp_files: Vec<String>,
    pub issues: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermStoreVerifyOptions {
    pub store_dir: PathBuf,
    pub strict: bool,
    pub target_seq: Option<u64>,
    pub format: I18nGlossaryTermStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermStoreVerifyReport {
    pub store_dir: String,
    pub strict: bool,
    pub target_seq: Option<u64>,
    pub verified: bool,
    pub checked_file_count: usize,
    pub valid_file_count: usize,
    pub failed_file_count: usize,
    pub quarantine_file_count: usize,
    pub residual_tmp_count: usize,
    pub issues: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermStoreDiffOptions {
    pub store_dir: PathBuf,
    pub from_seq: u64,
    pub to_seq: u64,
    pub fail_on_change: bool,
    pub fail_on_verdict_regression: bool,
    pub format: I18nGlossaryTermStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermStoreDiffReport {
    pub store_dir: String,
    pub fail_on_change: bool,
    pub fail_on_verdict_regression: bool,
    pub changed: bool,
    pub verdict_regressed: bool,
    pub diff: I18nGlossaryTermSnapshotDiff,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermStoreAuditTransition {
    pub from_seq: u64,
    pub to_seq: u64,
    pub from_glossary_id: String,
    pub to_glossary_id: String,
    pub from_verdict: I18nGlossaryComplianceVerdict,
    pub to_verdict: I18nGlossaryComplianceVerdict,
    pub added_term_count: usize,
    pub removed_term_count: usize,
    pub modified_term_count: usize,
    pub added_rule_count: usize,
    pub removed_rule_count: usize,
    pub modified_rule_count: usize,
    pub verdict_regressed: bool,
    pub diff_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermStoreAuditOptions {
    pub store_dir: PathBuf,
    pub require_publishable: bool,
    pub fail_on_rejected: bool,
    pub fail_on_warnings: bool,
    pub max_findings: Option<usize>,
    pub format: I18nGlossaryTermStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermStoreAuditReport {
    pub store_dir: String,
    pub integrity_status: I18nGlossaryTermStoreIntegrityStatus,
    pub require_publishable: bool,
    pub fail_on_rejected: bool,
    pub fail_on_warnings: bool,
    pub max_findings: Option<usize>,
    pub policy_gate_passed: bool,
    pub active_summary: Option<I18nGlossaryTermSnapshotSummary>,
    pub total_history_count: usize,
    pub valid_history_count: usize,
    pub corrupted_history_count: usize,
    pub quarantine_file_count: usize,
    pub transitions: Vec<I18nGlossaryTermStoreAuditTransition>,
    pub gate_violations: Vec<String>,
    pub issues: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermStorePruneOptions {
    pub store_dir: PathBuf,
    pub max_history: usize,
    pub max_quarantine: usize,
    pub clean_tmp: bool,
    pub dry_run: bool,
    pub format: I18nGlossaryTermStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermStorePruneReport {
    pub store_dir: String,
    pub dry_run: bool,
    pub max_history: usize,
    pub max_quarantine: usize,
    pub clean_tmp: bool,
    pub protected_active_seq: Option<u64>,
    pub pruned_history_files: Vec<String>,
    pub retained_history_count: usize,
    pub pruned_quarantine_files: Vec<String>,
    pub retained_quarantine_count: usize,
    pub cleaned_tmp_files: Vec<String>,
    pub report_blake3_hex: String,
}

#[must_use]
pub fn i18n_glossary_term_store_usage_text() -> String {
    [
        "unbound-engine-hub i18n-glossary-term-store - offline verification, diff, compliance audit, and retention pruning for atomic i18n glossary term stores",
        "",
        "USAGE:",
        "  unbound-engine-hub i18n-glossary-term-store inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-glossary-term-store verify (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-glossary-term-store diff (<store_dir> | --store <store_dir>) --from <seq> --to <seq> [--fail-on-change] [--fail-on-verdict-regression] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-glossary-term-store audit (<store_dir> | --store <store_dir>) [--require-publishable] [--fail-on-rejected] [--fail-on-warnings] [--max-findings <usize>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-glossary-term-store prune (<store_dir> | --store <store_dir>) [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
    ]
    .join("\n")
}

#[must_use]
pub fn i18n_glossary_term_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}{I18N_GLOSSARY_TERM_FILE_EXTENSION}")
}

#[must_use]
pub fn parse_i18n_glossary_term_history_sequence(file_name: &str) -> Option<u64> {
    let rest = file_name.strip_prefix("seq_")?;
    let digits = rest.strip_suffix(I18N_GLOSSARY_TERM_FILE_EXTENSION)?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seq = digits.parse::<u64>().ok()?;
    (seq > 0).then_some(seq)
}

pub fn validate_i18n_glossary_identifier(field: &'static str, raw: &str) -> Result<(), String> {
    let len = raw.len();
    if !(IDENTIFIER_MIN_LEN..=IDENTIFIER_MAX_LEN).contains(&len) {
        return Err(format!(
            "invalid identifier `{raw}` in `{field}`: length must be in {IDENTIFIER_MIN_LEN}..={IDENTIFIER_MAX_LEN}"
        ));
    }
    let bytes = raw.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(format!(
            "invalid identifier `{raw}` in `{field}`: must start with `[a-z0-9]`"
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid identifier `{raw}` in `{field}`: must contain only `[a-z0-9._-]`"
        ));
    }
    Ok(())
}

pub fn save_i18n_glossary_term_snapshot(
    root_or_store_dir: &Path,
    snapshot: &I18nGlossaryTermSnapshot,
    max_history: usize,
) -> Result<PathBuf, String> {
    if max_history == 0 || max_history > I18N_GLOSSARY_TERM_MAX_HISTORY_LIMIT {
        return Err(format!(
            "max_history must be in 1..={I18N_GLOSSARY_TERM_MAX_HISTORY_LIMIT}, got {max_history}"
        ));
    }
    snapshot.validate()?;
    let store_dir = resolve_store_dir(root_or_store_dir);
    let history_dir = store_dir.join(I18N_GLOSSARY_TERM_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(I18N_GLOSSARY_TERM_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&history_dir).map_err(|e| {
        format!(
            "failed to create `{}`: {e}",
            normalize_display_path(&history_dir)
        )
    })?;
    fs::create_dir_all(&quarantine_dir).map_err(|e| {
        format!(
            "failed to create `{}`: {e}",
            normalize_display_path(&quarantine_dir)
        )
    })?;

    let encoded = snapshot.to_canonical_ron();
    let active_path = store_dir.join(I18N_GLOSSARY_TERM_ACTIVE_FILE_NAME);
    let backup_path = store_dir.join(format!(
        "{I18N_GLOSSARY_TERM_ACTIVE_FILE_NAME}{I18N_GLOSSARY_TERM_BACKUP_SUFFIX}"
    ));
    if active_path.exists() {
        let prev = fs::read_to_string(&active_path).map_err(|e| {
            format!(
                "failed to read previous active snapshot `{}`: {e}",
                normalize_display_path(&active_path)
            )
        })?;
        write_file_atomic(&backup_path, prev.as_bytes())?;
    }

    let history_path =
        history_dir.join(i18n_glossary_term_history_file_name(snapshot.snapshot_seq));
    write_file_atomic(&history_path, encoded.as_bytes())?;
    write_file_atomic(&active_path, encoded.as_bytes())?;

    let mut history_files = list_history_entries(&history_dir)?;
    if history_files.len() > max_history {
        history_files.sort_by_key(|(seq, _)| *seq);
        let drop_count = history_files.len() - max_history;
        for (seq, path) in history_files.into_iter().take(drop_count) {
            if seq != snapshot.snapshot_seq {
                let _ = fs::remove_file(path);
            }
        }
    }
    Ok(store_dir)
}

pub fn run_i18n_glossary_term_store_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(store_failed_error(
            "I18N_GLOSSARY_TERM_STORE_MISSING_SUBCOMMAND",
            I18nGlossaryTermStoreOutputFormat::Text,
            &format!(
                "missing subcommand for `i18n-glossary-term-store` (expected `inspect`, `verify`, `diff`, `audit`, or `prune`)\n\n{}",
                i18n_glossary_term_store_usage_text()
            ),
        ));
    };

    match first {
        "help" | "--help" | "-h" => Ok(i18n_glossary_term_store_usage_text()),
        "inspect" => run_inspect_cli(&args[1..]),
        "verify" => run_verify_cli(&args[1..]),
        "diff" => run_diff_cli(&args[1..]),
        "audit" => run_audit_cli(&args[1..]),
        "prune" => run_prune_cli(&args[1..]),
        other => Err(store_failed_error(
            "I18N_GLOSSARY_TERM_STORE_UNKNOWN_SUBCOMMAND",
            detect_requested_format(&args[1..]),
            &format!(
                "unknown `i18n-glossary-term-store` subcommand `{other}` (expected `inspect`, `verify`, `diff`, `audit`, or `prune`)"
            ),
        )),
    }
}

pub fn inspect_i18n_glossary_term_store_cli(
    options: &I18nGlossaryTermStoreInspectOptions,
) -> Result<(I18nGlossaryTermStoreInspectReport, String), HubError> {
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "I18N_GLOSSARY_TERM_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let report = build_inspect_report(&store_dir).map_err(|msg| {
        store_failed_error("I18N_GLOSSARY_TERM_STORE_IO_ERROR", options.format, &msg)
    })?;
    let rendered = render_inspect_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "I18N_GLOSSARY_TERM_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if report.integrity_status == I18nGlossaryTermStoreIntegrityStatus::Corrupted {
        return Err(HubError::I18nGlossaryTermStoreCorrupted {
            code: "I18N_GLOSSARY_TERM_STORE_CORRUPTED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn verify_i18n_glossary_term_store_cli(
    options: &I18nGlossaryTermStoreVerifyOptions,
) -> Result<(I18nGlossaryTermStoreVerifyReport, String), HubError> {
    if options.target_seq == Some(0) {
        return Err(store_failed_error(
            "I18N_GLOSSARY_TERM_STORE_INVALID_SEQUENCE",
            options.format,
            "`--seq` must be >= 1",
        ));
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "I18N_GLOSSARY_TERM_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let (report, missing_target) =
        build_verify_report(&store_dir, options.strict, options.target_seq).map_err(|msg| {
            store_failed_error("I18N_GLOSSARY_TERM_STORE_IO_ERROR", options.format, &msg)
        })?;
    let rendered = render_verify_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "I18N_GLOSSARY_TERM_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if missing_target {
        return Err(HubError::I18nGlossaryTermStoreNotFound {
            code: "I18N_GLOSSARY_TERM_STORE_SEQ_NOT_FOUND",
            report: rendered,
        });
    }
    if !report.verified {
        return Err(HubError::I18nGlossaryTermStoreCorrupted {
            code: "I18N_GLOSSARY_TERM_STORE_VERIFY_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn diff_i18n_glossary_term_store_cli(
    options: &I18nGlossaryTermStoreDiffOptions,
) -> Result<(I18nGlossaryTermStoreDiffReport, String), HubError> {
    if options.from_seq == 0 || options.to_seq == 0 {
        return Err(store_failed_error(
            "I18N_GLOSSARY_TERM_STORE_INVALID_SEQUENCE",
            options.format,
            "diff requires --from and --to sequence numbers >= 1",
        ));
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "I18N_GLOSSARY_TERM_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let before = load_snapshot_for_seq(&store_dir, options.from_seq, options.format)?;
    let after = load_snapshot_for_seq(&store_dir, options.to_seq, options.format)?;
    let diff = compute_i18n_glossary_term_diff(&before, &after).map_err(|msg| {
        store_corrupted_error(
            "I18N_GLOSSARY_TERM_STORE_DIFF_INVALID",
            options.format,
            &msg,
        )
    })?;
    let changed = !diff.is_empty();
    let verdict_regressed = diff.has_verdict_regression();
    let mut report = I18nGlossaryTermStoreDiffReport {
        store_dir: normalize_display_path(&store_dir),
        fail_on_change: options.fail_on_change,
        fail_on_verdict_regression: options.fail_on_verdict_regression,
        changed,
        verdict_regressed,
        diff,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_diff_report_digest(&report);
    let rendered = render_diff_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "I18N_GLOSSARY_TERM_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if options.fail_on_change && report.changed {
        return Err(HubError::I18nGlossaryTermStoreCorrupted {
            code: "I18N_GLOSSARY_TERM_STORE_DIFF_CHANGED",
            report: rendered,
        });
    }
    if options.fail_on_verdict_regression && report.verdict_regressed {
        return Err(HubError::I18nGlossaryTermStoreCorrupted {
            code: "I18N_GLOSSARY_TERM_STORE_VERDICT_REGRESSION",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn audit_i18n_glossary_term_store_cli(
    options: &I18nGlossaryTermStoreAuditOptions,
) -> Result<(I18nGlossaryTermStoreAuditReport, String), HubError> {
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "I18N_GLOSSARY_TERM_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let report = build_audit_report(
        &store_dir,
        options.require_publishable,
        options.fail_on_rejected,
        options.fail_on_warnings,
        options.max_findings,
    )
    .map_err(|msg| store_failed_error("I18N_GLOSSARY_TERM_STORE_IO_ERROR", options.format, &msg))?;
    let rendered = render_audit_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "I18N_GLOSSARY_TERM_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    if report.integrity_status == I18nGlossaryTermStoreIntegrityStatus::Corrupted
        || !report.policy_gate_passed
    {
        return Err(HubError::I18nGlossaryTermStoreCorrupted {
            code: "I18N_GLOSSARY_TERM_STORE_AUDIT_BLOCKED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn prune_i18n_glossary_term_store_cli(
    options: &I18nGlossaryTermStorePruneOptions,
) -> Result<(I18nGlossaryTermStorePruneReport, String), HubError> {
    if options.max_history == 0 || options.max_history > I18N_GLOSSARY_TERM_MAX_HISTORY_LIMIT {
        return Err(store_failed_error(
            "I18N_GLOSSARY_TERM_STORE_INVALID_CONFIG",
            options.format,
            &format!(
                "--max-history must be in 1..={I18N_GLOSSARY_TERM_MAX_HISTORY_LIMIT}, got {}",
                options.max_history
            ),
        ));
    }
    if options.max_quarantine == 0
        || options.max_quarantine > I18N_GLOSSARY_TERM_MAX_QUARANTINE_LIMIT
    {
        return Err(store_failed_error(
            "I18N_GLOSSARY_TERM_STORE_INVALID_CONFIG",
            options.format,
            &format!(
                "--max-quarantine must be in 1..={I18N_GLOSSARY_TERM_MAX_QUARANTINE_LIMIT}, got {}",
                options.max_quarantine
            ),
        ));
    }

    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(store_not_found_error(
            "I18N_GLOSSARY_TERM_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }

    let report = execute_prune(&store_dir, options).map_err(|msg| {
        store_failed_error(
            "I18N_GLOSSARY_TERM_STORE_PRUNE_FAILED",
            options.format,
            &msg,
        )
    })?;
    let rendered = render_prune_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_report_file_atomic(out_path, &rendered).map_err(|msg| {
            store_failed_error(
                "I18N_GLOSSARY_TERM_STORE_OUT_WRITE_FAILED",
                options.format,
                &msg,
            )
        })?;
    }
    Ok((report, rendered))
}

pub fn compute_i18n_glossary_term_diff(
    before: &I18nGlossaryTermSnapshot,
    after: &I18nGlossaryTermSnapshot,
) -> Result<I18nGlossaryTermSnapshotDiff, String> {
    before.validate()?;
    after.validate()?;

    let mut all_term_ids: BTreeSet<&str> = BTreeSet::new();
    all_term_ids.extend(before.terms.keys().map(String::as_str));
    all_term_ids.extend(after.terms.keys().map(String::as_str));

    let mut term_diffs = Vec::new();
    let mut added_term_count = 0usize;
    let mut removed_term_count = 0usize;
    let mut modified_term_count = 0usize;
    let mut unchanged_term_count = 0usize;

    for term_id in all_term_ids {
        match (before.terms.get(term_id), after.terms.get(term_id)) {
            (None, Some(after_term)) => {
                added_term_count += 1;
                let added_locales = after_term.target_translations.keys().cloned().collect();
                term_diffs.push(I18nGlossaryTermDiff {
                    term_id: after_term.term_id.clone(),
                    kind: I18nGlossaryDiffKind::Added,
                    before: None,
                    after: Some(after_term.clone()),
                    added_locales,
                    removed_locales: BTreeSet::new(),
                    modified_locales: BTreeSet::new(),
                });
            }
            (Some(before_term), None) => {
                removed_term_count += 1;
                let removed_locales = before_term.target_translations.keys().cloned().collect();
                term_diffs.push(I18nGlossaryTermDiff {
                    term_id: before_term.term_id.clone(),
                    kind: I18nGlossaryDiffKind::Removed,
                    before: Some(before_term.clone()),
                    after: None,
                    added_locales: BTreeSet::new(),
                    removed_locales,
                    modified_locales: BTreeSet::new(),
                });
            }
            (Some(before_term), Some(after_term)) => {
                if before_term == after_term {
                    unchanged_term_count += 1;
                } else {
                    modified_term_count += 1;
                    let mut all_locales: BTreeSet<&str> = BTreeSet::new();
                    all_locales.extend(before_term.target_translations.keys().map(String::as_str));
                    all_locales.extend(after_term.target_translations.keys().map(String::as_str));

                    let mut added_locales = BTreeSet::new();
                    let mut removed_locales = BTreeSet::new();
                    let mut modified_locales = BTreeSet::new();
                    for loc in all_locales {
                        match (
                            before_term.target_translations.get(loc),
                            after_term.target_translations.get(loc),
                        ) {
                            (None, Some(_)) => {
                                added_locales.insert(loc.to_owned());
                            }
                            (Some(_), None) => {
                                removed_locales.insert(loc.to_owned());
                            }
                            (Some(b_tr), Some(a_tr)) if b_tr != a_tr => {
                                modified_locales.insert(loc.to_owned());
                            }
                            _ => {}
                        }
                    }

                    term_diffs.push(I18nGlossaryTermDiff {
                        term_id: before_term.term_id.clone(),
                        kind: I18nGlossaryDiffKind::Modified,
                        before: Some(before_term.clone()),
                        after: Some(after_term.clone()),
                        added_locales,
                        removed_locales,
                        modified_locales,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut all_rule_ids: BTreeSet<&str> = BTreeSet::new();
    all_rule_ids.extend(before.rules.keys().map(String::as_str));
    all_rule_ids.extend(after.rules.keys().map(String::as_str));

    let mut rule_diffs = Vec::new();
    let mut added_rule_count = 0usize;
    let mut removed_rule_count = 0usize;
    let mut modified_rule_count = 0usize;
    let mut unchanged_rule_count = 0usize;

    for rule_id in all_rule_ids {
        match (before.rules.get(rule_id), after.rules.get(rule_id)) {
            (None, Some(after_rule)) => {
                added_rule_count += 1;
                rule_diffs.push(I18nGlossaryRuleDiff {
                    rule_id: after_rule.rule_id.clone(),
                    kind: I18nGlossaryDiffKind::Added,
                    before: None,
                    after: Some(after_rule.clone()),
                });
            }
            (Some(before_rule), None) => {
                removed_rule_count += 1;
                rule_diffs.push(I18nGlossaryRuleDiff {
                    rule_id: before_rule.rule_id.clone(),
                    kind: I18nGlossaryDiffKind::Removed,
                    before: Some(before_rule.clone()),
                    after: None,
                });
            }
            (Some(before_rule), Some(after_rule)) => {
                if before_rule == after_rule {
                    unchanged_rule_count += 1;
                } else {
                    modified_rule_count += 1;
                    rule_diffs.push(I18nGlossaryRuleDiff {
                        rule_id: before_rule.rule_id.clone(),
                        kind: I18nGlossaryDiffKind::Modified,
                        before: Some(before_rule.clone()),
                        after: Some(after_rule.clone()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_GLOSSARY_TERM_DIFF_DIGEST_DOMAIN);
    hasher.write_bytes(&before.snapshot_seq.to_le_bytes());
    hasher.write_bytes(&after.snapshot_seq.to_le_bytes());
    hash_str(&mut hasher, &before.glossary_id);
    hash_str(&mut hasher, &after.glossary_id);
    hash_str(&mut hasher, &before.payload_blake3_hex);
    hash_str(&mut hasher, &after.payload_blake3_hex);
    hasher.write_bytes(&[before.compliance_review.verdict.digest_tag()]);
    hasher.write_bytes(&[after.compliance_review.verdict.digest_tag()]);
    hash_len(&mut hasher, added_term_count);
    hash_len(&mut hasher, removed_term_count);
    hash_len(&mut hasher, modified_term_count);
    hash_len(&mut hasher, unchanged_term_count);
    hash_len(&mut hasher, added_rule_count);
    hash_len(&mut hasher, removed_rule_count);
    hash_len(&mut hasher, modified_rule_count);
    hash_len(&mut hasher, unchanged_rule_count);

    hash_len(&mut hasher, term_diffs.len());
    for item in &term_diffs {
        hash_str(&mut hasher, &item.term_id);
        hasher.write_bytes(&[item.kind.digest_tag()]);
        match &item.before {
            Some(term) => {
                hasher.write_bytes(&[1]);
                hash_term_entry(&mut hasher, term);
            }
            None => hasher.write_bytes(&[0]),
        }
        match &item.after {
            Some(term) => {
                hasher.write_bytes(&[1]);
                hash_term_entry(&mut hasher, term);
            }
            None => hasher.write_bytes(&[0]),
        }
        hash_str_set(&mut hasher, &item.added_locales);
        hash_str_set(&mut hasher, &item.removed_locales);
        hash_str_set(&mut hasher, &item.modified_locales);
    }

    hash_len(&mut hasher, rule_diffs.len());
    for item in &rule_diffs {
        hash_str(&mut hasher, &item.rule_id);
        hasher.write_bytes(&[item.kind.digest_tag()]);
        match &item.before {
            Some(rule) => {
                hasher.write_bytes(&[1]);
                hash_consistency_rule(&mut hasher, rule);
            }
            None => hasher.write_bytes(&[0]),
        }
        match &item.after {
            Some(rule) => {
                hasher.write_bytes(&[1]);
                hash_consistency_rule(&mut hasher, rule);
            }
            None => hasher.write_bytes(&[0]),
        }
    }
    let diff_blake3_hex = hash_to_hex(&hasher.finalize());

    Ok(I18nGlossaryTermSnapshotDiff {
        from_seq: before.snapshot_seq,
        to_seq: after.snapshot_seq,
        from_glossary_id: before.glossary_id.clone(),
        to_glossary_id: after.glossary_id.clone(),
        from_payload_blake3_hex: before.payload_blake3_hex.clone(),
        to_payload_blake3_hex: after.payload_blake3_hex.clone(),
        from_verdict: before.compliance_review.verdict,
        to_verdict: after.compliance_review.verdict,
        added_term_count,
        removed_term_count,
        modified_term_count,
        unchanged_term_count,
        added_rule_count,
        removed_rule_count,
        modified_rule_count,
        unchanged_rule_count,
        term_diffs,
        rule_diffs,
        diff_blake3_hex,
    })
}

pub fn parse_i18n_glossary_term_snapshot_str(
    input: &str,
) -> Result<I18nGlossaryTermSnapshot, String> {
    if input.len() > I18N_GLOSSARY_TERM_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "snapshot payload size {} exceeds limit {I18N_GLOSSARY_TERM_MAX_PAYLOAD_BYTES}",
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
    let mut format = I18nGlossaryTermStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(i18n_glossary_term_store_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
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
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
                        format,
                        "missing value after `--format`",
                    )
                })?;
                format = I18nGlossaryTermStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error("I18N_GLOSSARY_TERM_STORE_INVALID_FORMAT", format, &msg)
                })?;
            }
            "--json" => format = I18nGlossaryTermStoreOutputFormat::Json,
            "--ron" => format = I18nGlossaryTermStoreOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
                        format,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(store_failed_error(
                    "I18N_GLOSSARY_TERM_STORE_UNKNOWN_FLAG",
                    format,
                    &format!("unknown flag `{other}` for `i18n-glossary-term-store inspect`"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_UNEXPECTED_ARG",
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
            "I18N_GLOSSARY_TERM_STORE_MISSING_STORE",
            format,
            "missing required store directory path (pass `<store_dir>` or `--store <store_dir>`)",
        )
    })?;
    let (_, rendered) =
        inspect_i18n_glossary_term_store_cli(&I18nGlossaryTermStoreInspectOptions {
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
    let mut format = I18nGlossaryTermStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(i18n_glossary_term_store_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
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
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
                        format,
                        "missing value after `--seq`",
                    )
                })?;
                let parsed = value.parse::<u64>().map_err(|_| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_INVALID_SEQUENCE",
                        format,
                        &format!("invalid `--seq` value `{value}` (expected integer >= 1)"),
                    )
                })?;
                if parsed == 0 {
                    return Err(store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_INVALID_SEQUENCE",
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
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
                        format,
                        "missing value after `--format`",
                    )
                })?;
                format = I18nGlossaryTermStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error("I18N_GLOSSARY_TERM_STORE_INVALID_FORMAT", format, &msg)
                })?;
            }
            "--json" => format = I18nGlossaryTermStoreOutputFormat::Json,
            "--ron" => format = I18nGlossaryTermStoreOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
                        format,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(store_failed_error(
                    "I18N_GLOSSARY_TERM_STORE_UNKNOWN_FLAG",
                    format,
                    &format!("unknown flag `{other}` for `i18n-glossary-term-store verify`"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_UNEXPECTED_ARG",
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
            "I18N_GLOSSARY_TERM_STORE_MISSING_STORE",
            format,
            "missing required store directory path (pass `<store_dir>` or `--store <store_dir>`)",
        )
    })?;
    let (_, rendered) = verify_i18n_glossary_term_store_cli(&I18nGlossaryTermStoreVerifyOptions {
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
    let mut fail_on_verdict_regression = false;
    let mut format = I18nGlossaryTermStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(i18n_glossary_term_store_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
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
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
                        format,
                        "missing value after `--from`",
                    )
                })?;
                let parsed = value.parse::<u64>().map_err(|_| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_INVALID_SEQUENCE",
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
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
                        format,
                        "missing value after `--to`",
                    )
                })?;
                let parsed = value.parse::<u64>().map_err(|_| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_INVALID_SEQUENCE",
                        format,
                        &format!("invalid `--to` value `{value}` (expected integer >= 1)"),
                    )
                })?;
                to_seq = Some(parsed);
            }
            "--fail-on-change" => fail_on_change = true,
            "--fail-on-verdict-regression" => fail_on_verdict_regression = true,
            "--format" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
                        format,
                        "missing value after `--format`",
                    )
                })?;
                format = I18nGlossaryTermStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error("I18N_GLOSSARY_TERM_STORE_INVALID_FORMAT", format, &msg)
                })?;
            }
            "--json" => format = I18nGlossaryTermStoreOutputFormat::Json,
            "--ron" => format = I18nGlossaryTermStoreOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
                        format,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(store_failed_error(
                    "I18N_GLOSSARY_TERM_STORE_UNKNOWN_FLAG",
                    format,
                    &format!("unknown flag `{other}` for `i18n-glossary-term-store diff`"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_UNEXPECTED_ARG",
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
            "I18N_GLOSSARY_TERM_STORE_MISSING_STORE",
            format,
            "missing required store directory path (pass `<store_dir>` or `--store <store_dir>`)",
        )
    })?;
    let from_seq = from_seq.ok_or_else(|| {
        store_failed_error(
            "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
            format,
            "missing required `--from <seq>` argument",
        )
    })?;
    let to_seq = to_seq.ok_or_else(|| {
        store_failed_error(
            "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
            format,
            "missing required `--to <seq>` argument",
        )
    })?;
    let (_, rendered) = diff_i18n_glossary_term_store_cli(&I18nGlossaryTermStoreDiffOptions {
        store_dir,
        from_seq,
        to_seq,
        fail_on_change,
        fail_on_verdict_regression,
        format,
        out_path,
    })?;
    Ok(rendered)
}

fn run_audit_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut require_publishable = false;
    let mut fail_on_rejected = false;
    let mut fail_on_warnings = false;
    let mut max_findings: Option<usize> = None;
    let mut format = I18nGlossaryTermStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(i18n_glossary_term_store_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
                        format,
                        "missing value after `--store`",
                    )
                })?;
                store_dir = Some(PathBuf::from(value));
            }
            "--require-publishable" => require_publishable = true,
            "--fail-on-rejected" => fail_on_rejected = true,
            "--fail-on-warnings" => fail_on_warnings = true,
            "--max-findings" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
                        format,
                        "missing value after `--max-findings`",
                    )
                })?;
                let parsed = value.parse::<usize>().map_err(|_| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_INVALID_CONFIG",
                        format,
                        &format!("invalid `--max-findings` value `{value}`"),
                    )
                })?;
                max_findings = Some(parsed);
            }
            "--format" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
                        format,
                        "missing value after `--format`",
                    )
                })?;
                format = I18nGlossaryTermStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error("I18N_GLOSSARY_TERM_STORE_INVALID_FORMAT", format, &msg)
                })?;
            }
            "--json" => format = I18nGlossaryTermStoreOutputFormat::Json,
            "--ron" => format = I18nGlossaryTermStoreOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
                        format,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(store_failed_error(
                    "I18N_GLOSSARY_TERM_STORE_UNKNOWN_FLAG",
                    format,
                    &format!("unknown flag `{other}` for `i18n-glossary-term-store audit`"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_UNEXPECTED_ARG",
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
            "I18N_GLOSSARY_TERM_STORE_MISSING_STORE",
            format,
            "missing required store directory path (pass `<store_dir>` or `--store <store_dir>`)",
        )
    })?;
    let (_, rendered) = audit_i18n_glossary_term_store_cli(&I18nGlossaryTermStoreAuditOptions {
        store_dir,
        require_publishable,
        fail_on_rejected,
        fail_on_warnings,
        max_findings,
        format,
        out_path,
    })?;
    Ok(rendered)
}

fn run_prune_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut max_history = I18N_GLOSSARY_TERM_DEFAULT_MAX_HISTORY;
    let mut max_quarantine = I18N_GLOSSARY_TERM_DEFAULT_MAX_QUARANTINE;
    let mut clean_tmp = false;
    let mut dry_run = false;
    let mut format = I18nGlossaryTermStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(i18n_glossary_term_store_usage_text()),
            "--store" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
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
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
                        format,
                        "missing value after `--max-history`",
                    )
                })?;
                max_history = value.parse::<usize>().map_err(|_| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_INVALID_CONFIG",
                        format,
                        &format!("invalid `--max-history` value `{value}`"),
                    )
                })?;
            }
            "--max-quarantine" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
                        format,
                        "missing value after `--max-quarantine`",
                    )
                })?;
                max_quarantine = value.parse::<usize>().map_err(|_| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_INVALID_CONFIG",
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
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
                        format,
                        "missing value after `--format`",
                    )
                })?;
                format = I18nGlossaryTermStoreOutputFormat::parse(value).map_err(|msg| {
                    store_failed_error("I18N_GLOSSARY_TERM_STORE_INVALID_FORMAT", format, &msg)
                })?;
            }
            "--json" => format = I18nGlossaryTermStoreOutputFormat::Json,
            "--ron" => format = I18nGlossaryTermStoreOutputFormat::Ron,
            "--out" => {
                idx += 1;
                let value = args.get(idx).ok_or_else(|| {
                    store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_MISSING_ARG",
                        format,
                        "missing value after `--out`",
                    )
                })?;
                out_path = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(store_failed_error(
                    "I18N_GLOSSARY_TERM_STORE_UNKNOWN_FLAG",
                    format,
                    &format!("unknown flag `{other}` for `i18n-glossary-term-store prune`"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(store_failed_error(
                        "I18N_GLOSSARY_TERM_STORE_UNEXPECTED_ARG",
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
            "I18N_GLOSSARY_TERM_STORE_MISSING_STORE",
            format,
            "missing required store directory path (pass `<store_dir>` or `--store <store_dir>`)",
        )
    })?;
    let (_, rendered) = prune_i18n_glossary_term_store_cli(&I18nGlossaryTermStorePruneOptions {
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

fn build_inspect_report(store_dir: &Path) -> Result<I18nGlossaryTermStoreInspectReport, String> {
    let active_path = store_dir.join(I18N_GLOSSARY_TERM_ACTIVE_FILE_NAME);
    let backup_path = store_dir.join(format!(
        "{I18N_GLOSSARY_TERM_ACTIVE_FILE_NAME}{I18N_GLOSSARY_TERM_BACKUP_SUFFIX}"
    ));
    let history_dir = store_dir.join(I18N_GLOSSARY_TERM_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(I18N_GLOSSARY_TERM_QUARANTINE_DIR_NAME);

    let mut issues = Vec::new();
    let active_present = active_path.is_file();
    let mut active_valid = false;
    let mut active_summary = None;
    let mut active_error = None;
    if active_present {
        match read_and_validate_snapshot_file(&active_path) {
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

    let backup_present = backup_path.is_file();
    let mut backup_valid = false;
    let mut backup_error = None;
    if backup_present {
        match read_and_validate_snapshot_file(&backup_path) {
            Ok(_) => backup_valid = true,
            Err(err) => {
                issues.push(format!("backup snapshot invalid: {err}"));
                backup_error = Some(err);
            }
        }
    }

    let mut history_items = Vec::new();
    let mut valid_history_count = 0usize;
    let mut corrupted_history_count = 0usize;
    if history_dir.is_dir() {
        for (seq, path) in list_history_entries(&history_dir)? {
            let file_name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_owned();
            match read_and_validate_snapshot_file(&path) {
                Ok(snap) => {
                    if snap.snapshot_seq != seq {
                        let msg = format!(
                            "history file `{file_name}` sequence mismatch: filename seq={seq}, snapshot_seq={}",
                            snap.snapshot_seq
                        );
                        issues.push(msg.clone());
                        corrupted_history_count += 1;
                        history_items.push(I18nGlossaryTermStoreHistoryItem {
                            file_name,
                            file_seq: seq,
                            valid: false,
                            summary: None,
                            error: Some(msg),
                        });
                    } else {
                        valid_history_count += 1;
                        history_items.push(I18nGlossaryTermStoreHistoryItem {
                            file_name,
                            file_seq: seq,
                            valid: true,
                            summary: Some(snap.summary()),
                            error: None,
                        });
                    }
                }
                Err(err) => {
                    issues.push(format!("history file `{file_name}` invalid: {err}"));
                    corrupted_history_count += 1;
                    history_items.push(I18nGlossaryTermStoreHistoryItem {
                        file_name,
                        file_seq: seq,
                        valid: false,
                        summary: None,
                        error: Some(err),
                    });
                }
            }
        }
    }

    let quarantine_files = list_quarantine_file_names(&quarantine_dir)?;
    let residual_tmp_files = collect_residual_tmp_files(store_dir)?;

    let integrity_status = if (active_present && !active_valid)
        || (backup_present && !backup_valid)
        || corrupted_history_count > 0
    {
        I18nGlossaryTermStoreIntegrityStatus::Corrupted
    } else if !active_present && valid_history_count == 0 {
        I18nGlossaryTermStoreIntegrityStatus::Empty
    } else {
        I18nGlossaryTermStoreIntegrityStatus::Healthy
    };

    let mut report = I18nGlossaryTermStoreInspectReport {
        store_dir: normalize_display_path(store_dir),
        integrity_status,
        active_present,
        active_valid,
        active_summary,
        active_error,
        backup_present,
        backup_valid,
        backup_error,
        history_items,
        valid_history_count,
        corrupted_history_count,
        quarantine_files,
        residual_tmp_files,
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
) -> Result<(I18nGlossaryTermStoreVerifyReport, bool), String> {
    let active_path = store_dir.join(I18N_GLOSSARY_TERM_ACTIVE_FILE_NAME);
    let backup_path = store_dir.join(format!(
        "{I18N_GLOSSARY_TERM_ACTIVE_FILE_NAME}{I18N_GLOSSARY_TERM_BACKUP_SUFFIX}"
    ));
    let history_dir = store_dir.join(I18N_GLOSSARY_TERM_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(I18N_GLOSSARY_TERM_QUARANTINE_DIR_NAME);

    let quarantine_files = list_quarantine_file_names(&quarantine_dir)?;
    let residual_tmp_files = collect_residual_tmp_files(store_dir)?;
    let mut checked_file_count = 0usize;
    let mut valid_file_count = 0usize;
    let mut failed_file_count = 0usize;
    let mut issues = Vec::new();
    let mut missing_target = false;

    if let Some(seq) = target_seq {
        let hist_path = history_dir.join(i18n_glossary_term_history_file_name(seq));
        let candidate = if hist_path.is_file() {
            Some(hist_path)
        } else if active_path.is_file() {
            match read_and_validate_snapshot_file(&active_path) {
                Ok(snap) if snap.snapshot_seq == seq => Some(active_path.clone()),
                _ => None,
            }
        } else {
            None
        };

        if let Some(path) = candidate {
            checked_file_count += 1;
            match read_and_validate_snapshot_file(&path) {
                Ok(snap) => {
                    if snap.snapshot_seq != seq {
                        failed_file_count += 1;
                        issues.push(format!(
                            "snapshot `{}` sequence mismatch: expected {seq}, found {}",
                            normalize_display_path(&path),
                            snap.snapshot_seq
                        ));
                    } else {
                        valid_file_count += 1;
                    }
                }
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!(
                        "snapshot `{}` invalid: {err}",
                        normalize_display_path(&path)
                    ));
                }
            }
        } else {
            missing_target = true;
            issues.push(format!("requested snapshot sequence {seq} not found"));
        }
    } else {
        if active_path.is_file() {
            checked_file_count += 1;
            match read_and_validate_snapshot_file(&active_path) {
                Ok(_) => valid_file_count += 1,
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("active snapshot invalid: {err}"));
                }
            }
        }
        if backup_path.is_file() {
            checked_file_count += 1;
            match read_and_validate_snapshot_file(&backup_path) {
                Ok(_) => valid_file_count += 1,
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("backup snapshot invalid: {err}"));
                }
            }
        }
        if history_dir.is_dir() {
            for (seq, path) in list_history_entries(&history_dir)? {
                checked_file_count += 1;
                let file_name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .to_owned();
                match read_and_validate_snapshot_file(&path) {
                    Ok(snap) => {
                        if snap.snapshot_seq != seq {
                            failed_file_count += 1;
                            issues.push(format!(
                                "history `{file_name}` sequence mismatch: filename seq={seq}, snapshot_seq={}",
                                snap.snapshot_seq
                            ));
                        } else {
                            valid_file_count += 1;
                        }
                    }
                    Err(err) => {
                        failed_file_count += 1;
                        issues.push(format!("history `{file_name}` invalid: {err}"));
                    }
                }
            }
        }
        if strict {
            if !quarantine_files.is_empty() {
                issues.push(format!(
                    "strict verification rejected {} quarantined file(s)",
                    quarantine_files.len()
                ));
            }
            if !residual_tmp_files.is_empty() {
                issues.push(format!(
                    "strict verification rejected {} residual temporary file(s)",
                    residual_tmp_files.len()
                ));
            }
        }
    }

    let verified = !missing_target && failed_file_count == 0 && issues.is_empty();
    let mut report = I18nGlossaryTermStoreVerifyReport {
        store_dir: normalize_display_path(store_dir),
        strict,
        target_seq,
        verified,
        checked_file_count,
        valid_file_count,
        failed_file_count,
        quarantine_file_count: quarantine_files.len(),
        residual_tmp_count: residual_tmp_files.len(),
        issues,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_verify_report_digest(&report);
    Ok((report, missing_target))
}

fn build_audit_report(
    store_dir: &Path,
    require_publishable: bool,
    fail_on_rejected: bool,
    fail_on_warnings: bool,
    max_findings: Option<usize>,
) -> Result<I18nGlossaryTermStoreAuditReport, String> {
    let inspect = build_inspect_report(store_dir)?;
    let history_dir = store_dir.join(I18N_GLOSSARY_TERM_HISTORY_DIR_NAME);
    let mut valid_snapshots = Vec::new();
    if history_dir.is_dir() {
        for (seq, path) in list_history_entries(&history_dir)? {
            if let Ok(snap) = read_and_validate_snapshot_file(&path)
                && snap.snapshot_seq == seq
            {
                valid_snapshots.push(snap);
            }
        }
    }
    valid_snapshots.sort_by_key(|snap| snap.snapshot_seq);

    let mut transitions = Vec::new();
    for pair in valid_snapshots.windows(2) {
        let diff = compute_i18n_glossary_term_diff(&pair[0], &pair[1])?;
        transitions.push(I18nGlossaryTermStoreAuditTransition {
            from_seq: diff.from_seq,
            to_seq: diff.to_seq,
            from_glossary_id: diff.from_glossary_id.clone(),
            to_glossary_id: diff.to_glossary_id.clone(),
            from_verdict: diff.from_verdict,
            to_verdict: diff.to_verdict,
            added_term_count: diff.added_term_count,
            removed_term_count: diff.removed_term_count,
            modified_term_count: diff.modified_term_count,
            added_rule_count: diff.added_rule_count,
            removed_rule_count: diff.removed_rule_count,
            modified_rule_count: diff.modified_rule_count,
            verdict_regressed: diff.has_verdict_regression(),
            diff_blake3_hex: diff.diff_blake3_hex,
        });
    }

    let mut gate_violations = Vec::new();
    if let Some(summary) = &inspect.active_summary {
        if require_publishable && !summary.publishable {
            gate_violations.push(format!(
                "active snapshot seq {} (`{}`) verdict `{}` is not publishable",
                summary.snapshot_seq,
                summary.glossary_id,
                summary.verdict.as_str()
            ));
        }
        if fail_on_rejected
            && (summary.verdict == I18nGlossaryComplianceVerdict::Rejected
                || summary.blocking_count > 0)
        {
            gate_violations.push(format!(
                "active snapshot seq {} (`{}`) is rejected (verdict=`{}`, blocking_count={})",
                summary.snapshot_seq,
                summary.glossary_id,
                summary.verdict.as_str(),
                summary.blocking_count
            ));
        }
        if fail_on_warnings
            && (summary.warning_count > 0
                || summary.error_count > 0
                || summary.blocking_count > 0
                || summary.verdict != I18nGlossaryComplianceVerdict::Compliant)
        {
            gate_violations.push(format!(
                "active snapshot seq {} (`{}`) has warnings/non-compliant verdict `{}` (warnings={}, errors={}, blocking={})",
                summary.snapshot_seq,
                summary.glossary_id,
                summary.verdict.as_str(),
                summary.warning_count,
                summary.error_count,
                summary.blocking_count
            ));
        }
        if let Some(limit) = max_findings
            && summary.finding_count > limit
        {
            gate_violations.push(format!(
                "active snapshot seq {} (`{}`) finding_count {} exceeds --max-findings {limit}",
                summary.snapshot_seq, summary.glossary_id, summary.finding_count
            ));
        }
    } else if require_publishable || fail_on_rejected || fail_on_warnings {
        gate_violations.push(String::from(
            "policy gate requires a valid active snapshot, but none is present",
        ));
    }

    let policy_gate_passed = inspect.integrity_status
        != I18nGlossaryTermStoreIntegrityStatus::Corrupted
        && gate_violations.is_empty();

    let mut report = I18nGlossaryTermStoreAuditReport {
        store_dir: inspect.store_dir,
        integrity_status: inspect.integrity_status,
        require_publishable,
        fail_on_rejected,
        fail_on_warnings,
        max_findings,
        policy_gate_passed,
        active_summary: inspect.active_summary,
        total_history_count: inspect.history_items.len(),
        valid_history_count: inspect.valid_history_count,
        corrupted_history_count: inspect.corrupted_history_count,
        quarantine_file_count: inspect.quarantine_files.len(),
        transitions,
        gate_violations,
        issues: inspect.issues,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_audit_report_digest(&report);
    Ok(report)
}

fn execute_prune(
    store_dir: &Path,
    options: &I18nGlossaryTermStorePruneOptions,
) -> Result<I18nGlossaryTermStorePruneReport, String> {
    let active_path = store_dir.join(I18N_GLOSSARY_TERM_ACTIVE_FILE_NAME);
    let history_dir = store_dir.join(I18N_GLOSSARY_TERM_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(I18N_GLOSSARY_TERM_QUARANTINE_DIR_NAME);

    let protected_active_seq = if active_path.is_file() {
        read_and_validate_snapshot_file(&active_path)
            .ok()
            .map(|snap| snap.snapshot_seq)
    } else {
        None
    };

    let mut pruned_history_files = Vec::new();
    let mut retained_history_count = 0usize;
    if history_dir.is_dir() {
        let mut entries = list_history_entries(&history_dir)?;
        entries.sort_by_key(|(seq, _)| *seq);
        if entries.len() > options.max_history {
            let to_drop = entries.len() - options.max_history;
            let mut dropped = 0usize;
            for (seq, path) in &entries {
                if dropped < to_drop && Some(*seq) != protected_active_seq {
                    let name = path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default()
                        .to_owned();
                    if !options.dry_run {
                        fs::remove_file(path).map_err(|e| {
                            format!(
                                "failed to remove history file `{}`: {e}",
                                normalize_display_path(path)
                            )
                        })?;
                    }
                    pruned_history_files.push(name);
                    dropped += 1;
                } else {
                    retained_history_count += 1;
                }
            }
        } else {
            retained_history_count = entries.len();
        }
    }

    let mut pruned_quarantine_files = Vec::new();
    let mut retained_quarantine_count = 0usize;
    if quarantine_dir.is_dir() {
        let mut q_entries = list_quarantine_entries(&quarantine_dir)?;
        q_entries.sort_by(|a, b| a.0.cmp(&b.0));
        if q_entries.len() > options.max_quarantine {
            let to_drop = q_entries.len() - options.max_quarantine;
            for (idx, (name, path)) in q_entries.into_iter().enumerate() {
                if idx < to_drop {
                    if !options.dry_run {
                        fs::remove_file(&path).map_err(|e| {
                            format!(
                                "failed to remove quarantine file `{}`: {e}",
                                normalize_display_path(&path)
                            )
                        })?;
                    }
                    pruned_quarantine_files.push(name);
                } else {
                    retained_quarantine_count += 1;
                }
            }
        } else {
            retained_quarantine_count = q_entries.len();
        }
    }

    let mut cleaned_tmp_files = Vec::new();
    if options.clean_tmp {
        for rel_or_abs in collect_residual_tmp_paths(store_dir)? {
            let display = normalize_display_path(&rel_or_abs);
            if !options.dry_run {
                fs::remove_file(&rel_or_abs)
                    .map_err(|e| format!("failed to remove temporary file `{display}`: {e}"))?;
            }
            cleaned_tmp_files.push(display);
        }
    }

    let mut report = I18nGlossaryTermStorePruneReport {
        store_dir: normalize_display_path(store_dir),
        dry_run: options.dry_run,
        max_history: options.max_history,
        max_quarantine: options.max_quarantine,
        clean_tmp: options.clean_tmp,
        protected_active_seq,
        pruned_history_files,
        retained_history_count,
        pruned_quarantine_files,
        retained_quarantine_count,
        cleaned_tmp_files,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_prune_report_digest(&report);
    Ok(report)
}

fn load_snapshot_for_seq(
    store_dir: &Path,
    seq: u64,
    format: I18nGlossaryTermStoreOutputFormat,
) -> Result<I18nGlossaryTermSnapshot, HubError> {
    let history_path = store_dir
        .join(I18N_GLOSSARY_TERM_HISTORY_DIR_NAME)
        .join(i18n_glossary_term_history_file_name(seq));
    if history_path.is_file() {
        let snap = read_and_validate_snapshot_file(&history_path).map_err(|msg| {
            store_corrupted_error("I18N_GLOSSARY_TERM_STORE_SNAPSHOT_CORRUPTED", format, &msg)
        })?;
        if snap.snapshot_seq != seq {
            return Err(store_corrupted_error(
                "I18N_GLOSSARY_TERM_STORE_SEQUENCE_MISMATCH",
                format,
                &format!(
                    "history snapshot `{}` has snapshot_seq {}, expected {seq}",
                    normalize_display_path(&history_path),
                    snap.snapshot_seq
                ),
            ));
        }
        return Ok(snap);
    }

    let active_path = store_dir.join(I18N_GLOSSARY_TERM_ACTIVE_FILE_NAME);
    if active_path.is_file()
        && let Ok(snap) = read_and_validate_snapshot_file(&active_path)
        && snap.snapshot_seq == seq
    {
        return Ok(snap);
    }

    Err(store_not_found_error(
        "I18N_GLOSSARY_TERM_STORE_SEQ_NOT_FOUND",
        format,
        &format!("snapshot sequence {seq} not found"),
    ))
}

fn resolve_store_dir(root_or_store_dir: &Path) -> PathBuf {
    let nested = root_or_store_dir.join(I18N_GLOSSARY_TERM_STORE_DIR_NAME);
    let direct_active = root_or_store_dir.join(I18N_GLOSSARY_TERM_ACTIVE_FILE_NAME);
    let direct_history = root_or_store_dir.join(I18N_GLOSSARY_TERM_HISTORY_DIR_NAME);
    if nested.is_dir() && !direct_active.exists() && !direct_history.is_dir() {
        nested
    } else {
        root_or_store_dir.to_path_buf()
    }
}

fn read_and_validate_snapshot_file(path: &Path) -> Result<I18nGlossaryTermSnapshot, String> {
    let meta = fs::metadata(path)
        .map_err(|e| format!("failed to stat `{}`: {e}", normalize_display_path(path)))?;
    if meta.len() > I18N_GLOSSARY_TERM_MAX_PAYLOAD_BYTES as u64 {
        return Err(format!(
            "snapshot `{}` size {} exceeds limit {I18N_GLOSSARY_TERM_MAX_PAYLOAD_BYTES}",
            normalize_display_path(path),
            meta.len()
        ));
    }
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read `{}`: {e}", normalize_display_path(path)))?;
    parse_i18n_glossary_term_snapshot_str(&text)
}

fn list_history_entries(history_dir: &Path) -> Result<Vec<(u64, PathBuf)>, String> {
    let mut items = Vec::new();
    let entries = fs::read_dir(history_dir).map_err(|e| {
        format!(
            "failed to read history directory `{}`: {e}",
            normalize_display_path(history_dir)
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read history dir entry: {e}"))?;
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|s| s.to_str())
            && let Some(seq) = parse_i18n_glossary_term_history_sequence(name)
        {
            items.push((seq, path));
        }
    }
    items.sort_by_key(|(seq, _)| *seq);
    Ok(items)
}

fn list_quarantine_entries(quarantine_dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    if !quarantine_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let entries = fs::read_dir(quarantine_dir).map_err(|e| {
        format!(
            "failed to read quarantine directory `{}`: {e}",
            normalize_display_path(quarantine_dir)
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read quarantine dir entry: {e}"))?;
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|s| s.to_str())
            && name.ends_with(I18N_GLOSSARY_TERM_QUARANTINE_SUFFIX)
        {
            items.push((name.to_owned(), path));
        }
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(items)
}

fn list_quarantine_file_names(quarantine_dir: &Path) -> Result<Vec<String>, String> {
    Ok(list_quarantine_entries(quarantine_dir)?
        .into_iter()
        .map(|(name, _)| name)
        .collect())
}

fn collect_residual_tmp_paths(store_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut dirs = vec![store_dir.to_path_buf()];
    let history_dir = store_dir.join(I18N_GLOSSARY_TERM_HISTORY_DIR_NAME);
    if history_dir.is_dir() {
        dirs.push(history_dir);
    }
    let quarantine_dir = store_dir.join(I18N_GLOSSARY_TERM_QUARANTINE_DIR_NAME);
    if quarantine_dir.is_dir() {
        dirs.push(quarantine_dir);
    }

    let mut found = Vec::new();
    for dir in dirs {
        let entries = fs::read_dir(&dir).map_err(|e| {
            format!(
                "failed to scan `{}` for temporary files: {e}",
                normalize_display_path(&dir)
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("failed to read directory entry: {e}"))?;
            let path = entry.path();
            if path.is_file()
                && let Some(name) = path.file_name().and_then(|s| s.to_str())
                && name.ends_with(I18N_GLOSSARY_TERM_TEMP_SUFFIX)
            {
                found.push(path);
            }
        }
    }
    found.sort_by_key(|p| normalize_display_path(p));
    Ok(found)
}

fn collect_residual_tmp_files(store_dir: &Path) -> Result<Vec<String>, String> {
    Ok(collect_residual_tmp_paths(store_dir)?
        .into_iter()
        .map(|p| normalize_display_path(&p))
        .collect())
}

fn write_report_file_atomic(out_path: &Path, rendered: &str) -> Result<(), String> {
    let mut payload = rendered.replace("\r\n", "\n");
    if !payload.ends_with('\n') {
        payload.push('\n');
    }
    write_file_atomic(out_path, payload.as_bytes())
}

fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create parent directory `{}`: {e}",
                normalize_display_path(parent)
            )
        })?;
    }
    let counter = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("output");
    let tmp_path = target.with_file_name(format!(
        ".{file_name}.{pid}.{counter}{I18N_GLOSSARY_TERM_TEMP_SUFFIX}"
    ));
    let mut file = fs::File::create(&tmp_path).map_err(|e| {
        format!(
            "failed to create temp file `{}`: {e}",
            normalize_display_path(&tmp_path)
        )
    })?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write temp file `{}`: {err}",
            normalize_display_path(&tmp_path)
        ));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to atomically replace `{}`: {err}",
            normalize_display_path(target)
        ));
    }
    Ok(())
}

fn detect_requested_format(args: &[String]) -> I18nGlossaryTermStoreOutputFormat {
    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--json" => return I18nGlossaryTermStoreOutputFormat::Json,
            "--ron" => return I18nGlossaryTermStoreOutputFormat::Ron,
            "--format" => {
                if let Some(val) = args.get(idx + 1)
                    && let Ok(fmt) = I18nGlossaryTermStoreOutputFormat::parse(val)
                {
                    return fmt;
                }
            }
            _ => {}
        }
        idx += 1;
    }
    I18nGlossaryTermStoreOutputFormat::Text
}

fn store_corrupted_error(
    code: &'static str,
    format: I18nGlossaryTermStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::I18nGlossaryTermStoreCorrupted {
        code,
        report: render_error_report(
            code,
            EXIT_I18N_GLOSSARY_TERM_STORE_CORRUPTED,
            format,
            message,
        ),
    }
}

fn store_not_found_error(
    code: &'static str,
    format: I18nGlossaryTermStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::I18nGlossaryTermStoreNotFound {
        code,
        report: render_error_report(
            code,
            EXIT_I18N_GLOSSARY_TERM_STORE_NOT_FOUND,
            format,
            message,
        ),
    }
}

fn store_failed_error(
    code: &'static str,
    format: I18nGlossaryTermStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::I18nGlossaryTermStoreFailed {
        code,
        report: render_error_report(code, EXIT_I18N_GLOSSARY_TERM_STORE_FAILED, format, message),
    }
}

fn render_error_report(
    code: &'static str,
    exit_code: u8,
    format: I18nGlossaryTermStoreOutputFormat,
    message: &str,
) -> String {
    match format {
        I18nGlossaryTermStoreOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string("i18n-glossary-term-store")),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(I18N_GLOSSARY_TERM_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        I18nGlossaryTermStoreOutputFormat::Ron => format!(
            "(\n    command: \"i18n-glossary-term-store\",\n    schema_version: {I18N_GLOSSARY_TERM_CLI_JSON_SCHEMA_VERSION},\n    status: \"failed\",\n    exit_code: {exit_code},\n    error_code: {},\n    message: {},\n)",
            ron_string(code),
            ron_string(message)
        ),
        I18nGlossaryTermStoreOutputFormat::Text => {
            format!(
                "i18n-glossary-term-store: status=failed code={code} exit_code={exit_code} message={message}"
            )
        }
    }
}

fn validate_glossary_locale(field: &'static str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(char::is_control) {
        return Err(format!(
            "invalid locale `{raw}` in `{field}`: must be non-empty, <= 64 bytes, and contain no control characters"
        ));
    }
    let normalized = normalize_locale_tag(trimmed).map_err(|_| {
        format!("invalid locale `{raw}` in `{field}`: not a valid BCP-47 locale tag")
    })?;
    Ok(normalized)
}

fn validate_trimmed_non_empty(
    text: &str,
    max_len: usize,
    label: &str,
    owner_id: &str,
) -> Result<(), String> {
    if text.is_empty()
        || text.len() > max_len
        || text.chars().any(char::is_control)
        || text.trim() != text
    {
        return Err(format!(
            "`{owner_id}` {label} must be trimmed, non-empty, <= {max_len} bytes, and contain no control characters"
        ));
    }
    Ok(())
}

fn validate_domain_tags(tags: &BTreeSet<String>, field: &'static str) -> Result<(), String> {
    if tags.len() > MAX_DOMAIN_TAGS_PER_ITEM {
        return Err(format!(
            "`{field}` count {} exceeds limit {MAX_DOMAIN_TAGS_PER_ITEM}",
            tags.len()
        ));
    }
    for tag in tags {
        if tag.is_empty()
            || tag.len() > MAX_DOMAIN_TAG_LEN
            || tag.chars().any(char::is_control)
            || tag.trim() != tag
        {
            return Err(format!(
                "invalid domain tag `{tag}` in `{field}`: must be trimmed, non-empty, <= {MAX_DOMAIN_TAG_LEN} bytes, and contain no control characters"
            ));
        }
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
        if tag.is_empty()
            || tag.len() > MAX_TAG_LEN
            || tag.chars().any(char::is_control)
            || tag.trim() != tag
        {
            return Err(format!(
                "invalid tag `{tag}`: must be trimmed, non-empty, <= {MAX_TAG_LEN} bytes, and contain no control characters"
            ));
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
    for (k, v) in metadata {
        if k.is_empty() || k.len() > MAX_METADATA_KEY_LEN {
            return Err(format!(
                "metadata key `{k}` length must be in 1..={MAX_METADATA_KEY_LEN}"
            ));
        }
        if v.len() > MAX_METADATA_VALUE_LEN {
            return Err(format!(
                "metadata value for `{k}` length {} exceeds limit {MAX_METADATA_VALUE_LEN}",
                v.len()
            ));
        }
        if k.chars().any(char::is_control) || v.chars().any(char::is_control) {
            return Err(String::from(
                "metadata key/value must not contain control characters",
            ));
        }
    }
    Ok(())
}

fn validate_digest_hex(field: &'static str, value: &str) -> Result<(), String> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!(
            "invalid lowercase 64-hex BLAKE3 digest `{value}` in `{field}`"
        ));
    }
    Ok(())
}

fn domains_overlap(a: &BTreeSet<String>, b: &BTreeSet<String>) -> bool {
    if a.is_empty() || b.is_empty() {
        return true;
    }
    a.iter().any(|tag| b.contains(tag))
}

fn hash_len(hasher: &mut Blake3Hasher, len: usize) {
    hasher.write_bytes(&(len as u64).to_le_bytes());
}

fn hash_str(hasher: &mut Blake3Hasher, text: &str) {
    hash_len(hasher, text.len());
    hasher.write_bytes(text.as_bytes());
}

fn hash_str_set(hasher: &mut Blake3Hasher, set: &BTreeSet<String>) {
    hash_len(hasher, set.len());
    for item in set {
        hash_str(hasher, item);
    }
}

fn hash_term_entry(hasher: &mut Blake3Hasher, term: &I18nGlossaryTermEntry) {
    hash_str(hasher, &term.term_id);
    hash_str(hasher, &term.source_locale);
    hash_str(hasher, &term.source_text);
    hash_len(hasher, term.target_translations.len());
    for (loc, text) in &term.target_translations {
        hash_str(hasher, loc);
        hash_str(hasher, text);
    }
    hasher.write_bytes(&[term.lock_policy.digest_tag()]);
    hash_len(hasher, term.forbidden_terms.len());
    for (loc, phrases) in &term.forbidden_terms {
        hash_str(hasher, loc);
        hash_str_set(hasher, phrases);
    }
    hash_str_set(hasher, &term.ambiguous_terms);
    hash_str_set(hasher, &term.domain_tags);
    hash_str(hasher, &term.notes);
}

fn hash_consistency_rule(hasher: &mut Blake3Hasher, rule: &I18nGlossaryConsistencyRule) {
    hash_str(hasher, &rule.rule_id);
    hasher.write_bytes(&[rule.kind.digest_tag()]);
    hasher.write_bytes(&[rule.severity.digest_tag()]);
    hasher.write_bytes(&[u8::from(rule.enabled)]);
    hash_str_set(hasher, &rule.target_locales);
    hash_str_set(hasher, &rule.domain_tags);
    hash_str(hasher, &rule.description);
}

fn hash_compliance_review(hasher: &mut Blake3Hasher, review: &I18nGlossaryComplianceReview) {
    hash_str(hasher, &review.reviewer_id);
    hasher.write_bytes(&review.review_epoch.to_le_bytes());
    hasher.write_bytes(&[review.verdict.digest_tag()]);
    hasher.write_bytes(&review.info_count.to_le_bytes());
    hasher.write_bytes(&review.warning_count.to_le_bytes());
    hasher.write_bytes(&review.error_count.to_le_bytes());
    hasher.write_bytes(&review.blocking_count.to_le_bytes());
    hash_len(hasher, review.findings.len());
    for finding in &review.findings {
        hash_str(hasher, finding);
    }
}

fn compute_inspect_report_digest(report: &I18nGlossaryTermStoreInspectReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_GLOSSARY_TERM_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "inspect");
    hash_str(&mut hasher, &report.store_dir);
    hash_str(&mut hasher, report.integrity_status.as_str());
    hasher.write_bytes(&[
        u8::from(report.active_present),
        u8::from(report.active_valid),
    ]);
    if let Some(summary) = &report.active_summary {
        hasher.write_bytes(&[1]);
        hash_summary(&mut hasher, summary);
    } else {
        hasher.write_bytes(&[0]);
    }
    hasher.write_bytes(&[
        u8::from(report.backup_present),
        u8::from(report.backup_valid),
    ]);
    hash_len(&mut hasher, report.history_items.len());
    for item in &report.history_items {
        hash_str(&mut hasher, &item.file_name);
        hasher.write_bytes(&item.file_seq.to_le_bytes());
        hasher.write_bytes(&[u8::from(item.valid)]);
        if let Some(summary) = &item.summary {
            hasher.write_bytes(&[1]);
            hash_summary(&mut hasher, summary);
        } else {
            hasher.write_bytes(&[0]);
        }
    }
    hash_len(&mut hasher, report.quarantine_files.len());
    for q in &report.quarantine_files {
        hash_str(&mut hasher, q);
    }
    hash_len(&mut hasher, report.residual_tmp_files.len());
    for t in &report.residual_tmp_files {
        hash_str(&mut hasher, t);
    }
    hash_len(&mut hasher, report.issues.len());
    for issue in &report.issues {
        hash_str(&mut hasher, issue);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_verify_report_digest(report: &I18nGlossaryTermStoreVerifyReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_GLOSSARY_TERM_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "verify");
    hash_str(&mut hasher, &report.store_dir);
    hasher.write_bytes(&[u8::from(report.strict), u8::from(report.verified)]);
    match report.target_seq {
        Some(seq) => {
            hasher.write_bytes(&[1]);
            hasher.write_bytes(&seq.to_le_bytes());
        }
        None => hasher.write_bytes(&[0]),
    }
    hash_len(&mut hasher, report.checked_file_count);
    hash_len(&mut hasher, report.valid_file_count);
    hash_len(&mut hasher, report.failed_file_count);
    hash_len(&mut hasher, report.quarantine_file_count);
    hash_len(&mut hasher, report.residual_tmp_count);
    hash_len(&mut hasher, report.issues.len());
    for issue in &report.issues {
        hash_str(&mut hasher, issue);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_diff_report_digest(report: &I18nGlossaryTermStoreDiffReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_GLOSSARY_TERM_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "diff");
    hash_str(&mut hasher, &report.store_dir);
    hasher.write_bytes(&[
        u8::from(report.fail_on_change),
        u8::from(report.fail_on_verdict_regression),
        u8::from(report.changed),
        u8::from(report.verdict_regressed),
    ]);
    hash_str(&mut hasher, &report.diff.diff_blake3_hex);
    hash_to_hex(&hasher.finalize())
}

fn compute_audit_report_digest(report: &I18nGlossaryTermStoreAuditReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_GLOSSARY_TERM_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "audit");
    hash_str(&mut hasher, &report.store_dir);
    hash_str(&mut hasher, report.integrity_status.as_str());
    hasher.write_bytes(&[
        u8::from(report.require_publishable),
        u8::from(report.fail_on_rejected),
        u8::from(report.fail_on_warnings),
        u8::from(report.policy_gate_passed),
    ]);
    match report.max_findings {
        Some(limit) => {
            hasher.write_bytes(&[1]);
            hash_len(&mut hasher, limit);
        }
        None => hasher.write_bytes(&[0]),
    }
    if let Some(summary) = &report.active_summary {
        hasher.write_bytes(&[1]);
        hash_summary(&mut hasher, summary);
    } else {
        hasher.write_bytes(&[0]);
    }
    hash_len(&mut hasher, report.transitions.len());
    for t in &report.transitions {
        hasher.write_bytes(&t.from_seq.to_le_bytes());
        hasher.write_bytes(&t.to_seq.to_le_bytes());
        hash_str(&mut hasher, &t.diff_blake3_hex);
    }
    hash_len(&mut hasher, report.gate_violations.len());
    for v in &report.gate_violations {
        hash_str(&mut hasher, v);
    }
    hash_len(&mut hasher, report.issues.len());
    for issue in &report.issues {
        hash_str(&mut hasher, issue);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_prune_report_digest(report: &I18nGlossaryTermStorePruneReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_GLOSSARY_TERM_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "prune");
    hash_str(&mut hasher, &report.store_dir);
    hasher.write_bytes(&[u8::from(report.dry_run), u8::from(report.clean_tmp)]);
    hash_len(&mut hasher, report.max_history);
    hash_len(&mut hasher, report.max_quarantine);
    match report.protected_active_seq {
        Some(seq) => {
            hasher.write_bytes(&[1]);
            hasher.write_bytes(&seq.to_le_bytes());
        }
        None => hasher.write_bytes(&[0]),
    }
    hash_len(&mut hasher, report.pruned_history_files.len());
    for f in &report.pruned_history_files {
        hash_str(&mut hasher, f);
    }
    hash_len(&mut hasher, report.pruned_quarantine_files.len());
    for f in &report.pruned_quarantine_files {
        hash_str(&mut hasher, f);
    }
    hash_len(&mut hasher, report.cleaned_tmp_files.len());
    for f in &report.cleaned_tmp_files {
        hash_str(&mut hasher, f);
    }
    hash_to_hex(&hasher.finalize())
}

fn hash_summary(hasher: &mut Blake3Hasher, summary: &I18nGlossaryTermSnapshotSummary) {
    hasher.write_bytes(&summary.snapshot_seq.to_le_bytes());
    hash_str(hasher, &summary.glossary_id);
    hash_str(hasher, &summary.base_locale);
    hash_len(hasher, summary.term_count);
    hash_len(hasher, summary.rule_count);
    hash_len(hasher, summary.enabled_rule_count);
    hasher.write_bytes(&[summary.verdict.digest_tag(), u8::from(summary.publishable)]);
    hash_str(hasher, &summary.payload_blake3_hex);
    hash_str(hasher, &summary.content_blake3_hex);
}

fn term_entry_to_json(term: &I18nGlossaryTermEntry) -> JsonValue {
    let mut translations = BTreeMap::new();
    for (k, v) in &term.target_translations {
        translations.insert(k.clone(), JsonValue::String(v.clone()));
    }
    let mut forbidden = BTreeMap::new();
    for (loc, phrases) in &term.forbidden_terms {
        forbidden.insert(
            loc.clone(),
            JsonValue::Array(phrases.iter().cloned().map(JsonValue::String).collect()),
        );
    }
    JsonValue::object([
        (
            "ambiguous_terms",
            JsonValue::Array(
                term.ambiguous_terms
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        ),
        (
            "domain_tags",
            JsonValue::Array(
                term.domain_tags
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        ),
        ("forbidden_terms", JsonValue::Object(forbidden)),
        ("lock_policy", JsonValue::string(term.lock_policy.as_str())),
        ("notes", JsonValue::string(&term.notes)),
        ("source_locale", JsonValue::string(&term.source_locale)),
        ("source_text", JsonValue::string(&term.source_text)),
        ("target_translations", JsonValue::Object(translations)),
        ("term_id", JsonValue::string(&term.term_id)),
    ])
}

fn consistency_rule_to_json(rule: &I18nGlossaryConsistencyRule) -> JsonValue {
    JsonValue::object([
        ("description", JsonValue::string(&rule.description)),
        (
            "domain_tags",
            JsonValue::Array(
                rule.domain_tags
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        ),
        ("enabled", JsonValue::Bool(rule.enabled)),
        ("kind", JsonValue::string(rule.kind.as_str())),
        ("rule_id", JsonValue::string(&rule.rule_id)),
        ("severity", JsonValue::string(rule.severity.as_str())),
        (
            "target_locales",
            JsonValue::Array(
                rule.target_locales
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        ),
    ])
}

fn summary_to_json(summary: &I18nGlossaryTermSnapshotSummary) -> JsonValue {
    JsonValue::object([
        ("base_locale", JsonValue::string(&summary.base_locale)),
        (
            "blocking_count",
            JsonValue::U64(u64::from(summary.blocking_count)),
        ),
        (
            "content_blake3_hex",
            JsonValue::string(&summary.content_blake3_hex),
        ),
        (
            "enabled_rule_count",
            JsonValue::usize(summary.enabled_rule_count),
        ),
        (
            "error_count",
            JsonValue::U64(u64::from(summary.error_count)),
        ),
        ("finding_count", JsonValue::usize(summary.finding_count)),
        ("glossary_id", JsonValue::string(&summary.glossary_id)),
        ("info_count", JsonValue::U64(u64::from(summary.info_count))),
        (
            "payload_blake3_hex",
            JsonValue::string(&summary.payload_blake3_hex),
        ),
        ("publishable", JsonValue::Bool(summary.publishable)),
        ("rule_count", JsonValue::usize(summary.rule_count)),
        ("snapshot_seq", JsonValue::U64(summary.snapshot_seq)),
        ("term_count", JsonValue::usize(summary.term_count)),
        ("verdict", JsonValue::string(summary.verdict.as_str())),
        (
            "warning_count",
            JsonValue::U64(u64::from(summary.warning_count)),
        ),
    ])
}

fn render_inspect_report(
    report: &I18nGlossaryTermStoreInspectReport,
    format: I18nGlossaryTermStoreOutputFormat,
) -> String {
    let exit_code = if report.integrity_status == I18nGlossaryTermStoreIntegrityStatus::Corrupted {
        EXIT_I18N_GLOSSARY_TERM_STORE_CORRUPTED
    } else {
        EXIT_OK
    };
    let status = if exit_code == EXIT_OK {
        "ok"
    } else {
        "corrupted"
    };

    match format {
        I18nGlossaryTermStoreOutputFormat::Json => {
            let history_arr = report
                .history_items
                .iter()
                .map(|item| {
                    JsonValue::object([
                        (
                            "error",
                            item.error
                                .as_deref()
                                .map_or(JsonValue::Null, JsonValue::string),
                        ),
                        ("file_name", JsonValue::string(&item.file_name)),
                        ("file_seq", JsonValue::U64(item.file_seq)),
                        (
                            "summary",
                            item.summary
                                .as_ref()
                                .map_or(JsonValue::Null, summary_to_json),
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
                        .map_or(JsonValue::Null, JsonValue::string),
                ),
                ("active_present", JsonValue::Bool(report.active_present)),
                (
                    "active_summary",
                    report
                        .active_summary
                        .as_ref()
                        .map_or(JsonValue::Null, summary_to_json),
                ),
                ("active_valid", JsonValue::Bool(report.active_valid)),
                (
                    "backup_error",
                    report
                        .backup_error
                        .as_deref()
                        .map_or(JsonValue::Null, JsonValue::string),
                ),
                ("backup_present", JsonValue::Bool(report.backup_present)),
                ("backup_valid", JsonValue::Bool(report.backup_valid)),
                ("command", JsonValue::string("i18n-glossary-term-store")),
                (
                    "corrupted_history_count",
                    JsonValue::usize(report.corrupted_history_count),
                ),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                ("history_items", JsonValue::Array(history_arr)),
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
                    "residual_tmp_files",
                    JsonValue::Array(
                        report
                            .residual_tmp_files
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                (
                    "schema_version",
                    JsonValue::U64(I18N_GLOSSARY_TERM_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string(status)),
                ("store_dir", JsonValue::string(&report.store_dir)),
                ("subcommand", JsonValue::string("inspect")),
                (
                    "valid_history_count",
                    JsonValue::usize(report.valid_history_count),
                ),
            ])
            .to_pretty_string()
        }
        I18nGlossaryTermStoreOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(out, "    command: \"i18n-glossary-term-store\",");
            let _ = writeln!(out, "    subcommand: \"inspect\",");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_GLOSSARY_TERM_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "    status: {},", ron_string(status));
            let _ = writeln!(out, "    exit_code: {exit_code},");
            let _ = writeln!(out, "    store_dir: {},", ron_string(&report.store_dir));
            let _ = writeln!(
                out,
                "    integrity_status: {},",
                ron_string(report.integrity_status.as_str())
            );
            let _ = writeln!(out, "    active_present: {},", report.active_present);
            let _ = writeln!(out, "    active_valid: {},", report.active_valid);
            let _ = writeln!(out, "    backup_present: {},", report.backup_present);
            let _ = writeln!(out, "    backup_valid: {},", report.backup_valid);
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
            let _ = writeln!(
                out,
                "    quarantine_file_count: {},",
                report.quarantine_files.len()
            );
            let _ = writeln!(
                out,
                "    residual_tmp_count: {},",
                report.residual_tmp_files.len()
            );
            let _ = writeln!(
                out,
                "    report_blake3_hex: {},",
                ron_string(&report.report_blake3_hex)
            );
            out.push(')');
            out
        }
        I18nGlossaryTermStoreOutputFormat::Text => {
            let mut lines = vec![
                format!(
                    "i18n-glossary-term-store inspect: status={status} integrity={} store={}",
                    report.integrity_status.as_str(),
                    report.store_dir
                ),
                format!(
                    "active: present={} valid={}",
                    report.active_present, report.active_valid
                ),
                format!(
                    "backup: present={} valid={}",
                    report.backup_present, report.backup_valid
                ),
                format!(
                    "history: total={} valid={} corrupted={}",
                    report.history_items.len(),
                    report.valid_history_count,
                    report.corrupted_history_count
                ),
                format!(
                    "artifacts: quarantine={} residual_tmp={}",
                    report.quarantine_files.len(),
                    report.residual_tmp_files.len()
                ),
            ];
            if let Some(summary) = &report.active_summary {
                lines.push(format!(
                    "active_snapshot: seq={} glossary_id={} base_locale={} terms={} rules={} enabled_rules={} verdict={} publishable={}",
                    summary.snapshot_seq,
                    summary.glossary_id,
                    summary.base_locale,
                    summary.term_count,
                    summary.rule_count,
                    summary.enabled_rule_count,
                    summary.verdict.as_str(),
                    summary.publishable
                ));
            }
            for issue in &report.issues {
                lines.push(format!("issue: {issue}"));
            }
            lines.push(format!("report_blake3: {}", report.report_blake3_hex));
            lines.join("\n")
        }
    }
}

fn render_verify_report(
    report: &I18nGlossaryTermStoreVerifyReport,
    format: I18nGlossaryTermStoreOutputFormat,
) -> String {
    let status = if report.verified { "ok" } else { "failed" };
    let exit_code = if report.verified {
        EXIT_OK
    } else {
        EXIT_I18N_GLOSSARY_TERM_STORE_CORRUPTED
    };

    match format {
        I18nGlossaryTermStoreOutputFormat::Json => JsonValue::object([
            (
                "checked_file_count",
                JsonValue::usize(report.checked_file_count),
            ),
            ("command", JsonValue::string("i18n-glossary-term-store")),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            (
                "failed_file_count",
                JsonValue::usize(report.failed_file_count),
            ),
            (
                "issues",
                JsonValue::Array(report.issues.iter().map(JsonValue::string).collect()),
            ),
            (
                "quarantine_file_count",
                JsonValue::usize(report.quarantine_file_count),
            ),
            (
                "report_blake3_hex",
                JsonValue::string(&report.report_blake3_hex),
            ),
            (
                "residual_tmp_count",
                JsonValue::usize(report.residual_tmp_count),
            ),
            (
                "schema_version",
                JsonValue::U64(I18N_GLOSSARY_TERM_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string(status)),
            ("store_dir", JsonValue::string(&report.store_dir)),
            ("strict", JsonValue::Bool(report.strict)),
            ("subcommand", JsonValue::string("verify")),
            (
                "target_seq",
                report.target_seq.map_or(JsonValue::Null, JsonValue::U64),
            ),
            (
                "valid_file_count",
                JsonValue::usize(report.valid_file_count),
            ),
            ("verified", JsonValue::Bool(report.verified)),
        ])
        .to_pretty_string(),
        I18nGlossaryTermStoreOutputFormat::Ron => format!(
            "(\n    command: \"i18n-glossary-term-store\",\n    subcommand: \"verify\",\n    schema_version: {I18N_GLOSSARY_TERM_CLI_JSON_SCHEMA_VERSION},\n    status: {},\n    verified: {},\n    strict: {},\n    checked_file_count: {},\n    valid_file_count: {},\n    failed_file_count: {},\n    quarantine_file_count: {},\n    residual_tmp_count: {},\n    report_blake3_hex: {},\n)",
            ron_string(status),
            report.verified,
            report.strict,
            report.checked_file_count,
            report.valid_file_count,
            report.failed_file_count,
            report.quarantine_file_count,
            report.residual_tmp_count,
            ron_string(&report.report_blake3_hex)
        ),
        I18nGlossaryTermStoreOutputFormat::Text => {
            let mut lines = vec![
                format!(
                    "i18n-glossary-term-store verify: status={status} verified={} strict={} store={}",
                    report.verified, report.strict, report.store_dir
                ),
                format!(
                    "files: checked={} valid={} failed={} quarantine={} residual_tmp={}",
                    report.checked_file_count,
                    report.valid_file_count,
                    report.failed_file_count,
                    report.quarantine_file_count,
                    report.residual_tmp_count
                ),
            ];
            for issue in &report.issues {
                lines.push(format!("issue: {issue}"));
            }
            lines.push(format!("report_blake3: {}", report.report_blake3_hex));
            lines.join("\n")
        }
    }
}

fn render_diff_report(
    report: &I18nGlossaryTermStoreDiffReport,
    format: I18nGlossaryTermStoreOutputFormat,
) -> String {
    let blocked = (report.fail_on_change && report.changed)
        || (report.fail_on_verdict_regression && report.verdict_regressed);
    let status = if blocked { "blocked" } else { "ok" };
    let exit_code = if blocked {
        EXIT_I18N_GLOSSARY_TERM_STORE_CORRUPTED
    } else {
        EXIT_OK
    };

    match format {
        I18nGlossaryTermStoreOutputFormat::Json => {
            let term_diffs_arr = report
                .diff
                .term_diffs
                .iter()
                .map(|item| {
                    JsonValue::object([
                        (
                            "added_locales",
                            JsonValue::Array(
                                item.added_locales.iter().map(JsonValue::string).collect(),
                            ),
                        ),
                        ("kind", JsonValue::string(item.kind.as_str())),
                        (
                            "modified_locales",
                            JsonValue::Array(
                                item.modified_locales
                                    .iter()
                                    .map(JsonValue::string)
                                    .collect(),
                            ),
                        ),
                        (
                            "removed_locales",
                            JsonValue::Array(
                                item.removed_locales.iter().map(JsonValue::string).collect(),
                            ),
                        ),
                        ("term_id", JsonValue::string(&item.term_id)),
                    ])
                })
                .collect();
            let rule_diffs_arr = report
                .diff
                .rule_diffs
                .iter()
                .map(|item| {
                    JsonValue::object([
                        ("kind", JsonValue::string(item.kind.as_str())),
                        ("rule_id", JsonValue::string(&item.rule_id)),
                    ])
                })
                .collect();
            JsonValue::object([
                (
                    "added_rule_count",
                    JsonValue::usize(report.diff.added_rule_count),
                ),
                (
                    "added_term_count",
                    JsonValue::usize(report.diff.added_term_count),
                ),
                ("changed", JsonValue::Bool(report.changed)),
                ("command", JsonValue::string("i18n-glossary-term-store")),
                (
                    "diff_blake3_hex",
                    JsonValue::string(&report.diff.diff_blake3_hex),
                ),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                ("fail_on_change", JsonValue::Bool(report.fail_on_change)),
                (
                    "fail_on_verdict_regression",
                    JsonValue::Bool(report.fail_on_verdict_regression),
                ),
                (
                    "from_glossary_id",
                    JsonValue::string(&report.diff.from_glossary_id),
                ),
                ("from_seq", JsonValue::U64(report.diff.from_seq)),
                (
                    "from_verdict",
                    JsonValue::string(report.diff.from_verdict.as_str()),
                ),
                (
                    "modified_rule_count",
                    JsonValue::usize(report.diff.modified_rule_count),
                ),
                (
                    "modified_term_count",
                    JsonValue::usize(report.diff.modified_term_count),
                ),
                (
                    "removed_rule_count",
                    JsonValue::usize(report.diff.removed_rule_count),
                ),
                (
                    "removed_term_count",
                    JsonValue::usize(report.diff.removed_term_count),
                ),
                (
                    "report_blake3_hex",
                    JsonValue::string(&report.report_blake3_hex),
                ),
                ("rule_diffs", JsonValue::Array(rule_diffs_arr)),
                (
                    "schema_version",
                    JsonValue::U64(I18N_GLOSSARY_TERM_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string(status)),
                ("store_dir", JsonValue::string(&report.store_dir)),
                ("subcommand", JsonValue::string("diff")),
                ("term_diffs", JsonValue::Array(term_diffs_arr)),
                (
                    "to_glossary_id",
                    JsonValue::string(&report.diff.to_glossary_id),
                ),
                ("to_seq", JsonValue::U64(report.diff.to_seq)),
                (
                    "to_verdict",
                    JsonValue::string(report.diff.to_verdict.as_str()),
                ),
                (
                    "unchanged_rule_count",
                    JsonValue::usize(report.diff.unchanged_rule_count),
                ),
                (
                    "unchanged_term_count",
                    JsonValue::usize(report.diff.unchanged_term_count),
                ),
                (
                    "verdict_regressed",
                    JsonValue::Bool(report.verdict_regressed),
                ),
            ])
            .to_pretty_string()
        }
        I18nGlossaryTermStoreOutputFormat::Ron => format!(
            "(\n    command: \"i18n-glossary-term-store\",\n    subcommand: \"diff\",\n    schema_version: {I18N_GLOSSARY_TERM_CLI_JSON_SCHEMA_VERSION},\n    status: {},\n    from_seq: {},\n    to_seq: {},\n    changed: {},\n    verdict_regressed: {},\n    added_term_count: {},\n    removed_term_count: {},\n    modified_term_count: {},\n    added_rule_count: {},\n    removed_rule_count: {},\n    modified_rule_count: {},\n    diff_blake3_hex: {},\n    report_blake3_hex: {},\n)",
            ron_string(status),
            report.diff.from_seq,
            report.diff.to_seq,
            report.changed,
            report.verdict_regressed,
            report.diff.added_term_count,
            report.diff.removed_term_count,
            report.diff.modified_term_count,
            report.diff.added_rule_count,
            report.diff.removed_rule_count,
            report.diff.modified_rule_count,
            ron_string(&report.diff.diff_blake3_hex),
            ron_string(&report.report_blake3_hex)
        ),
        I18nGlossaryTermStoreOutputFormat::Text => [
            format!(
                "i18n-glossary-term-store diff: status={status} from_seq={} to_seq={} changed={} verdict_regressed={}",
                report.diff.from_seq,
                report.diff.to_seq,
                report.changed,
                report.verdict_regressed
            ),
            format!(
                "terms: added={} removed={} modified={} unchanged={}",
                report.diff.added_term_count,
                report.diff.removed_term_count,
                report.diff.modified_term_count,
                report.diff.unchanged_term_count
            ),
            format!(
                "rules: added={} removed={} modified={} unchanged={}",
                report.diff.added_rule_count,
                report.diff.removed_rule_count,
                report.diff.modified_rule_count,
                report.diff.unchanged_rule_count
            ),
            format!(
                "verdict: {} -> {}",
                report.diff.from_verdict.as_str(),
                report.diff.to_verdict.as_str()
            ),
            format!("diff_blake3: {}", report.diff.diff_blake3_hex),
            format!("report_blake3: {}", report.report_blake3_hex),
        ]
        .join("\n"),
    }
}

fn render_audit_report(
    report: &I18nGlossaryTermStoreAuditReport,
    format: I18nGlossaryTermStoreOutputFormat,
) -> String {
    let blocked = report.integrity_status == I18nGlossaryTermStoreIntegrityStatus::Corrupted
        || !report.policy_gate_passed;
    let status = if blocked { "blocked" } else { "ok" };
    let exit_code = if blocked {
        EXIT_I18N_GLOSSARY_TERM_STORE_CORRUPTED
    } else {
        EXIT_OK
    };

    match format {
        I18nGlossaryTermStoreOutputFormat::Json => {
            let transitions_arr = report
                .transitions
                .iter()
                .map(|t| {
                    JsonValue::object([
                        ("added_rule_count", JsonValue::usize(t.added_rule_count)),
                        ("added_term_count", JsonValue::usize(t.added_term_count)),
                        ("diff_blake3_hex", JsonValue::string(&t.diff_blake3_hex)),
                        ("from_glossary_id", JsonValue::string(&t.from_glossary_id)),
                        ("from_seq", JsonValue::U64(t.from_seq)),
                        ("from_verdict", JsonValue::string(t.from_verdict.as_str())),
                        (
                            "modified_rule_count",
                            JsonValue::usize(t.modified_rule_count),
                        ),
                        (
                            "modified_term_count",
                            JsonValue::usize(t.modified_term_count),
                        ),
                        ("removed_rule_count", JsonValue::usize(t.removed_rule_count)),
                        ("removed_term_count", JsonValue::usize(t.removed_term_count)),
                        ("to_glossary_id", JsonValue::string(&t.to_glossary_id)),
                        ("to_seq", JsonValue::U64(t.to_seq)),
                        ("to_verdict", JsonValue::string(t.to_verdict.as_str())),
                        ("verdict_regressed", JsonValue::Bool(t.verdict_regressed)),
                    ])
                })
                .collect();
            JsonValue::object([
                (
                    "active_summary",
                    report
                        .active_summary
                        .as_ref()
                        .map_or(JsonValue::Null, summary_to_json),
                ),
                ("command", JsonValue::string("i18n-glossary-term-store")),
                (
                    "corrupted_history_count",
                    JsonValue::usize(report.corrupted_history_count),
                ),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                ("fail_on_rejected", JsonValue::Bool(report.fail_on_rejected)),
                ("fail_on_warnings", JsonValue::Bool(report.fail_on_warnings)),
                (
                    "gate_violations",
                    JsonValue::Array(
                        report
                            .gate_violations
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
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
                    "max_findings",
                    report
                        .max_findings
                        .map_or(JsonValue::Null, JsonValue::usize),
                ),
                (
                    "policy_gate_passed",
                    JsonValue::Bool(report.policy_gate_passed),
                ),
                (
                    "quarantine_file_count",
                    JsonValue::usize(report.quarantine_file_count),
                ),
                (
                    "report_blake3_hex",
                    JsonValue::string(&report.report_blake3_hex),
                ),
                (
                    "require_publishable",
                    JsonValue::Bool(report.require_publishable),
                ),
                (
                    "schema_version",
                    JsonValue::U64(I18N_GLOSSARY_TERM_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string(status)),
                ("store_dir", JsonValue::string(&report.store_dir)),
                ("subcommand", JsonValue::string("audit")),
                (
                    "total_history_count",
                    JsonValue::usize(report.total_history_count),
                ),
                ("transitions", JsonValue::Array(transitions_arr)),
                (
                    "valid_history_count",
                    JsonValue::usize(report.valid_history_count),
                ),
            ])
            .to_pretty_string()
        }
        I18nGlossaryTermStoreOutputFormat::Ron => format!(
            "(\n    command: \"i18n-glossary-term-store\",\n    subcommand: \"audit\",\n    schema_version: {I18N_GLOSSARY_TERM_CLI_JSON_SCHEMA_VERSION},\n    status: {},\n    integrity_status: {},\n    policy_gate_passed: {},\n    total_history_count: {},\n    valid_history_count: {},\n    corrupted_history_count: {},\n    quarantine_file_count: {},\n    transition_count: {},\n    gate_violation_count: {},\n    report_blake3_hex: {},\n)",
            ron_string(status),
            ron_string(report.integrity_status.as_str()),
            report.policy_gate_passed,
            report.total_history_count,
            report.valid_history_count,
            report.corrupted_history_count,
            report.quarantine_file_count,
            report.transitions.len(),
            report.gate_violations.len(),
            ron_string(&report.report_blake3_hex)
        ),
        I18nGlossaryTermStoreOutputFormat::Text => {
            let mut lines = vec![
                format!(
                    "i18n-glossary-term-store audit: status={status} integrity={} policy_gate_passed={} store={}",
                    report.integrity_status.as_str(),
                    report.policy_gate_passed,
                    report.store_dir
                ),
                format!(
                    "history: total={} valid={} corrupted={} transitions={} quarantine={}",
                    report.total_history_count,
                    report.valid_history_count,
                    report.corrupted_history_count,
                    report.transitions.len(),
                    report.quarantine_file_count
                ),
            ];
            for violation in &report.gate_violations {
                lines.push(format!("gate_violation: {violation}"));
            }
            for issue in &report.issues {
                lines.push(format!("issue: {issue}"));
            }
            lines.push(format!("report_blake3: {}", report.report_blake3_hex));
            lines.join("\n")
        }
    }
}

fn render_prune_report(
    report: &I18nGlossaryTermStorePruneReport,
    format: I18nGlossaryTermStoreOutputFormat,
) -> String {
    match format {
        I18nGlossaryTermStoreOutputFormat::Json => JsonValue::object([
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
            ("command", JsonValue::string("i18n-glossary-term-store")),
            ("dry_run", JsonValue::Bool(report.dry_run)),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("max_history", JsonValue::usize(report.max_history)),
            ("max_quarantine", JsonValue::usize(report.max_quarantine)),
            (
                "protected_active_seq",
                report
                    .protected_active_seq
                    .map_or(JsonValue::Null, JsonValue::U64),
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
                JsonValue::U64(I18N_GLOSSARY_TERM_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("ok")),
            ("store_dir", JsonValue::string(&report.store_dir)),
            ("subcommand", JsonValue::string("prune")),
        ])
        .to_pretty_string(),
        I18nGlossaryTermStoreOutputFormat::Ron => format!(
            "(\n    command: \"i18n-glossary-term-store\",\n    subcommand: \"prune\",\n    schema_version: {I18N_GLOSSARY_TERM_CLI_JSON_SCHEMA_VERSION},\n    status: \"ok\",\n    dry_run: {},\n    clean_tmp: {},\n    pruned_history_count: {},\n    retained_history_count: {},\n    pruned_quarantine_count: {},\n    retained_quarantine_count: {},\n    cleaned_tmp_count: {},\n    report_blake3_hex: {},\n)",
            report.dry_run,
            report.clean_tmp,
            report.pruned_history_files.len(),
            report.retained_history_count,
            report.pruned_quarantine_files.len(),
            report.retained_quarantine_count,
            report.cleaned_tmp_files.len(),
            ron_string(&report.report_blake3_hex)
        ),
        I18nGlossaryTermStoreOutputFormat::Text => [
            format!(
                "i18n-glossary-term-store prune: status=ok dry_run={} clean_tmp={} store={}",
                report.dry_run, report.clean_tmp, report.store_dir
            ),
            format!(
                "history: pruned={} retained={} (max={})",
                report.pruned_history_files.len(),
                report.retained_history_count,
                report.max_history
            ),
            format!(
                "quarantine: pruned={} retained={} (max={})",
                report.pruned_quarantine_files.len(),
                report.retained_quarantine_count,
                report.max_quarantine
            ),
            format!("cleaned_tmp: {}", report.cleaned_tmp_files.len()),
            format!("report_blake3: {}", report.report_blake3_hex),
        ]
        .join("\n"),
    }
}

fn ron_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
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
    out.push('"');
    out
}

fn write_ron_str_set(out: &mut String, indent: &str, name: &str, set: &BTreeSet<String>) {
    if set.is_empty() {
        let _ = writeln!(out, "{indent}{name}: [],");
    } else {
        let _ = writeln!(out, "{indent}{name}: [");
        for item in set {
            let _ = writeln!(out, "{indent}    {},", ron_string(item));
        }
        let _ = writeln!(out, "{indent}],");
    }
}

// ---------- JSON Snapshot Parser ----------

fn parse_snapshot_json_str(input: &str) -> Result<I18nGlossaryTermSnapshot, String> {
    let parsed = ParsedJson::parse(input).map_err(|e| format!("invalid JSON: {e}"))?;
    let obj = parsed
        .as_object()
        .map_err(|_| String::from("snapshot JSON root must be an object"))?;

    let allowed = [
        "schema_version",
        "snapshot_seq",
        "glossary_id",
        "base_locale",
        "terms",
        "rules",
        "compliance_review",
        "tags",
        "metadata",
        "payload_blake3_hex",
        "content_blake3_hex",
    ];
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in snapshot JSON"));
        }
    }

    let schema_version = json_req_u32(obj, "schema_version")?;
    let snapshot_seq = json_req_u64(obj, "snapshot_seq")?;
    let glossary_id = json_req_str(obj, "glossary_id")?.to_owned();
    let base_locale = json_req_str(obj, "base_locale")?.to_owned();
    let payload_blake3_hex = json_req_str(obj, "payload_blake3_hex")?.to_owned();
    let content_blake3_hex = json_req_str(obj, "content_blake3_hex")?.to_owned();

    let terms_obj = obj
        .get("terms")
        .ok_or_else(|| String::from("missing `terms` object"))?
        .as_object()
        .map_err(|_| String::from("invalid `terms` object"))?;
    let mut terms = BTreeMap::new();
    for (k, v) in terms_obj {
        terms.insert(k.clone(), parse_term_entry_json(v)?);
    }

    let rules_obj = obj
        .get("rules")
        .ok_or_else(|| String::from("missing `rules` object"))?
        .as_object()
        .map_err(|_| String::from("invalid `rules` object"))?;
    let mut rules = BTreeMap::new();
    for (k, v) in rules_obj {
        rules.insert(k.clone(), parse_rule_json(v)?);
    }

    let review_val = obj
        .get("compliance_review")
        .ok_or_else(|| String::from("missing `compliance_review`"))?;
    let compliance_review = parse_review_json(review_val)?;

    let tags = json_req_str_set(obj, "tags")?;
    let metadata = json_req_str_map(obj, "metadata")?;

    Ok(I18nGlossaryTermSnapshot {
        schema_version,
        snapshot_seq,
        glossary_id,
        base_locale,
        terms,
        rules,
        compliance_review,
        tags,
        metadata,
        payload_blake3_hex,
        content_blake3_hex,
    })
}

fn parse_term_entry_json(val: &ParsedJson) -> Result<I18nGlossaryTermEntry, String> {
    let obj = val
        .as_object()
        .map_err(|_| String::from("term entry must be a JSON object"))?;
    let allowed = [
        "term_id",
        "source_locale",
        "source_text",
        "target_translations",
        "lock_policy",
        "forbidden_terms",
        "ambiguous_terms",
        "domain_tags",
        "notes",
    ];
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in term entry JSON"));
        }
    }
    let term_id = json_req_str(obj, "term_id")?.to_owned();
    let source_locale = json_req_str(obj, "source_locale")?.to_owned();
    let source_text = json_req_str(obj, "source_text")?.to_owned();
    let target_translations = json_req_str_map(obj, "target_translations")?;
    let lock_policy = I18nGlossaryLockPolicy::parse(json_req_str(obj, "lock_policy")?)?;
    let forbidden_obj = obj
        .get("forbidden_terms")
        .ok_or_else(|| String::from("missing `forbidden_terms` object"))?
        .as_object()
        .map_err(|_| String::from("invalid `forbidden_terms` object"))?;
    let mut forbidden_terms = BTreeMap::new();
    for (loc, arr_val) in forbidden_obj {
        let arr = arr_val
            .as_array()
            .map_err(|_| format!("`forbidden_terms.{loc}` must be an array"))?;
        let mut set = BTreeSet::new();
        for item in arr {
            let s = item
                .as_str()
                .map_err(|_| format!("`forbidden_terms.{loc}` items must be strings"))?;
            set.insert(s.to_owned());
        }
        forbidden_terms.insert(loc.clone(), set);
    }
    let ambiguous_terms = json_req_str_set(obj, "ambiguous_terms")?;
    let domain_tags = json_req_str_set(obj, "domain_tags")?;
    let notes = json_req_str(obj, "notes")?.to_owned();

    Ok(I18nGlossaryTermEntry {
        term_id,
        source_locale,
        source_text,
        target_translations,
        lock_policy,
        forbidden_terms,
        ambiguous_terms,
        domain_tags,
        notes,
    })
}

fn parse_rule_json(val: &ParsedJson) -> Result<I18nGlossaryConsistencyRule, String> {
    let obj = val
        .as_object()
        .map_err(|_| String::from("consistency rule must be a JSON object"))?;
    let allowed = [
        "rule_id",
        "kind",
        "severity",
        "enabled",
        "target_locales",
        "domain_tags",
        "description",
    ];
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in rule JSON"));
        }
    }
    let rule_id = json_req_str(obj, "rule_id")?.to_owned();
    let kind = I18nGlossaryRuleKind::parse(json_req_str(obj, "kind")?)?;
    let severity = I18nGlossaryRuleSeverity::parse(json_req_str(obj, "severity")?)?;
    let enabled = obj
        .get("enabled")
        .ok_or_else(|| String::from("missing boolean `enabled`"))?
        .as_bool()
        .map_err(|_| String::from("invalid boolean `enabled`"))?;
    let target_locales = json_req_str_set(obj, "target_locales")?;
    let domain_tags = json_req_str_set(obj, "domain_tags")?;
    let description = json_req_str(obj, "description")?.to_owned();

    Ok(I18nGlossaryConsistencyRule {
        rule_id,
        kind,
        severity,
        enabled,
        target_locales,
        domain_tags,
        description,
    })
}

fn parse_review_json(val: &ParsedJson) -> Result<I18nGlossaryComplianceReview, String> {
    let obj = val
        .as_object()
        .map_err(|_| String::from("compliance_review must be a JSON object"))?;
    let allowed = [
        "reviewer_id",
        "review_epoch",
        "verdict",
        "info_count",
        "warning_count",
        "error_count",
        "blocking_count",
        "findings",
    ];
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in compliance_review JSON"));
        }
    }
    let reviewer_id = json_req_str(obj, "reviewer_id")?.to_owned();
    let review_epoch = json_req_u64(obj, "review_epoch")?;
    let verdict = I18nGlossaryComplianceVerdict::parse(json_req_str(obj, "verdict")?)?;
    let info_count = json_req_u32(obj, "info_count")?;
    let warning_count = json_req_u32(obj, "warning_count")?;
    let error_count = json_req_u32(obj, "error_count")?;
    let blocking_count = json_req_u32(obj, "blocking_count")?;
    let findings_arr = obj
        .get("findings")
        .ok_or_else(|| String::from("missing `findings` array"))?
        .as_array()
        .map_err(|_| String::from("invalid `findings` array"))?;
    let mut findings = Vec::with_capacity(findings_arr.len());
    for item in findings_arr {
        let s = item
            .as_str()
            .map_err(|_| String::from("`findings` elements must be strings"))?;
        findings.push(s.to_owned());
    }

    Ok(I18nGlossaryComplianceReview {
        reviewer_id,
        review_epoch,
        verdict,
        info_count,
        warning_count,
        error_count,
        blocking_count,
        findings,
    })
}

fn json_req_str<'a>(obj: &'a BTreeMap<String, ParsedJson>, key: &str) -> Result<&'a str, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing string field `{key}`"))?
        .as_str()
        .map_err(|_| format!("invalid string field `{key}`"))
}

fn json_req_u64(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u64, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing u64 field `{key}`"))?
        .as_u64()
        .map_err(|_| format!("invalid u64 field `{key}`"))
}

fn json_req_u32(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u32, String> {
    let v = json_req_u64(obj, key)?;
    u32::try_from(v).map_err(|_| format!("field `{key}` value {v} overflows u32"))
}

fn json_req_str_set(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<BTreeSet<String>, String> {
    let arr = obj
        .get(key)
        .ok_or_else(|| format!("missing string array field `{key}`"))?
        .as_array()
        .map_err(|_| format!("invalid string array field `{key}`"))?;
    let mut set = BTreeSet::new();
    for item in arr {
        let s = item
            .as_str()
            .map_err(|_| format!("array `{key}` elements must be strings"))?;
        set.insert(s.to_owned());
    }
    Ok(set)
}

fn json_req_str_map(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<BTreeMap<String, String>, String> {
    let map = obj
        .get(key)
        .ok_or_else(|| format!("missing string map field `{key}`"))?
        .as_object()
        .map_err(|_| format!("invalid string map field `{key}`"))?;
    let mut out = BTreeMap::new();
    for (k, v) in map {
        let s = v
            .as_str()
            .map_err(|_| format!("map `{key}.{k}` value must be a string"))?;
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}

// ---------- Minimal Deterministic RON Parser ----------

#[derive(Debug, Clone)]
enum RonVal {
    Str(String),
    U64(u64),
    Bool(bool),
    Ident(String),
    List(Vec<RonVal>),
    Map(BTreeMap<String, RonVal>),
    Struct(BTreeMap<String, RonVal>),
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
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else if b == b'/' && self.bytes.get(self.pos + 1) == Some(&b'/') {
                self.pos += 2;
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        self.skip_ws();
        match self.bytes.get(self.pos).copied() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(format!(
                "RON parse error at byte {}: expected `{}`, found `{}`",
                self.pos, expected as char, b as char
            )),
            None => Err(format!(
                "RON parse error at EOF: expected `{}`",
                expected as char
            )),
        }
    }

    fn parse_value(&mut self) -> Result<RonVal, String> {
        self.depth += 1;
        if self.depth > MAX_I18N_GLOSSARY_TERM_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds maximum allowed {MAX_I18N_GLOSSARY_TERM_RON_DEPTH}"
            ));
        }
        let res = match self.peek() {
            Some(b'"') => self.parse_string().map(RonVal::Str),
            Some(b'(') => self.parse_struct(),
            Some(b'{') => self.parse_map(),
            Some(b'[') => self.parse_list(),
            Some(b) if b.is_ascii_digit() => self.parse_u64().map(RonVal::U64),
            Some(b) if b.is_ascii_alphabetic() || b == b'_' => {
                let ident = self.parse_ident()?;
                if self.peek() == Some(b'(') {
                    // Optional struct name prefix like I18nGlossaryTermSnapshot(...)
                    self.parse_struct()
                } else if ident == "true" {
                    Ok(RonVal::Bool(true))
                } else if ident == "false" {
                    Ok(RonVal::Bool(false))
                } else {
                    Ok(RonVal::Ident(ident))
                }
            }
            Some(b) => Err(format!(
                "unexpected byte `{}` at position {} in RON",
                b as char, self.pos
            )),
            None => Err(String::from("unexpected EOF while parsing RON value")),
        };
        self.depth -= 1;
        res
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| String::from("unterminated escape in RON string"))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        self.expect_byte(b'{')?;
                        let start = self.pos;
                        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'}' {
                            self.pos += 1;
                        }
                        let hex = std::str::from_utf8(&self.bytes[start..self.pos])
                            .map_err(|_| String::from("invalid unicode escape"))?;
                        self.expect_byte(b'}')?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| format!("invalid hex unicode escape `{hex}`"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| format!("invalid unicode scalar U+{code:X}"))?;
                        out.push(ch);
                    }
                    other => {
                        return Err(format!("unsupported RON escape `\\{}`", other as char));
                    }
                }
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| String::from("invalid UTF-8 in RON string"))?;
                let ch = s
                    .chars()
                    .next()
                    .ok_or_else(|| String::from("unexpected EOF in RON string"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(String::from("unterminated RON string"))
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected identifier at byte {}", self.pos));
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(str::to_owned)
            .map_err(|_| String::from("invalid UTF-8 identifier"))
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_digit() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid integer"))?
            .replace('_', "");
        raw.parse::<u64>()
            .map_err(|_| format!("invalid u64 `{raw}` at byte {start}"))
    }

    fn parse_list(&mut self) -> Result<RonVal, String> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        loop {
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(RonVal::List(items));
            }
            items.push(self.parse_value()?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(RonVal::List(items));
                }
                _ => return Err(format!("expected `,` or `]` at byte {}", self.pos)),
            }
        }
    }

    fn parse_map(&mut self) -> Result<RonVal, String> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        loop {
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(RonVal::Map(map));
            }
            let key = self.parse_string()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON map key `{key}`"));
            }
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(RonVal::Map(map));
                }
                _ => return Err(format!("expected `,` or `}}` at byte {}", self.pos)),
            }
        }
    }

    fn parse_struct(&mut self) -> Result<RonVal, String> {
        self.expect_byte(b'(')?;
        let mut fields = BTreeMap::new();
        loop {
            if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(RonVal::Struct(fields));
            }
            let key = self.parse_ident()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if fields.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON struct field `{key}`"));
            }
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b')') => {
                    self.pos += 1;
                    return Ok(RonVal::Struct(fields));
                }
                _ => return Err(format!("expected `,` or `)` at byte {}", self.pos)),
            }
        }
    }
}

fn parse_snapshot_ron_str(input: &str) -> Result<I18nGlossaryTermSnapshot, String> {
    let mut parser = RonParser::new(input);
    let root = parser.parse_value()?;
    if parser.peek().is_some() {
        return Err(format!("trailing bytes in RON at position {}", parser.pos));
    }
    let RonVal::Struct(fields) = root else {
        return Err(String::from("snapshot RON root must be a struct"));
    };

    let allowed = [
        "schema_version",
        "snapshot_seq",
        "glossary_id",
        "base_locale",
        "terms",
        "rules",
        "compliance_review",
        "tags",
        "metadata",
        "payload_blake3_hex",
        "content_blake3_hex",
    ];
    for key in fields.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in snapshot RON"));
        }
    }

    let schema_version = ron_req_u32(&fields, "schema_version")?;
    let snapshot_seq = ron_req_u64(&fields, "snapshot_seq")?;
    let glossary_id = ron_req_str(&fields, "glossary_id")?;
    let base_locale = ron_req_str(&fields, "base_locale")?;
    let payload_blake3_hex = ron_req_str(&fields, "payload_blake3_hex")?;
    let content_blake3_hex = ron_req_str(&fields, "content_blake3_hex")?;

    let terms_map = match fields.get("terms") {
        Some(RonVal::Map(m)) => m,
        _ => return Err(String::from("missing or invalid `terms` map in RON")),
    };
    let mut terms = BTreeMap::new();
    for (k, v) in terms_map {
        terms.insert(k.clone(), parse_term_entry_ron(v)?);
    }

    let rules_map = match fields.get("rules") {
        Some(RonVal::Map(m)) => m,
        _ => return Err(String::from("missing or invalid `rules` map in RON")),
    };
    let mut rules = BTreeMap::new();
    for (k, v) in rules_map {
        rules.insert(k.clone(), parse_rule_ron(v)?);
    }

    let review_val = fields
        .get("compliance_review")
        .ok_or_else(|| String::from("missing `compliance_review` in RON"))?;
    let compliance_review = parse_review_ron(review_val)?;

    let tags = ron_req_str_set(&fields, "tags")?;
    let metadata = ron_req_str_map(&fields, "metadata")?;

    Ok(I18nGlossaryTermSnapshot {
        schema_version,
        snapshot_seq,
        glossary_id,
        base_locale,
        terms,
        rules,
        compliance_review,
        tags,
        metadata,
        payload_blake3_hex,
        content_blake3_hex,
    })
}

fn parse_term_entry_ron(val: &RonVal) -> Result<I18nGlossaryTermEntry, String> {
    let RonVal::Struct(fields) = val else {
        return Err(String::from("term entry must be a RON struct"));
    };
    let allowed = [
        "term_id",
        "source_locale",
        "source_text",
        "target_translations",
        "lock_policy",
        "forbidden_terms",
        "ambiguous_terms",
        "domain_tags",
        "notes",
    ];
    for key in fields.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in term entry RON"));
        }
    }
    let term_id = ron_req_str(fields, "term_id")?;
    let source_locale = ron_req_str(fields, "source_locale")?;
    let source_text = ron_req_str(fields, "source_text")?;
    let target_translations = ron_req_str_map(fields, "target_translations")?;
    let lock_policy = I18nGlossaryLockPolicy::parse(&ron_req_ident(fields, "lock_policy")?)?;
    let forbidden_map = match fields.get("forbidden_terms") {
        Some(RonVal::Map(m)) => m,
        _ => return Err(String::from("missing or invalid `forbidden_terms` map")),
    };
    let mut forbidden_terms = BTreeMap::new();
    for (loc, v) in forbidden_map {
        let RonVal::List(items) = v else {
            return Err(format!("`forbidden_terms.{loc}` must be a list"));
        };
        let mut set = BTreeSet::new();
        for item in items {
            let RonVal::Str(s) = item else {
                return Err(format!("`forbidden_terms.{loc}` elements must be strings"));
            };
            set.insert(s.clone());
        }
        forbidden_terms.insert(loc.clone(), set);
    }
    let ambiguous_terms = ron_req_str_set(fields, "ambiguous_terms")?;
    let domain_tags = ron_req_str_set(fields, "domain_tags")?;
    let notes = ron_req_str(fields, "notes")?;

    Ok(I18nGlossaryTermEntry {
        term_id,
        source_locale,
        source_text,
        target_translations,
        lock_policy,
        forbidden_terms,
        ambiguous_terms,
        domain_tags,
        notes,
    })
}

fn parse_rule_ron(val: &RonVal) -> Result<I18nGlossaryConsistencyRule, String> {
    let RonVal::Struct(fields) = val else {
        return Err(String::from("consistency rule must be a RON struct"));
    };
    let allowed = [
        "rule_id",
        "kind",
        "severity",
        "enabled",
        "target_locales",
        "domain_tags",
        "description",
    ];
    for key in fields.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in rule RON"));
        }
    }
    let rule_id = ron_req_str(fields, "rule_id")?;
    let kind = I18nGlossaryRuleKind::parse(&ron_req_ident(fields, "kind")?)?;
    let severity = I18nGlossaryRuleSeverity::parse(&ron_req_ident(fields, "severity")?)?;
    let enabled = match fields.get("enabled") {
        Some(RonVal::Bool(b)) => *b,
        _ => return Err(String::from("missing or invalid boolean `enabled` in RON")),
    };
    let target_locales = ron_req_str_set(fields, "target_locales")?;
    let domain_tags = ron_req_str_set(fields, "domain_tags")?;
    let description = ron_req_str(fields, "description")?;

    Ok(I18nGlossaryConsistencyRule {
        rule_id,
        kind,
        severity,
        enabled,
        target_locales,
        domain_tags,
        description,
    })
}

fn parse_review_ron(val: &RonVal) -> Result<I18nGlossaryComplianceReview, String> {
    let RonVal::Struct(fields) = val else {
        return Err(String::from("compliance_review must be a RON struct"));
    };
    let allowed = [
        "reviewer_id",
        "review_epoch",
        "verdict",
        "info_count",
        "warning_count",
        "error_count",
        "blocking_count",
        "findings",
    ];
    for key in fields.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in compliance_review RON"));
        }
    }
    let reviewer_id = ron_req_str(fields, "reviewer_id")?;
    let review_epoch = ron_req_u64(fields, "review_epoch")?;
    let verdict = I18nGlossaryComplianceVerdict::parse(&ron_req_ident(fields, "verdict")?)?;
    let info_count = ron_req_u32(fields, "info_count")?;
    let warning_count = ron_req_u32(fields, "warning_count")?;
    let error_count = ron_req_u32(fields, "error_count")?;
    let blocking_count = ron_req_u32(fields, "blocking_count")?;
    let findings_list = match fields.get("findings") {
        Some(RonVal::List(items)) => items,
        _ => return Err(String::from("missing or invalid `findings` list in RON")),
    };
    let mut findings = Vec::with_capacity(findings_list.len());
    for item in findings_list {
        let RonVal::Str(s) = item else {
            return Err(String::from("`findings` elements must be strings"));
        };
        findings.push(s.clone());
    }

    Ok(I18nGlossaryComplianceReview {
        reviewer_id,
        review_epoch,
        verdict,
        info_count,
        warning_count,
        error_count,
        blocking_count,
        findings,
    })
}

fn ron_req_str(fields: &BTreeMap<String, RonVal>, key: &str) -> Result<String, String> {
    match fields.get(key) {
        Some(RonVal::Str(s)) => Ok(s.clone()),
        _ => Err(format!("missing or invalid string field `{key}` in RON")),
    }
}

fn ron_req_ident(fields: &BTreeMap<String, RonVal>, key: &str) -> Result<String, String> {
    match fields.get(key) {
        Some(RonVal::Ident(s)) => Ok(s.clone()),
        _ => Err(format!("missing or invalid enum ident `{key}` in RON")),
    }
}

fn ron_req_u64(fields: &BTreeMap<String, RonVal>, key: &str) -> Result<u64, String> {
    match fields.get(key) {
        Some(RonVal::U64(v)) => Ok(*v),
        _ => Err(format!("missing or invalid u64 field `{key}` in RON")),
    }
}

fn ron_req_u32(fields: &BTreeMap<String, RonVal>, key: &str) -> Result<u32, String> {
    let v = ron_req_u64(fields, key)?;
    u32::try_from(v).map_err(|_| format!("RON field `{key}` value {v} overflows u32"))
}

fn ron_req_str_set(
    fields: &BTreeMap<String, RonVal>,
    key: &str,
) -> Result<BTreeSet<String>, String> {
    let items = match fields.get(key) {
        Some(RonVal::List(items)) => items,
        _ => return Err(format!("missing or invalid list field `{key}` in RON")),
    };
    let mut set = BTreeSet::new();
    for item in items {
        let RonVal::Str(s) = item else {
            return Err(format!("RON list `{key}` elements must be strings"));
        };
        set.insert(s.clone());
    }
    Ok(set)
}

fn ron_req_str_map(
    fields: &BTreeMap<String, RonVal>,
    key: &str,
) -> Result<BTreeMap<String, String>, String> {
    let map = match fields.get(key) {
        Some(RonVal::Map(m)) => m,
        _ => return Err(format!("missing or invalid map field `{key}` in RON")),
    };
    let mut out = BTreeMap::new();
    for (k, v) in map {
        let RonVal::Str(s) = v else {
            return Err(format!("RON map `{key}.{k}` value must be a string"));
        };
        out.insert(k.clone(), s.clone());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot(
        seq: u64,
        glossary_id: &str,
        verdict: I18nGlossaryComplianceVerdict,
    ) -> I18nGlossaryTermSnapshot {
        let mut translations = BTreeMap::new();
        translations.insert(String::from("zh-Hans-CN"), String::from("茶壶引擎"));
        translations.insert(String::from("ja-JP"), String::from("ティーポットエンジン"));
        let mut forbidden = BTreeMap::new();
        forbidden.insert(
            String::from("zh-Hans-CN"),
            BTreeSet::from([String::from("错误译名")]),
        );
        let term = I18nGlossaryTermEntry::new(
            "brand.engine_name",
            "en-US",
            "Unbound Engine",
            translations,
            I18nGlossaryLockPolicy::StrictLocked,
            forbidden,
            BTreeSet::from([String::from("Engine")]),
            BTreeSet::from([String::from("branding")]),
            "Canonical engine name",
        )
        .expect("valid term");
        let rule = I18nGlossaryConsistencyRule::new(
            "rule.forbid_terms",
            I18nGlossaryRuleKind::ForbidTerms,
            I18nGlossaryRuleSeverity::Blocking,
            true,
            BTreeSet::from([String::from("zh-Hans-CN")]),
            BTreeSet::from([String::from("branding")]),
            "Block forbidden brand terms",
        )
        .expect("valid rule");
        let (warn_c, err_c, block_c, findings) = match verdict {
            I18nGlossaryComplianceVerdict::Compliant => (0, 0, 0, Vec::new()),
            I18nGlossaryComplianceVerdict::CompliantWithWarnings => {
                (1, 0, 0, vec![String::from("minor style warning")])
            }
            I18nGlossaryComplianceVerdict::RequireReview => {
                (0, 1, 0, vec![String::from("ambiguous term review needed")])
            }
            I18nGlossaryComplianceVerdict::Rejected => {
                (0, 0, 1, vec![String::from("blocking rule violation")])
            }
        };
        let review = I18nGlossaryComplianceReview::new(
            "l10n-ci-bot",
            seq * 10,
            verdict,
            1,
            warn_c,
            err_c,
            block_c,
            findings,
        )
        .expect("valid review");
        I18nGlossaryTermSnapshot::new(seq, glossary_id, "en-US", vec![term], vec![rule], review)
            .expect("valid snapshot")
    }

    #[test]
    fn snapshot_ron_and_json_roundtrip_and_digest_verification() {
        let snap = sample_snapshot(1, "glossary-v1", I18nGlossaryComplianceVerdict::Compliant);
        let ron = snap.to_canonical_ron();
        let json = snap.to_canonical_json();
        let parsed_ron = parse_i18n_glossary_term_snapshot_str(&ron).expect("parse RON");
        let parsed_json = parse_i18n_glossary_term_snapshot_str(&json).expect("parse JSON");
        assert_eq!(parsed_ron, snap);
        assert_eq!(parsed_json, snap);
    }

    #[test]
    fn rejects_do_not_translate_mismatch_and_forbidden_term() {
        let mut bad_dnt = BTreeMap::new();
        bad_dnt.insert(String::from("zh-Hans-CN"), String::from("翻译了"));
        assert!(
            I18nGlossaryTermEntry::new(
                "brand.sdk",
                "en-US",
                "UnboundSDK",
                bad_dnt,
                I18nGlossaryLockPolicy::DoNotTranslate,
                BTreeMap::new(),
                BTreeSet::new(),
                BTreeSet::new(),
                "",
            )
            .is_err()
        );

        let mut tr = BTreeMap::new();
        tr.insert(String::from("zh-Hans-CN"), String::from("包含禁用词的译文"));
        let mut forb = BTreeMap::new();
        forb.insert(
            String::from("zh-Hans-CN"),
            BTreeSet::from([String::from("禁用词")]),
        );
        assert!(
            I18nGlossaryTermEntry::new(
                "term.bad",
                "en-US",
                "Source",
                tr,
                I18nGlossaryLockPolicy::StrictLocked,
                forb,
                BTreeSet::new(),
                BTreeSet::new(),
                "",
            )
            .is_err()
        );
    }

    #[test]
    fn history_file_name_roundtrip_and_identifier_validation() {
        let name = i18n_glossary_term_history_file_name(42);
        assert_eq!(name, "seq_00000000000000000042.glossary_terms.ron");
        assert_eq!(parse_i18n_glossary_term_history_sequence(&name), Some(42));
        assert_eq!(
            parse_i18n_glossary_term_history_sequence(
                "seq_00000000000000000000.glossary_terms.ron"
            ),
            None
        );
        assert!(validate_i18n_glossary_identifier("term_id", "ui.btn_ok-1").is_ok());
        assert!(validate_i18n_glossary_identifier("term_id", "A").is_err());
        assert!(validate_i18n_glossary_identifier("term_id", "Bad_Id").is_err());
    }

    #[test]
    fn diff_detects_term_and_verdict_regression() {
        let before = sample_snapshot(1, "glossary-v1", I18nGlossaryComplianceVerdict::Compliant);
        let after = sample_snapshot(2, "glossary-v2", I18nGlossaryComplianceVerdict::Rejected);
        let diff = compute_i18n_glossary_term_diff(&before, &after).expect("diff");
        assert!(!diff.is_empty());
        assert!(diff.has_verdict_regression());
        assert_eq!(diff.diff_blake3_hex.len(), 64);
    }
}
