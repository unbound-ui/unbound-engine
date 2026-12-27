use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};

use crate::mod_manifest::{ModCapability, ModId};
use crate::mod_stack::ActiveModRecord;

pub const MOD_I18N_OVERLAY_SCHEMA_VERSION: u32 = 1;
pub const MOD_I18N_OVERLAY_DIGEST_DOMAIN: &[u8] = b"unbound-engine-assets:mod-i18n-overlay:v1\0";
pub const DEFAULT_FALLBACK_LOCALE: &str = "en";
pub const MAX_I18N_KEY_LEN: usize = 256;
pub const MAX_I18N_LOCALE_LEN: usize = 32;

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum I18nOverlayError {
    InvalidLocale {
        locale: String,
        reason: String,
    },
    InvalidKey {
        key: String,
        reason: String,
    },
    InvalidModId {
        mod_id: String,
    },
    DuplicateModOverlay {
        mod_id: ModId,
    },
    InactiveMod {
        mod_id: ModId,
    },
    MissingCapability {
        mod_id: ModId,
        capability: ModCapability,
    },
    MalformedPlaceholder {
        template: String,
        reason: String,
    },
}

impl fmt::Display for I18nOverlayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLocale { locale, reason } => {
                write!(f, "invalid locale tag `{locale}`: {reason}")
            }
            Self::InvalidKey { key, reason } => {
                write!(f, "invalid i18n key `{key}`: {reason}")
            }
            Self::InvalidModId { mod_id } => {
                write!(f, "invalid mod id `{mod_id}` in i18n overlay")
            }
            Self::DuplicateModOverlay { mod_id } => {
                write!(f, "duplicate i18n overlay for mod `{mod_id}`")
            }
            Self::InactiveMod { mod_id } => {
                write!(f, "i18n overlay references inactive mod `{mod_id}`")
            }
            Self::MissingCapability { mod_id, capability } => {
                write!(
                    f,
                    "mod `{mod_id}` lacks required capability `{capability:?}` for i18n overlay"
                )
            }
            Self::MalformedPlaceholder { template, reason } => {
                write!(
                    f,
                    "malformed placeholder in template `{template}`: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for I18nOverlayError {}

pub fn normalize_locale_tag(raw: &str) -> Result<String, I18nOverlayError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(I18nOverlayError::InvalidLocale {
            locale: raw.to_owned(),
            reason: String::from("locale tag must not be empty"),
        });
    }
    if trimmed.len() > MAX_I18N_LOCALE_LEN {
        return Err(I18nOverlayError::InvalidLocale {
            locale: raw.to_owned(),
            reason: format!("locale tag exceeds max length {MAX_I18N_LOCALE_LEN}"),
        });
    }

    let replaced = trimmed.replace('_', "-");
    let mut parts = Vec::new();
    for (idx, part) in replaced.split('-').enumerate() {
        if part.is_empty() {
            return Err(I18nOverlayError::InvalidLocale {
                locale: raw.to_owned(),
                reason: String::from("locale tag contains empty subtag"),
            });
        }
        if !part.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(I18nOverlayError::InvalidLocale {
                locale: raw.to_owned(),
                reason: String::from("locale subtags must be ASCII alphanumeric"),
            });
        }
        if idx == 0 {
            if !(2..=3).contains(&part.len()) || !part.bytes().all(|b| b.is_ascii_alphabetic()) {
                return Err(I18nOverlayError::InvalidLocale {
                    locale: raw.to_owned(),
                    reason: String::from("primary language subtag must be 2..=3 ASCII letters"),
                });
            }
            parts.push(part.to_ascii_lowercase());
        } else if part.len() == 4 && part.bytes().all(|b| b.is_ascii_alphabetic()) {
            let mut chars = part.chars();
            let mut title = String::with_capacity(4);
            if let Some(first) = chars.next() {
                title.push(first.to_ascii_uppercase());
            }
            for ch in chars {
                title.push(ch.to_ascii_lowercase());
            }
            parts.push(title);
        } else if (part.len() == 2 && part.bytes().all(|b| b.is_ascii_alphabetic()))
            || (part.len() == 3 && part.bytes().all(|b| b.is_ascii_digit()))
        {
            parts.push(part.to_ascii_uppercase());
        } else {
            parts.push(part.to_ascii_lowercase());
        }
    }

    Ok(parts.join("-"))
}

pub fn build_locale_fallback_chain(
    locale: &str,
    default_locale: &str,
) -> Result<Vec<String>, I18nOverlayError> {
    let normalized = normalize_locale_tag(locale)?;
    let normalized_default = normalize_locale_tag(default_locale)?;

    let mut chain = Vec::new();
    let segments: Vec<&str> = normalized.split('-').collect();
    for len in (1..=segments.len()).rev() {
        let candidate = segments[..len].join("-");
        if !chain.contains(&candidate) {
            chain.push(candidate);
        }
    }

    let default_segments: Vec<&str> = normalized_default.split('-').collect();
    for len in (1..=default_segments.len()).rev() {
        let candidate = default_segments[..len].join("-");
        if !chain.contains(&candidate) {
            chain.push(candidate);
        }
    }

    Ok(chain)
}

pub fn validate_i18n_key(key: &str) -> Result<(), I18nOverlayError> {
    if key.is_empty() {
        return Err(I18nOverlayError::InvalidKey {
            key: key.to_owned(),
            reason: String::from("key must not be empty"),
        });
    }
    if key.len() > MAX_I18N_KEY_LEN {
        return Err(I18nOverlayError::InvalidKey {
            key: key.to_owned(),
            reason: format!("key exceeds max length {MAX_I18N_KEY_LEN}"),
        });
    }
    if key.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err(I18nOverlayError::InvalidKey {
            key: key.to_owned(),
            reason: String::from("key must not contain whitespace or control characters"),
        });
    }
    Ok(())
}

pub fn extract_named_placeholders(template: &str) -> Result<BTreeSet<String>, I18nOverlayError> {
    let mut placeholders = BTreeSet::new();
    let chars: Vec<char> = template.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        match chars[i] {
            '{' => {
                if i + 1 < chars.len() && chars[i + 1] == '{' {
                    i += 2;
                    continue;
                }
                let start = i + 1;
                let mut end = start;
                while end < chars.len() && chars[end] != '}' && chars[end] != '{' {
                    end += 1;
                }
                if end >= chars.len() || chars[end] != '}' {
                    return Err(I18nOverlayError::MalformedPlaceholder {
                        template: template.to_owned(),
                        reason: String::from("unclosed `{` placeholder delimiter"),
                    });
                }
                let raw_inner: String = chars[start..end].iter().collect();
                let name = raw_inner.split(':').next().unwrap_or("").trim();
                if name.is_empty() {
                    return Err(I18nOverlayError::MalformedPlaceholder {
                        template: template.to_owned(),
                        reason: String::from("empty `{}` placeholder is not allowed"),
                    });
                }
                if !is_valid_placeholder_name(name) {
                    return Err(I18nOverlayError::MalformedPlaceholder {
                        template: template.to_owned(),
                        reason: format!("invalid placeholder identifier `{name}`"),
                    });
                }
                placeholders.insert(name.to_owned());
                i = end + 1;
            }
            '}' => {
                if i + 1 < chars.len() && chars[i + 1] == '}' {
                    i += 2;
                    continue;
                }
                return Err(I18nOverlayError::MalformedPlaceholder {
                    template: template.to_owned(),
                    reason: String::from("unmatched `}` placeholder delimiter"),
                });
            }
            _ => {
                i += 1;
            }
        }
    }

    Ok(placeholders)
}

fn is_valid_placeholder_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum I18nLayerOrigin {
    Base,
    Mod { mod_id: ModId, priority: i32 },
}

impl I18nLayerOrigin {
    #[must_use]
    pub const fn is_base(&self) -> bool {
        matches!(self, Self::Base)
    }

    #[must_use]
    pub fn mod_id(&self) -> Option<&ModId> {
        match self {
            Self::Base => None,
            Self::Mod { mod_id, .. } => Some(mod_id),
        }
    }

    #[must_use]
    pub const fn priority(&self) -> Option<i32> {
        match self {
            Self::Base => None,
            Self::Mod { priority, .. } => Some(*priority),
        }
    }

    #[must_use]
    pub fn as_label(&self) -> String {
        match self {
            Self::Base => String::from("base"),
            Self::Mod { mod_id, .. } => format!("mod:{mod_id}"),
        }
    }

    const fn tag(&self) -> u8 {
        match self {
            Self::Base => 0,
            Self::Mod { .. } => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseI18nCatalog {
    pub default_locale: String,
    pub locales: BTreeMap<String, BTreeMap<String, String>>,
    pub required_keys: BTreeSet<String>,
}

impl Default for BaseI18nCatalog {
    fn default() -> Self {
        Self::new(DEFAULT_FALLBACK_LOCALE)
    }
}

impl BaseI18nCatalog {
    #[must_use]
    pub fn new(default_locale: impl Into<String>) -> Self {
        Self {
            default_locale: default_locale.into(),
            locales: BTreeMap::new(),
            required_keys: BTreeSet::new(),
        }
    }

    pub fn insert_entry(
        &mut self,
        locale: impl Into<String>,
        key: impl Into<String>,
        value: impl Into<String>,
    ) {
        self.locales
            .entry(locale.into())
            .or_default()
            .insert(key.into(), value.into());
    }

    pub fn add_required_key(&mut self, key: impl Into<String>) {
        self.required_keys.insert(key.into());
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModI18nOverlay {
    pub mod_id: ModId,
    pub priority: i32,
    pub locales: BTreeMap<String, BTreeMap<String, String>>,
}

impl ModI18nOverlay {
    #[must_use]
    pub fn new(mod_id: ModId, priority: i32) -> Self {
        Self {
            mod_id,
            priority,
            locales: BTreeMap::new(),
        }
    }

    pub fn insert_entry(
        &mut self,
        locale: impl Into<String>,
        key: impl Into<String>,
        value: impl Into<String>,
    ) {
        self.locales
            .entry(locale.into())
            .or_default()
            .insert(key.into(), value.into());
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct I18nMergeOptions {
    pub reject_placeholder_mismatch: bool,
    pub reject_malformed_placeholders: bool,
    pub reject_empty_translations: bool,
    pub required_keys: BTreeSet<String>,
}

impl Default for I18nMergeOptions {
    fn default() -> Self {
        Self {
            reject_placeholder_mismatch: true,
            reject_malformed_placeholders: true,
            reject_empty_translations: true,
            required_keys: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum I18nDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl I18nDiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum I18nDiagnosticKind {
    ModOverrideConflict,
    SamePriorityModConflict,
    PlaceholderMismatch,
    MalformedPlaceholder,
    EmptyTranslation,
    MissingRequiredKey,
}

impl I18nDiagnosticKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModOverrideConflict => "mod_override_conflict",
            Self::SamePriorityModConflict => "same_priority_mod_conflict",
            Self::PlaceholderMismatch => "placeholder_mismatch",
            Self::MalformedPlaceholder => "malformed_placeholder",
            Self::EmptyTranslation => "empty_translation",
            Self::MissingRequiredKey => "missing_required_key",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::ModOverrideConflict => 0,
            Self::SamePriorityModConflict => 1,
            Self::PlaceholderMismatch => 2,
            Self::MalformedPlaceholder => 3,
            Self::EmptyTranslation => 4,
            Self::MissingRequiredKey => 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct I18nAuditDiagnostic {
    pub severity: I18nDiagnosticSeverity,
    pub kind: I18nDiagnosticKind,
    pub locale: String,
    pub key: String,
    pub source: Option<I18nLayerOrigin>,
    pub expected_placeholders: BTreeSet<String>,
    pub actual_placeholders: BTreeSet<String>,
    pub blocked: bool,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct I18nEntrySource {
    pub origin: I18nLayerOrigin,
    pub value: String,
    pub placeholders: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedI18nEntry {
    pub locale: String,
    pub key: String,
    pub value: String,
    pub owner: I18nLayerOrigin,
    pub placeholders: BTreeSet<String>,
    pub shadowed_sources: Vec<I18nEntrySource>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedI18nLookup {
    pub requested_locale: String,
    pub resolved_locale: String,
    pub key: String,
    pub value: String,
    pub owner: I18nLayerOrigin,
    pub fallback_chain: Vec<String>,
    pub used_fallback: bool,
    pub shadowed_sources: Vec<I18nEntrySource>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct I18nOverrideConflict {
    pub locale: String,
    pub key: String,
    pub winner: I18nLayerOrigin,
    pub contending_mods: Vec<I18nLayerOrigin>,
    pub same_priority_contenders: Vec<ModId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModI18nOverlaySnapshot {
    pub schema_version: u32,
    pub default_locale: String,
    pub applied_layers: Vec<I18nLayerOrigin>,
    pub entries: BTreeMap<String, BTreeMap<String, MergedI18nEntry>>,
    pub fallback_chains: BTreeMap<String, Vec<String>>,
    pub conflicts: Vec<I18nOverrideConflict>,
    pub diagnostics: Vec<I18nAuditDiagnostic>,
    pub error_count: usize,
    pub warning_count: usize,
    pub blocked_override_count: usize,
    #[serde(with = "hex32_serde")]
    pub snapshot_digest_blake3: [u8; 32],
}

impl ModI18nOverlaySnapshot {
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.error_count > 0
    }

    #[must_use]
    pub fn has_conflicts(&self) -> bool {
        !self.conflicts.is_empty()
    }

    #[must_use]
    pub fn entry(&self, locale: &str, key: &str) -> Option<&MergedI18nEntry> {
        let normalized = normalize_locale_tag(locale).ok()?;
        self.entries.get(&normalized)?.get(key)
    }

    pub fn fallback_chain_for(
        &self,
        requested_locale: &str,
    ) -> Result<Vec<String>, I18nOverlayError> {
        build_locale_fallback_chain(requested_locale, &self.default_locale)
    }

    pub fn resolve(
        &self,
        requested_locale: &str,
        key: &str,
    ) -> Result<Option<ResolvedI18nLookup>, I18nOverlayError> {
        validate_i18n_key(key)?;
        let normalized_requested = normalize_locale_tag(requested_locale)?;
        let fallback_chain =
            build_locale_fallback_chain(&normalized_requested, &self.default_locale)?;

        for candidate in &fallback_chain {
            if let Some(entry) = self.entries.get(candidate).and_then(|map| map.get(key)) {
                return Ok(Some(ResolvedI18nLookup {
                    requested_locale: normalized_requested.clone(),
                    resolved_locale: candidate.clone(),
                    key: key.to_owned(),
                    value: entry.value.clone(),
                    owner: entry.owner.clone(),
                    fallback_chain,
                    used_fallback: *candidate != normalized_requested,
                    shadowed_sources: entry.shadowed_sources.clone(),
                }));
            }
        }

        Ok(None)
    }

    #[must_use]
    pub fn snapshot_digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.snapshot_digest_blake3, &mut out);
        out
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_I18N_OVERLAY_DIGEST_DOMAIN);
        out.extend_from_slice(&self.schema_version.to_le_bytes());
        write_len_prefixed_str(out, &self.default_locale);

        out.extend_from_slice(&(self.applied_layers.len() as u64).to_le_bytes());
        for layer in &self.applied_layers {
            encode_layer_origin(out, layer);
        }

        out.extend_from_slice(&(self.entries.len() as u64).to_le_bytes());
        for (locale, key_map) in &self.entries {
            write_len_prefixed_str(out, locale);
            out.extend_from_slice(&(key_map.len() as u64).to_le_bytes());
            for (key, entry) in key_map {
                write_len_prefixed_str(out, key);
                write_len_prefixed_str(out, &entry.value);
                encode_layer_origin(out, &entry.owner);
                encode_str_set(out, &entry.placeholders);
                out.extend_from_slice(&(entry.shadowed_sources.len() as u64).to_le_bytes());
                for shadowed in &entry.shadowed_sources {
                    encode_layer_origin(out, &shadowed.origin);
                    write_len_prefixed_str(out, &shadowed.value);
                    encode_str_set(out, &shadowed.placeholders);
                }
            }
        }

        out.extend_from_slice(&(self.fallback_chains.len() as u64).to_le_bytes());
        for (locale, chain) in &self.fallback_chains {
            write_len_prefixed_str(out, locale);
            out.extend_from_slice(&(chain.len() as u64).to_le_bytes());
            for item in chain {
                write_len_prefixed_str(out, item);
            }
        }

        out.extend_from_slice(&(self.conflicts.len() as u64).to_le_bytes());
        for conflict in &self.conflicts {
            write_len_prefixed_str(out, &conflict.locale);
            write_len_prefixed_str(out, &conflict.key);
            encode_layer_origin(out, &conflict.winner);
            out.extend_from_slice(&(conflict.contending_mods.len() as u64).to_le_bytes());
            for contender in &conflict.contending_mods {
                encode_layer_origin(out, contender);
            }
            out.extend_from_slice(&(conflict.same_priority_contenders.len() as u64).to_le_bytes());
            for mod_id in &conflict.same_priority_contenders {
                write_len_prefixed_str(out, mod_id.as_str());
            }
        }

        out.extend_from_slice(&(self.diagnostics.len() as u64).to_le_bytes());
        for diag in &self.diagnostics {
            out.push(diag.severity.tag());
            out.push(diag.kind.tag());
            write_len_prefixed_str(out, &diag.locale);
            write_len_prefixed_str(out, &diag.key);
            encode_opt_layer_origin(out, diag.source.as_ref());
            encode_str_set(out, &diag.expected_placeholders);
            encode_str_set(out, &diag.actual_placeholders);
            out.push(u8::from(diag.blocked));
            write_len_prefixed_str(out, &diag.message);
        }

        out.extend_from_slice(&(self.error_count as u64).to_le_bytes());
        out.extend_from_slice(&(self.warning_count as u64).to_le_bytes());
        out.extend_from_slice(&(self.blocked_override_count as u64).to_le_bytes());
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_snapshot_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }
}

pub fn merge_mod_i18n_overlays_for_active_mods(
    base: &BaseI18nCatalog,
    active_mods: &[ActiveModRecord],
    overlays: &[ModI18nOverlay],
    options: &I18nMergeOptions,
) -> Result<ModI18nOverlaySnapshot, I18nOverlayError> {
    let mut active_by_id: BTreeMap<&ModId, &ActiveModRecord> = BTreeMap::new();
    for record in active_mods {
        active_by_id.insert(&record.id, record);
    }

    let mut aligned_overlays = Vec::with_capacity(overlays.len());
    for overlay in overlays {
        if !overlay.mod_id.is_valid() {
            return Err(I18nOverlayError::InvalidModId {
                mod_id: overlay.mod_id.as_str().to_owned(),
            });
        }
        let Some(record) = active_by_id.get(&overlay.mod_id) else {
            return Err(I18nOverlayError::InactiveMod {
                mod_id: overlay.mod_id.clone(),
            });
        };
        if !record.capabilities.contains(&ModCapability::AssetsOverlay) {
            return Err(I18nOverlayError::MissingCapability {
                mod_id: overlay.mod_id.clone(),
                capability: ModCapability::AssetsOverlay,
            });
        }
        let mut aligned = overlay.clone();
        aligned.priority = record.priority;
        aligned_overlays.push(aligned);
    }

    merge_mod_i18n_overlays(base, &aligned_overlays, options)
}

pub fn merge_mod_i18n_overlays(
    base: &BaseI18nCatalog,
    overlays: &[ModI18nOverlay],
    options: &I18nMergeOptions,
) -> Result<ModI18nOverlaySnapshot, I18nOverlayError> {
    let default_locale = normalize_locale_tag(&base.default_locale)?;

    let mut required_keys = BTreeSet::new();
    for key in &base.required_keys {
        validate_i18n_key(key)?;
        required_keys.insert(key.clone());
    }
    for key in &options.required_keys {
        validate_i18n_key(key)?;
        required_keys.insert(key.clone());
    }

    let normalized_base = normalize_locale_table(&base.locales)?;
    let ordered_overlays = validate_and_order_overlays(overlays)?;

    let mut applied_layers = Vec::with_capacity(ordered_overlays.len() + 1);
    applied_layers.push(I18nLayerOrigin::Base);
    for (mod_id, priority, _) in &ordered_overlays {
        applied_layers.push(I18nLayerOrigin::Mod {
            mod_id: mod_id.clone(),
            priority: *priority,
        });
    }

    let mut entries: BTreeMap<String, BTreeMap<String, MergedI18nEntry>> = BTreeMap::new();
    let mut base_placeholders: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut diagnostics: Vec<I18nAuditDiagnostic> = Vec::new();
    let mut blocked_override_count: usize = 0;

    for (locale, key_map) in &normalized_base {
        for (key, value) in key_map {
            let placeholders = match extract_named_placeholders(value) {
                Ok(parsed) => {
                    base_placeholders.insert((locale.clone(), key.clone()), parsed.clone());
                    parsed
                }
                Err(err) => {
                    diagnostics.push(I18nAuditDiagnostic {
                        severity: I18nDiagnosticSeverity::Error,
                        kind: I18nDiagnosticKind::MalformedPlaceholder,
                        locale: locale.clone(),
                        key: key.clone(),
                        source: Some(I18nLayerOrigin::Base),
                        expected_placeholders: BTreeSet::new(),
                        actual_placeholders: BTreeSet::new(),
                        blocked: false,
                        message: format!("base translation has malformed placeholder: {err}"),
                    });
                    BTreeSet::new()
                }
            };

            if value.trim().is_empty() {
                diagnostics.push(I18nAuditDiagnostic {
                    severity: I18nDiagnosticSeverity::Error,
                    kind: I18nDiagnosticKind::EmptyTranslation,
                    locale: locale.clone(),
                    key: key.clone(),
                    source: Some(I18nLayerOrigin::Base),
                    expected_placeholders: BTreeSet::new(),
                    actual_placeholders: placeholders.clone(),
                    blocked: false,
                    message: format!("base translation for `{locale}` / `{key}` is empty"),
                });
            }

            entries.entry(locale.clone()).or_default().insert(
                key.clone(),
                MergedI18nEntry {
                    locale: locale.clone(),
                    key: key.clone(),
                    value: value.clone(),
                    owner: I18nLayerOrigin::Base,
                    placeholders,
                    shadowed_sources: Vec::new(),
                },
            );
        }
    }

    let mut mod_contenders: BTreeMap<(String, String), Vec<I18nLayerOrigin>> = BTreeMap::new();

    for (mod_id, priority, locale_map) in &ordered_overlays {
        let origin = I18nLayerOrigin::Mod {
            mod_id: mod_id.clone(),
            priority: *priority,
        };

        for (locale, key_map) in locale_map {
            let fallback_chain = build_locale_fallback_chain(locale, &default_locale)?;

            for (key, value) in key_map {
                mod_contenders
                    .entry((locale.clone(), key.clone()))
                    .or_default()
                    .push(origin.clone());

                let expected = resolve_expected_placeholders(
                    &fallback_chain,
                    key,
                    &base_placeholders,
                    &entries,
                );

                if value.trim().is_empty() {
                    let blocked = options.reject_empty_translations;
                    if blocked {
                        blocked_override_count += 1;
                    }
                    diagnostics.push(I18nAuditDiagnostic {
                        severity: I18nDiagnosticSeverity::Error,
                        kind: I18nDiagnosticKind::EmptyTranslation,
                        locale: locale.clone(),
                        key: key.clone(),
                        source: Some(origin.clone()),
                        expected_placeholders: expected.unwrap_or_default(),
                        actual_placeholders: BTreeSet::new(),
                        blocked,
                        message: format!(
                            "mod `{mod_id}` provided an empty translation for `{locale}` / `{key}`"
                        ),
                    });
                    if blocked {
                        continue;
                    }
                }

                let actual_placeholders = match extract_named_placeholders(value) {
                    Ok(parsed) => parsed,
                    Err(err) => {
                        let blocked = options.reject_malformed_placeholders;
                        if blocked {
                            blocked_override_count += 1;
                        }
                        diagnostics.push(I18nAuditDiagnostic {
                            severity: I18nDiagnosticSeverity::Error,
                            kind: I18nDiagnosticKind::MalformedPlaceholder,
                            locale: locale.clone(),
                            key: key.clone(),
                            source: Some(origin.clone()),
                            expected_placeholders: expected.unwrap_or_default(),
                            actual_placeholders: BTreeSet::new(),
                            blocked,
                            message: format!(
                                "mod `{mod_id}` provided malformed placeholder for `{locale}` / `{key}`: {err}"
                            ),
                        });
                        if blocked {
                            continue;
                        }
                        BTreeSet::new()
                    }
                };

                if let Some(expected_set) = expected
                    && actual_placeholders != expected_set
                {
                    let blocked = options.reject_placeholder_mismatch;
                    if blocked {
                        blocked_override_count += 1;
                    }
                    diagnostics.push(I18nAuditDiagnostic {
                        severity: I18nDiagnosticSeverity::Error,
                        kind: I18nDiagnosticKind::PlaceholderMismatch,
                        locale: locale.clone(),
                        key: key.clone(),
                        source: Some(origin.clone()),
                        expected_placeholders: expected_set.clone(),
                        actual_placeholders: actual_placeholders.clone(),
                        blocked,
                        message: format!(
                            "mod `{mod_id}` placeholder mismatch for `{locale}` / `{key}`: expected {expected_set:?}, got {actual_placeholders:?}"
                        ),
                    });
                    if blocked {
                        continue;
                    }
                }

                let locale_entries = entries.entry(locale.clone()).or_default();
                if let Some(existing) = locale_entries.get_mut(key) {
                    let previous = I18nEntrySource {
                        origin: existing.owner.clone(),
                        value: existing.value.clone(),
                        placeholders: existing.placeholders.clone(),
                    };
                    existing.shadowed_sources.insert(0, previous);
                    existing.value = value.clone();
                    existing.owner = origin.clone();
                    existing.placeholders = actual_placeholders;
                } else {
                    locale_entries.insert(
                        key.clone(),
                        MergedI18nEntry {
                            locale: locale.clone(),
                            key: key.clone(),
                            value: value.clone(),
                            owner: origin.clone(),
                            placeholders: actual_placeholders,
                            shadowed_sources: Vec::new(),
                        },
                    );
                }
            }
        }
    }

    let mut conflicts = Vec::new();
    for ((locale, key), mut contenders) in mod_contenders {
        if contenders.len() < 2 {
            continue;
        }
        contenders.reverse();
        let same_priority = find_same_priority_contenders(&contenders);
        let winner = entries
            .get(&locale)
            .and_then(|map| map.get(&key))
            .map_or_else(|| contenders[0].clone(), |entry| entry.owner.clone());

        let (kind, message) = if !same_priority.is_empty() {
            (
                I18nDiagnosticKind::SamePriorityModConflict,
                format!(
                    "multiple mods at identical priority contend for `{locale}` / `{key}`; winner is {}",
                    winner.as_label()
                ),
            )
        } else {
            (
                I18nDiagnosticKind::ModOverrideConflict,
                format!(
                    "multiple mods override `{locale}` / `{key}`; winner is {}",
                    winner.as_label()
                ),
            )
        };

        diagnostics.push(I18nAuditDiagnostic {
            severity: I18nDiagnosticSeverity::Warning,
            kind,
            locale: locale.clone(),
            key: key.clone(),
            source: Some(winner.clone()),
            expected_placeholders: BTreeSet::new(),
            actual_placeholders: BTreeSet::new(),
            blocked: false,
            message,
        });

        conflicts.push(I18nOverrideConflict {
            locale,
            key,
            winner,
            contending_mods: contenders,
            same_priority_contenders: same_priority,
        });
    }

    for key in &required_keys {
        let has_default = entries
            .get(&default_locale)
            .and_then(|map| map.get(key))
            .is_some_and(|entry| !entry.value.trim().is_empty());
        if !has_default {
            diagnostics.push(I18nAuditDiagnostic {
                severity: I18nDiagnosticSeverity::Error,
                kind: I18nDiagnosticKind::MissingRequiredKey,
                locale: default_locale.clone(),
                key: key.clone(),
                source: None,
                expected_placeholders: BTreeSet::new(),
                actual_placeholders: BTreeSet::new(),
                blocked: false,
                message: format!(
                    "required i18n key `{key}` is missing from default locale `{default_locale}`"
                ),
            });
        }
    }

    let mut fallback_chains = BTreeMap::new();
    let mut all_locales: BTreeSet<String> = entries.keys().cloned().collect();
    all_locales.insert(default_locale.clone());
    for locale in all_locales {
        let chain = build_locale_fallback_chain(&locale, &default_locale)?;
        fallback_chains.insert(locale, chain);
    }

    diagnostics.sort_by(|a, b| {
        (
            &a.locale,
            &a.key,
            a.severity,
            a.kind,
            &a.source,
            a.blocked,
            &a.message,
        )
            .cmp(&(
                &b.locale,
                &b.key,
                b.severity,
                b.kind,
                &b.source,
                b.blocked,
                &b.message,
            ))
    });

    let error_count = diagnostics
        .iter()
        .filter(|diag| diag.severity == I18nDiagnosticSeverity::Error)
        .count();
    let warning_count = diagnostics
        .iter()
        .filter(|diag| diag.severity == I18nDiagnosticSeverity::Warning)
        .count();

    let mut snapshot = ModI18nOverlaySnapshot {
        schema_version: MOD_I18N_OVERLAY_SCHEMA_VERSION,
        default_locale,
        applied_layers,
        entries,
        fallback_chains,
        conflicts,
        diagnostics,
        error_count,
        warning_count,
        blocked_override_count,
        snapshot_digest_blake3: [0_u8; 32],
    };

    let mut scratch = Vec::with_capacity(512);
    snapshot.snapshot_digest_blake3 = snapshot.compute_digest_blake3_into(&mut scratch);
    Ok(snapshot)
}

type NormalizedLocaleTable = BTreeMap<String, BTreeMap<String, String>>;

fn normalize_locale_table(
    raw_locales: &BTreeMap<String, BTreeMap<String, String>>,
) -> Result<NormalizedLocaleTable, I18nOverlayError> {
    let mut out: NormalizedLocaleTable = BTreeMap::new();
    for (raw_locale, key_map) in raw_locales {
        let locale = normalize_locale_tag(raw_locale)?;
        let target = out.entry(locale).or_default();
        for (key, value) in key_map {
            validate_i18n_key(key)?;
            target.insert(key.clone(), value.clone());
        }
    }
    Ok(out)
}

fn validate_and_order_overlays(
    overlays: &[ModI18nOverlay],
) -> Result<Vec<(ModId, i32, NormalizedLocaleTable)>, I18nOverlayError> {
    let mut seen_mods = BTreeSet::new();
    let mut normalized = Vec::with_capacity(overlays.len());

    for overlay in overlays {
        if !overlay.mod_id.is_valid() {
            return Err(I18nOverlayError::InvalidModId {
                mod_id: overlay.mod_id.as_str().to_owned(),
            });
        }
        if !seen_mods.insert(overlay.mod_id.clone()) {
            return Err(I18nOverlayError::DuplicateModOverlay {
                mod_id: overlay.mod_id.clone(),
            });
        }
        let locales = normalize_locale_table(&overlay.locales)?;
        normalized.push((overlay.mod_id.clone(), overlay.priority, locales));
    }

    normalized.sort_by(|a, b| (a.1, &a.0).cmp(&(b.1, &b.0)));
    Ok(normalized)
}

fn resolve_expected_placeholders(
    fallback_chain: &[String],
    key: &str,
    base_placeholders: &BTreeMap<(String, String), BTreeSet<String>>,
    entries: &BTreeMap<String, BTreeMap<String, MergedI18nEntry>>,
) -> Option<BTreeSet<String>> {
    for locale in fallback_chain {
        if let Some(expected) = base_placeholders.get(&(locale.clone(), key.to_owned())) {
            return Some(expected.clone());
        }
    }
    for locale in fallback_chain {
        if let Some(entry) = entries.get(locale).and_then(|map| map.get(key)) {
            return Some(entry.placeholders.clone());
        }
    }
    None
}

fn find_same_priority_contenders(contenders_desc: &[I18nLayerOrigin]) -> Vec<ModId> {
    if contenders_desc.len() < 2 {
        return Vec::new();
    }
    let Some(top_priority) = contenders_desc[0].priority() else {
        return Vec::new();
    };
    let mut same = Vec::new();
    for contender in contenders_desc {
        if contender.priority() == Some(top_priority)
            && let Some(mod_id) = contender.mod_id()
        {
            same.push(mod_id.clone());
        }
    }
    if same.len() < 2 {
        return Vec::new();
    }
    same.sort();
    same
}

fn encode_layer_origin(out: &mut Vec<u8>, origin: &I18nLayerOrigin) {
    out.push(origin.tag());
    if let I18nLayerOrigin::Mod { mod_id, priority } = origin {
        write_len_prefixed_str(out, mod_id.as_str());
        out.extend_from_slice(&priority.to_le_bytes());
    }
}

fn encode_opt_layer_origin(out: &mut Vec<u8>, origin: Option<&I18nLayerOrigin>) {
    match origin {
        Some(value) => {
            out.push(1);
            encode_layer_origin(out, value);
        }
        None => out.push(0),
    }
}

fn encode_str_set(out: &mut Vec<u8>, set: &BTreeSet<String>) {
    out.extend_from_slice(&(set.len() as u64).to_le_bytes());
    for item in set {
        write_len_prefixed_str(out, item);
    }
}

fn write_len_prefixed_str(out: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn encode_lower_hex_into(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.clear();
    out.reserve(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
}

fn decode_lower_hex_32(input: &str) -> Result<[u8; 32], String> {
    let raw = input.as_bytes();
    if raw.len() != 64 {
        return Err(format!(
            "expected 64-char lowercase hex digest, got length {}",
            raw.len()
        ));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in raw.chunks_exact(2).enumerate() {
        let hi = decode_lower_hex_nibble(chunk[0])
            .ok_or_else(|| format!("invalid lowercase hex byte at index {}", idx * 2))?;
        let lo = decode_lower_hex_nibble(chunk[1])
            .ok_or_else(|| format!("invalid lowercase hex byte at index {}", idx * 2 + 1))?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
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

    fn write_bool(&mut self, value: bool) {
        self.buf.push_str(if value { "true" } else { "false" });
    }

    fn write_usize(&mut self, value: usize) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_u32(&mut self, value: u32) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_i32(&mut self, value: i32) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_hex32(&mut self, bytes: &[u8; 32]) {
        let mut hex = String::with_capacity(64);
        encode_lower_hex_into(bytes, &mut hex);
        self.write_str(&hex);
    }
}

fn write_layer_origin_json(writer: &mut JsonWriter<'_>, origin: &I18nLayerOrigin) {
    writer.begin_object();
    match origin {
        I18nLayerOrigin::Base => {
            writer.field("kind", true);
            writer.write_str("base");
        }
        I18nLayerOrigin::Mod { mod_id, priority } => {
            writer.field("kind", true);
            writer.write_str("mod");
            writer.field("mod_id", false);
            writer.write_str(mod_id.as_str());
            writer.field("priority", false);
            writer.write_i32(*priority);
        }
    }
    writer.end_object(false);
}

fn write_str_set_json(writer: &mut JsonWriter<'_>, set: &BTreeSet<String>) {
    writer.begin_array();
    for (idx, item) in set.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(item);
    }
    writer.end_array(set.is_empty());
}

fn write_entry_source_json(writer: &mut JsonWriter<'_>, source: &I18nEntrySource) {
    writer.begin_object();
    writer.field("origin", true);
    write_layer_origin_json(writer, &source.origin);
    writer.field("value", false);
    writer.write_str(&source.value);
    writer.field("placeholders", false);
    write_str_set_json(writer, &source.placeholders);
    writer.end_object(false);
}

fn write_snapshot_json(writer: &mut JsonWriter<'_>, snapshot: &ModI18nOverlaySnapshot) {
    writer.begin_object();

    writer.field("schema_version", true);
    writer.write_u32(snapshot.schema_version);

    writer.field("default_locale", false);
    writer.write_str(&snapshot.default_locale);

    writer.field("applied_layers", false);
    writer.begin_array();
    for (idx, layer) in snapshot.applied_layers.iter().enumerate() {
        writer.array_item(idx == 0);
        write_layer_origin_json(writer, layer);
    }
    writer.end_array(snapshot.applied_layers.is_empty());

    writer.field("fallback_chains", false);
    writer.begin_object();
    for (idx, (locale, chain)) in snapshot.fallback_chains.iter().enumerate() {
        writer.field(locale, idx == 0);
        writer.begin_array();
        for (cidx, item) in chain.iter().enumerate() {
            writer.array_item(cidx == 0);
            writer.write_str(item);
        }
        writer.end_array(chain.is_empty());
    }
    writer.end_object(snapshot.fallback_chains.is_empty());

    writer.field("entries", false);
    writer.begin_object();
    for (lidx, (locale, key_map)) in snapshot.entries.iter().enumerate() {
        writer.field(locale, lidx == 0);
        writer.begin_object();
        for (kidx, (key, entry)) in key_map.iter().enumerate() {
            writer.field(key, kidx == 0);
            writer.begin_object();
            writer.field("value", true);
            writer.write_str(&entry.value);
            writer.field("owner", false);
            write_layer_origin_json(writer, &entry.owner);
            writer.field("placeholders", false);
            write_str_set_json(writer, &entry.placeholders);
            writer.field("shadowed_sources", false);
            writer.begin_array();
            for (sidx, shadowed) in entry.shadowed_sources.iter().enumerate() {
                writer.array_item(sidx == 0);
                write_entry_source_json(writer, shadowed);
            }
            writer.end_array(entry.shadowed_sources.is_empty());
            writer.end_object(false);
        }
        writer.end_object(key_map.is_empty());
    }
    writer.end_object(snapshot.entries.is_empty());

    writer.field("conflicts", false);
    writer.begin_array();
    for (idx, conflict) in snapshot.conflicts.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("locale", true);
        writer.write_str(&conflict.locale);
        writer.field("key", false);
        writer.write_str(&conflict.key);
        writer.field("winner", false);
        write_layer_origin_json(writer, &conflict.winner);
        writer.field("contending_mods", false);
        writer.begin_array();
        for (cidx, contender) in conflict.contending_mods.iter().enumerate() {
            writer.array_item(cidx == 0);
            write_layer_origin_json(writer, contender);
        }
        writer.end_array(conflict.contending_mods.is_empty());
        writer.field("same_priority_contenders", false);
        writer.begin_array();
        for (sidx, mod_id) in conflict.same_priority_contenders.iter().enumerate() {
            writer.array_item(sidx == 0);
            writer.write_str(mod_id.as_str());
        }
        writer.end_array(conflict.same_priority_contenders.is_empty());
        writer.end_object(false);
    }
    writer.end_array(snapshot.conflicts.is_empty());

    writer.field("diagnostics", false);
    writer.begin_array();
    for (idx, diag) in snapshot.diagnostics.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("severity", true);
        writer.write_str(diag.severity.as_str());
        writer.field("kind", false);
        writer.write_str(diag.kind.as_str());
        writer.field("locale", false);
        writer.write_str(&diag.locale);
        writer.field("key", false);
        writer.write_str(&diag.key);
        writer.field("source", false);
        match &diag.source {
            Some(origin) => write_layer_origin_json(writer, origin),
            None => writer.buf.push_str("null"),
        }
        writer.field("expected_placeholders", false);
        write_str_set_json(writer, &diag.expected_placeholders);
        writer.field("actual_placeholders", false);
        write_str_set_json(writer, &diag.actual_placeholders);
        writer.field("blocked", false);
        writer.write_bool(diag.blocked);
        writer.field("message", false);
        writer.write_str(&diag.message);
        writer.end_object(false);
    }
    writer.end_array(snapshot.diagnostics.is_empty());

    writer.field("error_count", false);
    writer.write_usize(snapshot.error_count);
    writer.field("warning_count", false);
    writer.write_usize(snapshot.warning_count);
    writer.field("blocked_override_count", false);
    writer.write_usize(snapshot.blocked_override_count);
    writer.field("snapshot_digest_blake3", false);
    writer.write_hex32(&snapshot.snapshot_digest_blake3);

    writer.end_object(false);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_normalization_and_fallback_chain() {
        assert_eq!(normalize_locale_tag("zh_cn").expect("zh_cn"), "zh-CN");
        assert_eq!(
            normalize_locale_tag("zh-hans-cn").expect("zh-hans-cn"),
            "zh-Hans-CN"
        );
        assert_eq!(normalize_locale_tag("EN_us").expect("EN_us"), "en-US");

        let chain = build_locale_fallback_chain("zh_cn", "en").expect("chain");
        assert_eq!(chain, vec!["zh-CN", "zh", "en"]);

        let hans_chain = build_locale_fallback_chain("zh-hans-cn", "en").expect("hans chain");
        assert_eq!(hans_chain, vec!["zh-Hans-CN", "zh-Hans", "zh", "en"]);

        assert!(normalize_locale_tag("").is_err());
        assert!(normalize_locale_tag("zh--CN").is_err());
    }

    #[test]
    fn placeholder_extraction_supports_escaped_braces_and_format_specs() {
        let parsed = extract_named_placeholders("Hello {name}, score={score:02} ({{literal}})")
            .expect("parse placeholders");
        let expected: BTreeSet<String> = ["name", "score"].into_iter().map(str::to_owned).collect();
        assert_eq!(parsed, expected);

        assert!(extract_named_placeholders("broken {name").is_err());
        assert!(extract_named_placeholders("broken }").is_err());
        assert!(extract_named_placeholders("empty {}").is_err());
    }

    #[test]
    fn blocks_placeholder_mismatch_and_preserves_baseline() {
        let mut base = BaseI18nCatalog::new("en");
        base.insert_entry("en", "hud.hp", "HP: {current}/{max}");
        base.insert_entry("zh-CN", "hud.hp", "生命值：{current}/{max}");

        let mut broken_mod = ModI18nOverlay::new(ModId::parse("broken_i18n").expect("id"), 100);
        broken_mod.insert_entry("zh-CN", "hud.hp", "血量：{hp}");

        let snapshot =
            merge_mod_i18n_overlays(&base, &[broken_mod], &I18nMergeOptions::default())
                .expect("merge");

        assert!(snapshot.has_errors());
        assert_eq!(snapshot.blocked_override_count, 1);
        let entry = snapshot.entry("zh-CN", "hud.hp").expect("entry");
        assert_eq!(entry.value, "生命值：{current}/{max}");
        assert_eq!(entry.owner, I18nLayerOrigin::Base);
        assert!(snapshot.diagnostics.iter().any(|diag| {
            diag.kind == I18nDiagnosticKind::PlaceholderMismatch
                && diag.blocked
                && diag.severity == I18nDiagnosticSeverity::Error
        }));
    }

    #[test]
    fn reusable_buffer_json_and_digest_are_byte_identical() {
        let mut base = BaseI18nCatalog::new("en");
        base.insert_entry("en", "menu.play", "Play");
        base.insert_entry("zh", "menu.play", "开始");

        let mut mod_a = ModI18nOverlay::new(ModId::parse("mod_alpha").expect("a"), 10);
        mod_a.insert_entry("zh-CN", "menu.play", "立即游玩");

        let snapshot =
            merge_mod_i18n_overlays(&base, &[mod_a], &I18nMergeOptions::default()).expect("merge");

        let direct_pretty = snapshot.to_deterministic_json(true);
        let mut reusable = String::from("stale buffer contents");
        snapshot.to_deterministic_json_into(&mut reusable, true);
        assert_eq!(direct_pretty, reusable);
        assert!(!reusable.contains('\r'));
        assert!(reusable.ends_with('\n'));

        let mut scratch = vec![0xAA; 64];
        let recomputed = snapshot.compute_digest_blake3_into(&mut scratch);
        assert_eq!(recomputed, snapshot.snapshot_digest_blake3);
    }
}
