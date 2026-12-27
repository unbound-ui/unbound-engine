use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_i18n_overlay::{
    DEFAULT_FALLBACK_LOCALE, build_locale_fallback_chain, normalize_locale_tag,
};
use crate::mod_manifest::{is_reserved_mod_path, is_valid_hex_digest};
use crate::virtual_mounts::{MountLayerOrigin, MountLayerTier, normalize_virtual_path};

pub const I18N_ASSET_VARIANT_SCHEMA_VERSION: u32 = 1;
pub const MAX_ASSET_VARIANT_CATALOG_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_VARIANT_MOUNT_ID_LEN: usize = 128;
pub const I18N_ASSET_VARIANT_CATALOG_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-asset-variant-catalog:v1\0";
pub const I18N_ASSET_VARIANT_AUDIT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-asset-variant-audit:v1\0";
pub const I18N_ASSET_VARIANT_RESOLUTION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-asset-variant-resolution:v1\0";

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
pub enum I18nAssetVariantError {
    InvalidVirtualPath {
        raw_path: String,
        reason: String,
    },
    ReservedPath {
        path: String,
    },
    InvalidLocale {
        locale: String,
        reason: String,
    },
    InvalidMountId {
        mount_id: String,
        reason: String,
    },
    InvalidDigestHex {
        digest_hex: String,
    },
    DuplicateVariantEntry {
        logical_path: String,
        locale_tag: String,
        mount_id: String,
    },
    KindMismatch {
        logical_path: String,
        existing: AssetVariantKind,
        incoming: AssetVariantKind,
    },
    EmptyFallbackChain,
    VariantNotFound {
        logical_path: String,
        attempted_locales: Vec<String>,
        policy: AssetVariantPolicy,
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
        format: &'static str,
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

impl fmt::Display for I18nAssetVariantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVirtualPath { raw_path, reason } => {
                write!(f, "invalid virtual asset path `{raw_path}`: {reason}")
            }
            Self::ReservedPath { path } => {
                write!(
                    f,
                    "virtual asset path `{path}` targets a reserved namespace"
                )
            }
            Self::InvalidLocale { locale, reason } => {
                write!(f, "invalid locale tag `{locale}`: {reason}")
            }
            Self::InvalidMountId { mount_id, reason } => {
                write!(f, "invalid mount id `{mount_id}`: {reason}")
            }
            Self::InvalidDigestHex { digest_hex } => {
                write!(
                    f,
                    "invalid blake3 hex digest `{digest_hex}`: expected 64 lowercase hex chars"
                )
            }
            Self::DuplicateVariantEntry {
                logical_path,
                locale_tag,
                mount_id,
            } => write!(
                f,
                "duplicate variant for `{logical_path}` [{locale_tag}] in mount `{mount_id}`"
            ),
            Self::KindMismatch {
                logical_path,
                existing,
                incoming,
            } => write!(
                f,
                "variant kind mismatch for `{logical_path}`: existing {existing:?}, incoming {incoming:?}"
            ),
            Self::EmptyFallbackChain => {
                write!(f, "locale fallback chain must contain at least one locale")
            }
            Self::VariantNotFound {
                logical_path,
                attempted_locales,
                policy,
            } => write!(
                f,
                "no variant resolved for `{logical_path}` under policy {policy:?} (tried {attempted_locales:?})"
            ),
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported i18n asset variant schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "i18n asset variant payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Deserialize { format, message } => {
                write!(
                    f,
                    "failed to deserialize i18n asset variant {format}: {message}"
                )
            }
            Self::SelfDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "i18n asset variant digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::NonCanonicalOrder { message } => {
                write!(
                    f,
                    "non-canonical ordering in i18n asset variant data: {message}"
                )
            }
        }
    }
}

impl std::error::Error for I18nAssetVariantError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AssetVariantKind {
    Texture,
    Audio,
    Layout,
    Narrative,
    Subtitle,
}

impl AssetVariantKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Texture => "Texture",
            Self::Audio => "Audio",
            Self::Layout => "Layout",
            Self::Narrative => "Narrative",
            Self::Subtitle => "Subtitle",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Texture => 1,
            Self::Audio => 2,
            Self::Layout => 3,
            Self::Narrative => 4,
            Self::Subtitle => 5,
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Texture" => Ok(Self::Texture),
            "Audio" => Ok(Self::Audio),
            "Layout" => Ok(Self::Layout),
            "Narrative" => Ok(Self::Narrative),
            "Subtitle" => Ok(Self::Subtitle),
            other => Err(format!("unknown AssetVariantKind `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AssetVariantPolicy {
    AllowFallback,
    RequireExactLocale,
    RequireLanguageMatch,
}

impl AssetVariantPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowFallback => "AllowFallback",
            Self::RequireExactLocale => "RequireExactLocale",
            Self::RequireLanguageMatch => "RequireLanguageMatch",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AssetVariantAuditSeverity {
    Info,
    Warning,
    Error,
}

impl AssetVariantAuditSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Error => 3,
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Info" => Ok(Self::Info),
            "Warning" => Ok(Self::Warning),
            "Error" => Ok(Self::Error),
            other => Err(format!("unknown AssetVariantAuditSeverity `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AssetVariantAuditFindingKind {
    MissingVariant,
    DefaultLocaleFallbackOnly,
    SamePriorityLayerConflict,
    UnregisteredOrphanVariant,
}

impl AssetVariantAuditFindingKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingVariant => "MissingVariant",
            Self::DefaultLocaleFallbackOnly => "DefaultLocaleFallbackOnly",
            Self::SamePriorityLayerConflict => "SamePriorityLayerConflict",
            Self::UnregisteredOrphanVariant => "UnregisteredOrphanVariant",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::MissingVariant => 1,
            Self::DefaultLocaleFallbackOnly => 2,
            Self::SamePriorityLayerConflict => 3,
            Self::UnregisteredOrphanVariant => 4,
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "MissingVariant" => Ok(Self::MissingVariant),
            "DefaultLocaleFallbackOnly" => Ok(Self::DefaultLocaleFallbackOnly),
            "SamePriorityLayerConflict" => Ok(Self::SamePriorityLayerConflict),
            "UnregisteredOrphanVariant" => Ok(Self::UnregisteredOrphanVariant),
            other => Err(format!("unknown AssetVariantAuditFindingKind `{other}`")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetVariantEntry {
    pub logical_path: String,
    pub kind: AssetVariantKind,
    pub locale_tag: String,
    pub variant_path: String,
    pub origin: MountLayerOrigin,
    pub blake3_hex: String,
    pub byte_size: u64,
}

impl AssetVariantEntry {
    pub fn new(
        logical_path: impl AsRef<str>,
        kind: AssetVariantKind,
        locale_tag: impl AsRef<str>,
        variant_path: impl AsRef<str>,
        origin: MountLayerOrigin,
        blake3_hex: impl Into<String>,
        byte_size: u64,
    ) -> Result<Self, I18nAssetVariantError> {
        let logical_path = validate_variant_virtual_path(logical_path.as_ref())?;
        let locale_tag = normalize_variant_locale(locale_tag.as_ref())?;
        let variant_path = validate_variant_virtual_path(variant_path.as_ref())?;
        validate_mount_origin(&origin)?;
        let blake3_hex = blake3_hex.into();
        if !is_valid_hex_digest(&blake3_hex) {
            return Err(I18nAssetVariantError::InvalidDigestHex {
                digest_hex: blake3_hex,
            });
        }
        Ok(Self {
            logical_path,
            kind,
            locale_tag,
            variant_path,
            origin,
            blake3_hex,
            byte_size,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetVariantOverrideRecord {
    pub variant_path: String,
    pub origin: MountLayerOrigin,
    pub blake3_hex: String,
    pub byte_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetVariantLayerConflict {
    pub logical_path: String,
    pub locale_tag: String,
    pub winner: MountLayerOrigin,
    pub same_priority_contenders: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetVariantSlot {
    pub active: AssetVariantEntry,
    pub override_chain: Vec<AssetVariantOverrideRecord>,
    pub same_priority_conflict: Option<AssetVariantLayerConflict>,
}

impl AssetVariantSlot {
    #[must_use]
    pub fn override_count(&self) -> usize {
        self.override_chain.len()
    }

    #[must_use]
    pub const fn has_same_priority_conflict(&self) -> bool {
        self.same_priority_conflict.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nAssetVariantCatalog {
    pub schema_version: u32,
    pub default_locale: String,
    pub registered_assets: BTreeMap<String, AssetVariantKind>,
    pub variants: BTreeMap<String, BTreeMap<String, AssetVariantSlot>>,
    #[serde(with = "hex32_serde")]
    pub catalog_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct I18nAssetVariantCatalogBuilder {
    default_locale: String,
    registered_assets: Vec<(String, AssetVariantKind)>,
    entries: Vec<AssetVariantEntry>,
}

impl Default for I18nAssetVariantCatalogBuilder {
    fn default() -> Self {
        Self {
            default_locale: String::from(DEFAULT_FALLBACK_LOCALE),
            registered_assets: Vec::new(),
            entries: Vec::new(),
        }
    }
}

impl I18nAssetVariantCatalogBuilder {
    #[must_use]
    pub fn with_default_locale(mut self, locale: impl Into<String>) -> Self {
        self.default_locale = locale.into();
        self
    }

    #[must_use]
    pub fn register_logical_asset(
        mut self,
        logical_path: impl Into<String>,
        kind: AssetVariantKind,
    ) -> Self {
        self.registered_assets.push((logical_path.into(), kind));
        self
    }

    #[must_use]
    pub fn add_variant(mut self, entry: AssetVariantEntry) -> Self {
        self.entries.push(entry);
        self
    }

    #[must_use]
    pub fn add_variants(mut self, entries: impl IntoIterator<Item = AssetVariantEntry>) -> Self {
        self.entries.extend(entries);
        self
    }

    pub fn build(self) -> Result<I18nAssetVariantCatalog, I18nAssetVariantError> {
        let default_locale = normalize_variant_locale(&self.default_locale)?;
        let mut registered_assets: BTreeMap<String, AssetVariantKind> = BTreeMap::new();
        for (raw_path, kind) in self.registered_assets {
            let normalized = validate_variant_virtual_path(&raw_path)?;
            if let Some(&existing) = registered_assets.get(&normalized)
                && existing != kind
            {
                return Err(I18nAssetVariantError::KindMismatch {
                    logical_path: normalized,
                    existing,
                    incoming: kind,
                });
            }
            registered_assets.insert(normalized, kind);
        }

        let mut logical_kinds: BTreeMap<String, AssetVariantKind> = registered_assets.clone();
        let mut grouped: BTreeMap<String, BTreeMap<String, Vec<AssetVariantEntry>>> =
            BTreeMap::new();

        for raw_entry in self.entries {
            let entry = AssetVariantEntry::new(
                &raw_entry.logical_path,
                raw_entry.kind,
                &raw_entry.locale_tag,
                &raw_entry.variant_path,
                raw_entry.origin,
                raw_entry.blake3_hex,
                raw_entry.byte_size,
            )?;

            if let Some(&existing) = logical_kinds.get(&entry.logical_path)
                && existing != entry.kind
            {
                return Err(I18nAssetVariantError::KindMismatch {
                    logical_path: entry.logical_path,
                    existing,
                    incoming: entry.kind,
                });
            }
            logical_kinds.insert(entry.logical_path.clone(), entry.kind);

            let bucket = grouped
                .entry(entry.logical_path.clone())
                .or_default()
                .entry(entry.locale_tag.clone())
                .or_default();
            if bucket
                .iter()
                .any(|item| item.origin.mount_id == entry.origin.mount_id)
            {
                return Err(I18nAssetVariantError::DuplicateVariantEntry {
                    logical_path: entry.logical_path,
                    locale_tag: entry.locale_tag,
                    mount_id: entry.origin.mount_id,
                });
            }
            bucket.push(entry);
        }

        let mut variants: BTreeMap<String, BTreeMap<String, AssetVariantSlot>> = BTreeMap::new();
        for (logical_path, locale_map) in grouped {
            let mut resolved_locales = BTreeMap::new();
            for (locale_tag, mut candidates) in locale_map {
                candidates.sort_by(|a, b| {
                    layer_precedence_key(&b.origin)
                        .cmp(&layer_precedence_key(&a.origin))
                        .then_with(|| a.origin.mount_id.cmp(&b.origin.mount_id))
                });

                let winner = candidates.remove(0);
                let winner_rank = layer_precedence_key(&winner.origin);

                let mut contenders: Vec<String> = candidates
                    .iter()
                    .filter(|item| layer_precedence_key(&item.origin) == winner_rank)
                    .map(|item| item.origin.mount_id.clone())
                    .collect();

                let same_priority_conflict = if contenders.is_empty() {
                    None
                } else {
                    contenders.push(winner.origin.mount_id.clone());
                    contenders.sort();
                    contenders.dedup();
                    Some(AssetVariantLayerConflict {
                        logical_path: logical_path.clone(),
                        locale_tag: locale_tag.clone(),
                        winner: winner.origin.clone(),
                        same_priority_contenders: contenders,
                    })
                };

                let override_chain: Vec<AssetVariantOverrideRecord> = candidates
                    .into_iter()
                    .map(|shadowed| AssetVariantOverrideRecord {
                        variant_path: shadowed.variant_path,
                        origin: shadowed.origin,
                        blake3_hex: shadowed.blake3_hex,
                        byte_size: shadowed.byte_size,
                    })
                    .collect();

                resolved_locales.insert(
                    locale_tag,
                    AssetVariantSlot {
                        active: winner,
                        override_chain,
                        same_priority_conflict,
                    },
                );
            }
            variants.insert(logical_path, resolved_locales);
        }

        let mut catalog = I18nAssetVariantCatalog {
            schema_version: I18N_ASSET_VARIANT_SCHEMA_VERSION,
            default_locale,
            registered_assets,
            variants,
            catalog_digest_blake3: [0_u8; 32],
        };
        let mut scratch = Vec::with_capacity(512);
        catalog.catalog_digest_blake3 = catalog.compute_digest_blake3_into(&mut scratch);
        Ok(catalog)
    }
}

impl I18nAssetVariantCatalog {
    #[must_use]
    pub fn builder() -> I18nAssetVariantCatalogBuilder {
        I18nAssetVariantCatalogBuilder::default()
    }

    #[must_use]
    pub fn catalog_digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.catalog_digest_blake3, &mut out);
        out
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.catalog_digest_blake3
    }

    #[must_use]
    pub fn logical_asset_paths(&self) -> BTreeSet<String> {
        let mut out: BTreeSet<String> = self.registered_assets.keys().cloned().collect();
        for path in self.variants.keys() {
            out.insert(path.clone());
        }
        out
    }

    pub fn slot(
        &self,
        logical_path: &str,
        locale_tag: &str,
    ) -> Result<Option<&AssetVariantSlot>, I18nAssetVariantError> {
        let normalized_path = validate_variant_virtual_path(logical_path)?;
        let normalized_locale = normalize_variant_locale(locale_tag)?;
        Ok(self
            .variants
            .get(&normalized_path)
            .and_then(|locales| locales.get(&normalized_locale)))
    }

    pub fn locales_for_asset(
        &self,
        logical_path: &str,
    ) -> Result<BTreeSet<String>, I18nAssetVariantError> {
        let normalized_path = validate_variant_virtual_path(logical_path)?;
        Ok(self
            .variants
            .get(&normalized_path)
            .map(|locales| locales.keys().cloned().collect())
            .unwrap_or_default())
    }

    #[must_use]
    pub fn same_priority_conflicts(&self) -> Vec<&AssetVariantLayerConflict> {
        let mut out = Vec::new();
        for locales in self.variants.values() {
            for slot in locales.values() {
                if let Some(conflict) = &slot.same_priority_conflict {
                    out.push(conflict);
                }
            }
        }
        out
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, I18nAssetVariantError> {
        if raw.len() > MAX_ASSET_VARIANT_CATALOG_BYTES {
            return Err(I18nAssetVariantError::SizeLimitExceeded {
                bytes: raw.len(),
                max_bytes: MAX_ASSET_VARIANT_CATALOG_BYTES,
            });
        }
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| I18nAssetVariantError::Deserialize {
                format: "RON",
                message: err.to_string(),
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_catalog_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, I18nAssetVariantError> {
        if raw.len() > MAX_ASSET_VARIANT_CATALOG_BYTES {
            return Err(I18nAssetVariantError::SizeLimitExceeded {
                bytes: raw.len(),
                max_bytes: MAX_ASSET_VARIANT_CATALOG_BYTES,
            });
        }
        let value = parse_json_str(raw).map_err(|message| I18nAssetVariantError::Deserialize {
            format: "JSON",
            message,
        })?;
        let parsed =
            decode_catalog_json(&value).map_err(|message| I18nAssetVariantError::Deserialize {
                format: "JSON",
                message,
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    fn validate_integrity(&self) -> Result<(), I18nAssetVariantError> {
        if self.schema_version != I18N_ASSET_VARIANT_SCHEMA_VERSION {
            return Err(I18nAssetVariantError::UnsupportedSchemaVersion {
                expected: I18N_ASSET_VARIANT_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }

        let normalized_default = normalize_variant_locale(&self.default_locale)?;
        if normalized_default != self.default_locale {
            return Err(I18nAssetVariantError::InvalidLocale {
                locale: self.default_locale.clone(),
                reason: format!("expected canonical locale `{normalized_default}`"),
            });
        }

        for path in self.registered_assets.keys() {
            let normalized = validate_variant_virtual_path(path)?;
            if normalized != *path {
                return Err(I18nAssetVariantError::InvalidVirtualPath {
                    raw_path: path.clone(),
                    reason: format!("expected normalized path `{normalized}`"),
                });
            }
        }

        for (logical_path, locales) in &self.variants {
            let normalized_path = validate_variant_virtual_path(logical_path)?;
            if normalized_path != *logical_path {
                return Err(I18nAssetVariantError::InvalidVirtualPath {
                    raw_path: logical_path.clone(),
                    reason: format!("expected normalized path `{normalized_path}`"),
                });
            }

            let mut expected_kind = self.registered_assets.get(logical_path).copied();
            for (locale_tag, slot) in locales {
                let normalized_locale = normalize_variant_locale(locale_tag)?;
                if normalized_locale != *locale_tag {
                    return Err(I18nAssetVariantError::InvalidLocale {
                        locale: locale_tag.clone(),
                        reason: format!("expected canonical locale `{normalized_locale}`"),
                    });
                }
                if slot.active.logical_path != *logical_path
                    || slot.active.locale_tag != *locale_tag
                {
                    return Err(I18nAssetVariantError::NonCanonicalOrder {
                        message: format!(
                            "slot key `{logical_path}`[{locale_tag}] mismatches active entry"
                        ),
                    });
                }
                let normalized_variant = validate_variant_virtual_path(&slot.active.variant_path)?;
                if normalized_variant != slot.active.variant_path {
                    return Err(I18nAssetVariantError::InvalidVirtualPath {
                        raw_path: slot.active.variant_path.clone(),
                        reason: format!("expected normalized path `{normalized_variant}`"),
                    });
                }
                validate_mount_origin(&slot.active.origin)?;
                if !is_valid_hex_digest(&slot.active.blake3_hex) {
                    return Err(I18nAssetVariantError::InvalidDigestHex {
                        digest_hex: slot.active.blake3_hex.clone(),
                    });
                }

                if let Some(kind) = expected_kind {
                    if kind != slot.active.kind {
                        return Err(I18nAssetVariantError::KindMismatch {
                            logical_path: logical_path.clone(),
                            existing: kind,
                            incoming: slot.active.kind,
                        });
                    }
                } else {
                    expected_kind = Some(slot.active.kind);
                }

                for record in &slot.override_chain {
                    let norm_shadow = validate_variant_virtual_path(&record.variant_path)?;
                    if norm_shadow != record.variant_path {
                        return Err(I18nAssetVariantError::InvalidVirtualPath {
                            raw_path: record.variant_path.clone(),
                            reason: format!("expected normalized path `{norm_shadow}`"),
                        });
                    }
                    validate_mount_origin(&record.origin)?;
                    if !is_valid_hex_digest(&record.blake3_hex) {
                        return Err(I18nAssetVariantError::InvalidDigestHex {
                            digest_hex: record.blake3_hex.clone(),
                        });
                    }
                }

                for pair in slot.override_chain.windows(2) {
                    let cmp = layer_precedence_key(&pair[1].origin)
                        .cmp(&layer_precedence_key(&pair[0].origin))
                        .then_with(|| pair[0].origin.mount_id.cmp(&pair[1].origin.mount_id));
                    if cmp.is_gt() {
                        return Err(I18nAssetVariantError::NonCanonicalOrder {
                            message: format!(
                                "override_chain for `{logical_path}`[{locale_tag}] is not in descending priority order"
                            ),
                        });
                    }
                }
            }
        }

        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.catalog_digest_blake3 {
            let mut expected_hex = String::with_capacity(64);
            let mut actual_hex = String::with_capacity(64);
            encode_lower_hex_into(&self.catalog_digest_blake3, &mut expected_hex);
            encode_lower_hex_into(&computed, &mut actual_hex);
            return Err(I18nAssetVariantError::SelfDigestMismatch {
                expected_hex,
                actual_hex,
            });
        }
        Ok(())
    }

    fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        scratch.extend_from_slice(I18N_ASSET_VARIANT_CATALOG_DIGEST_DOMAIN);
        encode_u32(scratch, self.schema_version);
        encode_str(scratch, &self.default_locale);

        encode_len(scratch, self.registered_assets.len());
        for (path, kind) in &self.registered_assets {
            encode_str(scratch, path);
            scratch.push(kind.digest_tag());
        }

        encode_len(scratch, self.variants.len());
        for (logical_path, locales) in &self.variants {
            encode_str(scratch, logical_path);
            encode_len(scratch, locales.len());
            for (locale_tag, slot) in locales {
                encode_str(scratch, locale_tag);
                encode_variant_slot(scratch, slot);
            }
        }

        *blake3::hash(scratch).as_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetVariantResolution {
    pub logical_path: String,
    pub kind: AssetVariantKind,
    pub requested_chain: Vec<String>,
    pub matched_locale: String,
    pub variant_path: String,
    pub used_fallback: bool,
    pub fallback_depth: usize,
    pub hit_default_locale: bool,
    pub origin: MountLayerOrigin,
    pub override_count: usize,
    pub blake3_hex: String,
    pub byte_size: u64,
    #[serde(with = "hex32_serde")]
    pub resolution_digest_blake3: [u8; 32],
}

impl AssetVariantResolution {
    #[must_use]
    pub fn resolution_digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.resolution_digest_blake3, &mut out);
        out
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.resolution_digest_blake3
    }

    fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        scratch.extend_from_slice(I18N_ASSET_VARIANT_RESOLUTION_DIGEST_DOMAIN);
        encode_str(scratch, &self.logical_path);
        scratch.push(self.kind.digest_tag());
        encode_len(scratch, self.requested_chain.len());
        for loc in &self.requested_chain {
            encode_str(scratch, loc);
        }
        encode_str(scratch, &self.matched_locale);
        encode_str(scratch, &self.variant_path);
        scratch.push(u8::from(self.used_fallback));
        encode_len(scratch, self.fallback_depth);
        scratch.push(u8::from(self.hit_default_locale));
        encode_mount_origin(scratch, &self.origin);
        encode_len(scratch, self.override_count);
        encode_str(scratch, &self.blake3_hex);
        encode_u64(scratch, self.byte_size);
        *blake3::hash(scratch).as_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetVariantAuditOptions {
    pub target_locales: Vec<String>,
    pub policy: AssetVariantPolicy,
    pub required_kinds: BTreeSet<AssetVariantKind>,
    pub treat_default_fallback_as_error: bool,
}

impl Default for AssetVariantAuditOptions {
    fn default() -> Self {
        Self {
            target_locales: Vec::new(),
            policy: AssetVariantPolicy::AllowFallback,
            required_kinds: BTreeSet::new(),
            treat_default_fallback_as_error: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetVariantAuditFinding {
    pub severity: AssetVariantAuditSeverity,
    pub kind: AssetVariantAuditFindingKind,
    pub logical_path: String,
    pub locale_tag: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocaleVariantCoverage {
    pub locale_tag: String,
    pub total_assets: usize,
    pub exact_hits: usize,
    pub regional_fallbacks: usize,
    pub default_fallbacks: usize,
    pub missing_count: usize,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetVariantSeveritySummary {
    pub info_count: usize,
    pub warning_count: usize,
    pub error_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nAssetVariantAuditReport {
    pub schema_version: u32,
    #[serde(with = "hex32_serde")]
    pub catalog_digest_blake3: [u8; 32],
    pub default_locale: String,
    pub audited_locales: Vec<String>,
    pub registered_asset_count: usize,
    pub orphan_asset_count: usize,
    pub same_priority_conflict_count: usize,
    pub locale_coverage: BTreeMap<String, LocaleVariantCoverage>,
    pub severity_summary: AssetVariantSeveritySummary,
    pub findings: Vec<AssetVariantAuditFinding>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl I18nAssetVariantAuditReport {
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

    #[must_use]
    pub const fn has_errors(&self) -> bool {
        self.severity_summary.error_count > 0
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, I18nAssetVariantError> {
        if raw.len() > MAX_ASSET_VARIANT_CATALOG_BYTES {
            return Err(I18nAssetVariantError::SizeLimitExceeded {
                bytes: raw.len(),
                max_bytes: MAX_ASSET_VARIANT_CATALOG_BYTES,
            });
        }
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| I18nAssetVariantError::Deserialize {
                format: "RON",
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

    pub fn from_json_str(raw: &str) -> Result<Self, I18nAssetVariantError> {
        if raw.len() > MAX_ASSET_VARIANT_CATALOG_BYTES {
            return Err(I18nAssetVariantError::SizeLimitExceeded {
                bytes: raw.len(),
                max_bytes: MAX_ASSET_VARIANT_CATALOG_BYTES,
            });
        }
        let value = parse_json_str(raw).map_err(|message| I18nAssetVariantError::Deserialize {
            format: "JSON",
            message,
        })?;
        let parsed = decode_audit_report_json(&value).map_err(|message| {
            I18nAssetVariantError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    fn validate_integrity(&self) -> Result<(), I18nAssetVariantError> {
        if self.schema_version != I18N_ASSET_VARIANT_SCHEMA_VERSION {
            return Err(I18nAssetVariantError::UnsupportedSchemaVersion {
                expected: I18N_ASSET_VARIANT_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        for pair in self.findings.windows(2) {
            if pair[1] < pair[0] {
                return Err(I18nAssetVariantError::NonCanonicalOrder {
                    message: String::from("findings must be canonically sorted"),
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
            return Err(I18nAssetVariantError::SelfDigestMismatch {
                expected_hex,
                actual_hex,
            });
        }
        Ok(())
    }

    fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        scratch.extend_from_slice(I18N_ASSET_VARIANT_AUDIT_DIGEST_DOMAIN);
        encode_u32(scratch, self.schema_version);
        scratch.extend_from_slice(&self.catalog_digest_blake3);
        encode_str(scratch, &self.default_locale);

        encode_len(scratch, self.audited_locales.len());
        for loc in &self.audited_locales {
            encode_str(scratch, loc);
        }

        encode_len(scratch, self.registered_asset_count);
        encode_len(scratch, self.orphan_asset_count);
        encode_len(scratch, self.same_priority_conflict_count);

        encode_len(scratch, self.locale_coverage.len());
        for (locale, cov) in &self.locale_coverage {
            encode_str(scratch, locale);
            encode_str(scratch, &cov.locale_tag);
            encode_len(scratch, cov.total_assets);
            encode_len(scratch, cov.exact_hits);
            encode_len(scratch, cov.regional_fallbacks);
            encode_len(scratch, cov.default_fallbacks);
            encode_len(scratch, cov.missing_count);
        }

        encode_len(scratch, self.severity_summary.info_count);
        encode_len(scratch, self.severity_summary.warning_count);
        encode_len(scratch, self.severity_summary.error_count);

        encode_len(scratch, self.findings.len());
        for finding in &self.findings {
            scratch.push(finding.severity.digest_tag());
            scratch.push(finding.kind.digest_tag());
            encode_str(scratch, &finding.logical_path);
            encode_opt_str(scratch, finding.locale_tag.as_deref());
            encode_str(scratch, &finding.detail);
        }

        *blake3::hash(scratch).as_bytes()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct I18nAssetVariantResolver<'a> {
    catalog: &'a I18nAssetVariantCatalog,
}

impl<'a> I18nAssetVariantResolver<'a> {
    #[must_use]
    pub const fn new(catalog: &'a I18nAssetVariantCatalog) -> Self {
        Self { catalog }
    }

    pub fn resolve(
        &self,
        logical_path: &str,
        fallback_chain: &[&str],
        policy: AssetVariantPolicy,
    ) -> Result<AssetVariantResolution, I18nAssetVariantError> {
        let normalized_path = validate_variant_virtual_path(logical_path)?;
        if fallback_chain.is_empty() {
            return Err(I18nAssetVariantError::EmptyFallbackChain);
        }

        let mut normalized_chain = Vec::with_capacity(fallback_chain.len());
        for raw_locale in fallback_chain {
            let norm = normalize_variant_locale(raw_locale)?;
            if !normalized_chain.contains(&norm) {
                normalized_chain.push(norm);
            }
        }

        let requested_primary = normalized_chain[0].clone();
        let requested_lang = primary_language_subtag(&requested_primary);
        let locales_map = self.catalog.variants.get(&normalized_path);

        let mut matched: Option<(usize, String, &AssetVariantSlot)> = None;
        if let Some(locales) = locales_map {
            for (depth, candidate) in normalized_chain.iter().enumerate() {
                let allowed = match policy {
                    AssetVariantPolicy::AllowFallback => true,
                    AssetVariantPolicy::RequireExactLocale => depth == 0,
                    AssetVariantPolicy::RequireLanguageMatch => {
                        primary_language_subtag(candidate) == requested_lang
                    }
                };
                if !allowed {
                    continue;
                }
                if let Some(slot) = locales.get(candidate) {
                    matched = Some((depth, candidate.clone(), slot));
                    break;
                }
            }
        }

        if let Some((depth, matched_locale, slot)) = matched {
            let used_fallback = depth > 0;
            let hit_default_locale = used_fallback && matched_locale == self.catalog.default_locale;
            let mut resolution = AssetVariantResolution {
                logical_path: normalized_path,
                kind: slot.active.kind,
                requested_chain: normalized_chain,
                matched_locale,
                variant_path: slot.active.variant_path.clone(),
                used_fallback,
                fallback_depth: depth,
                hit_default_locale,
                origin: slot.active.origin.clone(),
                override_count: slot.override_count(),
                blake3_hex: slot.active.blake3_hex.clone(),
                byte_size: slot.active.byte_size,
                resolution_digest_blake3: [0_u8; 32],
            };
            let mut scratch = Vec::with_capacity(256);
            resolution.resolution_digest_blake3 =
                resolution.compute_digest_blake3_into(&mut scratch);
            return Ok(resolution);
        }

        Err(I18nAssetVariantError::VariantNotFound {
            logical_path: normalized_path,
            attempted_locales: normalized_chain,
            policy,
        })
    }

    pub fn resolve_for_locale(
        &self,
        logical_path: &str,
        locale: &str,
        policy: AssetVariantPolicy,
    ) -> Result<AssetVariantResolution, I18nAssetVariantError> {
        let chain =
            build_locale_fallback_chain(locale, &self.catalog.default_locale).map_err(|err| {
                I18nAssetVariantError::InvalidLocale {
                    locale: locale.to_owned(),
                    reason: err.to_string(),
                }
            })?;
        let refs: Vec<&str> = chain.iter().map(String::as_str).collect();
        self.resolve(logical_path, &refs, policy)
    }

    pub fn resolve_batch(
        &self,
        logical_paths: &[&str],
        fallback_chain: &[&str],
        policy: AssetVariantPolicy,
    ) -> Result<
        BTreeMap<String, Result<AssetVariantResolution, I18nAssetVariantError>>,
        I18nAssetVariantError,
    > {
        if fallback_chain.is_empty() {
            return Err(I18nAssetVariantError::EmptyFallbackChain);
        }
        let mut results = BTreeMap::new();
        for raw_path in logical_paths {
            let normalized = validate_variant_virtual_path(raw_path)?;
            let outcome = self.resolve(&normalized, fallback_chain, policy);
            results.insert(normalized, outcome);
        }
        Ok(results)
    }

    pub fn audit(
        &self,
        options: &AssetVariantAuditOptions,
    ) -> Result<I18nAssetVariantAuditReport, I18nAssetVariantError> {
        let mut audited_locales_set = BTreeSet::new();
        for raw_locale in &options.target_locales {
            audited_locales_set.insert(normalize_variant_locale(raw_locale)?);
        }
        if audited_locales_set.is_empty() {
            audited_locales_set.insert(self.catalog.default_locale.clone());
            for locales in self.catalog.variants.values() {
                for loc in locales.keys() {
                    audited_locales_set.insert(loc.clone());
                }
            }
        }
        let audited_locales: Vec<String> = audited_locales_set.into_iter().collect();

        let mut findings = Vec::new();
        let mut orphan_asset_count = 0usize;

        for (logical_path, locales) in &self.catalog.variants {
            if !self.catalog.registered_assets.contains_key(logical_path) {
                orphan_asset_count += 1;
                let locale_list: Vec<&str> = locales.keys().map(String::as_str).collect();
                findings.push(AssetVariantAuditFinding {
                    severity: AssetVariantAuditSeverity::Warning,
                    kind: AssetVariantAuditFindingKind::UnregisteredOrphanVariant,
                    logical_path: logical_path.clone(),
                    locale_tag: None,
                    detail: format!(
                        "unregistered orphan asset with variants for locales: {}",
                        locale_list.join(", ")
                    ),
                });
            }
        }

        let mut same_priority_conflict_count = 0usize;
        for conflict in self.catalog.same_priority_conflicts() {
            same_priority_conflict_count += 1;
            findings.push(AssetVariantAuditFinding {
                severity: AssetVariantAuditSeverity::Error,
                kind: AssetVariantAuditFindingKind::SamePriorityLayerConflict,
                logical_path: conflict.logical_path.clone(),
                locale_tag: Some(conflict.locale_tag.clone()),
                detail: format!(
                    "same-priority contenders [{}]; winner `{}`",
                    conflict.same_priority_contenders.join(", "),
                    conflict.winner.mount_id
                ),
            });
        }

        let assets_to_audit: BTreeMap<String, AssetVariantKind> =
            if self.catalog.registered_assets.is_empty() {
                let mut inferred = BTreeMap::new();
                for (path, locales) in &self.catalog.variants {
                    if let Some(first_slot) = locales.values().next() {
                        inferred.insert(path.clone(), first_slot.active.kind);
                    }
                }
                inferred
            } else {
                self.catalog.registered_assets.clone()
            };

        let mut locale_coverage = BTreeMap::new();
        for locale in &audited_locales {
            let mut total_assets = 0usize;
            let mut exact_hits = 0usize;
            let mut regional_fallbacks = 0usize;
            let mut default_fallbacks = 0usize;
            let mut missing_count = 0usize;

            for (logical_path, kind) in &assets_to_audit {
                if !options.required_kinds.is_empty() && !options.required_kinds.contains(kind) {
                    continue;
                }
                total_assets += 1;
                match self.resolve_for_locale(logical_path, locale, options.policy) {
                    Ok(res) => {
                        if !res.used_fallback {
                            exact_hits += 1;
                        } else if res.hit_default_locale && *locale != self.catalog.default_locale {
                            default_fallbacks += 1;
                            let severity = if options.treat_default_fallback_as_error {
                                AssetVariantAuditSeverity::Error
                            } else {
                                AssetVariantAuditSeverity::Warning
                            };
                            findings.push(AssetVariantAuditFinding {
                                severity,
                                kind: AssetVariantAuditFindingKind::DefaultLocaleFallbackOnly,
                                logical_path: logical_path.clone(),
                                locale_tag: Some(locale.clone()),
                                detail: format!(
                                    "fell back to default locale `{}` via `{}`",
                                    res.matched_locale, res.variant_path
                                ),
                            });
                        } else {
                            regional_fallbacks += 1;
                        }
                    }
                    Err(_) => {
                        missing_count += 1;
                        findings.push(AssetVariantAuditFinding {
                            severity: AssetVariantAuditSeverity::Error,
                            kind: AssetVariantAuditFindingKind::MissingVariant,
                            logical_path: logical_path.clone(),
                            locale_tag: Some(locale.clone()),
                            detail: format!(
                                "no {kind:?} variant matched under policy {:?}",
                                options.policy
                            ),
                        });
                    }
                }
            }

            locale_coverage.insert(
                locale.clone(),
                LocaleVariantCoverage {
                    locale_tag: locale.clone(),
                    total_assets,
                    exact_hits,
                    regional_fallbacks,
                    default_fallbacks,
                    missing_count,
                },
            );
        }

        findings.sort();

        let mut severity_summary = AssetVariantSeveritySummary::default();
        for finding in &findings {
            match finding.severity {
                AssetVariantAuditSeverity::Info => severity_summary.info_count += 1,
                AssetVariantAuditSeverity::Warning => severity_summary.warning_count += 1,
                AssetVariantAuditSeverity::Error => severity_summary.error_count += 1,
            }
        }

        let mut report = I18nAssetVariantAuditReport {
            schema_version: I18N_ASSET_VARIANT_SCHEMA_VERSION,
            catalog_digest_blake3: self.catalog.catalog_digest_blake3,
            default_locale: self.catalog.default_locale.clone(),
            audited_locales,
            registered_asset_count: self.catalog.registered_assets.len(),
            orphan_asset_count,
            same_priority_conflict_count,
            locale_coverage,
            severity_summary,
            findings,
            report_digest_blake3: [0_u8; 32],
        };
        let mut scratch = Vec::with_capacity(512);
        report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
        Ok(report)
    }
}

pub fn validate_variant_virtual_path(raw: &str) -> Result<String, I18nAssetVariantError> {
    let normalized =
        normalize_virtual_path(raw).map_err(|err| I18nAssetVariantError::InvalidVirtualPath {
            raw_path: raw.to_owned(),
            reason: err.to_string(),
        })?;
    if is_reserved_mod_path(&normalized) {
        return Err(I18nAssetVariantError::ReservedPath { path: normalized });
    }
    Ok(normalized)
}

fn normalize_variant_locale(raw: &str) -> Result<String, I18nAssetVariantError> {
    normalize_locale_tag(raw).map_err(|err| I18nAssetVariantError::InvalidLocale {
        locale: raw.to_owned(),
        reason: err.to_string(),
    })
}

fn validate_mount_origin(origin: &MountLayerOrigin) -> Result<(), I18nAssetVariantError> {
    if origin.mount_id.is_empty() {
        return Err(I18nAssetVariantError::InvalidMountId {
            mount_id: origin.mount_id.clone(),
            reason: String::from("mount_id must not be empty"),
        });
    }
    if origin.mount_id.len() > MAX_VARIANT_MOUNT_ID_LEN {
        return Err(I18nAssetVariantError::InvalidMountId {
            mount_id: origin.mount_id.clone(),
            reason: format!("mount_id exceeds max length {MAX_VARIANT_MOUNT_ID_LEN}"),
        });
    }
    if origin
        .mount_id
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(I18nAssetVariantError::InvalidMountId {
            mount_id: origin.mount_id.clone(),
            reason: String::from("mount_id must not contain whitespace or control chars"),
        });
    }
    Ok(())
}

fn primary_language_subtag(normalized_locale: &str) -> &str {
    normalized_locale
        .split('-')
        .next()
        .unwrap_or(normalized_locale)
}

const fn layer_precedence_key(origin: &MountLayerOrigin) -> (u8, i32, i32) {
    match origin.tier {
        MountLayerTier::Base => (0, 0, origin.priority),
        MountLayerTier::Dlc(p) => (1, p, origin.priority),
        MountLayerTier::Mod(p) => (2, p, origin.priority),
        MountLayerTier::Patch(p) => (3, p, origin.priority),
    }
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

fn encode_len(out: &mut Vec<u8>, len: usize) {
    encode_u64(out, len as u64);
}

fn encode_str(out: &mut Vec<u8>, text: &str) {
    encode_len(out, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn encode_opt_str(out: &mut Vec<u8>, text: Option<&str>) {
    match text {
        Some(value) => {
            out.push(1);
            encode_str(out, value);
        }
        None => out.push(0),
    }
}

fn encode_mount_origin(out: &mut Vec<u8>, origin: &MountLayerOrigin) {
    encode_str(out, &origin.mount_id);
    match origin.tier {
        MountLayerTier::Base => out.push(0),
        MountLayerTier::Dlc(p) => {
            out.push(1);
            encode_i32(out, p);
        }
        MountLayerTier::Mod(p) => {
            out.push(2);
            encode_i32(out, p);
        }
        MountLayerTier::Patch(p) => {
            out.push(3);
            encode_i32(out, p);
        }
    }
    encode_i32(out, origin.priority);
}

fn encode_variant_slot(out: &mut Vec<u8>, slot: &AssetVariantSlot) {
    encode_str(out, &slot.active.logical_path);
    out.push(slot.active.kind.digest_tag());
    encode_str(out, &slot.active.locale_tag);
    encode_str(out, &slot.active.variant_path);
    encode_mount_origin(out, &slot.active.origin);
    encode_str(out, &slot.active.blake3_hex);
    encode_u64(out, slot.active.byte_size);

    encode_len(out, slot.override_chain.len());
    for record in &slot.override_chain {
        encode_str(out, &record.variant_path);
        encode_mount_origin(out, &record.origin);
        encode_str(out, &record.blake3_hex);
        encode_u64(out, record.byte_size);
    }

    match &slot.same_priority_conflict {
        Some(conflict) => {
            out.push(1);
            encode_str(out, &conflict.logical_path);
            encode_str(out, &conflict.locale_tag);
            encode_mount_origin(out, &conflict.winner);
            encode_len(out, conflict.same_priority_contenders.len());
            for contender in &conflict.same_priority_contenders {
                encode_str(out, contender);
            }
        }
        None => out.push(0),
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
        encode_lower_hex_into(bytes, self.buf);
        self.buf.push('"');
    }
}

fn write_mount_origin_json(writer: &mut JsonWriter<'_>, origin: &MountLayerOrigin) {
    writer.begin_object();
    writer.field("mount_id", true);
    writer.write_str(&origin.mount_id);
    writer.field("tier", false);
    writer.begin_object();
    match origin.tier {
        MountLayerTier::Base => {
            writer.field("kind", true);
            writer.write_str("Base");
            writer.field("priority", false);
            writer.buf.push_str("null");
        }
        MountLayerTier::Dlc(p) => {
            writer.field("kind", true);
            writer.write_str("Dlc");
            writer.field("priority", false);
            writer.write_i32(p);
        }
        MountLayerTier::Mod(p) => {
            writer.field("kind", true);
            writer.write_str("Mod");
            writer.field("priority", false);
            writer.write_i32(p);
        }
        MountLayerTier::Patch(p) => {
            writer.field("kind", true);
            writer.write_str("Patch");
            writer.field("priority", false);
            writer.write_i32(p);
        }
    }
    writer.end_object(false);
    writer.field("priority", false);
    writer.write_i32(origin.priority);
    writer.end_object(false);
}

fn write_variant_entry_json(writer: &mut JsonWriter<'_>, entry: &AssetVariantEntry) {
    writer.begin_object();
    writer.field("logical_path", true);
    writer.write_str(&entry.logical_path);
    writer.field("kind", false);
    writer.write_str(entry.kind.as_str());
    writer.field("locale_tag", false);
    writer.write_str(&entry.locale_tag);
    writer.field("variant_path", false);
    writer.write_str(&entry.variant_path);
    writer.field("origin", false);
    write_mount_origin_json(writer, &entry.origin);
    writer.field("blake3_hex", false);
    writer.write_str(&entry.blake3_hex);
    writer.field("byte_size", false);
    writer.write_u64(entry.byte_size);
    writer.end_object(false);
}

fn write_variant_slot_json(writer: &mut JsonWriter<'_>, slot: &AssetVariantSlot) {
    writer.begin_object();
    writer.field("active", true);
    write_variant_entry_json(writer, &slot.active);
    writer.field("override_chain", false);
    writer.begin_array();
    for (idx, record) in slot.override_chain.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("variant_path", true);
        writer.write_str(&record.variant_path);
        writer.field("origin", false);
        write_mount_origin_json(writer, &record.origin);
        writer.field("blake3_hex", false);
        writer.write_str(&record.blake3_hex);
        writer.field("byte_size", false);
        writer.write_u64(record.byte_size);
        writer.end_object(false);
    }
    writer.end_array(slot.override_chain.is_empty());
    writer.field("same_priority_conflict", false);
    match &slot.same_priority_conflict {
        Some(conflict) => {
            writer.begin_object();
            writer.field("logical_path", true);
            writer.write_str(&conflict.logical_path);
            writer.field("locale_tag", false);
            writer.write_str(&conflict.locale_tag);
            writer.field("winner", false);
            write_mount_origin_json(writer, &conflict.winner);
            writer.field("same_priority_contenders", false);
            writer.begin_array();
            for (idx, contender) in conflict.same_priority_contenders.iter().enumerate() {
                writer.array_item(idx == 0);
                writer.write_str(contender);
            }
            writer.end_array(conflict.same_priority_contenders.is_empty());
            writer.end_object(false);
        }
        None => writer.buf.push_str("null"),
    }
    writer.end_object(false);
}

fn write_catalog_json(writer: &mut JsonWriter<'_>, catalog: &I18nAssetVariantCatalog) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(catalog.schema_version);
    writer.field("default_locale", false);
    writer.write_str(&catalog.default_locale);

    writer.field("registered_assets", false);
    writer.begin_object();
    for (idx, (path, kind)) in catalog.registered_assets.iter().enumerate() {
        writer.field(path, idx == 0);
        writer.write_str(kind.as_str());
    }
    writer.end_object(catalog.registered_assets.is_empty());

    writer.field("variants", false);
    writer.begin_object();
    for (p_idx, (logical_path, locales)) in catalog.variants.iter().enumerate() {
        writer.field(logical_path, p_idx == 0);
        writer.begin_object();
        for (l_idx, (locale_tag, slot)) in locales.iter().enumerate() {
            writer.field(locale_tag, l_idx == 0);
            write_variant_slot_json(writer, slot);
        }
        writer.end_object(locales.is_empty());
    }
    writer.end_object(catalog.variants.is_empty());

    writer.field("catalog_digest_blake3", false);
    writer.write_hex32(&catalog.catalog_digest_blake3);
    writer.end_object(false);
}

fn write_audit_report_json(writer: &mut JsonWriter<'_>, report: &I18nAssetVariantAuditReport) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(report.schema_version);
    writer.field("catalog_digest_blake3", false);
    writer.write_hex32(&report.catalog_digest_blake3);
    writer.field("default_locale", false);
    writer.write_str(&report.default_locale);

    writer.field("audited_locales", false);
    writer.begin_array();
    for (idx, loc) in report.audited_locales.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(loc);
    }
    writer.end_array(report.audited_locales.is_empty());

    writer.field("registered_asset_count", false);
    writer.write_usize(report.registered_asset_count);
    writer.field("orphan_asset_count", false);
    writer.write_usize(report.orphan_asset_count);
    writer.field("same_priority_conflict_count", false);
    writer.write_usize(report.same_priority_conflict_count);

    writer.field("locale_coverage", false);
    writer.begin_object();
    for (idx, (locale, cov)) in report.locale_coverage.iter().enumerate() {
        writer.field(locale, idx == 0);
        writer.begin_object();
        writer.field("locale_tag", true);
        writer.write_str(&cov.locale_tag);
        writer.field("total_assets", false);
        writer.write_usize(cov.total_assets);
        writer.field("exact_hits", false);
        writer.write_usize(cov.exact_hits);
        writer.field("regional_fallbacks", false);
        writer.write_usize(cov.regional_fallbacks);
        writer.field("default_fallbacks", false);
        writer.write_usize(cov.default_fallbacks);
        writer.field("missing_count", false);
        writer.write_usize(cov.missing_count);
        writer.end_object(false);
    }
    writer.end_object(report.locale_coverage.is_empty());

    writer.field("severity_summary", false);
    writer.begin_object();
    writer.field("info_count", true);
    writer.write_usize(report.severity_summary.info_count);
    writer.field("warning_count", false);
    writer.write_usize(report.severity_summary.warning_count);
    writer.field("error_count", false);
    writer.write_usize(report.severity_summary.error_count);
    writer.end_object(false);

    writer.field("findings", false);
    writer.begin_array();
    for (idx, finding) in report.findings.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("severity", true);
        writer.write_str(finding.severity.as_str());
        writer.field("kind", false);
        writer.write_str(finding.kind.as_str());
        writer.field("logical_path", false);
        writer.write_str(&finding.logical_path);
        writer.field("locale_tag", false);
        writer.write_opt_str(finding.locale_tag.as_deref());
        writer.field("detail", false);
        writer.write_str(&finding.detail);
        writer.end_object(false);
    }
    writer.end_array(report.findings.is_empty());

    writer.field("report_digest_blake3", false);
    writer.write_hex32(&report.report_digest_blake3);
    writer.end_object(false);
}

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool,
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
                Ok(JsonValue::Bool)
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(JsonValue::Bool)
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

fn expect_u32(value: &JsonValue, field: &str) -> Result<u32, String> {
    match value {
        JsonValue::Int(n) => u32::try_from(*n).map_err(|_| format!("invalid u32 for `{field}`")),
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_i32(value: &JsonValue, field: &str) -> Result<i32, String> {
    match value {
        JsonValue::Int(n) => i32::try_from(*n).map_err(|_| format!("invalid i32 for `{field}`")),
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_u64(value: &JsonValue, field: &str) -> Result<u64, String> {
    match value {
        JsonValue::Int(n) => u64::try_from(*n).map_err(|_| format!("invalid u64 for `{field}`")),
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

fn expect_array<'a>(value: &'a JsonValue, field: &str) -> Result<&'a [JsonValue], String> {
    match value {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(format!("expected array for `{field}`")),
    }
}

fn decode_mount_origin_json(value: &JsonValue) -> Result<MountLayerOrigin, String> {
    let obj = expect_object(value, "MountLayerOrigin")?;
    check_allowed_fields(obj, &["mount_id", "tier", "priority"], "MountLayerOrigin")?;
    let mount_id =
        expect_str(req_field(obj, "mount_id", "MountLayerOrigin")?, "mount_id")?.to_owned();
    let tier_obj = expect_object(
        req_field(obj, "tier", "MountLayerOrigin")?,
        "MountLayerTier",
    )?;
    check_allowed_fields(tier_obj, &["kind", "priority"], "MountLayerTier")?;
    let tier_kind = expect_str(req_field(tier_obj, "kind", "MountLayerTier")?, "kind")?;
    let tier_prio = req_field(tier_obj, "priority", "MountLayerTier")?;
    let tier = match tier_kind {
        "Base" => {
            if !matches!(tier_prio, JsonValue::Null) {
                return Err(String::from("Base tier priority must be null"));
            }
            MountLayerTier::Base
        }
        "Dlc" => MountLayerTier::Dlc(expect_i32(tier_prio, "tier.priority")?),
        "Mod" => MountLayerTier::Mod(expect_i32(tier_prio, "tier.priority")?),
        "Patch" => MountLayerTier::Patch(expect_i32(tier_prio, "tier.priority")?),
        other => return Err(format!("unknown MountLayerTier `{other}`")),
    };
    let priority = expect_i32(req_field(obj, "priority", "MountLayerOrigin")?, "priority")?;
    Ok(MountLayerOrigin {
        mount_id,
        tier,
        priority,
    })
}

fn decode_variant_entry_json(value: &JsonValue) -> Result<AssetVariantEntry, String> {
    let obj = expect_object(value, "AssetVariantEntry")?;
    check_allowed_fields(
        obj,
        &[
            "logical_path",
            "kind",
            "locale_tag",
            "variant_path",
            "origin",
            "blake3_hex",
            "byte_size",
        ],
        "AssetVariantEntry",
    )?;
    Ok(AssetVariantEntry {
        logical_path: expect_str(
            req_field(obj, "logical_path", "AssetVariantEntry")?,
            "logical_path",
        )?
        .to_owned(),
        kind: AssetVariantKind::parse_str(expect_str(
            req_field(obj, "kind", "AssetVariantEntry")?,
            "kind",
        )?)?,
        locale_tag: expect_str(
            req_field(obj, "locale_tag", "AssetVariantEntry")?,
            "locale_tag",
        )?
        .to_owned(),
        variant_path: expect_str(
            req_field(obj, "variant_path", "AssetVariantEntry")?,
            "variant_path",
        )?
        .to_owned(),
        origin: decode_mount_origin_json(req_field(obj, "origin", "AssetVariantEntry")?)?,
        blake3_hex: expect_str(
            req_field(obj, "blake3_hex", "AssetVariantEntry")?,
            "blake3_hex",
        )?
        .to_owned(),
        byte_size: expect_u64(
            req_field(obj, "byte_size", "AssetVariantEntry")?,
            "byte_size",
        )?,
    })
}

fn decode_variant_slot_json(value: &JsonValue) -> Result<AssetVariantSlot, String> {
    let obj = expect_object(value, "AssetVariantSlot")?;
    check_allowed_fields(
        obj,
        &["active", "override_chain", "same_priority_conflict"],
        "AssetVariantSlot",
    )?;
    let active = decode_variant_entry_json(req_field(obj, "active", "AssetVariantSlot")?)?;
    let chain_arr = expect_array(
        req_field(obj, "override_chain", "AssetVariantSlot")?,
        "override_chain",
    )?;
    let mut override_chain = Vec::with_capacity(chain_arr.len());
    for item in chain_arr {
        let rec_obj = expect_object(item, "AssetVariantOverrideRecord")?;
        check_allowed_fields(
            rec_obj,
            &["variant_path", "origin", "blake3_hex", "byte_size"],
            "AssetVariantOverrideRecord",
        )?;
        override_chain.push(AssetVariantOverrideRecord {
            variant_path: expect_str(
                req_field(rec_obj, "variant_path", "AssetVariantOverrideRecord")?,
                "variant_path",
            )?
            .to_owned(),
            origin: decode_mount_origin_json(req_field(
                rec_obj,
                "origin",
                "AssetVariantOverrideRecord",
            )?)?,
            blake3_hex: expect_str(
                req_field(rec_obj, "blake3_hex", "AssetVariantOverrideRecord")?,
                "blake3_hex",
            )?
            .to_owned(),
            byte_size: expect_u64(
                req_field(rec_obj, "byte_size", "AssetVariantOverrideRecord")?,
                "byte_size",
            )?,
        });
    }

    let conflict_val = req_field(obj, "same_priority_conflict", "AssetVariantSlot")?;
    let same_priority_conflict = match conflict_val {
        JsonValue::Null => None,
        other => {
            let c_obj = expect_object(other, "AssetVariantLayerConflict")?;
            check_allowed_fields(
                c_obj,
                &[
                    "logical_path",
                    "locale_tag",
                    "winner",
                    "same_priority_contenders",
                ],
                "AssetVariantLayerConflict",
            )?;
            let contenders_arr = expect_array(
                req_field(
                    c_obj,
                    "same_priority_contenders",
                    "AssetVariantLayerConflict",
                )?,
                "same_priority_contenders",
            )?;
            let mut contenders = Vec::with_capacity(contenders_arr.len());
            for contender in contenders_arr {
                contenders.push(expect_str(contender, "same_priority_contender")?.to_owned());
            }
            Some(AssetVariantLayerConflict {
                logical_path: expect_str(
                    req_field(c_obj, "logical_path", "AssetVariantLayerConflict")?,
                    "logical_path",
                )?
                .to_owned(),
                locale_tag: expect_str(
                    req_field(c_obj, "locale_tag", "AssetVariantLayerConflict")?,
                    "locale_tag",
                )?
                .to_owned(),
                winner: decode_mount_origin_json(req_field(
                    c_obj,
                    "winner",
                    "AssetVariantLayerConflict",
                )?)?,
                same_priority_contenders: contenders,
            })
        }
    };

    Ok(AssetVariantSlot {
        active,
        override_chain,
        same_priority_conflict,
    })
}

fn decode_catalog_json(value: &JsonValue) -> Result<I18nAssetVariantCatalog, String> {
    let obj = expect_object(value, "I18nAssetVariantCatalog")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "default_locale",
            "registered_assets",
            "variants",
            "catalog_digest_blake3",
        ],
        "I18nAssetVariantCatalog",
    )?;

    let schema_version = expect_u32(
        req_field(obj, "schema_version", "I18nAssetVariantCatalog")?,
        "schema_version",
    )?;
    let default_locale = expect_str(
        req_field(obj, "default_locale", "I18nAssetVariantCatalog")?,
        "default_locale",
    )?
    .to_owned();

    let reg_obj = expect_object(
        req_field(obj, "registered_assets", "I18nAssetVariantCatalog")?,
        "registered_assets",
    )?;
    let mut registered_assets = BTreeMap::new();
    for (path, kind_val) in reg_obj {
        let kind = AssetVariantKind::parse_str(expect_str(kind_val, "registered_asset_kind")?)?;
        registered_assets.insert(path.clone(), kind);
    }

    let var_obj = expect_object(
        req_field(obj, "variants", "I18nAssetVariantCatalog")?,
        "variants",
    )?;
    let mut variants = BTreeMap::new();
    for (logical_path, locales_val) in var_obj {
        let locales_obj = expect_object(locales_val, "variants[logical_path]")?;
        let mut locale_map = BTreeMap::new();
        for (locale_tag, slot_val) in locales_obj {
            locale_map.insert(locale_tag.clone(), decode_variant_slot_json(slot_val)?);
        }
        variants.insert(logical_path.clone(), locale_map);
    }

    let digest_hex = expect_str(
        req_field(obj, "catalog_digest_blake3", "I18nAssetVariantCatalog")?,
        "catalog_digest_blake3",
    )?;
    let catalog_digest_blake3 = decode_lower_hex_32(digest_hex)?;

    Ok(I18nAssetVariantCatalog {
        schema_version,
        default_locale,
        registered_assets,
        variants,
        catalog_digest_blake3,
    })
}

fn decode_audit_report_json(value: &JsonValue) -> Result<I18nAssetVariantAuditReport, String> {
    let obj = expect_object(value, "I18nAssetVariantAuditReport")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "catalog_digest_blake3",
            "default_locale",
            "audited_locales",
            "registered_asset_count",
            "orphan_asset_count",
            "same_priority_conflict_count",
            "locale_coverage",
            "severity_summary",
            "findings",
            "report_digest_blake3",
        ],
        "I18nAssetVariantAuditReport",
    )?;

    let schema_version = expect_u32(
        req_field(obj, "schema_version", "I18nAssetVariantAuditReport")?,
        "schema_version",
    )?;
    let catalog_digest_blake3 = decode_lower_hex_32(expect_str(
        req_field(obj, "catalog_digest_blake3", "I18nAssetVariantAuditReport")?,
        "catalog_digest_blake3",
    )?)?;
    let default_locale = expect_str(
        req_field(obj, "default_locale", "I18nAssetVariantAuditReport")?,
        "default_locale",
    )?
    .to_owned();

    let locales_arr = expect_array(
        req_field(obj, "audited_locales", "I18nAssetVariantAuditReport")?,
        "audited_locales",
    )?;
    let mut audited_locales = Vec::with_capacity(locales_arr.len());
    for item in locales_arr {
        audited_locales.push(expect_str(item, "audited_locale")?.to_owned());
    }

    let registered_asset_count = expect_usize(
        req_field(obj, "registered_asset_count", "I18nAssetVariantAuditReport")?,
        "registered_asset_count",
    )?;
    let orphan_asset_count = expect_usize(
        req_field(obj, "orphan_asset_count", "I18nAssetVariantAuditReport")?,
        "orphan_asset_count",
    )?;
    let same_priority_conflict_count = expect_usize(
        req_field(
            obj,
            "same_priority_conflict_count",
            "I18nAssetVariantAuditReport",
        )?,
        "same_priority_conflict_count",
    )?;

    let cov_obj = expect_object(
        req_field(obj, "locale_coverage", "I18nAssetVariantAuditReport")?,
        "locale_coverage",
    )?;
    let mut locale_coverage = BTreeMap::new();
    for (locale, cov_val) in cov_obj {
        let entry = expect_object(cov_val, "LocaleVariantCoverage")?;
        check_allowed_fields(
            entry,
            &[
                "locale_tag",
                "total_assets",
                "exact_hits",
                "regional_fallbacks",
                "default_fallbacks",
                "missing_count",
            ],
            "LocaleVariantCoverage",
        )?;
        locale_coverage.insert(
            locale.clone(),
            LocaleVariantCoverage {
                locale_tag: expect_str(
                    req_field(entry, "locale_tag", "LocaleVariantCoverage")?,
                    "locale_tag",
                )?
                .to_owned(),
                total_assets: expect_usize(
                    req_field(entry, "total_assets", "LocaleVariantCoverage")?,
                    "total_assets",
                )?,
                exact_hits: expect_usize(
                    req_field(entry, "exact_hits", "LocaleVariantCoverage")?,
                    "exact_hits",
                )?,
                regional_fallbacks: expect_usize(
                    req_field(entry, "regional_fallbacks", "LocaleVariantCoverage")?,
                    "regional_fallbacks",
                )?,
                default_fallbacks: expect_usize(
                    req_field(entry, "default_fallbacks", "LocaleVariantCoverage")?,
                    "default_fallbacks",
                )?,
                missing_count: expect_usize(
                    req_field(entry, "missing_count", "LocaleVariantCoverage")?,
                    "missing_count",
                )?,
            },
        );
    }

    let sev_obj = expect_object(
        req_field(obj, "severity_summary", "I18nAssetVariantAuditReport")?,
        "AssetVariantSeveritySummary",
    )?;
    check_allowed_fields(
        sev_obj,
        &["info_count", "warning_count", "error_count"],
        "AssetVariantSeveritySummary",
    )?;
    let severity_summary = AssetVariantSeveritySummary {
        info_count: expect_usize(
            req_field(sev_obj, "info_count", "AssetVariantSeveritySummary")?,
            "info_count",
        )?,
        warning_count: expect_usize(
            req_field(sev_obj, "warning_count", "AssetVariantSeveritySummary")?,
            "warning_count",
        )?,
        error_count: expect_usize(
            req_field(sev_obj, "error_count", "AssetVariantSeveritySummary")?,
            "error_count",
        )?,
    };

    let findings_arr = expect_array(
        req_field(obj, "findings", "I18nAssetVariantAuditReport")?,
        "findings",
    )?;
    let mut findings = Vec::with_capacity(findings_arr.len());
    for item in findings_arr {
        let f_obj = expect_object(item, "AssetVariantAuditFinding")?;
        check_allowed_fields(
            f_obj,
            &["severity", "kind", "logical_path", "locale_tag", "detail"],
            "AssetVariantAuditFinding",
        )?;
        findings.push(AssetVariantAuditFinding {
            severity: AssetVariantAuditSeverity::parse_str(expect_str(
                req_field(f_obj, "severity", "AssetVariantAuditFinding")?,
                "severity",
            )?)?,
            kind: AssetVariantAuditFindingKind::parse_str(expect_str(
                req_field(f_obj, "kind", "AssetVariantAuditFinding")?,
                "kind",
            )?)?,
            logical_path: expect_str(
                req_field(f_obj, "logical_path", "AssetVariantAuditFinding")?,
                "logical_path",
            )?
            .to_owned(),
            locale_tag: expect_opt_str(
                req_field(f_obj, "locale_tag", "AssetVariantAuditFinding")?,
                "locale_tag",
            )?,
            detail: expect_str(
                req_field(f_obj, "detail", "AssetVariantAuditFinding")?,
                "detail",
            )?
            .to_owned(),
        });
    }

    let report_digest_blake3 = decode_lower_hex_32(expect_str(
        req_field(obj, "report_digest_blake3", "I18nAssetVariantAuditReport")?,
        "report_digest_blake3",
    )?)?;

    Ok(I18nAssetVariantAuditReport {
        schema_version,
        catalog_digest_blake3,
        default_locale,
        audited_locales,
        registered_asset_count,
        orphan_asset_count,
        same_priority_conflict_count,
        locale_coverage,
        severity_summary,
        findings,
        report_digest_blake3,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mod_manifest::blake3_hex;
    use crate::virtual_mounts::{MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_PATCH};

    fn base_origin() -> MountLayerOrigin {
        MountLayerOrigin {
            mount_id: String::from("base"),
            tier: MountLayerTier::Base,
            priority: MOUNT_PRIORITY_BASE,
        }
    }

    fn mod_origin(id: &str, prio: i32) -> MountLayerOrigin {
        MountLayerOrigin {
            mount_id: String::from(id),
            tier: MountLayerTier::Mod(prio),
            priority: MOUNT_PRIORITY_MOD + prio,
        }
    }

    fn patch_origin(id: &str, prio: i32) -> MountLayerOrigin {
        MountLayerOrigin {
            mount_id: String::from(id),
            tier: MountLayerTier::Patch(prio),
            priority: MOUNT_PRIORITY_PATCH + prio,
        }
    }

    #[test]
    fn rejects_traversal_absolute_and_reserved_paths() {
        assert!(matches!(
            validate_variant_virtual_path("../secrets/title.png"),
            Err(I18nAssetVariantError::InvalidVirtualPath { .. })
        ));
        assert!(matches!(
            validate_variant_virtual_path("/etc/passwd"),
            Err(I18nAssetVariantError::InvalidVirtualPath { .. })
        ));
        assert!(matches!(
            validate_variant_virtual_path("engine/internal/title.png"),
            Err(I18nAssetVariantError::ReservedPath { .. })
        ));
        assert!(matches!(
            validate_variant_virtual_path("crash-bundle/dump.bin"),
            Err(I18nAssetVariantError::ReservedPath { .. })
        ));
        assert!(matches!(
            validate_variant_virtual_path("meta/package-manifest.json"),
            Err(I18nAssetVariantError::ReservedPath { .. })
        ));
    }

    #[test]
    fn fallback_chain_and_policy_resolution_work_deterministically() {
        let catalog = I18nAssetVariantCatalog::builder()
            .with_default_locale("en-US")
            .register_logical_asset("ui/title.png", AssetVariantKind::Texture)
            .add_variant(
                AssetVariantEntry::new(
                    "ui/title.png",
                    AssetVariantKind::Texture,
                    "en-US",
                    "ui/l10n/en-US/title.png",
                    base_origin(),
                    blake3_hex(b"title-en"),
                    1024,
                )
                .expect("en variant"),
            )
            .add_variant(
                AssetVariantEntry::new(
                    "ui/title.png",
                    AssetVariantKind::Texture,
                    "zh-Hant",
                    "ui/l10n/zh-Hant/title.png",
                    base_origin(),
                    blake3_hex(b"title-zh-hant"),
                    2048,
                )
                .expect("zh-hant variant"),
            )
            .build()
            .expect("catalog");

        let resolver = I18nAssetVariantResolver::new(&catalog);
        let chain = ["zh-Hant-TW", "zh-Hant", "zh", "en-US"];
        let hit = resolver
            .resolve("ui/title.png", &chain, AssetVariantPolicy::AllowFallback)
            .expect("fallback hit");
        assert_eq!(hit.matched_locale, "zh-Hant");
        assert!(hit.used_fallback);
        assert_eq!(hit.fallback_depth, 1);
        assert!(!hit.hit_default_locale);
        assert!(hit.verify_self_digest());

        assert!(matches!(
            resolver.resolve(
                "ui/title.png",
                &chain,
                AssetVariantPolicy::RequireExactLocale
            ),
            Err(I18nAssetVariantError::VariantNotFound { .. })
        ));

        let lang_hit = resolver
            .resolve(
                "ui/title.png",
                &chain,
                AssetVariantPolicy::RequireLanguageMatch,
            )
            .expect("same language match");
        assert_eq!(lang_hit.matched_locale, "zh-Hant");

        assert!(matches!(
            resolver.resolve_for_locale(
                "ui/title.png",
                "ja-JP",
                AssetVariantPolicy::RequireLanguageMatch
            ),
            Err(I18nAssetVariantError::VariantNotFound { .. })
        ));
    }

    #[test]
    fn mod_override_is_locale_scoped_and_preserves_provenance() {
        let base_en = AssetVariantEntry::new(
            "audio/intro.ogg",
            AssetVariantKind::Audio,
            "en-US",
            "audio/en/intro.ogg",
            base_origin(),
            blake3_hex(b"base-en"),
            4096,
        )
        .expect("base en");
        let base_zh = AssetVariantEntry::new(
            "audio/intro.ogg",
            AssetVariantKind::Audio,
            "zh-Hant-TW",
            "audio/zh-tw/intro.ogg",
            base_origin(),
            blake3_hex(b"base-zh"),
            4096,
        )
        .expect("base zh");
        let mod_zh = AssetVariantEntry::new(
            "audio/intro.ogg",
            AssetVariantKind::Audio,
            "zh-Hant-TW",
            "audio/mod_a/zh-tw/intro.ogg",
            mod_origin("mod.voice.tw", 10),
            blake3_hex(b"mod-zh"),
            8192,
        )
        .expect("mod zh");
        let patch_zh = AssetVariantEntry::new(
            "audio/intro.ogg",
            AssetVariantKind::Audio,
            "zh-Hant-TW",
            "audio/patch/zh-tw/intro.ogg",
            patch_origin("hotfix.1", 1),
            blake3_hex(b"patch-zh"),
            8200,
        )
        .expect("patch zh");

        let catalog_a = I18nAssetVariantCatalog::builder()
            .with_default_locale("en-US")
            .register_logical_asset("audio/intro.ogg", AssetVariantKind::Audio)
            .add_variants([
                base_en.clone(),
                base_zh.clone(),
                mod_zh.clone(),
                patch_zh.clone(),
            ])
            .build()
            .expect("catalog a");

        let catalog_b = I18nAssetVariantCatalog::builder()
            .with_default_locale("en-US")
            .register_logical_asset("audio/intro.ogg", AssetVariantKind::Audio)
            .add_variants([patch_zh, mod_zh, base_zh, base_en])
            .build()
            .expect("catalog b");

        assert_eq!(catalog_a, catalog_b);

        let zh_slot = catalog_a
            .slot("audio/intro.ogg", "zh-Hant-TW")
            .expect("slot lookup")
            .expect("zh slot");
        assert_eq!(zh_slot.active.origin.mount_id, "hotfix.1");
        assert_eq!(zh_slot.override_count(), 2);
        assert_eq!(zh_slot.override_chain[0].origin.mount_id, "mod.voice.tw");
        assert_eq!(zh_slot.override_chain[1].origin.mount_id, "base");

        let en_slot = catalog_a
            .slot("audio/intro.ogg", "en-US")
            .expect("slot lookup")
            .expect("en slot");
        assert_eq!(en_slot.active.origin.mount_id, "base");
        assert_eq!(en_slot.override_count(), 0);
    }

    #[test]
    fn ron_and_json_roundtrip_and_into_buffer_reuse_are_byte_identical() {
        let catalog = I18nAssetVariantCatalog::builder()
            .with_default_locale("en-US")
            .register_logical_asset("subs/ch1.srt", AssetVariantKind::Subtitle)
            .add_variant(
                AssetVariantEntry::new(
                    "subs/ch1.srt",
                    AssetVariantKind::Subtitle,
                    "en-US",
                    "subs/en-US/ch1.srt",
                    base_origin(),
                    blake3_hex(b"subs-en"),
                    512,
                )
                .expect("entry"),
            )
            .build()
            .expect("catalog");

        let ron_fresh = catalog.to_canonical_ron().expect("ron");
        let mut ron_reuse = String::from("stale-buffer-content");
        catalog
            .to_canonical_ron_into(&mut ron_reuse)
            .expect("ron into");
        assert_eq!(ron_fresh, ron_reuse);
        assert_eq!(
            I18nAssetVariantCatalog::from_ron_str(&ron_fresh).expect("ron roundtrip"),
            catalog
        );

        let json_fresh = catalog.to_deterministic_json(true);
        let mut json_reuse = String::from("stale-json-content");
        catalog.to_deterministic_json_into(&mut json_reuse, true);
        assert_eq!(json_fresh, json_reuse);
        assert_eq!(
            I18nAssetVariantCatalog::from_json_str(&json_fresh).expect("json roundtrip"),
            catalog
        );
    }
}
