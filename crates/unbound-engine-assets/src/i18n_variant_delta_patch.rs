use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::i18n_asset_variant::{
    AssetVariantEntry, AssetVariantKind, I18N_ASSET_VARIANT_SCHEMA_VERSION,
    I18nAssetVariantCatalog, I18nAssetVariantCatalogBuilder, MAX_VARIANT_MOUNT_ID_LEN,
    validate_variant_virtual_path,
};
use crate::mod_i18n_overlay::{DEFAULT_FALLBACK_LOCALE, normalize_locale_tag};
use crate::mod_manifest::{is_reserved_mod_path, is_valid_hex_digest};
use crate::virtual_mounts::{MountLayerOrigin, MountLayerTier};

pub const I18N_VARIANT_DELTA_SCHEMA_VERSION: u32 = 1;
pub const MAX_I18N_VARIANT_DELTA_BYTES: usize = 16 * 1024 * 1024;
pub const I18N_VARIANT_MANIFEST_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-variant-manifest:v1\0";
pub const I18N_VARIANT_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-variant-delta-patch:v1\0";
pub const I18N_VARIANT_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-variant-delta-verification:v1\0";
pub const I18N_VARIANT_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-variant-delta-rollback:v1\0";
pub const I18N_VARIANT_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-variant-delta-diagnostic:v1\0";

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
pub enum I18nVariantDeltaError {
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
    InvalidPatchVersion {
        version: u64,
    },
    DuplicateVariantKey {
        key: String,
    },
    KindMismatch {
        logical_path: String,
        existing: AssetVariantKind,
        incoming: AssetVariantKind,
    },
    DanglingFallbackChain {
        locale_tag: String,
        target_locale: String,
        reason: String,
    },
    InvalidConstraint {
        subject: String,
        reason: String,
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

impl fmt::Display for I18nVariantDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported i18n variant delta schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "i18n variant delta payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Deserialize { format, message } => write!(
                f,
                "failed to deserialize i18n variant delta {format}: {message}"
            ),
            Self::InvalidVirtualPath { raw_path, reason } => {
                write!(f, "invalid virtual variant path `{raw_path}`: {reason}")
            }
            Self::ReservedPath { path } => write!(
                f,
                "virtual variant path `{path}` targets a reserved namespace"
            ),
            Self::InvalidLocale { locale, reason } => {
                write!(f, "invalid locale tag `{locale}`: {reason}")
            }
            Self::InvalidMountId { mount_id, reason } => {
                write!(f, "invalid mount id `{mount_id}`: {reason}")
            }
            Self::InvalidDigestHex { digest_hex } => write!(
                f,
                "invalid blake3 hex digest `{digest_hex}`: expected 64 lowercase hex chars"
            ),
            Self::InvalidPatchVersion { version } => {
                write!(f, "logical patch version must be >= 1, got {version}")
            }
            Self::DuplicateVariantKey { key } => {
                write!(f, "duplicate i18n variant delta key `{key}`")
            }
            Self::KindMismatch {
                logical_path,
                existing,
                incoming,
            } => write!(
                f,
                "variant kind mismatch for `{logical_path}`: existing {existing:?}, incoming {incoming:?}"
            ),
            Self::DanglingFallbackChain {
                locale_tag,
                target_locale,
                reason,
            } => write!(
                f,
                "invalid fallback chain for `{locale_tag}` targeting `{target_locale}`: {reason}"
            ),
            Self::InvalidConstraint { subject, reason } => {
                write!(f, "invalid variant constraint for `{subject}`: {reason}")
            }
            Self::BaseManifestInvalid { reason } => {
                write!(f, "base i18n variant manifest is invalid: {reason}")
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
                "base manifest digest mismatch: expected {expected_hex}, actual {actual_hex}"
            ),
            Self::TargetDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "target manifest digest mismatch: expected {expected_hex}, computed {actual_hex}"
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
                write!(f, "non-canonical i18n variant delta ordering: {message}")
            }
            Self::StatsMismatch { reason } => {
                write!(f, "i18n variant delta stats mismatch: {reason}")
            }
        }
    }
}

impl std::error::Error for I18nVariantDeltaError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum VariantPlatformTarget {
    Windows,
    Linux,
    MacOs,
    SteamDeck,
    Console,
    Mobile,
    Web,
}

impl VariantPlatformTarget {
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
            other => Err(format!("unknown VariantPlatformTarget `{other}`")),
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
pub enum VariantQualityTier {
    Low,
    Medium,
    High,
    Ultra,
}

impl VariantQualityTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Ultra => "Ultra",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Low" => Ok(Self::Low),
            "Medium" => Ok(Self::Medium),
            "High" => Ok(Self::High),
            "Ultra" => Ok(Self::Ultra),
            other => Err(format!("unknown VariantQualityTier `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Ultra => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nVariantDeltaOpKind {
    Add,
    Modify,
    Remove,
}

impl I18nVariantDeltaOpKind {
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
            other => Err(format!("unknown I18nVariantDeltaOpKind `{other}`")),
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
pub enum I18nVariantDeltaDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl I18nVariantDeltaDiagnosticSeverity {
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
pub enum I18nVariantDeltaDiagnosticCode {
    UnsupportedSchemaVersion,
    InvalidPatchVersion,
    BaseManifestInvalid,
    BaseDefaultLocaleMismatch,
    BaseDigestMismatch,
    TargetDigestMismatch,
    SelfDigestMismatch,
    InvalidVirtualPath,
    ReservedPath,
    InvalidLocale,
    InvalidMountId,
    InvalidDigestHex,
    DuplicateVariantKey,
    KindMismatch,
    DanglingFallbackChain,
    InvalidConstraint,
    NonCanonicalOrder,
    PreconditionDrift,
    StatsMismatch,
    InvalidDeltaEntry,
}

impl I18nVariantDeltaDiagnosticCode {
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
            Self::InvalidVirtualPath => "InvalidVirtualPath",
            Self::ReservedPath => "ReservedPath",
            Self::InvalidLocale => "InvalidLocale",
            Self::InvalidMountId => "InvalidMountId",
            Self::InvalidDigestHex => "InvalidDigestHex",
            Self::DuplicateVariantKey => "DuplicateVariantKey",
            Self::KindMismatch => "KindMismatch",
            Self::DanglingFallbackChain => "DanglingFallbackChain",
            Self::InvalidConstraint => "InvalidConstraint",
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
            Self::InvalidVirtualPath => 8,
            Self::ReservedPath => 9,
            Self::InvalidLocale => 10,
            Self::InvalidMountId => 11,
            Self::InvalidDigestHex => 12,
            Self::DuplicateVariantKey => 13,
            Self::KindMismatch => 14,
            Self::DanglingFallbackChain => 15,
            Self::InvalidConstraint => 16,
            Self::NonCanonicalOrder => 17,
            Self::PreconditionDrift => 18,
            Self::StatsMismatch => 19,
            Self::InvalidDeltaEntry => 20,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantKey {
    pub logical_path: String,
    pub locale_tag: String,
    pub mount_id: String,
}

impl I18nVariantKey {
    #[must_use]
    pub fn new(
        logical_path: impl Into<String>,
        locale_tag: impl Into<String>,
        mount_id: impl Into<String>,
    ) -> Self {
        Self {
            logical_path: logical_path.into(),
            locale_tag: locale_tag.into(),
            mount_id: mount_id.into(),
        }
    }

    #[must_use]
    pub fn display_label(&self) -> String {
        format!(
            "{}[{}]@{}",
            self.logical_path, self.locale_tag, self.mount_id
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantConstraint {
    pub platforms: BTreeSet<VariantPlatformTarget>,
    pub min_quality: VariantQualityTier,
    pub max_quality: VariantQualityTier,
    pub max_byte_size: Option<u64>,
}

impl I18nVariantConstraint {
    pub fn new(
        platforms: impl IntoIterator<Item = VariantPlatformTarget>,
        min_quality: VariantQualityTier,
        max_quality: VariantQualityTier,
        max_byte_size: Option<u64>,
    ) -> Result<Self, I18nVariantDeltaError> {
        let platforms: BTreeSet<VariantPlatformTarget> = platforms.into_iter().collect();
        let constraint = Self {
            platforms,
            min_quality,
            max_quality,
            max_byte_size,
        };
        validate_constraint_values(&constraint, "I18nVariantConstraint")?;
        Ok(constraint)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantManifest {
    pub schema_version: u32,
    pub catalog: I18nAssetVariantCatalog,
    pub locale_fallback_chains: BTreeMap<String, Vec<String>>,
    pub variant_constraints: BTreeMap<I18nVariantKey, I18nVariantConstraint>,
    #[serde(with = "hex32_serde")]
    pub manifest_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct I18nVariantManifestBuilder {
    default_locale: String,
    registered_assets: Vec<(String, AssetVariantKind)>,
    entries: Vec<AssetVariantEntry>,
    fallback_chains: Vec<(String, Vec<String>)>,
    variant_constraints: Vec<(I18nVariantKey, I18nVariantConstraint)>,
}

impl Default for I18nVariantManifestBuilder {
    fn default() -> Self {
        Self {
            default_locale: String::from(DEFAULT_FALLBACK_LOCALE),
            registered_assets: Vec::new(),
            entries: Vec::new(),
            fallback_chains: Vec::new(),
            variant_constraints: Vec::new(),
        }
    }
}

impl I18nVariantManifestBuilder {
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

    #[must_use]
    pub fn set_fallback_chain(
        mut self,
        locale_tag: impl Into<String>,
        chain: impl IntoIterator<Item = String>,
    ) -> Self {
        self.fallback_chains
            .push((locale_tag.into(), chain.into_iter().collect()));
        self
    }

    #[must_use]
    pub fn set_fallback_chains(
        mut self,
        chains: impl IntoIterator<Item = (String, Vec<String>)>,
    ) -> Self {
        self.fallback_chains.extend(chains);
        self
    }

    #[must_use]
    pub fn set_variant_constraint(
        mut self,
        key: I18nVariantKey,
        constraint: I18nVariantConstraint,
    ) -> Self {
        self.variant_constraints.push((key, constraint));
        self
    }

    #[must_use]
    pub fn set_variant_constraints(
        mut self,
        constraints: impl IntoIterator<Item = (I18nVariantKey, I18nVariantConstraint)>,
    ) -> Self {
        self.variant_constraints.extend(constraints);
        self
    }

    pub fn build(self) -> Result<I18nVariantManifest, I18nVariantDeltaError> {
        let mut catalog_builder =
            I18nAssetVariantCatalogBuilder::default().with_default_locale(self.default_locale);
        for (path, kind) in self.registered_assets {
            catalog_builder = catalog_builder.register_logical_asset(path, kind);
        }
        catalog_builder = catalog_builder.add_variants(self.entries);
        let catalog = catalog_builder
            .build()
            .map_err(map_catalog_error_to_delta)?;

        let mut locale_fallback_chains = BTreeMap::new();
        for (raw_locale, raw_chain) in self.fallback_chains {
            let norm_locale = normalize_delta_locale(&raw_locale)?;
            let mut norm_chain = Vec::with_capacity(raw_chain.len());
            for target in raw_chain {
                norm_chain.push(normalize_delta_locale(&target)?);
            }
            if locale_fallback_chains
                .insert(norm_locale.clone(), norm_chain)
                .is_some()
            {
                return Err(I18nVariantDeltaError::DuplicateVariantKey {
                    key: format!("fallback_chain:{norm_locale}"),
                });
            }
        }

        let mut variant_constraints = BTreeMap::new();
        for (raw_key, constraint) in self.variant_constraints {
            let norm_path = normalize_delta_virtual_path(&raw_key.logical_path)?;
            let norm_locale = normalize_delta_locale(&raw_key.locale_tag)?;
            validate_mount_id(&raw_key.mount_id)?;
            let key = I18nVariantKey::new(norm_path, norm_locale, raw_key.mount_id);
            if variant_constraints
                .insert(key.clone(), constraint)
                .is_some()
            {
                return Err(I18nVariantDeltaError::DuplicateVariantKey {
                    key: key.display_label(),
                });
            }
        }

        let mut manifest = I18nVariantManifest {
            schema_version: I18N_VARIANT_DELTA_SCHEMA_VERSION,
            catalog,
            locale_fallback_chains,
            variant_constraints,
            manifest_digest_blake3: [0_u8; 32],
        };
        validate_manifest_semantics(&manifest)?;
        let mut scratch = Vec::with_capacity(512);
        manifest.manifest_digest_blake3 = manifest.compute_digest_blake3_into(&mut scratch);
        Ok(manifest)
    }
}

impl I18nVariantManifest {
    #[must_use]
    pub fn builder() -> I18nVariantManifestBuilder {
        I18nVariantManifestBuilder::default()
    }

    pub fn from_catalog(catalog: I18nAssetVariantCatalog) -> Result<Self, I18nVariantDeltaError> {
        let mut manifest = Self {
            schema_version: I18N_VARIANT_DELTA_SCHEMA_VERSION,
            catalog,
            locale_fallback_chains: BTreeMap::new(),
            variant_constraints: BTreeMap::new(),
            manifest_digest_blake3: [0_u8; 32],
        };
        validate_manifest_semantics(&manifest)?;
        let mut scratch = Vec::with_capacity(512);
        manifest.manifest_digest_blake3 = manifest.compute_digest_blake3_into(&mut scratch);
        Ok(manifest)
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_VARIANT_MANIFEST_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        out.extend_from_slice(&self.catalog.catalog_digest_blake3);

        encode_len(out, self.locale_fallback_chains.len());
        for (locale, chain) in &self.locale_fallback_chains {
            encode_str(out, locale);
            encode_len(out, chain.len());
            for target in chain {
                encode_str(out, target);
            }
        }

        encode_len(out, self.variant_constraints.len());
        for (key, constraint) in &self.variant_constraints {
            encode_variant_key(out, key);
            encode_variant_constraint(out, constraint);
        }
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        if !self.catalog.verify_self_digest() {
            return false;
        }
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.manifest_digest_blake3
    }

    #[must_use]
    pub fn manifest_digest_hex(&self) -> String {
        format_hex32(&self.manifest_digest_blake3)
    }

    pub fn validate_integrity(&self) -> Result<(), I18nVariantDeltaError> {
        if self.schema_version != I18N_VARIANT_DELTA_SCHEMA_VERSION {
            return Err(I18nVariantDeltaError::UnsupportedSchemaVersion {
                expected: I18N_VARIANT_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        validate_manifest_semantics(self)?;
        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.manifest_digest_blake3 {
            return Err(I18nVariantDeltaError::SelfDigestMismatch {
                subject: "i18n variant manifest",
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

    pub fn from_ron_str(raw: &str) -> Result<Self, I18nVariantDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| I18nVariantDeltaError::Deserialize {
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

    pub fn from_json_str(raw: &str) -> Result<Self, I18nVariantDeltaError> {
        check_payload_size(raw)?;
        let value = parse_json_str(raw).map_err(|message| I18nVariantDeltaError::Deserialize {
            format: "JSON",
            message,
        })?;
        let parsed =
            decode_manifest_json(&value).map_err(|message| I18nVariantDeltaError::Deserialize {
                format: "JSON",
                message,
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantDeltaDiagnostic {
    pub severity: I18nVariantDeltaDiagnosticSeverity,
    pub code: I18nVariantDeltaDiagnosticCode,
    pub subject: String,
    pub detail: String,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantDeltaDiagnosticSummary {
    pub info_count: usize,
    pub warning_count: usize,
    pub error_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantDeltaDiagnosticReport {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub observed_base_digest_blake3: [u8; 32],
    pub summary: I18nVariantDeltaDiagnosticSummary,
    pub diagnostics: Vec<I18nVariantDeltaDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl I18nVariantDeltaDiagnosticReport {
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
        out.extend_from_slice(I18N_VARIANT_DELTA_DIAGNOSTIC_DIGEST_DOMAIN);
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
pub struct I18nRegisteredAssetDelta {
    pub logical_path: String,
    pub op: I18nVariantDeltaOpKind,
    pub base_kind: Option<AssetVariantKind>,
    pub target_kind: Option<AssetVariantKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantEntryDelta {
    pub key: I18nVariantKey,
    pub op: I18nVariantDeltaOpKind,
    pub base_entry: Option<AssetVariantEntry>,
    pub target_entry: Option<AssetVariantEntry>,
}

impl I18nVariantEntryDelta {
    #[must_use]
    pub fn patch_variant_payload_bytes(&self) -> u64 {
        match self.op {
            I18nVariantDeltaOpKind::Add | I18nVariantDeltaOpKind::Modify => self
                .target_entry
                .as_ref()
                .map_or(0, |entry| entry.byte_size),
            I18nVariantDeltaOpKind::Remove => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFallbackChainDelta {
    pub locale_tag: String,
    pub op: I18nVariantDeltaOpKind,
    pub base_chain: Option<Vec<String>>,
    pub target_chain: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantConstraintDelta {
    pub key: I18nVariantKey,
    pub op: I18nVariantDeltaOpKind,
    pub base_constraint: Option<I18nVariantConstraint>,
    pub target_constraint: Option<I18nVariantConstraint>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantDeltaStats {
    pub registered_assets_added: usize,
    pub registered_assets_modified: usize,
    pub registered_assets_removed: usize,
    pub registered_assets_unchanged: usize,
    pub variants_added: usize,
    pub variants_modified: usize,
    pub variants_removed: usize,
    pub variants_unchanged: usize,
    pub fallback_chains_added: usize,
    pub fallback_chains_modified: usize,
    pub fallback_chains_removed: usize,
    pub fallback_chains_unchanged: usize,
    pub constraints_added: usize,
    pub constraints_modified: usize,
    pub constraints_removed: usize,
    pub constraints_unchanged: usize,
    pub base_variant_total_bytes: u64,
    pub target_variant_total_bytes: u64,
    pub patch_variant_payload_bytes: u64,
    pub net_variant_byte_delta: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantDeltaPatch {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    pub base_default_locale: String,
    pub target_default_locale: String,
    #[serde(with = "hex32_serde")]
    pub base_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_manifest_digest_blake3: [u8; 32],
    pub registered_asset_deltas: Vec<I18nRegisteredAssetDelta>,
    pub variant_deltas: Vec<I18nVariantEntryDelta>,
    pub fallback_chain_deltas: Vec<I18nFallbackChainDelta>,
    pub constraint_deltas: Vec<I18nVariantConstraintDelta>,
    pub stats: I18nVariantDeltaStats,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

impl I18nVariantDeltaPatch {
    #[must_use]
    pub fn is_no_op(&self) -> bool {
        self.base_default_locale == self.target_default_locale
            && self.registered_asset_deltas.is_empty()
            && self.variant_deltas.is_empty()
            && self.fallback_chain_deltas.is_empty()
            && self.constraint_deltas.is_empty()
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_VARIANT_DELTA_PATCH_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        encode_str(out, &self.base_default_locale);
        encode_str(out, &self.target_default_locale);
        out.extend_from_slice(&self.base_manifest_digest_blake3);
        out.extend_from_slice(&self.target_manifest_digest_blake3);

        encode_len(out, self.registered_asset_deltas.len());
        for delta in &self.registered_asset_deltas {
            encode_str(out, &delta.logical_path);
            out.push(delta.op.discriminant());
            encode_opt_variant_kind(out, delta.base_kind);
            encode_opt_variant_kind(out, delta.target_kind);
        }

        encode_len(out, self.variant_deltas.len());
        for delta in &self.variant_deltas {
            encode_variant_key(out, &delta.key);
            out.push(delta.op.discriminant());
            encode_opt_variant_entry(out, delta.base_entry.as_ref());
            encode_opt_variant_entry(out, delta.target_entry.as_ref());
        }

        encode_len(out, self.fallback_chain_deltas.len());
        for delta in &self.fallback_chain_deltas {
            encode_str(out, &delta.locale_tag);
            out.push(delta.op.discriminant());
            encode_opt_str_vec(out, delta.base_chain.as_deref());
            encode_opt_str_vec(out, delta.target_chain.as_deref());
        }

        encode_len(out, self.constraint_deltas.len());
        for delta in &self.constraint_deltas {
            encode_variant_key(out, &delta.key);
            out.push(delta.op.discriminant());
            encode_opt_variant_constraint(out, delta.base_constraint.as_ref());
            encode_opt_variant_constraint(out, delta.target_constraint.as_ref());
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

    pub fn validate_integrity(&self) -> Result<(), I18nVariantDeltaError> {
        if self.schema_version != I18N_VARIANT_DELTA_SCHEMA_VERSION {
            return Err(I18nVariantDeltaError::UnsupportedSchemaVersion {
                expected: I18N_VARIANT_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(I18nVariantDeltaError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        validate_canonical_locale(&self.base_default_locale)?;
        validate_canonical_locale(&self.target_default_locale)?;

        let mut prev_reg: Option<&str> = None;
        let mut reg_added = 0_usize;
        let mut reg_modified = 0_usize;
        let mut reg_removed = 0_usize;
        for delta in &self.registered_asset_deltas {
            validate_canonical_virtual_path(&delta.logical_path)?;
            if let Some(prev) = prev_reg {
                if delta.logical_path.as_str() == prev {
                    return Err(I18nVariantDeltaError::DuplicateVariantKey {
                        key: delta.logical_path.clone(),
                    });
                }
                if delta.logical_path.as_str() < prev {
                    return Err(I18nVariantDeltaError::NonCanonicalOrder {
                        message: format!(
                            "registered_asset_deltas path `{}` must be strictly greater than `{prev}`",
                            delta.logical_path
                        ),
                    });
                }
            }
            prev_reg = Some(delta.logical_path.as_str());
            validate_registered_delta_structure(delta)?;
            match delta.op {
                I18nVariantDeltaOpKind::Add => reg_added += 1,
                I18nVariantDeltaOpKind::Modify => reg_modified += 1,
                I18nVariantDeltaOpKind::Remove => reg_removed += 1,
            }
        }

        let mut prev_variant: Option<&I18nVariantKey> = None;
        let mut variants_added = 0_usize;
        let mut variants_modified = 0_usize;
        let mut variants_removed = 0_usize;
        let mut patch_payload_bytes = 0_u64;
        for delta in &self.variant_deltas {
            validate_canonical_variant_key(&delta.key)?;
            if let Some(prev) = prev_variant {
                if &delta.key == prev {
                    return Err(I18nVariantDeltaError::DuplicateVariantKey {
                        key: delta.key.display_label(),
                    });
                }
                if &delta.key < prev {
                    return Err(I18nVariantDeltaError::NonCanonicalOrder {
                        message: format!(
                            "variant_deltas key `{}` must be strictly greater than `{}`",
                            delta.key.display_label(),
                            prev.display_label()
                        ),
                    });
                }
            }
            prev_variant = Some(&delta.key);
            validate_variant_delta_structure(delta)?;
            match delta.op {
                I18nVariantDeltaOpKind::Add => variants_added += 1,
                I18nVariantDeltaOpKind::Modify => variants_modified += 1,
                I18nVariantDeltaOpKind::Remove => variants_removed += 1,
            }
            patch_payload_bytes =
                patch_payload_bytes.saturating_add(delta.patch_variant_payload_bytes());
        }

        let mut prev_fb: Option<&str> = None;
        let mut fb_added = 0_usize;
        let mut fb_modified = 0_usize;
        let mut fb_removed = 0_usize;
        for delta in &self.fallback_chain_deltas {
            validate_canonical_locale(&delta.locale_tag)?;
            if let Some(prev) = prev_fb {
                if delta.locale_tag.as_str() == prev {
                    return Err(I18nVariantDeltaError::DuplicateVariantKey {
                        key: format!("fallback_chain:{}", delta.locale_tag),
                    });
                }
                if delta.locale_tag.as_str() < prev {
                    return Err(I18nVariantDeltaError::NonCanonicalOrder {
                        message: format!(
                            "fallback_chain_deltas locale `{}` must be strictly greater than `{prev}`",
                            delta.locale_tag
                        ),
                    });
                }
            }
            prev_fb = Some(delta.locale_tag.as_str());
            validate_fallback_delta_structure(delta)?;
            match delta.op {
                I18nVariantDeltaOpKind::Add => fb_added += 1,
                I18nVariantDeltaOpKind::Modify => fb_modified += 1,
                I18nVariantDeltaOpKind::Remove => fb_removed += 1,
            }
        }

        let mut prev_constraint: Option<&I18nVariantKey> = None;
        let mut constraints_added = 0_usize;
        let mut constraints_modified = 0_usize;
        let mut constraints_removed = 0_usize;
        for delta in &self.constraint_deltas {
            validate_canonical_variant_key(&delta.key)?;
            if let Some(prev) = prev_constraint {
                if &delta.key == prev {
                    return Err(I18nVariantDeltaError::DuplicateVariantKey {
                        key: format!("constraint:{}", delta.key.display_label()),
                    });
                }
                if &delta.key < prev {
                    return Err(I18nVariantDeltaError::NonCanonicalOrder {
                        message: format!(
                            "constraint_deltas key `{}` must be strictly greater than `{}`",
                            delta.key.display_label(),
                            prev.display_label()
                        ),
                    });
                }
            }
            prev_constraint = Some(&delta.key);
            validate_constraint_delta_structure(delta)?;
            match delta.op {
                I18nVariantDeltaOpKind::Add => constraints_added += 1,
                I18nVariantDeltaOpKind::Modify => constraints_modified += 1,
                I18nVariantDeltaOpKind::Remove => constraints_removed += 1,
            }
        }

        let expected_net_bytes = clamp_i128_to_i64(
            i128::from(self.stats.target_variant_total_bytes)
                - i128::from(self.stats.base_variant_total_bytes),
        );
        if self.stats.registered_assets_added != reg_added
            || self.stats.registered_assets_modified != reg_modified
            || self.stats.registered_assets_removed != reg_removed
            || self.stats.variants_added != variants_added
            || self.stats.variants_modified != variants_modified
            || self.stats.variants_removed != variants_removed
            || self.stats.fallback_chains_added != fb_added
            || self.stats.fallback_chains_modified != fb_modified
            || self.stats.fallback_chains_removed != fb_removed
            || self.stats.constraints_added != constraints_added
            || self.stats.constraints_modified != constraints_modified
            || self.stats.constraints_removed != constraints_removed
            || self.stats.patch_variant_payload_bytes != patch_payload_bytes
            || self.stats.net_variant_byte_delta != expected_net_bytes
        {
            return Err(I18nVariantDeltaError::StatsMismatch {
                reason: format!(
                    "stats mismatch: expected reg=+{reg_added}/~{reg_modified}/-{reg_removed}, variants=+{variants_added}/~{variants_modified}/-{variants_removed}, fallbacks=+{fb_added}/~{fb_modified}/-{fb_removed}, constraints=+{constraints_added}/~{constraints_modified}/-{constraints_removed}, payload={patch_payload_bytes}, net={expected_net_bytes}"
                ),
            });
        }

        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.patch_digest_blake3 {
            return Err(I18nVariantDeltaError::SelfDigestMismatch {
                subject: "i18n variant delta patch",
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

    pub fn from_ron_str(raw: &str) -> Result<Self, I18nVariantDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| I18nVariantDeltaError::Deserialize {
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

    pub fn from_json_str(raw: &str) -> Result<Self, I18nVariantDeltaError> {
        check_payload_size(raw)?;
        let value = parse_json_str(raw).map_err(|message| I18nVariantDeltaError::Deserialize {
            format: "JSON",
            message,
        })?;
        let parsed =
            decode_patch_json(&value).map_err(|message| I18nVariantDeltaError::Deserialize {
                format: "JSON",
                message,
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantDeltaVerificationReport {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub actual_base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub simulated_target_digest_blake3: [u8; 32],
    pub registered_asset_ops_verified: usize,
    pub variant_ops_verified: usize,
    pub fallback_chain_ops_verified: usize,
    pub constraint_ops_verified: usize,
    pub stats: I18nVariantDeltaStats,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl I18nVariantDeltaVerificationReport {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_VARIANT_DELTA_VERIFICATION_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.patch_digest_blake3);
        out.extend_from_slice(&self.actual_base_digest_blake3);
        out.extend_from_slice(&self.simulated_target_digest_blake3);
        encode_len(out, self.registered_asset_ops_verified);
        encode_len(out, self.variant_ops_verified);
        encode_len(out, self.fallback_chain_ops_verified);
        encode_len(out, self.constraint_ops_verified);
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
pub struct I18nVariantDeltaRollbackPlan {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub forward_patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub pre_apply_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub post_apply_manifest_digest_blake3: [u8; 32],
    pub inverse_patch: I18nVariantDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest_blake3: [u8; 32],
}

impl I18nVariantDeltaRollbackPlan {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_VARIANT_DELTA_ROLLBACK_DIGEST_DOMAIN);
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

    pub fn validate_integrity(&self) -> Result<(), I18nVariantDeltaError> {
        if self.schema_version != I18N_VARIANT_DELTA_SCHEMA_VERSION {
            return Err(I18nVariantDeltaError::UnsupportedSchemaVersion {
                expected: I18N_VARIANT_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(I18nVariantDeltaError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        self.inverse_patch.validate_integrity()?;
        if self.inverse_patch.base_manifest_digest_blake3 != self.post_apply_manifest_digest_blake3
        {
            return Err(I18nVariantDeltaError::BaseDigestMismatch {
                expected_hex: format_hex32(&self.post_apply_manifest_digest_blake3),
                actual_hex: self.inverse_patch.base_manifest_digest_hex(),
            });
        }
        if self.inverse_patch.target_manifest_digest_blake3 != self.pre_apply_manifest_digest_blake3
        {
            return Err(I18nVariantDeltaError::TargetDigestMismatch {
                expected_hex: format_hex32(&self.pre_apply_manifest_digest_blake3),
                actual_hex: self.inverse_patch.target_manifest_digest_hex(),
            });
        }
        let mut scratch = Vec::with_capacity(256);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.rollback_digest_blake3 {
            return Err(I18nVariantDeltaError::SelfDigestMismatch {
                subject: "i18n variant delta rollback plan",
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

    pub fn from_ron_str(raw: &str) -> Result<Self, I18nVariantDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| I18nVariantDeltaError::Deserialize {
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

    pub fn from_json_str(raw: &str) -> Result<Self, I18nVariantDeltaError> {
        check_payload_size(raw)?;
        let value = parse_json_str(raw).map_err(|message| I18nVariantDeltaError::Deserialize {
            format: "JSON",
            message,
        })?;
        let parsed = decode_rollback_plan_json(&value).map_err(|message| {
            I18nVariantDeltaError::Deserialize {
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
pub struct I18nVariantDeltaApplyOutcome {
    pub verification: I18nVariantDeltaVerificationReport,
    pub rollback: I18nVariantDeltaRollbackPlan,
}

pub fn plan_i18n_variant_delta(
    base: &I18nVariantManifest,
    target: &I18nVariantManifest,
    logical_patch_version: u64,
) -> Result<I18nVariantDeltaPatch, I18nVariantDeltaError> {
    if logical_patch_version == 0 {
        return Err(I18nVariantDeltaError::InvalidPatchVersion {
            version: logical_patch_version,
        });
    }
    validate_manifest_baseline(base, "base")?;
    validate_manifest_baseline(target, "target")?;

    let mut all_reg_paths = BTreeSet::new();
    for path in base.catalog.registered_assets.keys() {
        all_reg_paths.insert(path.as_str());
    }
    for path in target.catalog.registered_assets.keys() {
        all_reg_paths.insert(path.as_str());
    }

    let mut registered_asset_deltas = Vec::new();
    let mut registered_assets_added = 0_usize;
    let mut registered_assets_modified = 0_usize;
    let mut registered_assets_removed = 0_usize;
    let mut registered_assets_unchanged = 0_usize;
    for path in all_reg_paths {
        match (
            base.catalog.registered_assets.get(path),
            target.catalog.registered_assets.get(path),
        ) {
            (None, Some(&target_kind)) => {
                registered_assets_added += 1;
                registered_asset_deltas.push(I18nRegisteredAssetDelta {
                    logical_path: path.to_owned(),
                    op: I18nVariantDeltaOpKind::Add,
                    base_kind: None,
                    target_kind: Some(target_kind),
                });
            }
            (Some(&base_kind), Some(&target_kind)) => {
                if base_kind == target_kind {
                    registered_assets_unchanged += 1;
                } else {
                    registered_assets_modified += 1;
                    registered_asset_deltas.push(I18nRegisteredAssetDelta {
                        logical_path: path.to_owned(),
                        op: I18nVariantDeltaOpKind::Modify,
                        base_kind: Some(base_kind),
                        target_kind: Some(target_kind),
                    });
                }
            }
            (Some(&base_kind), None) => {
                registered_assets_removed += 1;
                registered_asset_deltas.push(I18nRegisteredAssetDelta {
                    logical_path: path.to_owned(),
                    op: I18nVariantDeltaOpKind::Remove,
                    base_kind: Some(base_kind),
                    target_kind: None,
                });
            }
            (None, None) => {}
        }
    }

    let base_variants = flatten_catalog_variants(&base.catalog)?;
    let target_variants = flatten_catalog_variants(&target.catalog)?;

    let mut all_variant_keys = BTreeSet::new();
    for key in base_variants.keys() {
        all_variant_keys.insert(key.clone());
    }
    for key in target_variants.keys() {
        all_variant_keys.insert(key.clone());
    }

    let mut variant_deltas = Vec::new();
    let mut variants_added = 0_usize;
    let mut variants_modified = 0_usize;
    let mut variants_removed = 0_usize;
    let mut variants_unchanged = 0_usize;
    let mut patch_variant_payload_bytes = 0_u64;
    for key in all_variant_keys {
        match (base_variants.get(&key), target_variants.get(&key)) {
            (None, Some(target_entry)) => {
                variants_added += 1;
                patch_variant_payload_bytes =
                    patch_variant_payload_bytes.saturating_add(target_entry.byte_size);
                variant_deltas.push(I18nVariantEntryDelta {
                    key,
                    op: I18nVariantDeltaOpKind::Add,
                    base_entry: None,
                    target_entry: Some(target_entry.clone()),
                });
            }
            (Some(base_entry), Some(target_entry)) => {
                if base_entry == target_entry {
                    variants_unchanged += 1;
                } else {
                    variants_modified += 1;
                    patch_variant_payload_bytes =
                        patch_variant_payload_bytes.saturating_add(target_entry.byte_size);
                    variant_deltas.push(I18nVariantEntryDelta {
                        key,
                        op: I18nVariantDeltaOpKind::Modify,
                        base_entry: Some(base_entry.clone()),
                        target_entry: Some(target_entry.clone()),
                    });
                }
            }
            (Some(base_entry), None) => {
                variants_removed += 1;
                variant_deltas.push(I18nVariantEntryDelta {
                    key,
                    op: I18nVariantDeltaOpKind::Remove,
                    base_entry: Some(base_entry.clone()),
                    target_entry: None,
                });
            }
            (None, None) => {}
        }
    }

    let mut all_fb_locales = BTreeSet::new();
    for locale in base.locale_fallback_chains.keys() {
        all_fb_locales.insert(locale.as_str());
    }
    for locale in target.locale_fallback_chains.keys() {
        all_fb_locales.insert(locale.as_str());
    }

    let mut fallback_chain_deltas = Vec::new();
    let mut fallback_chains_added = 0_usize;
    let mut fallback_chains_modified = 0_usize;
    let mut fallback_chains_removed = 0_usize;
    let mut fallback_chains_unchanged = 0_usize;
    for locale in all_fb_locales {
        match (
            base.locale_fallback_chains.get(locale),
            target.locale_fallback_chains.get(locale),
        ) {
            (None, Some(target_chain)) => {
                fallback_chains_added += 1;
                fallback_chain_deltas.push(I18nFallbackChainDelta {
                    locale_tag: locale.to_owned(),
                    op: I18nVariantDeltaOpKind::Add,
                    base_chain: None,
                    target_chain: Some(target_chain.clone()),
                });
            }
            (Some(base_chain), Some(target_chain)) => {
                if base_chain == target_chain {
                    fallback_chains_unchanged += 1;
                } else {
                    fallback_chains_modified += 1;
                    fallback_chain_deltas.push(I18nFallbackChainDelta {
                        locale_tag: locale.to_owned(),
                        op: I18nVariantDeltaOpKind::Modify,
                        base_chain: Some(base_chain.clone()),
                        target_chain: Some(target_chain.clone()),
                    });
                }
            }
            (Some(base_chain), None) => {
                fallback_chains_removed += 1;
                fallback_chain_deltas.push(I18nFallbackChainDelta {
                    locale_tag: locale.to_owned(),
                    op: I18nVariantDeltaOpKind::Remove,
                    base_chain: Some(base_chain.clone()),
                    target_chain: None,
                });
            }
            (None, None) => {}
        }
    }

    let mut all_constraint_keys = BTreeSet::new();
    for key in base.variant_constraints.keys() {
        all_constraint_keys.insert(key.clone());
    }
    for key in target.variant_constraints.keys() {
        all_constraint_keys.insert(key.clone());
    }

    let mut constraint_deltas = Vec::new();
    let mut constraints_added = 0_usize;
    let mut constraints_modified = 0_usize;
    let mut constraints_removed = 0_usize;
    let mut constraints_unchanged = 0_usize;
    for key in all_constraint_keys {
        match (
            base.variant_constraints.get(&key),
            target.variant_constraints.get(&key),
        ) {
            (None, Some(target_constraint)) => {
                constraints_added += 1;
                constraint_deltas.push(I18nVariantConstraintDelta {
                    key,
                    op: I18nVariantDeltaOpKind::Add,
                    base_constraint: None,
                    target_constraint: Some(target_constraint.clone()),
                });
            }
            (Some(base_constraint), Some(target_constraint)) => {
                if base_constraint == target_constraint {
                    constraints_unchanged += 1;
                } else {
                    constraints_modified += 1;
                    constraint_deltas.push(I18nVariantConstraintDelta {
                        key,
                        op: I18nVariantDeltaOpKind::Modify,
                        base_constraint: Some(base_constraint.clone()),
                        target_constraint: Some(target_constraint.clone()),
                    });
                }
            }
            (Some(base_constraint), None) => {
                constraints_removed += 1;
                constraint_deltas.push(I18nVariantConstraintDelta {
                    key,
                    op: I18nVariantDeltaOpKind::Remove,
                    base_constraint: Some(base_constraint.clone()),
                    target_constraint: None,
                });
            }
            (None, None) => {}
        }
    }

    let base_variant_total_bytes = sum_variant_bytes(&base_variants);
    let target_variant_total_bytes = sum_variant_bytes(&target_variants);
    let stats = I18nVariantDeltaStats {
        registered_assets_added,
        registered_assets_modified,
        registered_assets_removed,
        registered_assets_unchanged,
        variants_added,
        variants_modified,
        variants_removed,
        variants_unchanged,
        fallback_chains_added,
        fallback_chains_modified,
        fallback_chains_removed,
        fallback_chains_unchanged,
        constraints_added,
        constraints_modified,
        constraints_removed,
        constraints_unchanged,
        base_variant_total_bytes,
        target_variant_total_bytes,
        patch_variant_payload_bytes,
        net_variant_byte_delta: clamp_i128_to_i64(
            i128::from(target_variant_total_bytes) - i128::from(base_variant_total_bytes),
        ),
    };

    let mut patch = I18nVariantDeltaPatch {
        schema_version: I18N_VARIANT_DELTA_SCHEMA_VERSION,
        logical_patch_version,
        base_default_locale: base.catalog.default_locale.clone(),
        target_default_locale: target.catalog.default_locale.clone(),
        base_manifest_digest_blake3: base.manifest_digest_blake3,
        target_manifest_digest_blake3: target.manifest_digest_blake3,
        registered_asset_deltas,
        variant_deltas,
        fallback_chain_deltas,
        constraint_deltas,
        stats,
        patch_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(512);
    patch.patch_digest_blake3 = patch.compute_digest_blake3_into(&mut scratch);
    Ok(patch)
}

pub fn verify_i18n_variant_delta(
    current: &I18nVariantManifest,
    patch: &I18nVariantDeltaPatch,
) -> Result<I18nVariantDeltaVerificationReport, I18nVariantDeltaError> {
    let (_, report) = simulate_and_verify_variant_delta(current, patch)?;
    Ok(report)
}

pub fn apply_i18n_variant_delta(
    current: &mut I18nVariantManifest,
    patch: &I18nVariantDeltaPatch,
) -> Result<I18nVariantDeltaApplyOutcome, I18nVariantDeltaError> {
    let (next_manifest, outcome) = apply_i18n_variant_delta_cloned(current, patch)?;
    *current = next_manifest;
    Ok(outcome)
}

pub fn apply_i18n_variant_delta_cloned(
    current: &I18nVariantManifest,
    patch: &I18nVariantDeltaPatch,
) -> Result<(I18nVariantManifest, I18nVariantDeltaApplyOutcome), I18nVariantDeltaError> {
    let (next_manifest, verification) = simulate_and_verify_variant_delta(current, patch)?;
    let inverse_patch =
        plan_i18n_variant_delta(&next_manifest, current, patch.logical_patch_version)?;
    let mut rollback = I18nVariantDeltaRollbackPlan {
        schema_version: I18N_VARIANT_DELTA_SCHEMA_VERSION,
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
        I18nVariantDeltaApplyOutcome {
            verification,
            rollback,
        },
    ))
}

pub fn diagnose_i18n_variant_delta(
    current: &I18nVariantManifest,
    patch: &I18nVariantDeltaPatch,
) -> I18nVariantDeltaDiagnosticReport {
    let mut diagnostics = Vec::new();

    if current.schema_version != I18N_VARIANT_DELTA_SCHEMA_VERSION {
        diagnostics.push(I18nVariantDeltaDiagnostic {
            severity: I18nVariantDeltaDiagnosticSeverity::Error,
            code: I18nVariantDeltaDiagnosticCode::BaseManifestInvalid,
            subject: String::from("base.schema_version"),
            detail: format!(
                "unsupported base manifest schema version {} (expected {})",
                current.schema_version, I18N_VARIANT_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if !current.verify_self_digest() {
        diagnostics.push(I18nVariantDeltaDiagnostic {
            severity: I18nVariantDeltaDiagnosticSeverity::Error,
            code: I18nVariantDeltaDiagnosticCode::BaseManifestInvalid,
            subject: String::from("base.manifest_digest_blake3"),
            detail: String::from("base manifest self-digest verification failed"),
        });
    }

    if patch.schema_version != I18N_VARIANT_DELTA_SCHEMA_VERSION {
        diagnostics.push(I18nVariantDeltaDiagnostic {
            severity: I18nVariantDeltaDiagnosticSeverity::Error,
            code: I18nVariantDeltaDiagnosticCode::UnsupportedSchemaVersion,
            subject: String::from("patch.schema_version"),
            detail: format!(
                "unsupported delta patch schema version {} (expected {})",
                patch.schema_version, I18N_VARIANT_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if patch.logical_patch_version == 0 {
        diagnostics.push(I18nVariantDeltaDiagnostic {
            severity: I18nVariantDeltaDiagnosticSeverity::Error,
            code: I18nVariantDeltaDiagnosticCode::InvalidPatchVersion,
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

    if current.catalog.default_locale != patch.base_default_locale {
        diagnostics.push(I18nVariantDeltaDiagnostic {
            severity: I18nVariantDeltaDiagnosticSeverity::Error,
            code: I18nVariantDeltaDiagnosticCode::BaseDefaultLocaleMismatch,
            subject: String::from("base.default_locale"),
            detail: format!(
                "expected base default_locale `{}`, observed `{}`",
                patch.base_default_locale, current.catalog.default_locale
            ),
        });
    }

    if current.manifest_digest_blake3 != patch.base_manifest_digest_blake3 {
        diagnostics.push(I18nVariantDeltaDiagnostic {
            severity: I18nVariantDeltaDiagnosticSeverity::Error,
            code: I18nVariantDeltaDiagnosticCode::BaseDigestMismatch,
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
        diagnostics.push(I18nVariantDeltaDiagnostic {
            severity: I18nVariantDeltaDiagnosticSeverity::Error,
            code: I18nVariantDeltaDiagnosticCode::SelfDigestMismatch,
            subject: String::from("patch.patch_digest_blake3"),
            detail: format!(
                "expected patch digest {}, computed {}",
                patch.patch_digest_hex(),
                format_hex32(&computed_patch_digest)
            ),
        });
    }

    diagnose_registered_deltas(current, patch, &mut diagnostics);
    diagnose_variant_deltas(current, patch, &mut diagnostics);
    diagnose_fallback_deltas(current, patch, &mut diagnostics);
    diagnose_constraint_deltas(current, patch, &mut diagnostics);

    if diagnostics.is_empty()
        && let Err(err) = simulate_and_verify_variant_delta(current, patch)
    {
        push_error_diagnostic(&mut diagnostics, "patch.simulation", &err);
    }

    diagnostics.sort();
    diagnostics.dedup();

    let mut summary = I18nVariantDeltaDiagnosticSummary::default();
    for diag in &diagnostics {
        match diag.severity {
            I18nVariantDeltaDiagnosticSeverity::Info => summary.info_count += 1,
            I18nVariantDeltaDiagnosticSeverity::Warning => summary.warning_count += 1,
            I18nVariantDeltaDiagnosticSeverity::Error => summary.error_count += 1,
        }
    }

    let mut report = I18nVariantDeltaDiagnosticReport {
        schema_version: I18N_VARIANT_DELTA_SCHEMA_VERSION,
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

fn diagnose_registered_deltas(
    current: &I18nVariantManifest,
    patch: &I18nVariantDeltaPatch,
    diagnostics: &mut Vec<I18nVariantDeltaDiagnostic>,
) {
    let mut prev: Option<&str> = None;
    for delta in &patch.registered_asset_deltas {
        if let Err(err) = validate_canonical_virtual_path(&delta.logical_path) {
            push_error_diagnostic(diagnostics, &delta.logical_path, &err);
        }
        if let Some(p) = prev {
            if delta.logical_path.as_str() == p {
                diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::DuplicateVariantKey,
                    subject: delta.logical_path.clone(),
                    detail: format!("duplicate registered asset delta `{}`", delta.logical_path),
                });
            } else if delta.logical_path.as_str() < p {
                diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::NonCanonicalOrder,
                    subject: delta.logical_path.clone(),
                    detail: format!(
                        "registered asset delta `{}` must be strictly greater than `{p}`",
                        delta.logical_path
                    ),
                });
            }
        }
        prev = Some(delta.logical_path.as_str());
        if let Err(err) = validate_registered_delta_structure(delta) {
            push_error_diagnostic(diagnostics, &delta.logical_path, &err);
        }
        let current_kind = current.catalog.registered_assets.get(&delta.logical_path);
        match delta.op {
            I18nVariantDeltaOpKind::Add if current_kind.is_some() => {
                diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                    subject: delta.logical_path.clone(),
                    detail: String::from("registered asset already exists before Add operation"),
                });
            }
            I18nVariantDeltaOpKind::Modify => match (current_kind, delta.base_kind) {
                (None, _) => diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                    subject: delta.logical_path.clone(),
                    detail: String::from("registered asset missing before Modify operation"),
                }),
                (Some(&actual), Some(expected)) if actual != expected => {
                    diagnostics.push(I18nVariantDeltaDiagnostic {
                        severity: I18nVariantDeltaDiagnosticSeverity::Error,
                        code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                        subject: delta.logical_path.clone(),
                        detail: String::from(
                            "registered asset drifted from expected base before Modify",
                        ),
                    });
                }
                _ => {}
            },
            I18nVariantDeltaOpKind::Remove => match (current_kind, delta.base_kind) {
                (None, _) => diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                    subject: delta.logical_path.clone(),
                    detail: String::from("registered asset missing before Remove operation"),
                }),
                (Some(&actual), Some(expected)) if actual != expected => {
                    diagnostics.push(I18nVariantDeltaDiagnostic {
                        severity: I18nVariantDeltaDiagnosticSeverity::Error,
                        code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                        subject: delta.logical_path.clone(),
                        detail: String::from(
                            "registered asset drifted from expected base before Remove",
                        ),
                    });
                }
                _ => {}
            },
            _ => {}
        }
    }
}

fn diagnose_variant_deltas(
    current: &I18nVariantManifest,
    patch: &I18nVariantDeltaPatch,
    diagnostics: &mut Vec<I18nVariantDeltaDiagnostic>,
) {
    let current_variants = flatten_catalog_variants_unchecked(&current.catalog);
    let mut prev: Option<&I18nVariantKey> = None;
    for delta in &patch.variant_deltas {
        let label = delta.key.display_label();
        if let Err(err) = validate_canonical_variant_key(&delta.key) {
            push_error_diagnostic(diagnostics, &label, &err);
        }
        if let Some(p) = prev {
            if &delta.key == p {
                diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::DuplicateVariantKey,
                    subject: label.clone(),
                    detail: format!("duplicate variant delta key `{label}`"),
                });
            } else if &delta.key < p {
                diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::NonCanonicalOrder,
                    subject: label.clone(),
                    detail: format!(
                        "variant delta `{label}` must be strictly greater than `{}`",
                        p.display_label()
                    ),
                });
            }
        }
        prev = Some(&delta.key);
        if let Err(err) = validate_variant_delta_structure(delta) {
            push_error_diagnostic(diagnostics, &label, &err);
        }
        let current_entry = current_variants.get(&delta.key);
        match delta.op {
            I18nVariantDeltaOpKind::Add if current_entry.is_some() => {
                diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                    subject: label,
                    detail: String::from("variant entry already exists before Add operation"),
                });
            }
            I18nVariantDeltaOpKind::Modify => match (current_entry, &delta.base_entry) {
                (None, _) => diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                    subject: label,
                    detail: String::from("variant entry missing before Modify operation"),
                }),
                (Some(actual), Some(expected)) if actual != expected => {
                    diagnostics.push(I18nVariantDeltaDiagnostic {
                        severity: I18nVariantDeltaDiagnosticSeverity::Error,
                        code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                        subject: label,
                        detail: String::from(
                            "variant entry drifted from expected base before Modify",
                        ),
                    });
                }
                _ => {}
            },
            I18nVariantDeltaOpKind::Remove => match (current_entry, &delta.base_entry) {
                (None, _) => diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                    subject: label,
                    detail: String::from("variant entry missing before Remove operation"),
                }),
                (Some(actual), Some(expected)) if actual != expected => {
                    diagnostics.push(I18nVariantDeltaDiagnostic {
                        severity: I18nVariantDeltaDiagnosticSeverity::Error,
                        code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                        subject: label,
                        detail: String::from(
                            "variant entry drifted from expected base before Remove",
                        ),
                    });
                }
                _ => {}
            },
            _ => {}
        }
    }
}

fn diagnose_fallback_deltas(
    current: &I18nVariantManifest,
    patch: &I18nVariantDeltaPatch,
    diagnostics: &mut Vec<I18nVariantDeltaDiagnostic>,
) {
    let mut prev: Option<&str> = None;
    for delta in &patch.fallback_chain_deltas {
        if let Err(err) = validate_canonical_locale(&delta.locale_tag) {
            push_error_diagnostic(diagnostics, &delta.locale_tag, &err);
        }
        if let Some(p) = prev {
            if delta.locale_tag.as_str() == p {
                diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::DuplicateVariantKey,
                    subject: delta.locale_tag.clone(),
                    detail: format!("duplicate fallback chain delta `{}`", delta.locale_tag),
                });
            } else if delta.locale_tag.as_str() < p {
                diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::NonCanonicalOrder,
                    subject: delta.locale_tag.clone(),
                    detail: format!(
                        "fallback chain delta `{}` must be strictly greater than `{p}`",
                        delta.locale_tag
                    ),
                });
            }
        }
        prev = Some(delta.locale_tag.as_str());
        if let Err(err) = validate_fallback_delta_structure(delta) {
            push_error_diagnostic(diagnostics, &delta.locale_tag, &err);
        }
        let current_chain = current.locale_fallback_chains.get(&delta.locale_tag);
        match delta.op {
            I18nVariantDeltaOpKind::Add if current_chain.is_some() => {
                diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                    subject: delta.locale_tag.clone(),
                    detail: String::from("fallback chain already exists before Add operation"),
                });
            }
            I18nVariantDeltaOpKind::Modify => match (current_chain, &delta.base_chain) {
                (None, _) => diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                    subject: delta.locale_tag.clone(),
                    detail: String::from("fallback chain missing before Modify operation"),
                }),
                (Some(actual), Some(expected)) if actual != expected => {
                    diagnostics.push(I18nVariantDeltaDiagnostic {
                        severity: I18nVariantDeltaDiagnosticSeverity::Error,
                        code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                        subject: delta.locale_tag.clone(),
                        detail: String::from(
                            "fallback chain drifted from expected base before Modify",
                        ),
                    });
                }
                _ => {}
            },
            I18nVariantDeltaOpKind::Remove => match (current_chain, &delta.base_chain) {
                (None, _) => diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                    subject: delta.locale_tag.clone(),
                    detail: String::from("fallback chain missing before Remove operation"),
                }),
                (Some(actual), Some(expected)) if actual != expected => {
                    diagnostics.push(I18nVariantDeltaDiagnostic {
                        severity: I18nVariantDeltaDiagnosticSeverity::Error,
                        code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                        subject: delta.locale_tag.clone(),
                        detail: String::from(
                            "fallback chain drifted from expected base before Remove",
                        ),
                    });
                }
                _ => {}
            },
            _ => {}
        }
    }
}

fn diagnose_constraint_deltas(
    current: &I18nVariantManifest,
    patch: &I18nVariantDeltaPatch,
    diagnostics: &mut Vec<I18nVariantDeltaDiagnostic>,
) {
    let mut prev: Option<&I18nVariantKey> = None;
    for delta in &patch.constraint_deltas {
        let label = delta.key.display_label();
        if let Err(err) = validate_canonical_variant_key(&delta.key) {
            push_error_diagnostic(diagnostics, &label, &err);
        }
        if let Some(p) = prev {
            if &delta.key == p {
                diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::DuplicateVariantKey,
                    subject: label.clone(),
                    detail: format!("duplicate constraint delta key `{label}`"),
                });
            } else if &delta.key < p {
                diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::NonCanonicalOrder,
                    subject: label.clone(),
                    detail: format!(
                        "constraint delta `{label}` must be strictly greater than `{}`",
                        p.display_label()
                    ),
                });
            }
        }
        prev = Some(&delta.key);
        if let Err(err) = validate_constraint_delta_structure(delta) {
            push_error_diagnostic(diagnostics, &label, &err);
        }
        let current_constraint = current.variant_constraints.get(&delta.key);
        match delta.op {
            I18nVariantDeltaOpKind::Add if current_constraint.is_some() => {
                diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                    subject: label,
                    detail: String::from("constraint already exists before Add operation"),
                });
            }
            I18nVariantDeltaOpKind::Modify => match (current_constraint, &delta.base_constraint) {
                (None, _) => diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                    subject: label,
                    detail: String::from("constraint missing before Modify operation"),
                }),
                (Some(actual), Some(expected)) if actual != expected => {
                    diagnostics.push(I18nVariantDeltaDiagnostic {
                        severity: I18nVariantDeltaDiagnosticSeverity::Error,
                        code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                        subject: label,
                        detail: String::from("constraint drifted from expected base before Modify"),
                    });
                }
                _ => {}
            },
            I18nVariantDeltaOpKind::Remove => match (current_constraint, &delta.base_constraint) {
                (None, _) => diagnostics.push(I18nVariantDeltaDiagnostic {
                    severity: I18nVariantDeltaDiagnosticSeverity::Error,
                    code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                    subject: label,
                    detail: String::from("constraint missing before Remove operation"),
                }),
                (Some(actual), Some(expected)) if actual != expected => {
                    diagnostics.push(I18nVariantDeltaDiagnostic {
                        severity: I18nVariantDeltaDiagnosticSeverity::Error,
                        code: I18nVariantDeltaDiagnosticCode::PreconditionDrift,
                        subject: label,
                        detail: String::from("constraint drifted from expected base before Remove"),
                    });
                }
                _ => {}
            },
            _ => {}
        }
    }
}

fn simulate_and_verify_variant_delta(
    current: &I18nVariantManifest,
    patch: &I18nVariantDeltaPatch,
) -> Result<(I18nVariantManifest, I18nVariantDeltaVerificationReport), I18nVariantDeltaError> {
    validate_manifest_baseline(current, "current")?;
    patch.validate_integrity()?;

    if current.catalog.default_locale != patch.base_default_locale {
        return Err(I18nVariantDeltaError::BaseDefaultLocaleMismatch {
            expected: patch.base_default_locale.clone(),
            actual: current.catalog.default_locale.clone(),
        });
    }

    if current.manifest_digest_blake3 != patch.base_manifest_digest_blake3 {
        return Err(I18nVariantDeltaError::BaseDigestMismatch {
            expected_hex: patch.base_manifest_digest_hex(),
            actual_hex: current.manifest_digest_hex(),
        });
    }

    let mut staged_registered = current.catalog.registered_assets.clone();
    for delta in &patch.registered_asset_deltas {
        match delta.op {
            I18nVariantDeltaOpKind::Add => {
                if staged_registered.contains_key(&delta.logical_path) {
                    return Err(I18nVariantDeltaError::PreconditionDrift {
                        subject: delta.logical_path.clone(),
                        reason: String::from(
                            "registered asset already exists before Add operation",
                        ),
                    });
                }
                let target_kind =
                    delta
                        .target_kind
                        .ok_or_else(|| I18nVariantDeltaError::InvalidDeltaEntry {
                            subject: delta.logical_path.clone(),
                            reason: String::from("Add registered asset delta missing target_kind"),
                        })?;
                staged_registered.insert(delta.logical_path.clone(), target_kind);
            }
            I18nVariantDeltaOpKind::Modify => {
                let existing = staged_registered.get(&delta.logical_path).ok_or_else(|| {
                    I18nVariantDeltaError::PreconditionDrift {
                        subject: delta.logical_path.clone(),
                        reason: String::from("registered asset missing before Modify operation"),
                    }
                })?;
                let expected_base =
                    delta
                        .base_kind
                        .ok_or_else(|| I18nVariantDeltaError::InvalidDeltaEntry {
                            subject: delta.logical_path.clone(),
                            reason: String::from("Modify registered asset delta missing base_kind"),
                        })?;
                if *existing != expected_base {
                    return Err(I18nVariantDeltaError::PreconditionDrift {
                        subject: delta.logical_path.clone(),
                        reason: String::from(
                            "registered asset drifted from expected base before Modify",
                        ),
                    });
                }
                let target_kind =
                    delta
                        .target_kind
                        .ok_or_else(|| I18nVariantDeltaError::InvalidDeltaEntry {
                            subject: delta.logical_path.clone(),
                            reason: String::from(
                                "Modify registered asset delta missing target_kind",
                            ),
                        })?;
                staged_registered.insert(delta.logical_path.clone(), target_kind);
            }
            I18nVariantDeltaOpKind::Remove => {
                let existing = staged_registered.get(&delta.logical_path).ok_or_else(|| {
                    I18nVariantDeltaError::PreconditionDrift {
                        subject: delta.logical_path.clone(),
                        reason: String::from("registered asset missing before Remove operation"),
                    }
                })?;
                let expected_base =
                    delta
                        .base_kind
                        .ok_or_else(|| I18nVariantDeltaError::InvalidDeltaEntry {
                            subject: delta.logical_path.clone(),
                            reason: String::from("Remove registered asset delta missing base_kind"),
                        })?;
                if *existing != expected_base {
                    return Err(I18nVariantDeltaError::PreconditionDrift {
                        subject: delta.logical_path.clone(),
                        reason: String::from(
                            "registered asset drifted from expected base before Remove",
                        ),
                    });
                }
                staged_registered.remove(&delta.logical_path);
            }
        }
    }

    let mut staged_variants = flatten_catalog_variants(&current.catalog)?;
    for delta in &patch.variant_deltas {
        let subject = delta.key.display_label();
        match delta.op {
            I18nVariantDeltaOpKind::Add => {
                if staged_variants.contains_key(&delta.key) {
                    return Err(I18nVariantDeltaError::PreconditionDrift {
                        subject,
                        reason: String::from("variant entry already exists before Add operation"),
                    });
                }
                let target_entry = delta.target_entry.clone().ok_or_else(|| {
                    I18nVariantDeltaError::InvalidDeltaEntry {
                        subject: delta.key.display_label(),
                        reason: String::from("Add variant delta missing target_entry"),
                    }
                })?;
                staged_variants.insert(delta.key.clone(), target_entry);
            }
            I18nVariantDeltaOpKind::Modify => {
                let existing = staged_variants.get(&delta.key).ok_or_else(|| {
                    I18nVariantDeltaError::PreconditionDrift {
                        subject: delta.key.display_label(),
                        reason: String::from("variant entry missing before Modify operation"),
                    }
                })?;
                let expected_base = delta.base_entry.as_ref().ok_or_else(|| {
                    I18nVariantDeltaError::InvalidDeltaEntry {
                        subject: delta.key.display_label(),
                        reason: String::from("Modify variant delta missing base_entry"),
                    }
                })?;
                if existing != expected_base {
                    return Err(I18nVariantDeltaError::PreconditionDrift {
                        subject,
                        reason: String::from(
                            "variant entry drifted from expected base before Modify",
                        ),
                    });
                }
                let target_entry = delta.target_entry.clone().ok_or_else(|| {
                    I18nVariantDeltaError::InvalidDeltaEntry {
                        subject: delta.key.display_label(),
                        reason: String::from("Modify variant delta missing target_entry"),
                    }
                })?;
                staged_variants.insert(delta.key.clone(), target_entry);
            }
            I18nVariantDeltaOpKind::Remove => {
                let existing = staged_variants.get(&delta.key).ok_or_else(|| {
                    I18nVariantDeltaError::PreconditionDrift {
                        subject: delta.key.display_label(),
                        reason: String::from("variant entry missing before Remove operation"),
                    }
                })?;
                let expected_base = delta.base_entry.as_ref().ok_or_else(|| {
                    I18nVariantDeltaError::InvalidDeltaEntry {
                        subject: delta.key.display_label(),
                        reason: String::from("Remove variant delta missing base_entry"),
                    }
                })?;
                if existing != expected_base {
                    return Err(I18nVariantDeltaError::PreconditionDrift {
                        subject,
                        reason: String::from(
                            "variant entry drifted from expected base before Remove",
                        ),
                    });
                }
                staged_variants.remove(&delta.key);
            }
        }
    }

    let mut staged_fallbacks = current.locale_fallback_chains.clone();
    for delta in &patch.fallback_chain_deltas {
        match delta.op {
            I18nVariantDeltaOpKind::Add => {
                if staged_fallbacks.contains_key(&delta.locale_tag) {
                    return Err(I18nVariantDeltaError::PreconditionDrift {
                        subject: delta.locale_tag.clone(),
                        reason: String::from("fallback chain already exists before Add operation"),
                    });
                }
                let target_chain = delta.target_chain.clone().ok_or_else(|| {
                    I18nVariantDeltaError::InvalidDeltaEntry {
                        subject: delta.locale_tag.clone(),
                        reason: String::from("Add fallback delta missing target_chain"),
                    }
                })?;
                staged_fallbacks.insert(delta.locale_tag.clone(), target_chain);
            }
            I18nVariantDeltaOpKind::Modify => {
                let existing = staged_fallbacks.get(&delta.locale_tag).ok_or_else(|| {
                    I18nVariantDeltaError::PreconditionDrift {
                        subject: delta.locale_tag.clone(),
                        reason: String::from("fallback chain missing before Modify operation"),
                    }
                })?;
                let expected_base = delta.base_chain.as_ref().ok_or_else(|| {
                    I18nVariantDeltaError::InvalidDeltaEntry {
                        subject: delta.locale_tag.clone(),
                        reason: String::from("Modify fallback delta missing base_chain"),
                    }
                })?;
                if existing != expected_base {
                    return Err(I18nVariantDeltaError::PreconditionDrift {
                        subject: delta.locale_tag.clone(),
                        reason: String::from(
                            "fallback chain drifted from expected base before Modify",
                        ),
                    });
                }
                let target_chain = delta.target_chain.clone().ok_or_else(|| {
                    I18nVariantDeltaError::InvalidDeltaEntry {
                        subject: delta.locale_tag.clone(),
                        reason: String::from("Modify fallback delta missing target_chain"),
                    }
                })?;
                staged_fallbacks.insert(delta.locale_tag.clone(), target_chain);
            }
            I18nVariantDeltaOpKind::Remove => {
                let existing = staged_fallbacks.get(&delta.locale_tag).ok_or_else(|| {
                    I18nVariantDeltaError::PreconditionDrift {
                        subject: delta.locale_tag.clone(),
                        reason: String::from("fallback chain missing before Remove operation"),
                    }
                })?;
                let expected_base = delta.base_chain.as_ref().ok_or_else(|| {
                    I18nVariantDeltaError::InvalidDeltaEntry {
                        subject: delta.locale_tag.clone(),
                        reason: String::from("Remove fallback delta missing base_chain"),
                    }
                })?;
                if existing != expected_base {
                    return Err(I18nVariantDeltaError::PreconditionDrift {
                        subject: delta.locale_tag.clone(),
                        reason: String::from(
                            "fallback chain drifted from expected base before Remove",
                        ),
                    });
                }
                staged_fallbacks.remove(&delta.locale_tag);
            }
        }
    }

    let mut staged_constraints = current.variant_constraints.clone();
    for delta in &patch.constraint_deltas {
        let subject = delta.key.display_label();
        match delta.op {
            I18nVariantDeltaOpKind::Add => {
                if staged_constraints.contains_key(&delta.key) {
                    return Err(I18nVariantDeltaError::PreconditionDrift {
                        subject,
                        reason: String::from("constraint already exists before Add operation"),
                    });
                }
                let target_constraint = delta.target_constraint.clone().ok_or_else(|| {
                    I18nVariantDeltaError::InvalidDeltaEntry {
                        subject: delta.key.display_label(),
                        reason: String::from("Add constraint delta missing target_constraint"),
                    }
                })?;
                staged_constraints.insert(delta.key.clone(), target_constraint);
            }
            I18nVariantDeltaOpKind::Modify => {
                let existing = staged_constraints.get(&delta.key).ok_or_else(|| {
                    I18nVariantDeltaError::PreconditionDrift {
                        subject: delta.key.display_label(),
                        reason: String::from("constraint missing before Modify operation"),
                    }
                })?;
                let expected_base = delta.base_constraint.as_ref().ok_or_else(|| {
                    I18nVariantDeltaError::InvalidDeltaEntry {
                        subject: delta.key.display_label(),
                        reason: String::from("Modify constraint delta missing base_constraint"),
                    }
                })?;
                if existing != expected_base {
                    return Err(I18nVariantDeltaError::PreconditionDrift {
                        subject,
                        reason: String::from("constraint drifted from expected base before Modify"),
                    });
                }
                let target_constraint = delta.target_constraint.clone().ok_or_else(|| {
                    I18nVariantDeltaError::InvalidDeltaEntry {
                        subject: delta.key.display_label(),
                        reason: String::from("Modify constraint delta missing target_constraint"),
                    }
                })?;
                staged_constraints.insert(delta.key.clone(), target_constraint);
            }
            I18nVariantDeltaOpKind::Remove => {
                let existing = staged_constraints.get(&delta.key).ok_or_else(|| {
                    I18nVariantDeltaError::PreconditionDrift {
                        subject: delta.key.display_label(),
                        reason: String::from("constraint missing before Remove operation"),
                    }
                })?;
                let expected_base = delta.base_constraint.as_ref().ok_or_else(|| {
                    I18nVariantDeltaError::InvalidDeltaEntry {
                        subject: delta.key.display_label(),
                        reason: String::from("Remove constraint delta missing base_constraint"),
                    }
                })?;
                if existing != expected_base {
                    return Err(I18nVariantDeltaError::PreconditionDrift {
                        subject,
                        reason: String::from("constraint drifted from expected base before Remove"),
                    });
                }
                staged_constraints.remove(&delta.key);
            }
        }
    }

    let mut builder =
        I18nVariantManifest::builder().with_default_locale(patch.target_default_locale.clone());
    for (path, kind) in staged_registered {
        builder = builder.register_logical_asset(path, kind);
    }
    builder = builder
        .add_variants(staged_variants.into_values())
        .set_fallback_chains(staged_fallbacks)
        .set_variant_constraints(staged_constraints);
    let next_manifest = builder.build()?;

    if next_manifest.manifest_digest_blake3 != patch.target_manifest_digest_blake3 {
        return Err(I18nVariantDeltaError::TargetDigestMismatch {
            expected_hex: patch.target_manifest_digest_hex(),
            actual_hex: next_manifest.manifest_digest_hex(),
        });
    }

    let mut report = I18nVariantDeltaVerificationReport {
        schema_version: I18N_VARIANT_DELTA_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        patch_digest_blake3: patch.patch_digest_blake3,
        actual_base_digest_blake3: current.manifest_digest_blake3,
        simulated_target_digest_blake3: next_manifest.manifest_digest_blake3,
        registered_asset_ops_verified: patch.registered_asset_deltas.len(),
        variant_ops_verified: patch.variant_deltas.len(),
        fallback_chain_ops_verified: patch.fallback_chain_deltas.len(),
        constraint_ops_verified: patch.constraint_deltas.len(),
        stats: patch.stats,
        report_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);

    Ok((next_manifest, report))
}

fn push_error_diagnostic(
    diagnostics: &mut Vec<I18nVariantDeltaDiagnostic>,
    subject: &str,
    err: &I18nVariantDeltaError,
) {
    let code = match err {
        I18nVariantDeltaError::UnsupportedSchemaVersion { .. } => {
            I18nVariantDeltaDiagnosticCode::UnsupportedSchemaVersion
        }
        I18nVariantDeltaError::InvalidPatchVersion { .. } => {
            I18nVariantDeltaDiagnosticCode::InvalidPatchVersion
        }
        I18nVariantDeltaError::BaseManifestInvalid { .. } => {
            I18nVariantDeltaDiagnosticCode::BaseManifestInvalid
        }
        I18nVariantDeltaError::BaseDefaultLocaleMismatch { .. } => {
            I18nVariantDeltaDiagnosticCode::BaseDefaultLocaleMismatch
        }
        I18nVariantDeltaError::BaseDigestMismatch { .. } => {
            I18nVariantDeltaDiagnosticCode::BaseDigestMismatch
        }
        I18nVariantDeltaError::TargetDigestMismatch { .. } => {
            I18nVariantDeltaDiagnosticCode::TargetDigestMismatch
        }
        I18nVariantDeltaError::SelfDigestMismatch { .. } => {
            I18nVariantDeltaDiagnosticCode::SelfDigestMismatch
        }
        I18nVariantDeltaError::InvalidVirtualPath { .. } => {
            I18nVariantDeltaDiagnosticCode::InvalidVirtualPath
        }
        I18nVariantDeltaError::ReservedPath { .. } => I18nVariantDeltaDiagnosticCode::ReservedPath,
        I18nVariantDeltaError::InvalidLocale { .. } => {
            I18nVariantDeltaDiagnosticCode::InvalidLocale
        }
        I18nVariantDeltaError::InvalidMountId { .. } => {
            I18nVariantDeltaDiagnosticCode::InvalidMountId
        }
        I18nVariantDeltaError::InvalidDigestHex { .. } => {
            I18nVariantDeltaDiagnosticCode::InvalidDigestHex
        }
        I18nVariantDeltaError::DuplicateVariantKey { .. } => {
            I18nVariantDeltaDiagnosticCode::DuplicateVariantKey
        }
        I18nVariantDeltaError::KindMismatch { .. } => I18nVariantDeltaDiagnosticCode::KindMismatch,
        I18nVariantDeltaError::DanglingFallbackChain { .. } => {
            I18nVariantDeltaDiagnosticCode::DanglingFallbackChain
        }
        I18nVariantDeltaError::InvalidConstraint { .. } => {
            I18nVariantDeltaDiagnosticCode::InvalidConstraint
        }
        I18nVariantDeltaError::NonCanonicalOrder { .. } => {
            I18nVariantDeltaDiagnosticCode::NonCanonicalOrder
        }
        I18nVariantDeltaError::PreconditionDrift { .. } => {
            I18nVariantDeltaDiagnosticCode::PreconditionDrift
        }
        I18nVariantDeltaError::StatsMismatch { .. } => {
            I18nVariantDeltaDiagnosticCode::StatsMismatch
        }
        I18nVariantDeltaError::InvalidDeltaEntry { .. }
        | I18nVariantDeltaError::SizeLimitExceeded { .. }
        | I18nVariantDeltaError::Deserialize { .. } => {
            I18nVariantDeltaDiagnosticCode::InvalidDeltaEntry
        }
    };
    diagnostics.push(I18nVariantDeltaDiagnostic {
        severity: I18nVariantDeltaDiagnosticSeverity::Error,
        code,
        subject: subject.to_owned(),
        detail: err.to_string(),
    });
}

fn validate_manifest_baseline(
    manifest: &I18nVariantManifest,
    label: &str,
) -> Result<(), I18nVariantDeltaError> {
    if manifest.schema_version != I18N_VARIANT_DELTA_SCHEMA_VERSION {
        return Err(I18nVariantDeltaError::BaseManifestInvalid {
            reason: format!(
                "{label} manifest schema version {} != expected {}",
                manifest.schema_version, I18N_VARIANT_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if !manifest.verify_self_digest() {
        return Err(I18nVariantDeltaError::BaseManifestInvalid {
            reason: format!("{label} manifest self-digest mismatch"),
        });
    }
    validate_manifest_semantics(manifest)
}

fn validate_manifest_semantics(
    manifest: &I18nVariantManifest,
) -> Result<(), I18nVariantDeltaError> {
    if manifest.catalog.schema_version != I18N_ASSET_VARIANT_SCHEMA_VERSION {
        return Err(I18nVariantDeltaError::BaseManifestInvalid {
            reason: format!(
                "catalog schema version {} != expected {}",
                manifest.catalog.schema_version, I18N_ASSET_VARIANT_SCHEMA_VERSION
            ),
        });
    }
    if !manifest.catalog.verify_self_digest() {
        return Err(I18nVariantDeltaError::BaseManifestInvalid {
            reason: String::from("embedded catalog self-digest mismatch"),
        });
    }
    validate_canonical_locale(&manifest.catalog.default_locale)?;

    let mut covered_locales = BTreeSet::new();
    covered_locales.insert(manifest.catalog.default_locale.clone());
    for locales in manifest.catalog.variants.values() {
        for loc in locales.keys() {
            validate_canonical_locale(loc)?;
            covered_locales.insert(loc.clone());
        }
    }

    for (locale, chain) in &manifest.locale_fallback_chains {
        validate_canonical_locale(locale)?;
        validate_fallback_chain_entries(locale, chain)?;
    }

    for (locale, chain) in &manifest.locale_fallback_chains {
        for target in chain {
            if !covered_locales.contains(target)
                && !manifest.locale_fallback_chains.contains_key(target)
            {
                return Err(I18nVariantDeltaError::DanglingFallbackChain {
                    locale_tag: locale.clone(),
                    target_locale: target.clone(),
                    reason: String::from(
                        "fallback target locale has neither active variants nor a fallback rule",
                    ),
                });
            }
        }
        detect_fallback_cycle(locale, &manifest.locale_fallback_chains)?;
    }

    let flattened = flatten_catalog_variants(&manifest.catalog)?;
    for (key, constraint) in &manifest.variant_constraints {
        validate_canonical_variant_key(key)?;
        let label = key.display_label();
        validate_constraint_values(constraint, &label)?;
        let entry = flattened
            .get(key)
            .ok_or_else(|| I18nVariantDeltaError::InvalidConstraint {
                subject: label.clone(),
                reason: String::from("constraint references non-existent variant entry"),
            })?;
        if let Some(limit) = constraint.max_byte_size
            && entry.byte_size > limit
        {
            return Err(I18nVariantDeltaError::InvalidConstraint {
                subject: label,
                reason: format!(
                    "variant byte_size {} exceeds constraint max_byte_size {limit}",
                    entry.byte_size
                ),
            });
        }
    }

    Ok(())
}

fn validate_fallback_chain_entries(
    locale_tag: &str,
    chain: &[String],
) -> Result<(), I18nVariantDeltaError> {
    if chain.is_empty() {
        return Err(I18nVariantDeltaError::DanglingFallbackChain {
            locale_tag: locale_tag.to_owned(),
            target_locale: String::new(),
            reason: String::from("fallback chain must not be empty"),
        });
    }
    let mut seen = BTreeSet::new();
    for target in chain {
        validate_canonical_locale(target)?;
        if target == locale_tag {
            return Err(I18nVariantDeltaError::DanglingFallbackChain {
                locale_tag: locale_tag.to_owned(),
                target_locale: target.clone(),
                reason: String::from("fallback chain must not reference itself"),
            });
        }
        if !seen.insert(target.as_str()) {
            return Err(I18nVariantDeltaError::DanglingFallbackChain {
                locale_tag: locale_tag.to_owned(),
                target_locale: target.clone(),
                reason: String::from("fallback chain contains duplicate target locale"),
            });
        }
    }
    Ok(())
}

fn detect_fallback_cycle(
    start: &str,
    chains: &BTreeMap<String, Vec<String>>,
) -> Result<(), I18nVariantDeltaError> {
    let mut stack: Vec<(&str, Vec<&str>)> = vec![(start, vec![start])];
    while let Some((node, path)) = stack.pop() {
        if let Some(targets) = chains.get(node) {
            for target in targets {
                if path.contains(&target.as_str()) {
                    return Err(I18nVariantDeltaError::DanglingFallbackChain {
                        locale_tag: start.to_owned(),
                        target_locale: target.clone(),
                        reason: format!("cyclic fallback chain detected via `{node}`"),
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

fn validate_constraint_values(
    constraint: &I18nVariantConstraint,
    subject: &str,
) -> Result<(), I18nVariantDeltaError> {
    if constraint.platforms.is_empty() {
        return Err(I18nVariantDeltaError::InvalidConstraint {
            subject: subject.to_owned(),
            reason: String::from("platforms set must not be empty"),
        });
    }
    if constraint.min_quality > constraint.max_quality {
        return Err(I18nVariantDeltaError::InvalidConstraint {
            subject: subject.to_owned(),
            reason: format!(
                "min_quality {:?} exceeds max_quality {:?}",
                constraint.min_quality, constraint.max_quality
            ),
        });
    }
    if constraint.max_byte_size == Some(0) {
        return Err(I18nVariantDeltaError::InvalidConstraint {
            subject: subject.to_owned(),
            reason: String::from("max_byte_size must be > 0 when specified"),
        });
    }
    Ok(())
}

fn flatten_catalog_variants(
    catalog: &I18nAssetVariantCatalog,
) -> Result<BTreeMap<I18nVariantKey, AssetVariantEntry>, I18nVariantDeltaError> {
    let mut map = BTreeMap::new();
    for (logical_path, locales) in &catalog.variants {
        for (locale_tag, slot) in locales {
            let active_key = I18nVariantKey::new(
                logical_path.clone(),
                locale_tag.clone(),
                slot.active.origin.mount_id.clone(),
            );
            if map
                .insert(active_key.clone(), slot.active.clone())
                .is_some()
            {
                return Err(I18nVariantDeltaError::DuplicateVariantKey {
                    key: active_key.display_label(),
                });
            }
            for rec in &slot.override_chain {
                let entry = AssetVariantEntry {
                    logical_path: slot.active.logical_path.clone(),
                    kind: slot.active.kind,
                    locale_tag: slot.active.locale_tag.clone(),
                    variant_path: rec.variant_path.clone(),
                    origin: rec.origin.clone(),
                    blake3_hex: rec.blake3_hex.clone(),
                    byte_size: rec.byte_size,
                };
                let key = I18nVariantKey::new(
                    logical_path.clone(),
                    locale_tag.clone(),
                    rec.origin.mount_id.clone(),
                );
                if map.insert(key.clone(), entry).is_some() {
                    return Err(I18nVariantDeltaError::DuplicateVariantKey {
                        key: key.display_label(),
                    });
                }
            }
        }
    }
    Ok(map)
}

fn flatten_catalog_variants_unchecked(
    catalog: &I18nAssetVariantCatalog,
) -> BTreeMap<I18nVariantKey, AssetVariantEntry> {
    let mut map = BTreeMap::new();
    for (logical_path, locales) in &catalog.variants {
        for (locale_tag, slot) in locales {
            let active_key = I18nVariantKey::new(
                logical_path.clone(),
                locale_tag.clone(),
                slot.active.origin.mount_id.clone(),
            );
            map.insert(active_key, slot.active.clone());
            for rec in &slot.override_chain {
                let entry = AssetVariantEntry {
                    logical_path: slot.active.logical_path.clone(),
                    kind: slot.active.kind,
                    locale_tag: slot.active.locale_tag.clone(),
                    variant_path: rec.variant_path.clone(),
                    origin: rec.origin.clone(),
                    blake3_hex: rec.blake3_hex.clone(),
                    byte_size: rec.byte_size,
                };
                let key = I18nVariantKey::new(
                    logical_path.clone(),
                    locale_tag.clone(),
                    rec.origin.mount_id.clone(),
                );
                map.insert(key, entry);
            }
        }
    }
    map
}

fn sum_variant_bytes(variants: &BTreeMap<I18nVariantKey, AssetVariantEntry>) -> u64 {
    variants
        .values()
        .fold(0_u64, |acc, item| acc.saturating_add(item.byte_size))
}

fn map_catalog_error_to_delta(
    err: crate::i18n_asset_variant::I18nAssetVariantError,
) -> I18nVariantDeltaError {
    use crate::i18n_asset_variant::I18nAssetVariantError as E;
    match err {
        E::InvalidVirtualPath { raw_path, reason } => {
            I18nVariantDeltaError::InvalidVirtualPath { raw_path, reason }
        }
        E::ReservedPath { path } => I18nVariantDeltaError::ReservedPath { path },
        E::InvalidLocale { locale, reason } => {
            I18nVariantDeltaError::InvalidLocale { locale, reason }
        }
        E::InvalidMountId { mount_id, reason } => {
            I18nVariantDeltaError::InvalidMountId { mount_id, reason }
        }
        E::InvalidDigestHex { digest_hex } => {
            I18nVariantDeltaError::InvalidDigestHex { digest_hex }
        }
        E::DuplicateVariantEntry {
            logical_path,
            locale_tag,
            mount_id,
        } => I18nVariantDeltaError::DuplicateVariantKey {
            key: I18nVariantKey::new(logical_path, locale_tag, mount_id).display_label(),
        },
        E::KindMismatch {
            logical_path,
            existing,
            incoming,
        } => I18nVariantDeltaError::KindMismatch {
            logical_path,
            existing,
            incoming,
        },
        other => I18nVariantDeltaError::InvalidDeltaEntry {
            subject: String::from("catalog"),
            reason: other.to_string(),
        },
    }
}

fn normalize_delta_virtual_path(raw: &str) -> Result<String, I18nVariantDeltaError> {
    validate_variant_virtual_path(raw).map_err(map_catalog_error_to_delta)
}

fn normalize_delta_locale(raw: &str) -> Result<String, I18nVariantDeltaError> {
    normalize_locale_tag(raw).map_err(|err| I18nVariantDeltaError::InvalidLocale {
        locale: raw.to_owned(),
        reason: err.to_string(),
    })
}

fn validate_canonical_virtual_path(raw: &str) -> Result<(), I18nVariantDeltaError> {
    let normalized = validate_variant_virtual_path(raw).map_err(|err| {
        if is_reserved_mod_path(raw) {
            I18nVariantDeltaError::ReservedPath {
                path: raw.to_owned(),
            }
        } else {
            map_catalog_error_to_delta(err)
        }
    })?;
    if normalized != raw {
        return Err(I18nVariantDeltaError::InvalidVirtualPath {
            raw_path: raw.to_owned(),
            reason: format!("expected canonical path `{normalized}`"),
        });
    }
    Ok(())
}

fn validate_canonical_locale(raw: &str) -> Result<(), I18nVariantDeltaError> {
    let normalized = normalize_delta_locale(raw)?;
    if normalized != raw {
        return Err(I18nVariantDeltaError::InvalidLocale {
            locale: raw.to_owned(),
            reason: format!("expected canonical locale `{normalized}`"),
        });
    }
    Ok(())
}

fn validate_mount_id(mount_id: &str) -> Result<(), I18nVariantDeltaError> {
    if mount_id.is_empty() {
        return Err(I18nVariantDeltaError::InvalidMountId {
            mount_id: mount_id.to_owned(),
            reason: String::from("mount_id must not be empty"),
        });
    }
    if mount_id.len() > MAX_VARIANT_MOUNT_ID_LEN {
        return Err(I18nVariantDeltaError::InvalidMountId {
            mount_id: mount_id.to_owned(),
            reason: format!("mount_id exceeds max length {MAX_VARIANT_MOUNT_ID_LEN}"),
        });
    }
    if mount_id
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(I18nVariantDeltaError::InvalidMountId {
            mount_id: mount_id.to_owned(),
            reason: String::from("mount_id must not contain whitespace or control chars"),
        });
    }
    Ok(())
}

fn validate_canonical_variant_key(key: &I18nVariantKey) -> Result<(), I18nVariantDeltaError> {
    validate_canonical_virtual_path(&key.logical_path)?;
    validate_canonical_locale(&key.locale_tag)?;
    validate_mount_id(&key.mount_id)?;
    Ok(())
}

fn validate_variant_entry_fields(
    entry: &AssetVariantEntry,
    expected_key: &I18nVariantKey,
) -> Result<(), I18nVariantDeltaError> {
    if entry.logical_path != expected_key.logical_path
        || entry.locale_tag != expected_key.locale_tag
        || entry.origin.mount_id != expected_key.mount_id
    {
        return Err(I18nVariantDeltaError::InvalidDeltaEntry {
            subject: expected_key.display_label(),
            reason: format!(
                "variant entry `{}[{}]@{}` mismatches delta key `{}`",
                entry.logical_path,
                entry.locale_tag,
                entry.origin.mount_id,
                expected_key.display_label()
            ),
        });
    }
    validate_canonical_virtual_path(&entry.variant_path)?;
    validate_mount_id(&entry.origin.mount_id)?;
    if !is_valid_hex_digest(&entry.blake3_hex) {
        return Err(I18nVariantDeltaError::InvalidDigestHex {
            digest_hex: entry.blake3_hex.clone(),
        });
    }
    Ok(())
}

fn validate_registered_delta_structure(
    delta: &I18nRegisteredAssetDelta,
) -> Result<(), I18nVariantDeltaError> {
    match delta.op {
        I18nVariantDeltaOpKind::Add => {
            if delta.base_kind.is_some() || delta.target_kind.is_none() {
                return Err(I18nVariantDeltaError::InvalidDeltaEntry {
                    subject: delta.logical_path.clone(),
                    reason: String::from(
                        "Add registered asset delta must have base_kind=None and target_kind=Some",
                    ),
                });
            }
        }
        I18nVariantDeltaOpKind::Modify => {
            let (Some(base), Some(target)) = (delta.base_kind, delta.target_kind) else {
                return Err(I18nVariantDeltaError::InvalidDeltaEntry {
                    subject: delta.logical_path.clone(),
                    reason: String::from(
                        "Modify registered asset delta must include both base_kind and target_kind",
                    ),
                });
            };
            if base == target {
                return Err(I18nVariantDeltaError::InvalidDeltaEntry {
                    subject: delta.logical_path.clone(),
                    reason: String::from(
                        "Modify registered asset delta base_kind and target_kind must not be identical",
                    ),
                });
            }
        }
        I18nVariantDeltaOpKind::Remove => {
            if delta.base_kind.is_none() || delta.target_kind.is_some() {
                return Err(I18nVariantDeltaError::InvalidDeltaEntry {
                    subject: delta.logical_path.clone(),
                    reason: String::from(
                        "Remove registered asset delta must have base_kind=Some and target_kind=None",
                    ),
                });
            }
        }
    }
    Ok(())
}

fn validate_variant_delta_structure(
    delta: &I18nVariantEntryDelta,
) -> Result<(), I18nVariantDeltaError> {
    let subject = delta.key.display_label();
    match delta.op {
        I18nVariantDeltaOpKind::Add => {
            if delta.base_entry.is_some() || delta.target_entry.is_none() {
                return Err(I18nVariantDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Add variant delta must have base_entry=None and target_entry=Some",
                    ),
                });
            }
            if let Some(target) = &delta.target_entry {
                validate_variant_entry_fields(target, &delta.key)?;
            }
        }
        I18nVariantDeltaOpKind::Modify => {
            let (Some(base), Some(target)) = (&delta.base_entry, &delta.target_entry) else {
                return Err(I18nVariantDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify variant delta must include both base_entry and target_entry",
                    ),
                });
            };
            validate_variant_entry_fields(base, &delta.key)?;
            validate_variant_entry_fields(target, &delta.key)?;
            if base == target {
                return Err(I18nVariantDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify variant delta base_entry and target_entry must not be identical",
                    ),
                });
            }
        }
        I18nVariantDeltaOpKind::Remove => {
            if delta.base_entry.is_none() || delta.target_entry.is_some() {
                return Err(I18nVariantDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Remove variant delta must have base_entry=Some and target_entry=None",
                    ),
                });
            }
            if let Some(base) = &delta.base_entry {
                validate_variant_entry_fields(base, &delta.key)?;
            }
        }
    }
    Ok(())
}

fn validate_fallback_delta_structure(
    delta: &I18nFallbackChainDelta,
) -> Result<(), I18nVariantDeltaError> {
    match delta.op {
        I18nVariantDeltaOpKind::Add => {
            if delta.base_chain.is_some() || delta.target_chain.is_none() {
                return Err(I18nVariantDeltaError::InvalidDeltaEntry {
                    subject: delta.locale_tag.clone(),
                    reason: String::from(
                        "Add fallback delta must have base_chain=None and target_chain=Some",
                    ),
                });
            }
            if let Some(target) = &delta.target_chain {
                validate_fallback_chain_entries(&delta.locale_tag, target)?;
            }
        }
        I18nVariantDeltaOpKind::Modify => {
            let (Some(base), Some(target)) = (&delta.base_chain, &delta.target_chain) else {
                return Err(I18nVariantDeltaError::InvalidDeltaEntry {
                    subject: delta.locale_tag.clone(),
                    reason: String::from(
                        "Modify fallback delta must include both base_chain and target_chain",
                    ),
                });
            };
            validate_fallback_chain_entries(&delta.locale_tag, base)?;
            validate_fallback_chain_entries(&delta.locale_tag, target)?;
            if base == target {
                return Err(I18nVariantDeltaError::InvalidDeltaEntry {
                    subject: delta.locale_tag.clone(),
                    reason: String::from(
                        "Modify fallback delta base_chain and target_chain must not be identical",
                    ),
                });
            }
        }
        I18nVariantDeltaOpKind::Remove => {
            if delta.base_chain.is_none() || delta.target_chain.is_some() {
                return Err(I18nVariantDeltaError::InvalidDeltaEntry {
                    subject: delta.locale_tag.clone(),
                    reason: String::from(
                        "Remove fallback delta must have base_chain=Some and target_chain=None",
                    ),
                });
            }
            if let Some(base) = &delta.base_chain {
                validate_fallback_chain_entries(&delta.locale_tag, base)?;
            }
        }
    }
    Ok(())
}

fn validate_constraint_delta_structure(
    delta: &I18nVariantConstraintDelta,
) -> Result<(), I18nVariantDeltaError> {
    let subject = delta.key.display_label();
    match delta.op {
        I18nVariantDeltaOpKind::Add => {
            if delta.base_constraint.is_some() || delta.target_constraint.is_none() {
                return Err(I18nVariantDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Add constraint delta must have base_constraint=None and target_constraint=Some",
                    ),
                });
            }
            if let Some(target) = &delta.target_constraint {
                validate_constraint_values(target, &subject)?;
            }
        }
        I18nVariantDeltaOpKind::Modify => {
            let (Some(base), Some(target)) = (&delta.base_constraint, &delta.target_constraint)
            else {
                return Err(I18nVariantDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify constraint delta must include both base_constraint and target_constraint",
                    ),
                });
            };
            validate_constraint_values(base, &subject)?;
            validate_constraint_values(target, &subject)?;
            if base == target {
                return Err(I18nVariantDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify constraint delta base_constraint and target_constraint must not be identical",
                    ),
                });
            }
        }
        I18nVariantDeltaOpKind::Remove => {
            if delta.base_constraint.is_none() || delta.target_constraint.is_some() {
                return Err(I18nVariantDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Remove constraint delta must have base_constraint=Some and target_constraint=None",
                    ),
                });
            }
            if let Some(base) = &delta.base_constraint {
                validate_constraint_values(base, &subject)?;
            }
        }
    }
    Ok(())
}

fn check_payload_size(raw: &str) -> Result<(), I18nVariantDeltaError> {
    if raw.len() > MAX_I18N_VARIANT_DELTA_BYTES {
        return Err(I18nVariantDeltaError::SizeLimitExceeded {
            bytes: raw.len(),
            max_bytes: MAX_I18N_VARIANT_DELTA_BYTES,
        });
    }
    Ok(())
}

fn clamp_i128_to_i64(value: i128) -> i64 {
    value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

const fn variant_kind_tag(kind: AssetVariantKind) -> u8 {
    match kind {
        AssetVariantKind::Texture => 1,
        AssetVariantKind::Audio => 2,
        AssetVariantKind::Layout => 3,
        AssetVariantKind::Narrative => 4,
        AssetVariantKind::Subtitle => 5,
    }
}

fn parse_variant_kind(raw: &str) -> Result<AssetVariantKind, String> {
    match raw {
        "Texture" => Ok(AssetVariantKind::Texture),
        "Audio" => Ok(AssetVariantKind::Audio),
        "Layout" => Ok(AssetVariantKind::Layout),
        "Narrative" => Ok(AssetVariantKind::Narrative),
        "Subtitle" => Ok(AssetVariantKind::Subtitle),
        other => Err(format!("unknown AssetVariantKind `{other}`")),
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

fn encode_opt_u64(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(v) => {
            out.push(1);
            encode_u64(out, v);
        }
        None => out.push(0),
    }
}

fn encode_opt_variant_kind(out: &mut Vec<u8>, kind: Option<AssetVariantKind>) {
    match kind {
        Some(v) => {
            out.push(1);
            out.push(variant_kind_tag(v));
        }
        None => out.push(0),
    }
}

fn encode_opt_str_vec(out: &mut Vec<u8>, items: Option<&[String]>) {
    match items {
        Some(list) => {
            out.push(1);
            encode_len(out, list.len());
            for item in list {
                encode_str(out, item);
            }
        }
        None => out.push(0),
    }
}

fn encode_variant_key(out: &mut Vec<u8>, key: &I18nVariantKey) {
    encode_str(out, &key.logical_path);
    encode_str(out, &key.locale_tag);
    encode_str(out, &key.mount_id);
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

fn encode_variant_entry(out: &mut Vec<u8>, entry: &AssetVariantEntry) {
    encode_str(out, &entry.logical_path);
    out.push(variant_kind_tag(entry.kind));
    encode_str(out, &entry.locale_tag);
    encode_str(out, &entry.variant_path);
    encode_mount_origin(out, &entry.origin);
    encode_str(out, &entry.blake3_hex);
    encode_u64(out, entry.byte_size);
}

fn encode_opt_variant_entry(out: &mut Vec<u8>, entry: Option<&AssetVariantEntry>) {
    match entry {
        Some(v) => {
            out.push(1);
            encode_variant_entry(out, v);
        }
        None => out.push(0),
    }
}

fn encode_variant_constraint(out: &mut Vec<u8>, constraint: &I18nVariantConstraint) {
    encode_len(out, constraint.platforms.len());
    for platform in &constraint.platforms {
        out.push(platform.discriminant());
    }
    out.push(constraint.min_quality.discriminant());
    out.push(constraint.max_quality.discriminant());
    encode_opt_u64(out, constraint.max_byte_size);
}

fn encode_opt_variant_constraint(out: &mut Vec<u8>, constraint: Option<&I18nVariantConstraint>) {
    match constraint {
        Some(v) => {
            out.push(1);
            encode_variant_constraint(out, v);
        }
        None => out.push(0),
    }
}

fn encode_delta_stats(out: &mut Vec<u8>, stats: &I18nVariantDeltaStats) {
    encode_len(out, stats.registered_assets_added);
    encode_len(out, stats.registered_assets_modified);
    encode_len(out, stats.registered_assets_removed);
    encode_len(out, stats.registered_assets_unchanged);
    encode_len(out, stats.variants_added);
    encode_len(out, stats.variants_modified);
    encode_len(out, stats.variants_removed);
    encode_len(out, stats.variants_unchanged);
    encode_len(out, stats.fallback_chains_added);
    encode_len(out, stats.fallback_chains_modified);
    encode_len(out, stats.fallback_chains_removed);
    encode_len(out, stats.fallback_chains_unchanged);
    encode_len(out, stats.constraints_added);
    encode_len(out, stats.constraints_modified);
    encode_len(out, stats.constraints_removed);
    encode_len(out, stats.constraints_unchanged);
    encode_u64(out, stats.base_variant_total_bytes);
    encode_u64(out, stats.target_variant_total_bytes);
    encode_u64(out, stats.patch_variant_payload_bytes);
    encode_i64(out, stats.net_variant_byte_delta);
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

    fn write_u32(&mut self, value: u32) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_i32(&mut self, value: i32) {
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

fn write_variant_key_json(writer: &mut JsonWriter<'_>, key: &I18nVariantKey) {
    writer.begin_object();
    writer.field("logical_path", true);
    writer.write_str(&key.logical_path);
    writer.field("locale_tag", false);
    writer.write_str(&key.locale_tag);
    writer.field("mount_id", false);
    writer.write_str(&key.mount_id);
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

fn write_variant_constraint_json(writer: &mut JsonWriter<'_>, constraint: &I18nVariantConstraint) {
    writer.begin_object();
    writer.field("platforms", true);
    writer.begin_array();
    for (idx, platform) in constraint.platforms.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(platform.as_str());
    }
    writer.end_array(constraint.platforms.is_empty());
    writer.field("min_quality", false);
    writer.write_str(constraint.min_quality.as_str());
    writer.field("max_quality", false);
    writer.write_str(constraint.max_quality.as_str());
    writer.field("max_byte_size", false);
    match constraint.max_byte_size {
        Some(limit) => writer.write_u64(limit),
        None => writer.buf.push_str("null"),
    }
    writer.end_object(false);
}

fn write_manifest_json(writer: &mut JsonWriter<'_>, manifest: &I18nVariantManifest) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(manifest.schema_version);
    writer.field("catalog_json", false);
    let catalog_json = manifest.catalog.to_deterministic_json(false);
    writer.write_str(catalog_json.trim_end_matches('\n'));

    writer.field("locale_fallback_chains", false);
    writer.begin_object();
    for (idx, (locale, chain)) in manifest.locale_fallback_chains.iter().enumerate() {
        writer.field(locale, idx == 0);
        writer.begin_array();
        for (c_idx, target) in chain.iter().enumerate() {
            writer.array_item(c_idx == 0);
            writer.write_str(target);
        }
        writer.end_array(chain.is_empty());
    }
    writer.end_object(manifest.locale_fallback_chains.is_empty());

    writer.field("variant_constraints", false);
    writer.begin_array();
    for (idx, (key, constraint)) in manifest.variant_constraints.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("key", true);
        write_variant_key_json(writer, key);
        writer.field("constraint", false);
        write_variant_constraint_json(writer, constraint);
        writer.end_object(false);
    }
    writer.end_array(manifest.variant_constraints.is_empty());

    writer.field("manifest_digest_blake3", false);
    writer.write_hex32(&manifest.manifest_digest_blake3);
    writer.end_object(false);
}

fn write_stats_json(writer: &mut JsonWriter<'_>, stats: &I18nVariantDeltaStats) {
    writer.begin_object();
    writer.field("registered_assets_added", true);
    writer.write_usize(stats.registered_assets_added);
    writer.field("registered_assets_modified", false);
    writer.write_usize(stats.registered_assets_modified);
    writer.field("registered_assets_removed", false);
    writer.write_usize(stats.registered_assets_removed);
    writer.field("registered_assets_unchanged", false);
    writer.write_usize(stats.registered_assets_unchanged);
    writer.field("variants_added", false);
    writer.write_usize(stats.variants_added);
    writer.field("variants_modified", false);
    writer.write_usize(stats.variants_modified);
    writer.field("variants_removed", false);
    writer.write_usize(stats.variants_removed);
    writer.field("variants_unchanged", false);
    writer.write_usize(stats.variants_unchanged);
    writer.field("fallback_chains_added", false);
    writer.write_usize(stats.fallback_chains_added);
    writer.field("fallback_chains_modified", false);
    writer.write_usize(stats.fallback_chains_modified);
    writer.field("fallback_chains_removed", false);
    writer.write_usize(stats.fallback_chains_removed);
    writer.field("fallback_chains_unchanged", false);
    writer.write_usize(stats.fallback_chains_unchanged);
    writer.field("constraints_added", false);
    writer.write_usize(stats.constraints_added);
    writer.field("constraints_modified", false);
    writer.write_usize(stats.constraints_modified);
    writer.field("constraints_removed", false);
    writer.write_usize(stats.constraints_removed);
    writer.field("constraints_unchanged", false);
    writer.write_usize(stats.constraints_unchanged);
    writer.field("base_variant_total_bytes", false);
    writer.write_u64(stats.base_variant_total_bytes);
    writer.field("target_variant_total_bytes", false);
    writer.write_u64(stats.target_variant_total_bytes);
    writer.field("patch_variant_payload_bytes", false);
    writer.write_u64(stats.patch_variant_payload_bytes);
    writer.field("net_variant_byte_delta", false);
    writer.write_i64(stats.net_variant_byte_delta);
    writer.end_object(false);
}

fn write_patch_json(writer: &mut JsonWriter<'_>, patch: &I18nVariantDeltaPatch) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(patch.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(patch.logical_patch_version);
    writer.field("base_default_locale", false);
    writer.write_str(&patch.base_default_locale);
    writer.field("target_default_locale", false);
    writer.write_str(&patch.target_default_locale);
    writer.field("base_manifest_digest_blake3", false);
    writer.write_hex32(&patch.base_manifest_digest_blake3);
    writer.field("target_manifest_digest_blake3", false);
    writer.write_hex32(&patch.target_manifest_digest_blake3);

    writer.field("registered_asset_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.registered_asset_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("logical_path", true);
        writer.write_str(&delta.logical_path);
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_kind", false);
        match delta.base_kind {
            Some(kind) => writer.write_str(kind.as_str()),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_kind", false);
        match delta.target_kind {
            Some(kind) => writer.write_str(kind.as_str()),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.registered_asset_deltas.is_empty());

    writer.field("variant_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.variant_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("key", true);
        write_variant_key_json(writer, &delta.key);
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_entry", false);
        match &delta.base_entry {
            Some(entry) => write_variant_entry_json(writer, entry),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_entry", false);
        match &delta.target_entry {
            Some(entry) => write_variant_entry_json(writer, entry),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.variant_deltas.is_empty());

    writer.field("fallback_chain_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.fallback_chain_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("locale_tag", true);
        writer.write_str(&delta.locale_tag);
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_chain", false);
        match &delta.base_chain {
            Some(chain) => {
                writer.begin_array();
                for (c_idx, item) in chain.iter().enumerate() {
                    writer.array_item(c_idx == 0);
                    writer.write_str(item);
                }
                writer.end_array(chain.is_empty());
            }
            None => writer.buf.push_str("null"),
        }
        writer.field("target_chain", false);
        match &delta.target_chain {
            Some(chain) => {
                writer.begin_array();
                for (c_idx, item) in chain.iter().enumerate() {
                    writer.array_item(c_idx == 0);
                    writer.write_str(item);
                }
                writer.end_array(chain.is_empty());
            }
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.fallback_chain_deltas.is_empty());

    writer.field("constraint_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.constraint_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("key", true);
        write_variant_key_json(writer, &delta.key);
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_constraint", false);
        match &delta.base_constraint {
            Some(constraint) => write_variant_constraint_json(writer, constraint),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_constraint", false);
        match &delta.target_constraint {
            Some(constraint) => write_variant_constraint_json(writer, constraint),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.constraint_deltas.is_empty());

    writer.field("stats", false);
    write_stats_json(writer, &patch.stats);
    writer.field("patch_digest_blake3", false);
    writer.write_hex32(&patch.patch_digest_blake3);
    writer.end_object(false);
}

fn write_verification_report_json(
    writer: &mut JsonWriter<'_>,
    report: &I18nVariantDeltaVerificationReport,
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
    writer.field("registered_asset_ops_verified", false);
    writer.write_usize(report.registered_asset_ops_verified);
    writer.field("variant_ops_verified", false);
    writer.write_usize(report.variant_ops_verified);
    writer.field("fallback_chain_ops_verified", false);
    writer.write_usize(report.fallback_chain_ops_verified);
    writer.field("constraint_ops_verified", false);
    writer.write_usize(report.constraint_ops_verified);
    writer.field("stats", false);
    write_stats_json(writer, &report.stats);
    writer.field("report_digest_blake3", false);
    writer.write_hex32(&report.report_digest_blake3);
    writer.end_object(false);
}

fn write_rollback_plan_json(writer: &mut JsonWriter<'_>, plan: &I18nVariantDeltaRollbackPlan) {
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
    report: &I18nVariantDeltaDiagnosticReport,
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

fn expect_opt_u64(value: &JsonValue, field: &str) -> Result<Option<u64>, String> {
    match value {
        JsonValue::Null => Ok(None),
        other => expect_u64(other, field).map(Some),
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

fn expect_hash32(value: &JsonValue, field: &str) -> Result<[u8; 32], String> {
    decode_lower_hex_32(expect_str(value, field)?)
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

fn decode_variant_key_json(value: &JsonValue) -> Result<I18nVariantKey, String> {
    let obj = expect_object(value, "I18nVariantKey")?;
    check_allowed_fields(
        obj,
        &["logical_path", "locale_tag", "mount_id"],
        "I18nVariantKey",
    )?;
    Ok(I18nVariantKey {
        logical_path: expect_str(
            req_field(obj, "logical_path", "I18nVariantKey")?,
            "logical_path",
        )?
        .to_owned(),
        locale_tag: expect_str(
            req_field(obj, "locale_tag", "I18nVariantKey")?,
            "locale_tag",
        )?
        .to_owned(),
        mount_id: expect_str(req_field(obj, "mount_id", "I18nVariantKey")?, "mount_id")?.to_owned(),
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
        kind: parse_variant_kind(expect_str(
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

fn decode_variant_constraint_json(value: &JsonValue) -> Result<I18nVariantConstraint, String> {
    let obj = expect_object(value, "I18nVariantConstraint")?;
    check_allowed_fields(
        obj,
        &["platforms", "min_quality", "max_quality", "max_byte_size"],
        "I18nVariantConstraint",
    )?;
    let raw_platforms = expect_array(
        req_field(obj, "platforms", "I18nVariantConstraint")?,
        "platforms",
    )?;
    let mut platforms = BTreeSet::new();
    for item in raw_platforms {
        platforms.insert(VariantPlatformTarget::parse_str(expect_str(
            item, "platform",
        )?)?);
    }
    let min_quality = VariantQualityTier::parse_str(expect_str(
        req_field(obj, "min_quality", "I18nVariantConstraint")?,
        "min_quality",
    )?)?;
    let max_quality = VariantQualityTier::parse_str(expect_str(
        req_field(obj, "max_quality", "I18nVariantConstraint")?,
        "max_quality",
    )?)?;
    let max_byte_size = expect_opt_u64(
        req_field(obj, "max_byte_size", "I18nVariantConstraint")?,
        "max_byte_size",
    )?;
    Ok(I18nVariantConstraint {
        platforms,
        min_quality,
        max_quality,
        max_byte_size,
    })
}

fn decode_manifest_json(value: &JsonValue) -> Result<I18nVariantManifest, String> {
    let obj = expect_object(value, "I18nVariantManifest")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "catalog_json",
            "locale_fallback_chains",
            "variant_constraints",
            "manifest_digest_blake3",
        ],
        "I18nVariantManifest",
    )?;
    let schema_version = expect_u32(
        req_field(obj, "schema_version", "I18nVariantManifest")?,
        "schema_version",
    )?;
    let catalog_raw = expect_str(
        req_field(obj, "catalog_json", "I18nVariantManifest")?,
        "catalog_json",
    )?;
    let catalog =
        I18nAssetVariantCatalog::from_json_str(catalog_raw).map_err(|err| err.to_string())?;

    let fb_obj = expect_object(
        req_field(obj, "locale_fallback_chains", "I18nVariantManifest")?,
        "locale_fallback_chains",
    )?;
    let mut locale_fallback_chains = BTreeMap::new();
    for (locale, chain_val) in fb_obj {
        let arr = expect_array(chain_val, "fallback_chain")?;
        let mut chain = Vec::with_capacity(arr.len());
        for item in arr {
            chain.push(expect_str(item, "fallback_locale")?.to_owned());
        }
        locale_fallback_chains.insert(locale.clone(), chain);
    }

    let c_arr = expect_array(
        req_field(obj, "variant_constraints", "I18nVariantManifest")?,
        "variant_constraints",
    )?;
    let mut variant_constraints = BTreeMap::new();
    for item in c_arr {
        let c_obj = expect_object(item, "variant_constraint_item")?;
        check_allowed_fields(c_obj, &["key", "constraint"], "variant_constraint_item")?;
        let key = decode_variant_key_json(req_field(c_obj, "key", "variant_constraint_item")?)?;
        let constraint = decode_variant_constraint_json(req_field(
            c_obj,
            "constraint",
            "variant_constraint_item",
        )?)?;
        if variant_constraints
            .insert(key.clone(), constraint)
            .is_some()
        {
            return Err(format!(
                "duplicate variant constraint key `{}`",
                key.display_label()
            ));
        }
    }

    let manifest_digest_blake3 = expect_hash32(
        req_field(obj, "manifest_digest_blake3", "I18nVariantManifest")?,
        "manifest_digest_blake3",
    )?;

    Ok(I18nVariantManifest {
        schema_version,
        catalog,
        locale_fallback_chains,
        variant_constraints,
        manifest_digest_blake3,
    })
}

fn decode_stats_json(value: &JsonValue) -> Result<I18nVariantDeltaStats, String> {
    let obj = expect_object(value, "I18nVariantDeltaStats")?;
    check_allowed_fields(
        obj,
        &[
            "registered_assets_added",
            "registered_assets_modified",
            "registered_assets_removed",
            "registered_assets_unchanged",
            "variants_added",
            "variants_modified",
            "variants_removed",
            "variants_unchanged",
            "fallback_chains_added",
            "fallback_chains_modified",
            "fallback_chains_removed",
            "fallback_chains_unchanged",
            "constraints_added",
            "constraints_modified",
            "constraints_removed",
            "constraints_unchanged",
            "base_variant_total_bytes",
            "target_variant_total_bytes",
            "patch_variant_payload_bytes",
            "net_variant_byte_delta",
        ],
        "I18nVariantDeltaStats",
    )?;
    Ok(I18nVariantDeltaStats {
        registered_assets_added: expect_usize(
            req_field(obj, "registered_assets_added", "I18nVariantDeltaStats")?,
            "registered_assets_added",
        )?,
        registered_assets_modified: expect_usize(
            req_field(obj, "registered_assets_modified", "I18nVariantDeltaStats")?,
            "registered_assets_modified",
        )?,
        registered_assets_removed: expect_usize(
            req_field(obj, "registered_assets_removed", "I18nVariantDeltaStats")?,
            "registered_assets_removed",
        )?,
        registered_assets_unchanged: expect_usize(
            req_field(obj, "registered_assets_unchanged", "I18nVariantDeltaStats")?,
            "registered_assets_unchanged",
        )?,
        variants_added: expect_usize(
            req_field(obj, "variants_added", "I18nVariantDeltaStats")?,
            "variants_added",
        )?,
        variants_modified: expect_usize(
            req_field(obj, "variants_modified", "I18nVariantDeltaStats")?,
            "variants_modified",
        )?,
        variants_removed: expect_usize(
            req_field(obj, "variants_removed", "I18nVariantDeltaStats")?,
            "variants_removed",
        )?,
        variants_unchanged: expect_usize(
            req_field(obj, "variants_unchanged", "I18nVariantDeltaStats")?,
            "variants_unchanged",
        )?,
        fallback_chains_added: expect_usize(
            req_field(obj, "fallback_chains_added", "I18nVariantDeltaStats")?,
            "fallback_chains_added",
        )?,
        fallback_chains_modified: expect_usize(
            req_field(obj, "fallback_chains_modified", "I18nVariantDeltaStats")?,
            "fallback_chains_modified",
        )?,
        fallback_chains_removed: expect_usize(
            req_field(obj, "fallback_chains_removed", "I18nVariantDeltaStats")?,
            "fallback_chains_removed",
        )?,
        fallback_chains_unchanged: expect_usize(
            req_field(obj, "fallback_chains_unchanged", "I18nVariantDeltaStats")?,
            "fallback_chains_unchanged",
        )?,
        constraints_added: expect_usize(
            req_field(obj, "constraints_added", "I18nVariantDeltaStats")?,
            "constraints_added",
        )?,
        constraints_modified: expect_usize(
            req_field(obj, "constraints_modified", "I18nVariantDeltaStats")?,
            "constraints_modified",
        )?,
        constraints_removed: expect_usize(
            req_field(obj, "constraints_removed", "I18nVariantDeltaStats")?,
            "constraints_removed",
        )?,
        constraints_unchanged: expect_usize(
            req_field(obj, "constraints_unchanged", "I18nVariantDeltaStats")?,
            "constraints_unchanged",
        )?,
        base_variant_total_bytes: expect_u64(
            req_field(obj, "base_variant_total_bytes", "I18nVariantDeltaStats")?,
            "base_variant_total_bytes",
        )?,
        target_variant_total_bytes: expect_u64(
            req_field(obj, "target_variant_total_bytes", "I18nVariantDeltaStats")?,
            "target_variant_total_bytes",
        )?,
        patch_variant_payload_bytes: expect_u64(
            req_field(obj, "patch_variant_payload_bytes", "I18nVariantDeltaStats")?,
            "patch_variant_payload_bytes",
        )?,
        net_variant_byte_delta: expect_i64(
            req_field(obj, "net_variant_byte_delta", "I18nVariantDeltaStats")?,
            "net_variant_byte_delta",
        )?,
    })
}

fn decode_patch_json(value: &JsonValue) -> Result<I18nVariantDeltaPatch, String> {
    let obj = expect_object(value, "I18nVariantDeltaPatch")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "logical_patch_version",
            "base_default_locale",
            "target_default_locale",
            "base_manifest_digest_blake3",
            "target_manifest_digest_blake3",
            "registered_asset_deltas",
            "variant_deltas",
            "fallback_chain_deltas",
            "constraint_deltas",
            "stats",
            "patch_digest_blake3",
        ],
        "I18nVariantDeltaPatch",
    )?;
    let schema_version = expect_u32(
        req_field(obj, "schema_version", "I18nVariantDeltaPatch")?,
        "schema_version",
    )?;
    let logical_patch_version = expect_u64(
        req_field(obj, "logical_patch_version", "I18nVariantDeltaPatch")?,
        "logical_patch_version",
    )?;
    let base_default_locale = expect_str(
        req_field(obj, "base_default_locale", "I18nVariantDeltaPatch")?,
        "base_default_locale",
    )?
    .to_owned();
    let target_default_locale = expect_str(
        req_field(obj, "target_default_locale", "I18nVariantDeltaPatch")?,
        "target_default_locale",
    )?
    .to_owned();
    let base_manifest_digest_blake3 = expect_hash32(
        req_field(obj, "base_manifest_digest_blake3", "I18nVariantDeltaPatch")?,
        "base_manifest_digest_blake3",
    )?;
    let target_manifest_digest_blake3 = expect_hash32(
        req_field(
            obj,
            "target_manifest_digest_blake3",
            "I18nVariantDeltaPatch",
        )?,
        "target_manifest_digest_blake3",
    )?;

    let raw_reg = expect_array(
        req_field(obj, "registered_asset_deltas", "I18nVariantDeltaPatch")?,
        "registered_asset_deltas",
    )?;
    let mut registered_asset_deltas = Vec::with_capacity(raw_reg.len());
    for item in raw_reg {
        let r_obj = expect_object(item, "I18nRegisteredAssetDelta")?;
        check_allowed_fields(
            r_obj,
            &["logical_path", "op", "base_kind", "target_kind"],
            "I18nRegisteredAssetDelta",
        )?;
        let base_kind = match req_field(r_obj, "base_kind", "I18nRegisteredAssetDelta")? {
            JsonValue::Null => None,
            val => Some(parse_variant_kind(expect_str(val, "base_kind")?)?),
        };
        let target_kind = match req_field(r_obj, "target_kind", "I18nRegisteredAssetDelta")? {
            JsonValue::Null => None,
            val => Some(parse_variant_kind(expect_str(val, "target_kind")?)?),
        };
        registered_asset_deltas.push(I18nRegisteredAssetDelta {
            logical_path: expect_str(
                req_field(r_obj, "logical_path", "I18nRegisteredAssetDelta")?,
                "logical_path",
            )?
            .to_owned(),
            op: I18nVariantDeltaOpKind::parse_str(expect_str(
                req_field(r_obj, "op", "I18nRegisteredAssetDelta")?,
                "op",
            )?)?,
            base_kind,
            target_kind,
        });
    }

    let raw_variants = expect_array(
        req_field(obj, "variant_deltas", "I18nVariantDeltaPatch")?,
        "variant_deltas",
    )?;
    let mut variant_deltas = Vec::with_capacity(raw_variants.len());
    for item in raw_variants {
        let v_obj = expect_object(item, "I18nVariantEntryDelta")?;
        check_allowed_fields(
            v_obj,
            &["key", "op", "base_entry", "target_entry"],
            "I18nVariantEntryDelta",
        )?;
        let key = decode_variant_key_json(req_field(v_obj, "key", "I18nVariantEntryDelta")?)?;
        let base_entry = match req_field(v_obj, "base_entry", "I18nVariantEntryDelta")? {
            JsonValue::Null => None,
            val => Some(decode_variant_entry_json(val)?),
        };
        let target_entry = match req_field(v_obj, "target_entry", "I18nVariantEntryDelta")? {
            JsonValue::Null => None,
            val => Some(decode_variant_entry_json(val)?),
        };
        variant_deltas.push(I18nVariantEntryDelta {
            key,
            op: I18nVariantDeltaOpKind::parse_str(expect_str(
                req_field(v_obj, "op", "I18nVariantEntryDelta")?,
                "op",
            )?)?,
            base_entry,
            target_entry,
        });
    }

    let raw_fb = expect_array(
        req_field(obj, "fallback_chain_deltas", "I18nVariantDeltaPatch")?,
        "fallback_chain_deltas",
    )?;
    let mut fallback_chain_deltas = Vec::with_capacity(raw_fb.len());
    for item in raw_fb {
        let f_obj = expect_object(item, "I18nFallbackChainDelta")?;
        check_allowed_fields(
            f_obj,
            &["locale_tag", "op", "base_chain", "target_chain"],
            "I18nFallbackChainDelta",
        )?;
        let base_chain = match req_field(f_obj, "base_chain", "I18nFallbackChainDelta")? {
            JsonValue::Null => None,
            val => {
                let arr = expect_array(val, "base_chain")?;
                let mut out = Vec::with_capacity(arr.len());
                for elem in arr {
                    out.push(expect_str(elem, "base_chain_item")?.to_owned());
                }
                Some(out)
            }
        };
        let target_chain = match req_field(f_obj, "target_chain", "I18nFallbackChainDelta")? {
            JsonValue::Null => None,
            val => {
                let arr = expect_array(val, "target_chain")?;
                let mut out = Vec::with_capacity(arr.len());
                for elem in arr {
                    out.push(expect_str(elem, "target_chain_item")?.to_owned());
                }
                Some(out)
            }
        };
        fallback_chain_deltas.push(I18nFallbackChainDelta {
            locale_tag: expect_str(
                req_field(f_obj, "locale_tag", "I18nFallbackChainDelta")?,
                "locale_tag",
            )?
            .to_owned(),
            op: I18nVariantDeltaOpKind::parse_str(expect_str(
                req_field(f_obj, "op", "I18nFallbackChainDelta")?,
                "op",
            )?)?,
            base_chain,
            target_chain,
        });
    }

    let raw_constraints = expect_array(
        req_field(obj, "constraint_deltas", "I18nVariantDeltaPatch")?,
        "constraint_deltas",
    )?;
    let mut constraint_deltas = Vec::with_capacity(raw_constraints.len());
    for item in raw_constraints {
        let c_obj = expect_object(item, "I18nVariantConstraintDelta")?;
        check_allowed_fields(
            c_obj,
            &["key", "op", "base_constraint", "target_constraint"],
            "I18nVariantConstraintDelta",
        )?;
        let key = decode_variant_key_json(req_field(c_obj, "key", "I18nVariantConstraintDelta")?)?;
        let base_constraint =
            match req_field(c_obj, "base_constraint", "I18nVariantConstraintDelta")? {
                JsonValue::Null => None,
                val => Some(decode_variant_constraint_json(val)?),
            };
        let target_constraint =
            match req_field(c_obj, "target_constraint", "I18nVariantConstraintDelta")? {
                JsonValue::Null => None,
                val => Some(decode_variant_constraint_json(val)?),
            };
        constraint_deltas.push(I18nVariantConstraintDelta {
            key,
            op: I18nVariantDeltaOpKind::parse_str(expect_str(
                req_field(c_obj, "op", "I18nVariantConstraintDelta")?,
                "op",
            )?)?,
            base_constraint,
            target_constraint,
        });
    }

    let stats = decode_stats_json(req_field(obj, "stats", "I18nVariantDeltaPatch")?)?;
    let patch_digest_blake3 = expect_hash32(
        req_field(obj, "patch_digest_blake3", "I18nVariantDeltaPatch")?,
        "patch_digest_blake3",
    )?;

    Ok(I18nVariantDeltaPatch {
        schema_version,
        logical_patch_version,
        base_default_locale,
        target_default_locale,
        base_manifest_digest_blake3,
        target_manifest_digest_blake3,
        registered_asset_deltas,
        variant_deltas,
        fallback_chain_deltas,
        constraint_deltas,
        stats,
        patch_digest_blake3,
    })
}

fn decode_rollback_plan_json(value: &JsonValue) -> Result<I18nVariantDeltaRollbackPlan, String> {
    let obj = expect_object(value, "I18nVariantDeltaRollbackPlan")?;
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
        "I18nVariantDeltaRollbackPlan",
    )?;
    Ok(I18nVariantDeltaRollbackPlan {
        schema_version: expect_u32(
            req_field(obj, "schema_version", "I18nVariantDeltaRollbackPlan")?,
            "schema_version",
        )?,
        logical_patch_version: expect_u64(
            req_field(obj, "logical_patch_version", "I18nVariantDeltaRollbackPlan")?,
            "logical_patch_version",
        )?,
        forward_patch_digest_blake3: expect_hash32(
            req_field(
                obj,
                "forward_patch_digest_blake3",
                "I18nVariantDeltaRollbackPlan",
            )?,
            "forward_patch_digest_blake3",
        )?,
        pre_apply_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "pre_apply_manifest_digest_blake3",
                "I18nVariantDeltaRollbackPlan",
            )?,
            "pre_apply_manifest_digest_blake3",
        )?,
        post_apply_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "post_apply_manifest_digest_blake3",
                "I18nVariantDeltaRollbackPlan",
            )?,
            "post_apply_manifest_digest_blake3",
        )?,
        inverse_patch: decode_patch_json(req_field(
            obj,
            "inverse_patch",
            "I18nVariantDeltaRollbackPlan",
        )?)?,
        rollback_digest_blake3: expect_hash32(
            req_field(
                obj,
                "rollback_digest_blake3",
                "I18nVariantDeltaRollbackPlan",
            )?,
            "rollback_digest_blake3",
        )?,
    })
}
