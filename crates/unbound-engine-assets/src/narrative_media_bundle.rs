use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_i18n_overlay::{
    DEFAULT_FALLBACK_LOCALE, build_locale_fallback_chain, normalize_locale_tag, validate_i18n_key,
};
use crate::mod_manifest::{is_reserved_mod_path, is_valid_hex_digest};
use crate::virtual_mounts::{MountLayerOrigin, MountLayerTier, normalize_virtual_path};

pub const NARRATIVE_MEDIA_BUNDLE_SCHEMA_VERSION: u32 = 1;
pub const MAX_NARRATIVE_MEDIA_BUNDLE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_NARRATIVE_KEY_LEN: usize = 256;
pub const MAX_NARRATIVE_MOUNT_ID_LEN: usize = 128;
pub const MAX_LIP_SYNC_WEIGHT_PERMILLE: u16 = 1000;

pub const NARRATIVE_MEDIA_MANIFEST_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-media-manifest:v1\0";
pub const NARRATIVE_MEDIA_AUDIT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-media-audit:v1\0";
pub const NARRATIVE_MEDIA_RESOLUTION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-media-resolution:v1\0";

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
pub enum NarrativeMediaError {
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
    InvalidLineKey {
        line_key: String,
        reason: String,
    },
    InvalidSceneId {
        scene_id: String,
        reason: String,
    },
    InvalidSubtitleKey {
        subtitle_key: String,
        reason: String,
    },
    InvalidMountId {
        mount_id: String,
        reason: String,
    },
    InvalidDigestHex {
        digest_hex: String,
    },
    InvalidAudioBinding {
        line_key: String,
        locale_tag: String,
        reason: String,
    },
    DuplicateLineSpec {
        line_key: String,
    },
    DuplicateBindingEntry {
        line_key: String,
        locale_tag: String,
        mount_id: String,
    },
    EmptyFallbackChain,
    BindingNotFound {
        line_key: String,
        attempted_locales: Vec<String>,
        policy: NarrativeFallbackPolicy,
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
        subject: &'static str,
        expected_hex: String,
        actual_hex: String,
    },
    NonCanonicalOrder {
        message: String,
    },
}

impl fmt::Display for NarrativeMediaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVirtualPath { raw_path, reason } => {
                write!(f, "invalid virtual narrative path `{raw_path}`: {reason}")
            }
            Self::ReservedPath { path } => {
                write!(
                    f,
                    "virtual narrative path `{path}` targets a reserved namespace"
                )
            }
            Self::InvalidLocale { locale, reason } => {
                write!(f, "invalid locale tag `{locale}`: {reason}")
            }
            Self::InvalidLineKey { line_key, reason } => {
                write!(f, "invalid narrative line key `{line_key}`: {reason}")
            }
            Self::InvalidSceneId { scene_id, reason } => {
                write!(f, "invalid narrative scene id `{scene_id}`: {reason}")
            }
            Self::InvalidSubtitleKey {
                subtitle_key,
                reason,
            } => {
                write!(f, "invalid subtitle key `{subtitle_key}`: {reason}")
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
            Self::InvalidAudioBinding {
                line_key,
                locale_tag,
                reason,
            } => write!(
                f,
                "invalid audio binding for `{line_key}` [{locale_tag}]: {reason}"
            ),
            Self::DuplicateLineSpec { line_key } => {
                write!(f, "duplicate narrative line specification `{line_key}`")
            }
            Self::DuplicateBindingEntry {
                line_key,
                locale_tag,
                mount_id,
            } => write!(
                f,
                "duplicate narrative binding for `{line_key}` [{locale_tag}] in mount `{mount_id}`"
            ),
            Self::EmptyFallbackChain => {
                write!(f, "locale fallback chain must contain at least one locale")
            }
            Self::BindingNotFound {
                line_key,
                attempted_locales,
                policy,
            } => write!(
                f,
                "no narrative media binding resolved for `{line_key}` under policy {policy:?} (tried {attempted_locales:?})"
            ),
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported narrative media bundle schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "narrative media bundle payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Deserialize { format, message } => {
                write!(
                    f,
                    "failed to deserialize narrative media bundle {format}: {message}"
                )
            }
            Self::SelfDigestMismatch {
                subject,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "{subject} digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::NonCanonicalOrder { message } => {
                write!(
                    f,
                    "non-canonical ordering in narrative media bundle: {message}"
                )
            }
        }
    }
}

impl std::error::Error for NarrativeMediaError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeFallbackPolicy {
    AllowFallback,
    RequireLanguageMatch,
    RequireExactLocale,
}

impl NarrativeFallbackPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowFallback => "AllowFallback",
            Self::RequireLanguageMatch => "RequireLanguageMatch",
            Self::RequireExactLocale => "RequireExactLocale",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LipSyncViseme {
    Silence,
    AA,
    EE,
    IH,
    OH,
    OU,
    FV,
    TH,
    MBP,
    LNTD,
    CHSH,
    KG,
}

impl LipSyncViseme {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Silence => "Silence",
            Self::AA => "AA",
            Self::EE => "EE",
            Self::IH => "IH",
            Self::OH => "OH",
            Self::OU => "OU",
            Self::FV => "FV",
            Self::TH => "TH",
            Self::MBP => "MBP",
            Self::LNTD => "LNTD",
            Self::CHSH => "CHSH",
            Self::KG => "KG",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Silence => 0,
            Self::AA => 1,
            Self::EE => 2,
            Self::IH => 3,
            Self::OH => 4,
            Self::OU => 5,
            Self::FV => 6,
            Self::TH => 7,
            Self::MBP => 8,
            Self::LNTD => 9,
            Self::CHSH => 10,
            Self::KG => 11,
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Silence" => Ok(Self::Silence),
            "AA" => Ok(Self::AA),
            "EE" => Ok(Self::EE),
            "IH" => Ok(Self::IH),
            "OH" => Ok(Self::OH),
            "OU" => Ok(Self::OU),
            "FV" => Ok(Self::FV),
            "TH" => Ok(Self::TH),
            "MBP" => Ok(Self::MBP),
            "LNTD" => Ok(Self::LNTD),
            "CHSH" => Ok(Self::CHSH),
            "KG" => Ok(Self::KG),
            other => Err(format!("unknown LipSyncViseme `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeAuditSeverity {
    Info,
    Warning,
    Error,
}

impl NarrativeAuditSeverity {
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
            other => Err(format!("unknown NarrativeAuditSeverity `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeAuditFindingKind {
    MissingVoiceoverBinding,
    MissingSubtitleBinding,
    DefaultLocaleFallbackOnly,
    SamePriorityModConflict,
    UnregisteredLineBinding,
    MissingAudioAsset,
    OrphanAudioAsset,
    TimecodeNonMonotonic,
    TimecodeOutOfBounds,
    InvalidCueRange,
}

impl NarrativeAuditFindingKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingVoiceoverBinding => "MissingVoiceoverBinding",
            Self::MissingSubtitleBinding => "MissingSubtitleBinding",
            Self::DefaultLocaleFallbackOnly => "DefaultLocaleFallbackOnly",
            Self::SamePriorityModConflict => "SamePriorityModConflict",
            Self::UnregisteredLineBinding => "UnregisteredLineBinding",
            Self::MissingAudioAsset => "MissingAudioAsset",
            Self::OrphanAudioAsset => "OrphanAudioAsset",
            Self::TimecodeNonMonotonic => "TimecodeNonMonotonic",
            Self::TimecodeOutOfBounds => "TimecodeOutOfBounds",
            Self::InvalidCueRange => "InvalidCueRange",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::MissingVoiceoverBinding => 1,
            Self::MissingSubtitleBinding => 2,
            Self::DefaultLocaleFallbackOnly => 3,
            Self::SamePriorityModConflict => 4,
            Self::UnregisteredLineBinding => 5,
            Self::MissingAudioAsset => 6,
            Self::OrphanAudioAsset => 7,
            Self::TimecodeNonMonotonic => 8,
            Self::TimecodeOutOfBounds => 9,
            Self::InvalidCueRange => 10,
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "MissingVoiceoverBinding" => Ok(Self::MissingVoiceoverBinding),
            "MissingSubtitleBinding" => Ok(Self::MissingSubtitleBinding),
            "DefaultLocaleFallbackOnly" => Ok(Self::DefaultLocaleFallbackOnly),
            "SamePriorityModConflict" => Ok(Self::SamePriorityModConflict),
            "UnregisteredLineBinding" => Ok(Self::UnregisteredLineBinding),
            "MissingAudioAsset" => Ok(Self::MissingAudioAsset),
            "OrphanAudioAsset" => Ok(Self::OrphanAudioAsset),
            "TimecodeNonMonotonic" => Ok(Self::TimecodeNonMonotonic),
            "TimecodeOutOfBounds" => Ok(Self::TimecodeOutOfBounds),
            "InvalidCueRange" => Ok(Self::InvalidCueRange),
            other => Err(format!("unknown NarrativeAuditFindingKind `{other}`")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubtitleCue {
    pub start_ms: u32,
    pub end_ms: u32,
    pub subtitle_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LipSyncCue {
    pub at_ms: u32,
    pub duration_ms: u32,
    pub viseme: LipSyncViseme,
    pub weight_permille: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeLineSpec {
    pub line_key: String,
    pub scene_id: String,
    pub speaker_id: Option<String>,
    pub default_subtitle_key: String,
    pub require_voiceover: bool,
    pub require_subtitle: bool,
}

impl NarrativeLineSpec {
    pub fn new(
        line_key: impl Into<String>,
        scene_id: impl Into<String>,
        default_subtitle_key: impl Into<String>,
    ) -> Result<Self, NarrativeMediaError> {
        let line_key = validate_narrative_line_key(&line_key.into())?;
        let scene_id = validate_narrative_scene_id(&scene_id.into())?;
        let default_subtitle_key = validate_narrative_subtitle_key(&default_subtitle_key.into())?;
        Ok(Self {
            line_key,
            scene_id,
            speaker_id: None,
            default_subtitle_key,
            require_voiceover: true,
            require_subtitle: true,
        })
    }

    #[must_use]
    pub fn with_speaker_id(mut self, speaker_id: impl Into<String>) -> Self {
        let trimmed = speaker_id.into().trim().to_owned();
        self.speaker_id = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    #[must_use]
    pub const fn with_requirements(
        mut self,
        require_voiceover: bool,
        require_subtitle: bool,
    ) -> Self {
        self.require_voiceover = require_voiceover;
        self.require_subtitle = require_subtitle;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaBindingEntry {
    pub line_key: String,
    pub locale_tag: String,
    pub origin: MountLayerOrigin,
    pub voiceover_audio_path: Option<String>,
    pub voiceover_blake3_hex: Option<String>,
    pub voiceover_byte_size: u64,
    pub voiceover_duration_ms: u32,
    pub subtitle_key: Option<String>,
    pub subtitle_cues: Vec<SubtitleCue>,
    pub lip_sync_cues: Vec<LipSyncCue>,
}

impl NarrativeMediaBindingEntry {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        line_key: impl Into<String>,
        locale_tag: impl Into<String>,
        origin: MountLayerOrigin,
        voiceover_audio_path: Option<String>,
        voiceover_blake3_hex: Option<String>,
        voiceover_byte_size: u64,
        voiceover_duration_ms: u32,
        subtitle_key: Option<String>,
        subtitle_cues: Vec<SubtitleCue>,
        lip_sync_cues: Vec<LipSyncCue>,
    ) -> Result<Self, NarrativeMediaError> {
        let line_key = validate_narrative_line_key(&line_key.into())?;
        let locale_tag = normalize_narrative_locale(&locale_tag.into())?;
        validate_mount_origin(&origin)?;

        let normalized_audio_path = match voiceover_audio_path {
            Some(raw) => Some(validate_narrative_virtual_path(&raw)?),
            None => None,
        };
        let normalized_digest = match (&normalized_audio_path, voiceover_blake3_hex) {
            (Some(_), Some(digest)) => {
                if !is_valid_hex_digest(&digest) {
                    return Err(NarrativeMediaError::InvalidDigestHex { digest_hex: digest });
                }
                Some(digest)
            }
            (Some(_), None) => {
                return Err(NarrativeMediaError::InvalidAudioBinding {
                    line_key,
                    locale_tag,
                    reason: String::from(
                        "voiceover_blake3_hex is required when voiceover_audio_path is set",
                    ),
                });
            }
            (None, Some(_)) => {
                return Err(NarrativeMediaError::InvalidAudioBinding {
                    line_key,
                    locale_tag,
                    reason: String::from(
                        "voiceover_blake3_hex must be None when voiceover_audio_path is None",
                    ),
                });
            }
            (None, None) => None,
        };

        let normalized_subtitle_key = match subtitle_key {
            Some(raw) => Some(validate_narrative_subtitle_key(&raw)?),
            None => None,
        };

        let mut normalized_subtitle_cues = Vec::with_capacity(subtitle_cues.len());
        for cue in subtitle_cues {
            let cue_key = validate_narrative_subtitle_key(&cue.subtitle_key)?;
            normalized_subtitle_cues.push(SubtitleCue {
                start_ms: cue.start_ms,
                end_ms: cue.end_ms,
                subtitle_key: cue_key,
            });
        }

        Ok(Self {
            line_key,
            locale_tag,
            origin,
            voiceover_audio_path: normalized_audio_path,
            voiceover_blake3_hex: normalized_digest,
            voiceover_byte_size,
            voiceover_duration_ms,
            subtitle_key: normalized_subtitle_key,
            subtitle_cues: normalized_subtitle_cues,
            lip_sync_cues,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaLayerConflict {
    pub line_key: String,
    pub locale_tag: String,
    pub winner: MountLayerOrigin,
    pub same_priority_contenders: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaSlot {
    pub active: NarrativeMediaBindingEntry,
    pub override_chain: Vec<NarrativeMediaBindingEntry>,
    pub same_priority_conflict: Option<NarrativeMediaLayerConflict>,
}

impl NarrativeMediaSlot {
    #[must_use]
    pub const fn override_count(&self) -> usize {
        self.override_chain.len()
    }

    #[must_use]
    pub const fn has_same_priority_conflict(&self) -> bool {
        self.same_priority_conflict.is_some()
    }

    fn iter_layers_desc(&self) -> impl Iterator<Item = &NarrativeMediaBindingEntry> {
        std::iter::once(&self.active).chain(self.override_chain.iter())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaBundleManifest {
    pub schema_version: u32,
    pub default_locale: String,
    pub known_audio_assets: BTreeSet<String>,
    pub lines: BTreeMap<String, NarrativeLineSpec>,
    pub bindings: BTreeMap<String, BTreeMap<String, NarrativeMediaSlot>>,
    #[serde(with = "hex32_serde")]
    pub manifest_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct NarrativeMediaBundleBuilder {
    default_locale: String,
    known_audio_assets: Vec<String>,
    lines: Vec<NarrativeLineSpec>,
    bindings: Vec<NarrativeMediaBindingEntry>,
}

impl Default for NarrativeMediaBundleBuilder {
    fn default() -> Self {
        Self {
            default_locale: String::from(DEFAULT_FALLBACK_LOCALE),
            known_audio_assets: Vec::new(),
            lines: Vec::new(),
            bindings: Vec::new(),
        }
    }
}

impl NarrativeMediaBundleBuilder {
    #[must_use]
    pub fn with_default_locale(mut self, locale: impl Into<String>) -> Self {
        self.default_locale = locale.into();
        self
    }

    #[must_use]
    pub fn register_known_audio_asset(mut self, audio_path: impl Into<String>) -> Self {
        self.known_audio_assets.push(audio_path.into());
        self
    }

    #[must_use]
    pub fn register_known_audio_assets<I, S>(mut self, audio_paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for path in audio_paths {
            self.known_audio_assets.push(path.into());
        }
        self
    }

    #[must_use]
    pub fn register_line(mut self, spec: NarrativeLineSpec) -> Self {
        self.lines.push(spec);
        self
    }

    #[must_use]
    pub fn register_lines<I>(mut self, specs: I) -> Self
    where
        I: IntoIterator<Item = NarrativeLineSpec>,
    {
        self.lines.extend(specs);
        self
    }

    #[must_use]
    pub fn add_binding(mut self, entry: NarrativeMediaBindingEntry) -> Self {
        self.bindings.push(entry);
        self
    }

    #[must_use]
    pub fn add_bindings<I>(mut self, entries: I) -> Self
    where
        I: IntoIterator<Item = NarrativeMediaBindingEntry>,
    {
        self.bindings.extend(entries);
        self
    }

    pub fn build(self) -> Result<NarrativeMediaBundleManifest, NarrativeMediaError> {
        let default_locale = normalize_narrative_locale(&self.default_locale)?;

        let mut known_audio_assets = BTreeSet::new();
        for raw_path in self.known_audio_assets {
            let normalized = validate_narrative_virtual_path(&raw_path)?;
            known_audio_assets.insert(normalized);
        }

        let mut lines = BTreeMap::new();
        for spec in self.lines {
            let line_key = validate_narrative_line_key(&spec.line_key)?;
            let scene_id = validate_narrative_scene_id(&spec.scene_id)?;
            let default_subtitle_key = validate_narrative_subtitle_key(&spec.default_subtitle_key)?;
            let speaker_id = spec
                .speaker_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let canonical_spec = NarrativeLineSpec {
                line_key: line_key.clone(),
                scene_id,
                speaker_id,
                default_subtitle_key,
                require_voiceover: spec.require_voiceover,
                require_subtitle: spec.require_subtitle,
            };
            if lines.insert(line_key.clone(), canonical_spec).is_some() {
                return Err(NarrativeMediaError::DuplicateLineSpec { line_key });
            }
        }

        let mut grouped: BTreeMap<String, BTreeMap<String, Vec<NarrativeMediaBindingEntry>>> =
            BTreeMap::new();
        for entry in self.bindings {
            let canonical_entry = NarrativeMediaBindingEntry::new(
                entry.line_key,
                entry.locale_tag,
                entry.origin,
                entry.voiceover_audio_path,
                entry.voiceover_blake3_hex,
                entry.voiceover_byte_size,
                entry.voiceover_duration_ms,
                entry.subtitle_key,
                entry.subtitle_cues,
                entry.lip_sync_cues,
            )?;
            grouped
                .entry(canonical_entry.line_key.clone())
                .or_default()
                .entry(canonical_entry.locale_tag.clone())
                .or_default()
                .push(canonical_entry);
        }

        let mut bindings: BTreeMap<String, BTreeMap<String, NarrativeMediaSlot>> = BTreeMap::new();
        for (line_key, locales) in grouped {
            let mut slot_map = BTreeMap::new();
            for (locale_tag, mut entries) in locales {
                entries.sort_by(|a, b| {
                    layer_precedence_key(&b.origin)
                        .cmp(&layer_precedence_key(&a.origin))
                        .then_with(|| a.origin.mount_id.cmp(&b.origin.mount_id))
                });

                let mut seen_mounts = BTreeSet::new();
                for entry in &entries {
                    if !seen_mounts.insert(entry.origin.mount_id.clone()) {
                        return Err(NarrativeMediaError::DuplicateBindingEntry {
                            line_key: line_key.clone(),
                            locale_tag: locale_tag.clone(),
                            mount_id: entry.origin.mount_id.clone(),
                        });
                    }
                }

                let active = entries.remove(0);
                let top_key = layer_precedence_key(&active.origin);
                let mut contenders = vec![active.origin.mount_id.clone()];
                for shadowed in &entries {
                    if layer_precedence_key(&shadowed.origin) == top_key {
                        contenders.push(shadowed.origin.mount_id.clone());
                    }
                }
                let same_priority_conflict = if contenders.len() > 1 {
                    Some(NarrativeMediaLayerConflict {
                        line_key: line_key.clone(),
                        locale_tag: locale_tag.clone(),
                        winner: active.origin.clone(),
                        same_priority_contenders: contenders,
                    })
                } else {
                    None
                };

                slot_map.insert(
                    locale_tag,
                    NarrativeMediaSlot {
                        active,
                        override_chain: entries,
                        same_priority_conflict,
                    },
                );
            }
            bindings.insert(line_key, slot_map);
        }

        let mut manifest = NarrativeMediaBundleManifest {
            schema_version: NARRATIVE_MEDIA_BUNDLE_SCHEMA_VERSION,
            default_locale,
            known_audio_assets,
            lines,
            bindings,
            manifest_digest_blake3: [0_u8; 32],
        };
        let mut scratch = Vec::with_capacity(512);
        manifest.manifest_digest_blake3 = manifest.compute_digest_blake3_into(&mut scratch);
        Ok(manifest)
    }
}

impl NarrativeMediaBundleManifest {
    #[must_use]
    pub fn builder() -> NarrativeMediaBundleBuilder {
        NarrativeMediaBundleBuilder::default()
    }

    #[must_use]
    pub fn manifest_digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.manifest_digest_blake3, &mut out);
        out
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.manifest_digest_blake3
    }

    pub fn slot(
        &self,
        line_key: &str,
        locale_tag: &str,
    ) -> Result<Option<&NarrativeMediaSlot>, NarrativeMediaError> {
        let normalized_line = validate_narrative_line_key(line_key)?;
        let normalized_locale = normalize_narrative_locale(locale_tag)?;
        Ok(self
            .bindings
            .get(&normalized_line)
            .and_then(|locales| locales.get(&normalized_locale)))
    }

    #[must_use]
    pub fn same_priority_conflicts(&self) -> Vec<&NarrativeMediaLayerConflict> {
        let mut out = Vec::new();
        for locales in self.bindings.values() {
            for slot in locales.values() {
                if let Some(conflict) = &slot.same_priority_conflict {
                    out.push(conflict);
                }
            }
        }
        out
    }

    #[must_use]
    pub fn line_keys_for_scene(&self, scene_id: &str) -> Vec<String> {
        let trimmed = scene_id.trim();
        self.lines
            .values()
            .filter(|spec| spec.scene_id == trimmed)
            .map(|spec| spec.line_key.clone())
            .collect()
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, NarrativeMediaError> {
        if raw.len() > MAX_NARRATIVE_MEDIA_BUNDLE_BYTES {
            return Err(NarrativeMediaError::SizeLimitExceeded {
                bytes: raw.len(),
                max_bytes: MAX_NARRATIVE_MEDIA_BUNDLE_BYTES,
            });
        }
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| NarrativeMediaError::Deserialize {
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

    pub fn from_json_str(raw: &str) -> Result<Self, NarrativeMediaError> {
        if raw.len() > MAX_NARRATIVE_MEDIA_BUNDLE_BYTES {
            return Err(NarrativeMediaError::SizeLimitExceeded {
                bytes: raw.len(),
                max_bytes: MAX_NARRATIVE_MEDIA_BUNDLE_BYTES,
            });
        }
        let value = parse_json_str(raw).map_err(|message| NarrativeMediaError::Deserialize {
            format: "JSON",
            message,
        })?;
        let parsed =
            decode_manifest_json(&value).map_err(|message| NarrativeMediaError::Deserialize {
                format: "JSON",
                message,
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    fn validate_integrity(&self) -> Result<(), NarrativeMediaError> {
        if self.schema_version != NARRATIVE_MEDIA_BUNDLE_SCHEMA_VERSION {
            return Err(NarrativeMediaError::UnsupportedSchemaVersion {
                expected: NARRATIVE_MEDIA_BUNDLE_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }

        let normalized_default = normalize_narrative_locale(&self.default_locale)?;
        if normalized_default != self.default_locale {
            return Err(NarrativeMediaError::InvalidLocale {
                locale: self.default_locale.clone(),
                reason: format!("expected canonical locale `{normalized_default}`"),
            });
        }

        for path in &self.known_audio_assets {
            let normalized = validate_narrative_virtual_path(path)?;
            if normalized != *path {
                return Err(NarrativeMediaError::InvalidVirtualPath {
                    raw_path: path.clone(),
                    reason: format!("expected normalized path `{normalized}`"),
                });
            }
        }

        for (line_key, spec) in &self.lines {
            let normalized_key = validate_narrative_line_key(line_key)?;
            if normalized_key != *line_key || spec.line_key != *line_key {
                return Err(NarrativeMediaError::NonCanonicalOrder {
                    message: format!("line spec key `{line_key}` mismatches spec.line_key"),
                });
            }
            let normalized_scene = validate_narrative_scene_id(&spec.scene_id)?;
            if normalized_scene != spec.scene_id {
                return Err(NarrativeMediaError::InvalidSceneId {
                    scene_id: spec.scene_id.clone(),
                    reason: format!("expected canonical scene id `{normalized_scene}`"),
                });
            }
            let normalized_sub = validate_narrative_subtitle_key(&spec.default_subtitle_key)?;
            if normalized_sub != spec.default_subtitle_key {
                return Err(NarrativeMediaError::InvalidSubtitleKey {
                    subtitle_key: spec.default_subtitle_key.clone(),
                    reason: format!("expected canonical subtitle key `{normalized_sub}`"),
                });
            }
        }

        for (line_key, locales) in &self.bindings {
            let normalized_line = validate_narrative_line_key(line_key)?;
            if normalized_line != *line_key {
                return Err(NarrativeMediaError::InvalidLineKey {
                    line_key: line_key.clone(),
                    reason: format!("expected canonical line key `{normalized_line}`"),
                });
            }
            for (locale_tag, slot) in locales {
                let normalized_locale = normalize_narrative_locale(locale_tag)?;
                if normalized_locale != *locale_tag {
                    return Err(NarrativeMediaError::InvalidLocale {
                        locale: locale_tag.clone(),
                        reason: format!("expected canonical locale `{normalized_locale}`"),
                    });
                }
                validate_binding_entry_fields(&slot.active, line_key, locale_tag)?;
                let mut seen_mounts = BTreeSet::new();
                seen_mounts.insert(slot.active.origin.mount_id.clone());
                for shadowed in &slot.override_chain {
                    validate_binding_entry_fields(shadowed, line_key, locale_tag)?;
                    if !seen_mounts.insert(shadowed.origin.mount_id.clone()) {
                        return Err(NarrativeMediaError::DuplicateBindingEntry {
                            line_key: line_key.clone(),
                            locale_tag: locale_tag.clone(),
                            mount_id: shadowed.origin.mount_id.clone(),
                        });
                    }
                }
                let chain: Vec<&NarrativeMediaBindingEntry> = slot.iter_layers_desc().collect();
                for pair in chain.windows(2) {
                    let cmp = layer_precedence_key(&pair[1].origin)
                        .cmp(&layer_precedence_key(&pair[0].origin))
                        .then_with(|| pair[0].origin.mount_id.cmp(&pair[1].origin.mount_id));
                    if cmp.is_gt() {
                        return Err(NarrativeMediaError::NonCanonicalOrder {
                            message: format!(
                                "override_chain for `{line_key}`[{locale_tag}] is not in descending priority order"
                            ),
                        });
                    }
                }
            }
        }

        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.manifest_digest_blake3 {
            let mut expected_hex = String::with_capacity(64);
            let mut actual_hex = String::with_capacity(64);
            encode_lower_hex_into(&self.manifest_digest_blake3, &mut expected_hex);
            encode_lower_hex_into(&computed, &mut actual_hex);
            return Err(NarrativeMediaError::SelfDigestMismatch {
                subject: "narrative media manifest",
                expected_hex,
                actual_hex,
            });
        }
        Ok(())
    }

    fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        scratch.extend_from_slice(NARRATIVE_MEDIA_MANIFEST_DIGEST_DOMAIN);
        encode_u32(scratch, self.schema_version);
        encode_str(scratch, &self.default_locale);

        encode_len(scratch, self.known_audio_assets.len());
        for path in &self.known_audio_assets {
            encode_str(scratch, path);
        }

        encode_len(scratch, self.lines.len());
        for (line_key, spec) in &self.lines {
            encode_str(scratch, line_key);
            encode_str(scratch, &spec.scene_id);
            encode_opt_str(scratch, spec.speaker_id.as_deref());
            encode_str(scratch, &spec.default_subtitle_key);
            scratch.push(u8::from(spec.require_voiceover));
            scratch.push(u8::from(spec.require_subtitle));
        }

        encode_len(scratch, self.bindings.len());
        for (line_key, locales) in &self.bindings {
            encode_str(scratch, line_key);
            encode_len(scratch, locales.len());
            for (locale_tag, slot) in locales {
                encode_str(scratch, locale_tag);
                encode_narrative_slot(scratch, slot);
            }
        }

        *blake3::hash(scratch).as_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedNarrativeLine {
    pub line_key: String,
    pub scene_id: Option<String>,
    pub speaker_id: Option<String>,
    pub requested_chain: Vec<String>,
    pub voiceover_audio_path: Option<String>,
    pub voiceover_blake3_hex: Option<String>,
    pub voiceover_byte_size: u64,
    pub voiceover_duration_ms: u32,
    pub voiceover_matched_locale: Option<String>,
    pub voiceover_origin: Option<MountLayerOrigin>,
    pub voiceover_fallback_depth: Option<usize>,
    pub voiceover_hit_default_locale: bool,
    pub subtitle_key: Option<String>,
    pub subtitle_matched_locale: Option<String>,
    pub subtitle_origin: Option<MountLayerOrigin>,
    pub subtitle_fallback_depth: Option<usize>,
    pub subtitle_hit_default_locale: bool,
    pub subtitle_used_spec_default: bool,
    pub subtitle_cues: Vec<SubtitleCue>,
    pub lip_sync_cues: Vec<LipSyncCue>,
    pub override_count: usize,
    #[serde(with = "hex32_serde")]
    pub resolution_digest_blake3: [u8; 32],
}

impl ResolvedNarrativeLine {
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
        scratch.extend_from_slice(NARRATIVE_MEDIA_RESOLUTION_DIGEST_DOMAIN);
        encode_str(scratch, &self.line_key);
        encode_opt_str(scratch, self.scene_id.as_deref());
        encode_opt_str(scratch, self.speaker_id.as_deref());
        encode_len(scratch, self.requested_chain.len());
        for loc in &self.requested_chain {
            encode_str(scratch, loc);
        }
        encode_opt_str(scratch, self.voiceover_audio_path.as_deref());
        encode_opt_str(scratch, self.voiceover_blake3_hex.as_deref());
        encode_u64(scratch, self.voiceover_byte_size);
        encode_u32(scratch, self.voiceover_duration_ms);
        encode_opt_str(scratch, self.voiceover_matched_locale.as_deref());
        encode_opt_mount_origin(scratch, self.voiceover_origin.as_ref());
        encode_opt_usize(scratch, self.voiceover_fallback_depth);
        scratch.push(u8::from(self.voiceover_hit_default_locale));

        encode_opt_str(scratch, self.subtitle_key.as_deref());
        encode_opt_str(scratch, self.subtitle_matched_locale.as_deref());
        encode_opt_mount_origin(scratch, self.subtitle_origin.as_ref());
        encode_opt_usize(scratch, self.subtitle_fallback_depth);
        scratch.push(u8::from(self.subtitle_hit_default_locale));
        scratch.push(u8::from(self.subtitle_used_spec_default));

        encode_subtitle_cues(scratch, &self.subtitle_cues);
        encode_lip_sync_cues(scratch, &self.lip_sync_cues);
        encode_len(scratch, self.override_count);
        *blake3::hash(scratch).as_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeAuditOptions {
    pub target_locales: Vec<String>,
    pub policy: NarrativeFallbackPolicy,
    pub treat_default_fallback_as_error: bool,
    pub treat_same_priority_conflict_as_error: bool,
}

impl Default for NarrativeAuditOptions {
    fn default() -> Self {
        Self {
            target_locales: Vec::new(),
            policy: NarrativeFallbackPolicy::AllowFallback,
            treat_default_fallback_as_error: false,
            treat_same_priority_conflict_as_error: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeAuditFinding {
    pub severity: NarrativeAuditSeverity,
    pub kind: NarrativeAuditFindingKind,
    pub line_key: Option<String>,
    pub locale_tag: Option<String>,
    pub asset_path: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeLocaleCoverage {
    pub locale_tag: String,
    pub total_lines: usize,
    pub voiceover_exact_hits: usize,
    pub voiceover_fallbacks: usize,
    pub voiceover_missing: usize,
    pub subtitle_exact_hits: usize,
    pub subtitle_fallbacks: usize,
    pub subtitle_missing: usize,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeAuditSeveritySummary {
    pub info_count: usize,
    pub warning_count: usize,
    pub error_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaAuditReport {
    pub schema_version: u32,
    #[serde(with = "hex32_serde")]
    pub manifest_digest_blake3: [u8; 32],
    pub default_locale: String,
    pub audited_locales: Vec<String>,
    pub registered_line_count: usize,
    pub unregistered_line_binding_count: usize,
    pub orphan_audio_asset_count: usize,
    pub same_priority_conflict_count: usize,
    pub timecode_error_count: usize,
    pub locale_coverage: BTreeMap<String, NarrativeLocaleCoverage>,
    pub severity_summary: NarrativeAuditSeveritySummary,
    pub findings: Vec<NarrativeAuditFinding>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl NarrativeMediaAuditReport {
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

    pub fn from_ron_str(raw: &str) -> Result<Self, NarrativeMediaError> {
        if raw.len() > MAX_NARRATIVE_MEDIA_BUNDLE_BYTES {
            return Err(NarrativeMediaError::SizeLimitExceeded {
                bytes: raw.len(),
                max_bytes: MAX_NARRATIVE_MEDIA_BUNDLE_BYTES,
            });
        }
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| NarrativeMediaError::Deserialize {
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

    pub fn from_json_str(raw: &str) -> Result<Self, NarrativeMediaError> {
        if raw.len() > MAX_NARRATIVE_MEDIA_BUNDLE_BYTES {
            return Err(NarrativeMediaError::SizeLimitExceeded {
                bytes: raw.len(),
                max_bytes: MAX_NARRATIVE_MEDIA_BUNDLE_BYTES,
            });
        }
        let value = parse_json_str(raw).map_err(|message| NarrativeMediaError::Deserialize {
            format: "JSON",
            message,
        })?;
        let parsed = decode_audit_report_json(&value).map_err(|message| {
            NarrativeMediaError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    fn validate_integrity(&self) -> Result<(), NarrativeMediaError> {
        if self.schema_version != NARRATIVE_MEDIA_BUNDLE_SCHEMA_VERSION {
            return Err(NarrativeMediaError::UnsupportedSchemaVersion {
                expected: NARRATIVE_MEDIA_BUNDLE_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        let normalized_default = normalize_narrative_locale(&self.default_locale)?;
        if normalized_default != self.default_locale {
            return Err(NarrativeMediaError::InvalidLocale {
                locale: self.default_locale.clone(),
                reason: format!("expected canonical locale `{normalized_default}`"),
            });
        }
        for pair in self.audited_locales.windows(2) {
            if pair[0] >= pair[1] {
                return Err(NarrativeMediaError::NonCanonicalOrder {
                    message: String::from(
                        "audited_locales must be strictly sorted without duplicates",
                    ),
                });
            }
        }
        for pair in self.findings.windows(2) {
            if pair[0] > pair[1] {
                return Err(NarrativeMediaError::NonCanonicalOrder {
                    message: String::from("audit findings must be in canonical sorted order"),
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
            return Err(NarrativeMediaError::SelfDigestMismatch {
                subject: "narrative media audit report",
                expected_hex,
                actual_hex,
            });
        }
        Ok(())
    }

    fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        scratch.extend_from_slice(NARRATIVE_MEDIA_AUDIT_DIGEST_DOMAIN);
        encode_u32(scratch, self.schema_version);
        scratch.extend_from_slice(&self.manifest_digest_blake3);
        encode_str(scratch, &self.default_locale);

        encode_len(scratch, self.audited_locales.len());
        for loc in &self.audited_locales {
            encode_str(scratch, loc);
        }

        encode_len(scratch, self.registered_line_count);
        encode_len(scratch, self.unregistered_line_binding_count);
        encode_len(scratch, self.orphan_audio_asset_count);
        encode_len(scratch, self.same_priority_conflict_count);
        encode_len(scratch, self.timecode_error_count);

        encode_len(scratch, self.locale_coverage.len());
        for (locale, cov) in &self.locale_coverage {
            encode_str(scratch, locale);
            encode_str(scratch, &cov.locale_tag);
            encode_len(scratch, cov.total_lines);
            encode_len(scratch, cov.voiceover_exact_hits);
            encode_len(scratch, cov.voiceover_fallbacks);
            encode_len(scratch, cov.voiceover_missing);
            encode_len(scratch, cov.subtitle_exact_hits);
            encode_len(scratch, cov.subtitle_fallbacks);
            encode_len(scratch, cov.subtitle_missing);
        }

        encode_len(scratch, self.severity_summary.info_count);
        encode_len(scratch, self.severity_summary.warning_count);
        encode_len(scratch, self.severity_summary.error_count);

        encode_len(scratch, self.findings.len());
        for finding in &self.findings {
            scratch.push(finding.severity.digest_tag());
            scratch.push(finding.kind.digest_tag());
            encode_opt_str(scratch, finding.line_key.as_deref());
            encode_opt_str(scratch, finding.locale_tag.as_deref());
            encode_opt_str(scratch, finding.asset_path.as_deref());
            encode_str(scratch, &finding.detail);
        }

        *blake3::hash(scratch).as_bytes()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct NarrativeMediaResolver<'a> {
    manifest: &'a NarrativeMediaBundleManifest,
}

impl<'a> NarrativeMediaResolver<'a> {
    #[must_use]
    pub const fn new(manifest: &'a NarrativeMediaBundleManifest) -> Self {
        Self { manifest }
    }

    pub fn resolve_line(
        &self,
        line_key: &str,
        fallback_chain: &[&str],
        policy: NarrativeFallbackPolicy,
    ) -> Result<ResolvedNarrativeLine, NarrativeMediaError> {
        let normalized_line = validate_narrative_line_key(line_key)?;
        if fallback_chain.is_empty() {
            return Err(NarrativeMediaError::EmptyFallbackChain);
        }

        let mut normalized_chain = Vec::with_capacity(fallback_chain.len());
        for raw_locale in fallback_chain {
            let norm = normalize_narrative_locale(raw_locale)?;
            if !normalized_chain.contains(&norm) {
                normalized_chain.push(norm);
            }
        }

        let requested_lang = primary_language_subtag(&normalized_chain[0]);
        let spec = self.manifest.lines.get(&normalized_line);

        let mut matched_any_slot = false;
        let mut override_count = 0usize;

        let mut vo_hit: Option<(usize, String, &NarrativeMediaBindingEntry)> = None;
        let mut sub_hit: Option<(usize, String, &NarrativeMediaBindingEntry)> = None;

        if let Some(locales) = self.manifest.bindings.get(&normalized_line) {
            for (depth, candidate) in normalized_chain.iter().enumerate() {
                if !locale_allowed_by_policy(depth, candidate, requested_lang, policy) {
                    continue;
                }
                if let Some(slot) = locales.get(candidate) {
                    if !matched_any_slot {
                        matched_any_slot = true;
                        override_count = slot.override_count();
                    }
                    if vo_hit.is_none()
                        && let Some(entry) = slot
                            .iter_layers_desc()
                            .find(|e| e.voiceover_audio_path.is_some())
                    {
                        vo_hit = Some((depth, candidate.clone(), entry));
                    }
                    if sub_hit.is_none()
                        && let Some(entry) = slot
                            .iter_layers_desc()
                            .find(|e| e.subtitle_key.is_some() || !e.subtitle_cues.is_empty())
                    {
                        sub_hit = Some((depth, candidate.clone(), entry));
                    }
                    if vo_hit.is_some() && sub_hit.is_some() {
                        break;
                    }
                }
            }
        }

        if !matched_any_slot {
            return Err(NarrativeMediaError::BindingNotFound {
                line_key: normalized_line,
                attempted_locales: normalized_chain,
                policy,
            });
        }

        let (
            voiceover_audio_path,
            voiceover_blake3_hex,
            voiceover_byte_size,
            voiceover_duration_ms,
            voiceover_matched_locale,
            voiceover_origin,
            voiceover_fallback_depth,
            voiceover_hit_default_locale,
            lip_sync_cues,
        ) = match vo_hit {
            Some((depth, matched_locale, entry)) => {
                let hit_default = depth > 0 && matched_locale == self.manifest.default_locale;
                (
                    entry.voiceover_audio_path.clone(),
                    entry.voiceover_blake3_hex.clone(),
                    entry.voiceover_byte_size,
                    entry.voiceover_duration_ms,
                    Some(matched_locale),
                    Some(entry.origin.clone()),
                    Some(depth),
                    hit_default,
                    entry.lip_sync_cues.clone(),
                )
            }
            None => (None, None, 0, 0, None, None, None, false, Vec::new()),
        };

        let (
            subtitle_key,
            subtitle_matched_locale,
            subtitle_origin,
            subtitle_fallback_depth,
            subtitle_hit_default_locale,
            subtitle_used_spec_default,
            subtitle_cues,
        ) = match sub_hit {
            Some((depth, matched_locale, entry)) => {
                let hit_default = depth > 0 && matched_locale == self.manifest.default_locale;
                let resolved_key = entry
                    .subtitle_key
                    .clone()
                    .or_else(|| spec.map(|s| s.default_subtitle_key.clone()));
                let used_spec_default = entry.subtitle_key.is_none() && resolved_key.is_some();
                (
                    resolved_key,
                    Some(matched_locale),
                    Some(entry.origin.clone()),
                    Some(depth),
                    hit_default,
                    used_spec_default,
                    entry.subtitle_cues.clone(),
                )
            }
            None => match spec {
                Some(line_spec) => (
                    Some(line_spec.default_subtitle_key.clone()),
                    None,
                    None,
                    None,
                    false,
                    true,
                    Vec::new(),
                ),
                None => (None, None, None, None, false, false, Vec::new()),
            },
        };

        let mut resolved = ResolvedNarrativeLine {
            line_key: normalized_line,
            scene_id: spec.map(|s| s.scene_id.clone()),
            speaker_id: spec.and_then(|s| s.speaker_id.clone()),
            requested_chain: normalized_chain,
            voiceover_audio_path,
            voiceover_blake3_hex,
            voiceover_byte_size,
            voiceover_duration_ms,
            voiceover_matched_locale,
            voiceover_origin,
            voiceover_fallback_depth,
            voiceover_hit_default_locale,
            subtitle_key,
            subtitle_matched_locale,
            subtitle_origin,
            subtitle_fallback_depth,
            subtitle_hit_default_locale,
            subtitle_used_spec_default,
            subtitle_cues,
            lip_sync_cues,
            override_count,
            resolution_digest_blake3: [0_u8; 32],
        };
        let mut scratch = Vec::with_capacity(256);
        resolved.resolution_digest_blake3 = resolved.compute_digest_blake3_into(&mut scratch);
        Ok(resolved)
    }

    pub fn resolve_line_for_locale(
        &self,
        line_key: &str,
        locale: &str,
        policy: NarrativeFallbackPolicy,
    ) -> Result<ResolvedNarrativeLine, NarrativeMediaError> {
        let chain =
            build_locale_fallback_chain(locale, &self.manifest.default_locale).map_err(|err| {
                NarrativeMediaError::InvalidLocale {
                    locale: locale.to_owned(),
                    reason: err.to_string(),
                }
            })?;
        let refs: Vec<&str> = chain.iter().map(String::as_str).collect();
        self.resolve_line(line_key, &refs, policy)
    }

    pub fn resolve_scene_for_locale(
        &self,
        scene_id: &str,
        locale: &str,
        policy: NarrativeFallbackPolicy,
    ) -> Result<
        BTreeMap<String, Result<ResolvedNarrativeLine, NarrativeMediaError>>,
        NarrativeMediaError,
    > {
        let normalized_scene = validate_narrative_scene_id(scene_id)?;
        let chain =
            build_locale_fallback_chain(locale, &self.manifest.default_locale).map_err(|err| {
                NarrativeMediaError::InvalidLocale {
                    locale: locale.to_owned(),
                    reason: err.to_string(),
                }
            })?;
        let refs: Vec<&str> = chain.iter().map(String::as_str).collect();
        let line_keys = self.manifest.line_keys_for_scene(&normalized_scene);
        let key_refs: Vec<&str> = line_keys.iter().map(String::as_str).collect();
        self.resolve_batch(&key_refs, &refs, policy)
    }

    pub fn resolve_batch(
        &self,
        line_keys: &[&str],
        fallback_chain: &[&str],
        policy: NarrativeFallbackPolicy,
    ) -> Result<
        BTreeMap<String, Result<ResolvedNarrativeLine, NarrativeMediaError>>,
        NarrativeMediaError,
    > {
        if fallback_chain.is_empty() {
            return Err(NarrativeMediaError::EmptyFallbackChain);
        }
        let mut results = BTreeMap::new();
        for raw_key in line_keys {
            let normalized = validate_narrative_line_key(raw_key)?;
            let outcome = self.resolve_line(&normalized, fallback_chain, policy);
            results.insert(normalized, outcome);
        }
        Ok(results)
    }

    pub fn audit(
        &self,
        options: &NarrativeAuditOptions,
    ) -> Result<NarrativeMediaAuditReport, NarrativeMediaError> {
        let mut audited_locales_set = BTreeSet::new();
        for raw_locale in &options.target_locales {
            audited_locales_set.insert(normalize_narrative_locale(raw_locale)?);
        }
        if audited_locales_set.is_empty() {
            audited_locales_set.insert(self.manifest.default_locale.clone());
            for locales in self.manifest.bindings.values() {
                for loc in locales.keys() {
                    audited_locales_set.insert(loc.clone());
                }
            }
        }
        let audited_locales: Vec<String> = audited_locales_set.into_iter().collect();

        let mut findings = Vec::new();
        let mut unregistered_line_binding_count = 0usize;
        let mut same_priority_conflict_count = 0usize;
        let mut timecode_error_count = 0usize;
        let mut referenced_audio_paths = BTreeSet::new();

        for (line_key, locales) in &self.manifest.bindings {
            if !self.manifest.lines.is_empty() && !self.manifest.lines.contains_key(line_key) {
                unregistered_line_binding_count += 1;
                let locale_list: Vec<&str> = locales.keys().map(String::as_str).collect();
                findings.push(NarrativeAuditFinding {
                    severity: NarrativeAuditSeverity::Warning,
                    kind: NarrativeAuditFindingKind::UnregisteredLineBinding,
                    line_key: Some(line_key.clone()),
                    locale_tag: None,
                    asset_path: None,
                    detail: format!(
                        "binding exists for unregistered line `{line_key}` in locales: {}",
                        locale_list.join(", ")
                    ),
                });
            }

            for (locale_tag, slot) in locales {
                if let Some(conflict) = &slot.same_priority_conflict {
                    same_priority_conflict_count += 1;
                    let severity = if options.treat_same_priority_conflict_as_error {
                        NarrativeAuditSeverity::Error
                    } else {
                        NarrativeAuditSeverity::Warning
                    };
                    findings.push(NarrativeAuditFinding {
                        severity,
                        kind: NarrativeAuditFindingKind::SamePriorityModConflict,
                        line_key: Some(line_key.clone()),
                        locale_tag: Some(locale_tag.clone()),
                        asset_path: slot.active.voiceover_audio_path.clone(),
                        detail: format!(
                            "same-priority contenders [{}]; winner `{}`",
                            conflict.same_priority_contenders.join(", "),
                            conflict.winner.mount_id
                        ),
                    });
                }

                for entry in slot.iter_layers_desc() {
                    if let Some(audio_path) = &entry.voiceover_audio_path {
                        referenced_audio_paths.insert(audio_path.clone());
                        if !self.manifest.known_audio_assets.is_empty()
                            && !self.manifest.known_audio_assets.contains(audio_path)
                        {
                            findings.push(NarrativeAuditFinding {
                                severity: NarrativeAuditSeverity::Error,
                                kind: NarrativeAuditFindingKind::MissingAudioAsset,
                                line_key: Some(line_key.clone()),
                                locale_tag: Some(locale_tag.clone()),
                                asset_path: Some(audio_path.clone()),
                                detail: format!(
                                    "mount `{}` references audio asset `{audio_path}` missing from known_audio_assets",
                                    entry.origin.mount_id
                                ),
                            });
                        }
                    }

                    let tc_findings = audit_entry_timecodes(entry);
                    timecode_error_count += tc_findings.len();
                    findings.extend(tc_findings);
                }
            }
        }

        let mut orphan_audio_asset_count = 0usize;
        for known_path in &self.manifest.known_audio_assets {
            if !referenced_audio_paths.contains(known_path) {
                orphan_audio_asset_count += 1;
                findings.push(NarrativeAuditFinding {
                    severity: NarrativeAuditSeverity::Warning,
                    kind: NarrativeAuditFindingKind::OrphanAudioAsset,
                    line_key: None,
                    locale_tag: None,
                    asset_path: Some(known_path.clone()),
                    detail: format!(
                        "audio asset `{known_path}` is registered in known_audio_assets but never referenced"
                    ),
                });
            }
        }

        let lines_to_audit: BTreeMap<String, (bool, bool)> = if self.manifest.lines.is_empty() {
            self.manifest
                .bindings
                .keys()
                .map(|k| (k.clone(), (true, true)))
                .collect()
        } else {
            self.manifest
                .lines
                .iter()
                .map(|(k, spec)| (k.clone(), (spec.require_voiceover, spec.require_subtitle)))
                .collect()
        };

        let mut locale_coverage = BTreeMap::new();
        for locale in &audited_locales {
            let mut total_lines = 0usize;
            let mut voiceover_exact_hits = 0usize;
            let mut voiceover_fallbacks = 0usize;
            let mut voiceover_missing = 0usize;
            let mut subtitle_exact_hits = 0usize;
            let mut subtitle_fallbacks = 0usize;
            let mut subtitle_missing = 0usize;

            for (line_key, &(require_vo, require_sub)) in &lines_to_audit {
                total_lines += 1;
                match self.resolve_line_for_locale(line_key, locale, options.policy) {
                    Ok(res) => {
                        if let Some(vo_depth) = res.voiceover_fallback_depth {
                            if vo_depth == 0 {
                                voiceover_exact_hits += 1;
                            } else {
                                voiceover_fallbacks += 1;
                                if res.voiceover_hit_default_locale
                                    && *locale != self.manifest.default_locale
                                {
                                    let severity = if options.treat_default_fallback_as_error {
                                        NarrativeAuditSeverity::Error
                                    } else {
                                        NarrativeAuditSeverity::Warning
                                    };
                                    findings.push(NarrativeAuditFinding {
                                        severity,
                                        kind: NarrativeAuditFindingKind::DefaultLocaleFallbackOnly,
                                        line_key: Some(line_key.clone()),
                                        locale_tag: Some(locale.clone()),
                                        asset_path: res.voiceover_audio_path.clone(),
                                        detail: format!(
                                            "voiceover fell back to default locale `{}`",
                                            self.manifest.default_locale
                                        ),
                                    });
                                }
                            }
                        } else if require_vo {
                            voiceover_missing += 1;
                            findings.push(NarrativeAuditFinding {
                                severity: NarrativeAuditSeverity::Error,
                                kind: NarrativeAuditFindingKind::MissingVoiceoverBinding,
                                line_key: Some(line_key.clone()),
                                locale_tag: Some(locale.clone()),
                                asset_path: None,
                                detail: format!(
                                    "missing required voiceover binding under policy {:?}",
                                    options.policy
                                ),
                            });
                        }

                        if let Some(sub_depth) = res.subtitle_fallback_depth {
                            if sub_depth == 0 && !res.subtitle_used_spec_default {
                                subtitle_exact_hits += 1;
                            } else {
                                subtitle_fallbacks += 1;
                                if res.subtitle_hit_default_locale
                                    && *locale != self.manifest.default_locale
                                {
                                    let severity = if options.treat_default_fallback_as_error {
                                        NarrativeAuditSeverity::Error
                                    } else {
                                        NarrativeAuditSeverity::Warning
                                    };
                                    findings.push(NarrativeAuditFinding {
                                        severity,
                                        kind: NarrativeAuditFindingKind::DefaultLocaleFallbackOnly,
                                        line_key: Some(line_key.clone()),
                                        locale_tag: Some(locale.clone()),
                                        asset_path: None,
                                        detail: format!(
                                            "subtitle fell back to default locale `{}`",
                                            self.manifest.default_locale
                                        ),
                                    });
                                }
                            }
                        } else if res.subtitle_used_spec_default {
                            subtitle_fallbacks += 1;
                        } else if require_sub {
                            subtitle_missing += 1;
                            findings.push(NarrativeAuditFinding {
                                severity: NarrativeAuditSeverity::Error,
                                kind: NarrativeAuditFindingKind::MissingSubtitleBinding,
                                line_key: Some(line_key.clone()),
                                locale_tag: Some(locale.clone()),
                                asset_path: None,
                                detail: format!(
                                    "missing required subtitle binding under policy {:?}",
                                    options.policy
                                ),
                            });
                        }
                    }
                    Err(_) => {
                        if require_vo {
                            voiceover_missing += 1;
                            findings.push(NarrativeAuditFinding {
                                severity: NarrativeAuditSeverity::Error,
                                kind: NarrativeAuditFindingKind::MissingVoiceoverBinding,
                                line_key: Some(line_key.clone()),
                                locale_tag: Some(locale.clone()),
                                asset_path: None,
                                detail: format!(
                                    "no narrative binding matched for voiceover under policy {:?}",
                                    options.policy
                                ),
                            });
                        }
                        if require_sub {
                            subtitle_missing += 1;
                            findings.push(NarrativeAuditFinding {
                                severity: NarrativeAuditSeverity::Error,
                                kind: NarrativeAuditFindingKind::MissingSubtitleBinding,
                                line_key: Some(line_key.clone()),
                                locale_tag: Some(locale.clone()),
                                asset_path: None,
                                detail: format!(
                                    "no narrative binding matched for subtitle under policy {:?}",
                                    options.policy
                                ),
                            });
                        }
                    }
                }
            }

            locale_coverage.insert(
                locale.clone(),
                NarrativeLocaleCoverage {
                    locale_tag: locale.clone(),
                    total_lines,
                    voiceover_exact_hits,
                    voiceover_fallbacks,
                    voiceover_missing,
                    subtitle_exact_hits,
                    subtitle_fallbacks,
                    subtitle_missing,
                },
            );
        }

        findings.sort();

        let mut severity_summary = NarrativeAuditSeveritySummary::default();
        for finding in &findings {
            match finding.severity {
                NarrativeAuditSeverity::Info => severity_summary.info_count += 1,
                NarrativeAuditSeverity::Warning => severity_summary.warning_count += 1,
                NarrativeAuditSeverity::Error => severity_summary.error_count += 1,
            }
        }

        let mut report = NarrativeMediaAuditReport {
            schema_version: NARRATIVE_MEDIA_BUNDLE_SCHEMA_VERSION,
            manifest_digest_blake3: self.manifest.manifest_digest_blake3,
            default_locale: self.manifest.default_locale.clone(),
            audited_locales,
            registered_line_count: self.manifest.lines.len(),
            unregistered_line_binding_count,
            orphan_audio_asset_count,
            same_priority_conflict_count,
            timecode_error_count,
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

pub fn validate_narrative_virtual_path(raw: &str) -> Result<String, NarrativeMediaError> {
    let normalized =
        normalize_virtual_path(raw).map_err(|err| NarrativeMediaError::InvalidVirtualPath {
            raw_path: raw.to_owned(),
            reason: err.to_string(),
        })?;
    if is_reserved_mod_path(&normalized) {
        return Err(NarrativeMediaError::ReservedPath { path: normalized });
    }
    Ok(normalized)
}

pub fn validate_narrative_line_key(raw: &str) -> Result<String, NarrativeMediaError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(NarrativeMediaError::InvalidLineKey {
            line_key: raw.to_owned(),
            reason: String::from("line_key must not be empty"),
        });
    }
    if trimmed.len() > MAX_NARRATIVE_KEY_LEN {
        return Err(NarrativeMediaError::InvalidLineKey {
            line_key: raw.to_owned(),
            reason: format!("line_key exceeds max length {MAX_NARRATIVE_KEY_LEN}"),
        });
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/'))
    {
        return Err(NarrativeMediaError::InvalidLineKey {
            line_key: raw.to_owned(),
            reason: String::from("line_key contains unsupported characters"),
        });
    }
    Ok(trimmed.to_owned())
}

pub fn validate_narrative_scene_id(raw: &str) -> Result<String, NarrativeMediaError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(NarrativeMediaError::InvalidSceneId {
            scene_id: raw.to_owned(),
            reason: String::from("scene_id must not be empty"),
        });
    }
    if trimmed.len() > MAX_NARRATIVE_KEY_LEN {
        return Err(NarrativeMediaError::InvalidSceneId {
            scene_id: raw.to_owned(),
            reason: format!("scene_id exceeds max length {MAX_NARRATIVE_KEY_LEN}"),
        });
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/'))
    {
        return Err(NarrativeMediaError::InvalidSceneId {
            scene_id: raw.to_owned(),
            reason: String::from("scene_id contains unsupported characters"),
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_narrative_subtitle_key(raw: &str) -> Result<String, NarrativeMediaError> {
    let trimmed = raw.trim();
    validate_i18n_key(trimmed).map_err(|err| NarrativeMediaError::InvalidSubtitleKey {
        subtitle_key: raw.to_owned(),
        reason: err.to_string(),
    })?;
    Ok(trimmed.to_owned())
}

fn normalize_narrative_locale(raw: &str) -> Result<String, NarrativeMediaError> {
    normalize_locale_tag(raw).map_err(|err| NarrativeMediaError::InvalidLocale {
        locale: raw.to_owned(),
        reason: err.to_string(),
    })
}

fn validate_mount_origin(origin: &MountLayerOrigin) -> Result<(), NarrativeMediaError> {
    if origin.mount_id.is_empty() {
        return Err(NarrativeMediaError::InvalidMountId {
            mount_id: origin.mount_id.clone(),
            reason: String::from("mount_id must not be empty"),
        });
    }
    if origin.mount_id.len() > MAX_NARRATIVE_MOUNT_ID_LEN {
        return Err(NarrativeMediaError::InvalidMountId {
            mount_id: origin.mount_id.clone(),
            reason: format!("mount_id exceeds max length {MAX_NARRATIVE_MOUNT_ID_LEN}"),
        });
    }
    if origin
        .mount_id
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(NarrativeMediaError::InvalidMountId {
            mount_id: origin.mount_id.clone(),
            reason: String::from("mount_id must not contain whitespace or control chars"),
        });
    }
    Ok(())
}

fn validate_binding_entry_fields(
    entry: &NarrativeMediaBindingEntry,
    expected_line_key: &str,
    expected_locale: &str,
) -> Result<(), NarrativeMediaError> {
    if entry.line_key != expected_line_key || entry.locale_tag != expected_locale {
        return Err(NarrativeMediaError::NonCanonicalOrder {
            message: format!(
                "binding key `{expected_line_key}`[{expected_locale}] mismatches entry `{}`[{}]",
                entry.line_key, entry.locale_tag
            ),
        });
    }
    validate_mount_origin(&entry.origin)?;
    match (&entry.voiceover_audio_path, &entry.voiceover_blake3_hex) {
        (Some(path), Some(digest)) => {
            let normalized = validate_narrative_virtual_path(path)?;
            if normalized != *path {
                return Err(NarrativeMediaError::InvalidVirtualPath {
                    raw_path: path.clone(),
                    reason: format!("expected normalized path `{normalized}`"),
                });
            }
            if !is_valid_hex_digest(digest) {
                return Err(NarrativeMediaError::InvalidDigestHex {
                    digest_hex: digest.clone(),
                });
            }
        }
        (Some(_), None) => {
            return Err(NarrativeMediaError::InvalidAudioBinding {
                line_key: entry.line_key.clone(),
                locale_tag: entry.locale_tag.clone(),
                reason: String::from(
                    "voiceover_blake3_hex is required when voiceover_audio_path is set",
                ),
            });
        }
        (None, Some(_)) => {
            return Err(NarrativeMediaError::InvalidAudioBinding {
                line_key: entry.line_key.clone(),
                locale_tag: entry.locale_tag.clone(),
                reason: String::from(
                    "voiceover_blake3_hex must be None when voiceover_audio_path is None",
                ),
            });
        }
        (None, None) => {}
    }
    if let Some(sub_key) = &entry.subtitle_key {
        let normalized = validate_narrative_subtitle_key(sub_key)?;
        if normalized != *sub_key {
            return Err(NarrativeMediaError::InvalidSubtitleKey {
                subtitle_key: sub_key.clone(),
                reason: format!("expected canonical subtitle key `{normalized}`"),
            });
        }
    }
    for cue in &entry.subtitle_cues {
        let normalized = validate_narrative_subtitle_key(&cue.subtitle_key)?;
        if normalized != cue.subtitle_key {
            return Err(NarrativeMediaError::InvalidSubtitleKey {
                subtitle_key: cue.subtitle_key.clone(),
                reason: format!("expected canonical subtitle key `{normalized}`"),
            });
        }
    }
    Ok(())
}

fn audit_entry_timecodes(entry: &NarrativeMediaBindingEntry) -> Vec<NarrativeAuditFinding> {
    let mut findings = Vec::new();
    let duration = entry.voiceover_duration_ms;

    let mut prev_sub_end: Option<u32> = None;
    for (idx, cue) in entry.subtitle_cues.iter().enumerate() {
        if cue.start_ms >= cue.end_ms {
            findings.push(NarrativeAuditFinding {
                severity: NarrativeAuditSeverity::Error,
                kind: NarrativeAuditFindingKind::InvalidCueRange,
                line_key: Some(entry.line_key.clone()),
                locale_tag: Some(entry.locale_tag.clone()),
                asset_path: entry.voiceover_audio_path.clone(),
                detail: format!(
                    "mount `{}` subtitle cue #{idx} has invalid range {}ms..{}ms",
                    entry.origin.mount_id, cue.start_ms, cue.end_ms
                ),
            });
        }
        if let Some(prev_end) = prev_sub_end
            && cue.start_ms < prev_end
        {
            findings.push(NarrativeAuditFinding {
                severity: NarrativeAuditSeverity::Error,
                kind: NarrativeAuditFindingKind::TimecodeNonMonotonic,
                line_key: Some(entry.line_key.clone()),
                locale_tag: Some(entry.locale_tag.clone()),
                asset_path: entry.voiceover_audio_path.clone(),
                detail: format!(
                    "mount `{}` subtitle cue #{idx} starts at {}ms before previous end {}ms",
                    entry.origin.mount_id, cue.start_ms, prev_end
                ),
            });
        }
        if duration == 0 || cue.end_ms > duration {
            findings.push(NarrativeAuditFinding {
                severity: NarrativeAuditSeverity::Error,
                kind: NarrativeAuditFindingKind::TimecodeOutOfBounds,
                line_key: Some(entry.line_key.clone()),
                locale_tag: Some(entry.locale_tag.clone()),
                asset_path: entry.voiceover_audio_path.clone(),
                detail: format!(
                    "mount `{}` subtitle cue #{idx} ends at {}ms exceeding voiceover duration {}ms",
                    entry.origin.mount_id, cue.end_ms, duration
                ),
            });
        }
        prev_sub_end = Some(cue.end_ms);
    }

    let mut prev_lip_at: Option<u32> = None;
    let mut prev_lip_end: Option<u32> = None;
    for (idx, cue) in entry.lip_sync_cues.iter().enumerate() {
        if cue.duration_ms == 0 {
            findings.push(NarrativeAuditFinding {
                severity: NarrativeAuditSeverity::Error,
                kind: NarrativeAuditFindingKind::InvalidCueRange,
                line_key: Some(entry.line_key.clone()),
                locale_tag: Some(entry.locale_tag.clone()),
                asset_path: entry.voiceover_audio_path.clone(),
                detail: format!(
                    "mount `{}` lip-sync cue #{idx} at {}ms has zero duration",
                    entry.origin.mount_id, cue.at_ms
                ),
            });
        }
        if cue.weight_permille > MAX_LIP_SYNC_WEIGHT_PERMILLE {
            findings.push(NarrativeAuditFinding {
                severity: NarrativeAuditSeverity::Error,
                kind: NarrativeAuditFindingKind::InvalidCueRange,
                line_key: Some(entry.line_key.clone()),
                locale_tag: Some(entry.locale_tag.clone()),
                asset_path: entry.voiceover_audio_path.clone(),
                detail: format!(
                    "mount `{}` lip-sync cue #{idx} weight {} exceeds max {MAX_LIP_SYNC_WEIGHT_PERMILLE}",
                    entry.origin.mount_id, cue.weight_permille
                ),
            });
        }
        if let Some(prev_at) = prev_lip_at
            && cue.at_ms < prev_at
        {
            findings.push(NarrativeAuditFinding {
                severity: NarrativeAuditSeverity::Error,
                kind: NarrativeAuditFindingKind::TimecodeNonMonotonic,
                line_key: Some(entry.line_key.clone()),
                locale_tag: Some(entry.locale_tag.clone()),
                asset_path: entry.voiceover_audio_path.clone(),
                detail: format!(
                    "mount `{}` lip-sync cue #{idx} at {}ms precedes previous cue at {}ms",
                    entry.origin.mount_id, cue.at_ms, prev_at
                ),
            });
        } else if let Some(prev_end) = prev_lip_end
            && cue.at_ms < prev_end
        {
            findings.push(NarrativeAuditFinding {
                severity: NarrativeAuditSeverity::Error,
                kind: NarrativeAuditFindingKind::TimecodeNonMonotonic,
                line_key: Some(entry.line_key.clone()),
                locale_tag: Some(entry.locale_tag.clone()),
                asset_path: entry.voiceover_audio_path.clone(),
                detail: format!(
                    "mount `{}` lip-sync cue #{idx} at {}ms overlaps previous cue ending at {}ms",
                    entry.origin.mount_id, cue.at_ms, prev_end
                ),
            });
        }
        let end_ms = u64::from(cue.at_ms) + u64::from(cue.duration_ms);
        if duration == 0 || end_ms > u64::from(duration) {
            findings.push(NarrativeAuditFinding {
                severity: NarrativeAuditSeverity::Error,
                kind: NarrativeAuditFindingKind::TimecodeOutOfBounds,
                line_key: Some(entry.line_key.clone()),
                locale_tag: Some(entry.locale_tag.clone()),
                asset_path: entry.voiceover_audio_path.clone(),
                detail: format!(
                    "mount `{}` lip-sync cue #{idx} ends at {end_ms}ms exceeding voiceover duration {}ms",
                    entry.origin.mount_id, duration
                ),
            });
        }
        prev_lip_at = Some(cue.at_ms);
        prev_lip_end = Some(cue.at_ms.saturating_add(cue.duration_ms));
    }

    findings
}

fn locale_allowed_by_policy(
    depth: usize,
    candidate: &str,
    requested_lang: &str,
    policy: NarrativeFallbackPolicy,
) -> bool {
    match policy {
        NarrativeFallbackPolicy::AllowFallback => true,
        NarrativeFallbackPolicy::RequireExactLocale => depth == 0,
        NarrativeFallbackPolicy::RequireLanguageMatch => {
            primary_language_subtag(candidate) == requested_lang
        }
    }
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

fn encode_opt_usize(out: &mut Vec<u8>, value: Option<usize>) {
    match value {
        Some(v) => {
            out.push(1);
            encode_len(out, v);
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

fn encode_opt_mount_origin(out: &mut Vec<u8>, origin: Option<&MountLayerOrigin>) {
    match origin {
        Some(value) => {
            out.push(1);
            encode_mount_origin(out, value);
        }
        None => out.push(0),
    }
}

fn encode_subtitle_cues(out: &mut Vec<u8>, cues: &[SubtitleCue]) {
    encode_len(out, cues.len());
    for cue in cues {
        encode_u32(out, cue.start_ms);
        encode_u32(out, cue.end_ms);
        encode_str(out, &cue.subtitle_key);
    }
}

fn encode_lip_sync_cues(out: &mut Vec<u8>, cues: &[LipSyncCue]) {
    encode_len(out, cues.len());
    for cue in cues {
        encode_u32(out, cue.at_ms);
        encode_u32(out, cue.duration_ms);
        out.push(cue.viseme.digest_tag());
        encode_u16(out, cue.weight_permille);
    }
}

fn encode_binding_entry(out: &mut Vec<u8>, entry: &NarrativeMediaBindingEntry) {
    encode_str(out, &entry.line_key);
    encode_str(out, &entry.locale_tag);
    encode_mount_origin(out, &entry.origin);
    encode_opt_str(out, entry.voiceover_audio_path.as_deref());
    encode_opt_str(out, entry.voiceover_blake3_hex.as_deref());
    encode_u64(out, entry.voiceover_byte_size);
    encode_u32(out, entry.voiceover_duration_ms);
    encode_opt_str(out, entry.subtitle_key.as_deref());
    encode_subtitle_cues(out, &entry.subtitle_cues);
    encode_lip_sync_cues(out, &entry.lip_sync_cues);
}

fn encode_narrative_slot(out: &mut Vec<u8>, slot: &NarrativeMediaSlot) {
    encode_binding_entry(out, &slot.active);
    encode_len(out, slot.override_chain.len());
    for entry in &slot.override_chain {
        encode_binding_entry(out, entry);
    }
    match &slot.same_priority_conflict {
        Some(conflict) => {
            out.push(1);
            encode_str(out, &conflict.line_key);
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

    fn write_bool(&mut self, value: bool) {
        self.buf.push_str(if value { "true" } else { "false" });
    }

    fn write_u16(&mut self, value: u16) {
        let _ = write!(self.buf, "{value}");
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

fn write_binding_entry_json(writer: &mut JsonWriter<'_>, entry: &NarrativeMediaBindingEntry) {
    writer.begin_object();
    writer.field("line_key", true);
    writer.write_str(&entry.line_key);
    writer.field("locale_tag", false);
    writer.write_str(&entry.locale_tag);
    writer.field("origin", false);
    write_mount_origin_json(writer, &entry.origin);
    writer.field("voiceover_audio_path", false);
    writer.write_opt_str(entry.voiceover_audio_path.as_deref());
    writer.field("voiceover_blake3_hex", false);
    writer.write_opt_str(entry.voiceover_blake3_hex.as_deref());
    writer.field("voiceover_byte_size", false);
    writer.write_u64(entry.voiceover_byte_size);
    writer.field("voiceover_duration_ms", false);
    writer.write_u32(entry.voiceover_duration_ms);
    writer.field("subtitle_key", false);
    writer.write_opt_str(entry.subtitle_key.as_deref());

    writer.field("subtitle_cues", false);
    writer.begin_array();
    for (idx, cue) in entry.subtitle_cues.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("start_ms", true);
        writer.write_u32(cue.start_ms);
        writer.field("end_ms", false);
        writer.write_u32(cue.end_ms);
        writer.field("subtitle_key", false);
        writer.write_str(&cue.subtitle_key);
        writer.end_object(false);
    }
    writer.end_array(entry.subtitle_cues.is_empty());

    writer.field("lip_sync_cues", false);
    writer.begin_array();
    for (idx, cue) in entry.lip_sync_cues.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("at_ms", true);
        writer.write_u32(cue.at_ms);
        writer.field("duration_ms", false);
        writer.write_u32(cue.duration_ms);
        writer.field("viseme", false);
        writer.write_str(cue.viseme.as_str());
        writer.field("weight_permille", false);
        writer.write_u16(cue.weight_permille);
        writer.end_object(false);
    }
    writer.end_array(entry.lip_sync_cues.is_empty());

    writer.end_object(false);
}

fn write_narrative_slot_json(writer: &mut JsonWriter<'_>, slot: &NarrativeMediaSlot) {
    writer.begin_object();
    writer.field("active", true);
    write_binding_entry_json(writer, &slot.active);

    writer.field("override_chain", false);
    writer.begin_array();
    for (idx, entry) in slot.override_chain.iter().enumerate() {
        writer.array_item(idx == 0);
        write_binding_entry_json(writer, entry);
    }
    writer.end_array(slot.override_chain.is_empty());

    writer.field("same_priority_conflict", false);
    match &slot.same_priority_conflict {
        Some(conflict) => {
            writer.begin_object();
            writer.field("line_key", true);
            writer.write_str(&conflict.line_key);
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

fn write_manifest_json(writer: &mut JsonWriter<'_>, manifest: &NarrativeMediaBundleManifest) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(manifest.schema_version);
    writer.field("default_locale", false);
    writer.write_str(&manifest.default_locale);

    writer.field("known_audio_assets", false);
    writer.begin_array();
    for (idx, path) in manifest.known_audio_assets.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(path);
    }
    writer.end_array(manifest.known_audio_assets.is_empty());

    writer.field("lines", false);
    writer.begin_object();
    for (idx, (line_key, spec)) in manifest.lines.iter().enumerate() {
        writer.field(line_key, idx == 0);
        writer.begin_object();
        writer.field("line_key", true);
        writer.write_str(&spec.line_key);
        writer.field("scene_id", false);
        writer.write_str(&spec.scene_id);
        writer.field("speaker_id", false);
        writer.write_opt_str(spec.speaker_id.as_deref());
        writer.field("default_subtitle_key", false);
        writer.write_str(&spec.default_subtitle_key);
        writer.field("require_voiceover", false);
        writer.write_bool(spec.require_voiceover);
        writer.field("require_subtitle", false);
        writer.write_bool(spec.require_subtitle);
        writer.end_object(false);
    }
    writer.end_object(manifest.lines.is_empty());

    writer.field("bindings", false);
    writer.begin_object();
    for (k_idx, (line_key, locales)) in manifest.bindings.iter().enumerate() {
        writer.field(line_key, k_idx == 0);
        writer.begin_object();
        for (l_idx, (locale_tag, slot)) in locales.iter().enumerate() {
            writer.field(locale_tag, l_idx == 0);
            write_narrative_slot_json(writer, slot);
        }
        writer.end_object(locales.is_empty());
    }
    writer.end_object(manifest.bindings.is_empty());

    writer.field("manifest_digest_blake3", false);
    writer.write_hex32(&manifest.manifest_digest_blake3);
    writer.end_object(false);
}

fn write_audit_report_json(writer: &mut JsonWriter<'_>, report: &NarrativeMediaAuditReport) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(report.schema_version);
    writer.field("manifest_digest_blake3", false);
    writer.write_hex32(&report.manifest_digest_blake3);
    writer.field("default_locale", false);
    writer.write_str(&report.default_locale);

    writer.field("audited_locales", false);
    writer.begin_array();
    for (idx, loc) in report.audited_locales.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(loc);
    }
    writer.end_array(report.audited_locales.is_empty());

    writer.field("registered_line_count", false);
    writer.write_usize(report.registered_line_count);
    writer.field("unregistered_line_binding_count", false);
    writer.write_usize(report.unregistered_line_binding_count);
    writer.field("orphan_audio_asset_count", false);
    writer.write_usize(report.orphan_audio_asset_count);
    writer.field("same_priority_conflict_count", false);
    writer.write_usize(report.same_priority_conflict_count);
    writer.field("timecode_error_count", false);
    writer.write_usize(report.timecode_error_count);

    writer.field("locale_coverage", false);
    writer.begin_object();
    for (idx, (locale, cov)) in report.locale_coverage.iter().enumerate() {
        writer.field(locale, idx == 0);
        writer.begin_object();
        writer.field("locale_tag", true);
        writer.write_str(&cov.locale_tag);
        writer.field("total_lines", false);
        writer.write_usize(cov.total_lines);
        writer.field("voiceover_exact_hits", false);
        writer.write_usize(cov.voiceover_exact_hits);
        writer.field("voiceover_fallbacks", false);
        writer.write_usize(cov.voiceover_fallbacks);
        writer.field("voiceover_missing", false);
        writer.write_usize(cov.voiceover_missing);
        writer.field("subtitle_exact_hits", false);
        writer.write_usize(cov.subtitle_exact_hits);
        writer.field("subtitle_fallbacks", false);
        writer.write_usize(cov.subtitle_fallbacks);
        writer.field("subtitle_missing", false);
        writer.write_usize(cov.subtitle_missing);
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
        writer.field("line_key", false);
        writer.write_opt_str(finding.line_key.as_deref());
        writer.field("locale_tag", false);
        writer.write_opt_str(finding.locale_tag.as_deref());
        writer.field("asset_path", false);
        writer.write_opt_str(finding.asset_path.as_deref());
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
        other => return Err(format!("unknown MountLayerTier kind `{other}`")),
    };
    let priority = expect_i32(req_field(obj, "priority", "MountLayerOrigin")?, "priority")?;
    Ok(MountLayerOrigin {
        mount_id,
        tier,
        priority,
    })
}

fn decode_binding_entry_json(value: &JsonValue) -> Result<NarrativeMediaBindingEntry, String> {
    let obj = expect_object(value, "NarrativeMediaBindingEntry")?;
    check_allowed_fields(
        obj,
        &[
            "line_key",
            "locale_tag",
            "origin",
            "voiceover_audio_path",
            "voiceover_blake3_hex",
            "voiceover_byte_size",
            "voiceover_duration_ms",
            "subtitle_key",
            "subtitle_cues",
            "lip_sync_cues",
        ],
        "NarrativeMediaBindingEntry",
    )?;
    let line_key = expect_str(
        req_field(obj, "line_key", "NarrativeMediaBindingEntry")?,
        "line_key",
    )?
    .to_owned();
    let locale_tag = expect_str(
        req_field(obj, "locale_tag", "NarrativeMediaBindingEntry")?,
        "locale_tag",
    )?
    .to_owned();
    let origin = decode_mount_origin_json(req_field(obj, "origin", "NarrativeMediaBindingEntry")?)?;
    let voiceover_audio_path = expect_opt_str(
        req_field(obj, "voiceover_audio_path", "NarrativeMediaBindingEntry")?,
        "voiceover_audio_path",
    )?;
    let voiceover_blake3_hex = expect_opt_str(
        req_field(obj, "voiceover_blake3_hex", "NarrativeMediaBindingEntry")?,
        "voiceover_blake3_hex",
    )?;
    let voiceover_byte_size = expect_u64(
        req_field(obj, "voiceover_byte_size", "NarrativeMediaBindingEntry")?,
        "voiceover_byte_size",
    )?;
    let voiceover_duration_ms = expect_u32(
        req_field(obj, "voiceover_duration_ms", "NarrativeMediaBindingEntry")?,
        "voiceover_duration_ms",
    )?;
    let subtitle_key = expect_opt_str(
        req_field(obj, "subtitle_key", "NarrativeMediaBindingEntry")?,
        "subtitle_key",
    )?;

    let raw_sub_cues = expect_array(
        req_field(obj, "subtitle_cues", "NarrativeMediaBindingEntry")?,
        "subtitle_cues",
    )?;
    let mut subtitle_cues = Vec::with_capacity(raw_sub_cues.len());
    for item in raw_sub_cues {
        let cue_obj = expect_object(item, "SubtitleCue")?;
        check_allowed_fields(
            cue_obj,
            &["start_ms", "end_ms", "subtitle_key"],
            "SubtitleCue",
        )?;
        subtitle_cues.push(SubtitleCue {
            start_ms: expect_u32(req_field(cue_obj, "start_ms", "SubtitleCue")?, "start_ms")?,
            end_ms: expect_u32(req_field(cue_obj, "end_ms", "SubtitleCue")?, "end_ms")?,
            subtitle_key: expect_str(
                req_field(cue_obj, "subtitle_key", "SubtitleCue")?,
                "subtitle_key",
            )?
            .to_owned(),
        });
    }

    let raw_lip_cues = expect_array(
        req_field(obj, "lip_sync_cues", "NarrativeMediaBindingEntry")?,
        "lip_sync_cues",
    )?;
    let mut lip_sync_cues = Vec::with_capacity(raw_lip_cues.len());
    for item in raw_lip_cues {
        let cue_obj = expect_object(item, "LipSyncCue")?;
        check_allowed_fields(
            cue_obj,
            &["at_ms", "duration_ms", "viseme", "weight_permille"],
            "LipSyncCue",
        )?;
        lip_sync_cues.push(LipSyncCue {
            at_ms: expect_u32(req_field(cue_obj, "at_ms", "LipSyncCue")?, "at_ms")?,
            duration_ms: expect_u32(
                req_field(cue_obj, "duration_ms", "LipSyncCue")?,
                "duration_ms",
            )?,
            viseme: LipSyncViseme::parse_str(expect_str(
                req_field(cue_obj, "viseme", "LipSyncCue")?,
                "viseme",
            )?)?,
            weight_permille: expect_u16(
                req_field(cue_obj, "weight_permille", "LipSyncCue")?,
                "weight_permille",
            )?,
        });
    }

    Ok(NarrativeMediaBindingEntry {
        line_key,
        locale_tag,
        origin,
        voiceover_audio_path,
        voiceover_blake3_hex,
        voiceover_byte_size,
        voiceover_duration_ms,
        subtitle_key,
        subtitle_cues,
        lip_sync_cues,
    })
}

fn decode_narrative_slot_json(value: &JsonValue) -> Result<NarrativeMediaSlot, String> {
    let obj = expect_object(value, "NarrativeMediaSlot")?;
    check_allowed_fields(
        obj,
        &["active", "override_chain", "same_priority_conflict"],
        "NarrativeMediaSlot",
    )?;
    let active = decode_binding_entry_json(req_field(obj, "active", "NarrativeMediaSlot")?)?;
    let raw_chain = expect_array(
        req_field(obj, "override_chain", "NarrativeMediaSlot")?,
        "override_chain",
    )?;
    let mut override_chain = Vec::with_capacity(raw_chain.len());
    for item in raw_chain {
        override_chain.push(decode_binding_entry_json(item)?);
    }
    let same_priority_conflict =
        match req_field(obj, "same_priority_conflict", "NarrativeMediaSlot")? {
            JsonValue::Null => None,
            conflict_val => {
                let c_obj = expect_object(conflict_val, "NarrativeMediaLayerConflict")?;
                check_allowed_fields(
                    c_obj,
                    &[
                        "line_key",
                        "locale_tag",
                        "winner",
                        "same_priority_contenders",
                    ],
                    "NarrativeMediaLayerConflict",
                )?;
                let line_key = expect_str(
                    req_field(c_obj, "line_key", "NarrativeMediaLayerConflict")?,
                    "line_key",
                )?
                .to_owned();
                let locale_tag = expect_str(
                    req_field(c_obj, "locale_tag", "NarrativeMediaLayerConflict")?,
                    "locale_tag",
                )?
                .to_owned();
                let winner = decode_mount_origin_json(req_field(
                    c_obj,
                    "winner",
                    "NarrativeMediaLayerConflict",
                )?)?;
                let raw_contenders = expect_array(
                    req_field(
                        c_obj,
                        "same_priority_contenders",
                        "NarrativeMediaLayerConflict",
                    )?,
                    "same_priority_contenders",
                )?;
                let mut same_priority_contenders = Vec::with_capacity(raw_contenders.len());
                for item in raw_contenders {
                    same_priority_contenders
                        .push(expect_str(item, "same_priority_contenders[]")?.to_owned());
                }
                Some(NarrativeMediaLayerConflict {
                    line_key,
                    locale_tag,
                    winner,
                    same_priority_contenders,
                })
            }
        };
    Ok(NarrativeMediaSlot {
        active,
        override_chain,
        same_priority_conflict,
    })
}

fn decode_manifest_json(value: &JsonValue) -> Result<NarrativeMediaBundleManifest, String> {
    let obj = expect_object(value, "NarrativeMediaBundleManifest")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "default_locale",
            "known_audio_assets",
            "lines",
            "bindings",
            "manifest_digest_blake3",
        ],
        "NarrativeMediaBundleManifest",
    )?;
    let schema_version = expect_u32(
        req_field(obj, "schema_version", "NarrativeMediaBundleManifest")?,
        "schema_version",
    )?;
    let default_locale = expect_str(
        req_field(obj, "default_locale", "NarrativeMediaBundleManifest")?,
        "default_locale",
    )?
    .to_owned();

    let raw_known = expect_array(
        req_field(obj, "known_audio_assets", "NarrativeMediaBundleManifest")?,
        "known_audio_assets",
    )?;
    let mut known_audio_assets = BTreeSet::new();
    for item in raw_known {
        known_audio_assets.insert(expect_str(item, "known_audio_assets[]")?.to_owned());
    }

    let lines_obj = expect_object(
        req_field(obj, "lines", "NarrativeMediaBundleManifest")?,
        "lines",
    )?;
    let mut lines = BTreeMap::new();
    for (k, v) in lines_obj {
        let spec_obj = expect_object(v, "NarrativeLineSpec")?;
        check_allowed_fields(
            spec_obj,
            &[
                "line_key",
                "scene_id",
                "speaker_id",
                "default_subtitle_key",
                "require_voiceover",
                "require_subtitle",
            ],
            "NarrativeLineSpec",
        )?;
        lines.insert(
            k.clone(),
            NarrativeLineSpec {
                line_key: expect_str(
                    req_field(spec_obj, "line_key", "NarrativeLineSpec")?,
                    "line_key",
                )?
                .to_owned(),
                scene_id: expect_str(
                    req_field(spec_obj, "scene_id", "NarrativeLineSpec")?,
                    "scene_id",
                )?
                .to_owned(),
                speaker_id: expect_opt_str(
                    req_field(spec_obj, "speaker_id", "NarrativeLineSpec")?,
                    "speaker_id",
                )?,
                default_subtitle_key: expect_str(
                    req_field(spec_obj, "default_subtitle_key", "NarrativeLineSpec")?,
                    "default_subtitle_key",
                )?
                .to_owned(),
                require_voiceover: expect_bool(
                    req_field(spec_obj, "require_voiceover", "NarrativeLineSpec")?,
                    "require_voiceover",
                )?,
                require_subtitle: expect_bool(
                    req_field(spec_obj, "require_subtitle", "NarrativeLineSpec")?,
                    "require_subtitle",
                )?,
            },
        );
    }

    let bindings_obj = expect_object(
        req_field(obj, "bindings", "NarrativeMediaBundleManifest")?,
        "bindings",
    )?;
    let mut bindings = BTreeMap::new();
    for (line_key, locales_val) in bindings_obj {
        let locales_obj = expect_object(locales_val, "bindings[line_key]")?;
        let mut locale_map = BTreeMap::new();
        for (locale_tag, slot_val) in locales_obj {
            locale_map.insert(locale_tag.clone(), decode_narrative_slot_json(slot_val)?);
        }
        bindings.insert(line_key.clone(), locale_map);
    }

    let digest_str = expect_str(
        req_field(
            obj,
            "manifest_digest_blake3",
            "NarrativeMediaBundleManifest",
        )?,
        "manifest_digest_blake3",
    )?;
    let manifest_digest_blake3 = decode_lower_hex_32(digest_str)?;

    Ok(NarrativeMediaBundleManifest {
        schema_version,
        default_locale,
        known_audio_assets,
        lines,
        bindings,
        manifest_digest_blake3,
    })
}

fn decode_audit_report_json(value: &JsonValue) -> Result<NarrativeMediaAuditReport, String> {
    let obj = expect_object(value, "NarrativeMediaAuditReport")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "manifest_digest_blake3",
            "default_locale",
            "audited_locales",
            "registered_line_count",
            "unregistered_line_binding_count",
            "orphan_audio_asset_count",
            "same_priority_conflict_count",
            "timecode_error_count",
            "locale_coverage",
            "severity_summary",
            "findings",
            "report_digest_blake3",
        ],
        "NarrativeMediaAuditReport",
    )?;

    let schema_version = expect_u32(
        req_field(obj, "schema_version", "NarrativeMediaAuditReport")?,
        "schema_version",
    )?;
    let manifest_digest_blake3 = decode_lower_hex_32(expect_str(
        req_field(obj, "manifest_digest_blake3", "NarrativeMediaAuditReport")?,
        "manifest_digest_blake3",
    )?)?;
    let default_locale = expect_str(
        req_field(obj, "default_locale", "NarrativeMediaAuditReport")?,
        "default_locale",
    )?
    .to_owned();

    let raw_locales = expect_array(
        req_field(obj, "audited_locales", "NarrativeMediaAuditReport")?,
        "audited_locales",
    )?;
    let mut audited_locales = Vec::with_capacity(raw_locales.len());
    for item in raw_locales {
        audited_locales.push(expect_str(item, "audited_locales[]")?.to_owned());
    }

    let registered_line_count = expect_usize(
        req_field(obj, "registered_line_count", "NarrativeMediaAuditReport")?,
        "registered_line_count",
    )?;
    let unregistered_line_binding_count = expect_usize(
        req_field(
            obj,
            "unregistered_line_binding_count",
            "NarrativeMediaAuditReport",
        )?,
        "unregistered_line_binding_count",
    )?;
    let orphan_audio_asset_count = expect_usize(
        req_field(obj, "orphan_audio_asset_count", "NarrativeMediaAuditReport")?,
        "orphan_audio_asset_count",
    )?;
    let same_priority_conflict_count = expect_usize(
        req_field(
            obj,
            "same_priority_conflict_count",
            "NarrativeMediaAuditReport",
        )?,
        "same_priority_conflict_count",
    )?;
    let timecode_error_count = expect_usize(
        req_field(obj, "timecode_error_count", "NarrativeMediaAuditReport")?,
        "timecode_error_count",
    )?;

    let cov_obj = expect_object(
        req_field(obj, "locale_coverage", "NarrativeMediaAuditReport")?,
        "locale_coverage",
    )?;
    let mut locale_coverage = BTreeMap::new();
    for (loc, val) in cov_obj {
        let c_obj = expect_object(val, "NarrativeLocaleCoverage")?;
        check_allowed_fields(
            c_obj,
            &[
                "locale_tag",
                "total_lines",
                "voiceover_exact_hits",
                "voiceover_fallbacks",
                "voiceover_missing",
                "subtitle_exact_hits",
                "subtitle_fallbacks",
                "subtitle_missing",
            ],
            "NarrativeLocaleCoverage",
        )?;
        locale_coverage.insert(
            loc.clone(),
            NarrativeLocaleCoverage {
                locale_tag: expect_str(
                    req_field(c_obj, "locale_tag", "NarrativeLocaleCoverage")?,
                    "locale_tag",
                )?
                .to_owned(),
                total_lines: expect_usize(
                    req_field(c_obj, "total_lines", "NarrativeLocaleCoverage")?,
                    "total_lines",
                )?,
                voiceover_exact_hits: expect_usize(
                    req_field(c_obj, "voiceover_exact_hits", "NarrativeLocaleCoverage")?,
                    "voiceover_exact_hits",
                )?,
                voiceover_fallbacks: expect_usize(
                    req_field(c_obj, "voiceover_fallbacks", "NarrativeLocaleCoverage")?,
                    "voiceover_fallbacks",
                )?,
                voiceover_missing: expect_usize(
                    req_field(c_obj, "voiceover_missing", "NarrativeLocaleCoverage")?,
                    "voiceover_missing",
                )?,
                subtitle_exact_hits: expect_usize(
                    req_field(c_obj, "subtitle_exact_hits", "NarrativeLocaleCoverage")?,
                    "subtitle_exact_hits",
                )?,
                subtitle_fallbacks: expect_usize(
                    req_field(c_obj, "subtitle_fallbacks", "NarrativeLocaleCoverage")?,
                    "subtitle_fallbacks",
                )?,
                subtitle_missing: expect_usize(
                    req_field(c_obj, "subtitle_missing", "NarrativeLocaleCoverage")?,
                    "subtitle_missing",
                )?,
            },
        );
    }

    let sev_obj = expect_object(
        req_field(obj, "severity_summary", "NarrativeMediaAuditReport")?,
        "NarrativeAuditSeveritySummary",
    )?;
    check_allowed_fields(
        sev_obj,
        &["info_count", "warning_count", "error_count"],
        "NarrativeAuditSeveritySummary",
    )?;
    let severity_summary = NarrativeAuditSeveritySummary {
        info_count: expect_usize(
            req_field(sev_obj, "info_count", "NarrativeAuditSeveritySummary")?,
            "info_count",
        )?,
        warning_count: expect_usize(
            req_field(sev_obj, "warning_count", "NarrativeAuditSeveritySummary")?,
            "warning_count",
        )?,
        error_count: expect_usize(
            req_field(sev_obj, "error_count", "NarrativeAuditSeveritySummary")?,
            "error_count",
        )?,
    };

    let raw_findings = expect_array(
        req_field(obj, "findings", "NarrativeMediaAuditReport")?,
        "findings",
    )?;
    let mut findings = Vec::with_capacity(raw_findings.len());
    for item in raw_findings {
        let f_obj = expect_object(item, "NarrativeAuditFinding")?;
        check_allowed_fields(
            f_obj,
            &[
                "severity",
                "kind",
                "line_key",
                "locale_tag",
                "asset_path",
                "detail",
            ],
            "NarrativeAuditFinding",
        )?;
        findings.push(NarrativeAuditFinding {
            severity: NarrativeAuditSeverity::parse_str(expect_str(
                req_field(f_obj, "severity", "NarrativeAuditFinding")?,
                "severity",
            )?)?,
            kind: NarrativeAuditFindingKind::parse_str(expect_str(
                req_field(f_obj, "kind", "NarrativeAuditFinding")?,
                "kind",
            )?)?,
            line_key: expect_opt_str(
                req_field(f_obj, "line_key", "NarrativeAuditFinding")?,
                "line_key",
            )?,
            locale_tag: expect_opt_str(
                req_field(f_obj, "locale_tag", "NarrativeAuditFinding")?,
                "locale_tag",
            )?,
            asset_path: expect_opt_str(
                req_field(f_obj, "asset_path", "NarrativeAuditFinding")?,
                "asset_path",
            )?,
            detail: expect_str(
                req_field(f_obj, "detail", "NarrativeAuditFinding")?,
                "detail",
            )?
            .to_owned(),
        });
    }

    let report_digest_blake3 = decode_lower_hex_32(expect_str(
        req_field(obj, "report_digest_blake3", "NarrativeMediaAuditReport")?,
        "report_digest_blake3",
    )?)?;

    Ok(NarrativeMediaAuditReport {
        schema_version,
        manifest_digest_blake3,
        default_locale,
        audited_locales,
        registered_line_count,
        unregistered_line_binding_count,
        orphan_audio_asset_count,
        same_priority_conflict_count,
        timecode_error_count,
        locale_coverage,
        severity_summary,
        findings,
        report_digest_blake3,
    })
}
