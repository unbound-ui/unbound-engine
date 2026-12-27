use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_i18n_overlay::{normalize_locale_tag, validate_i18n_key};
use crate::mod_manifest::{is_reserved_mod_path, is_valid_hex_digest};
use crate::narrative_media_bundle::{
    LipSyncCue, LipSyncViseme, MAX_LIP_SYNC_WEIGHT_PERMILLE, MAX_NARRATIVE_MOUNT_ID_LEN,
    NARRATIVE_MEDIA_BUNDLE_SCHEMA_VERSION, NarrativeLineSpec, NarrativeMediaBindingEntry,
    NarrativeMediaBundleBuilder, NarrativeMediaBundleManifest, SubtitleCue,
    validate_narrative_line_key, validate_narrative_scene_id, validate_narrative_virtual_path,
};
use crate::virtual_mounts::{MountLayerOrigin, MountLayerTier};

pub const NARRATIVE_MEDIA_DELTA_SCHEMA_VERSION: u32 = 1;
pub const MAX_NARRATIVE_MEDIA_DELTA_BYTES: usize = 16 * 1024 * 1024;
pub const NARRATIVE_MEDIA_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-media-delta-patch:v1\0";
pub const NARRATIVE_MEDIA_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-media-delta-verification:v1\0";
pub const NARRATIVE_MEDIA_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-media-delta-rollback:v1\0";
pub const NARRATIVE_MEDIA_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-media-delta-diagnostic:v1\0";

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
pub enum NarrativeMediaDeltaError {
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
    InvalidTimecode {
        line_key: String,
        locale_tag: String,
        mount_id: String,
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

impl fmt::Display for NarrativeMediaDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported narrative media delta schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "narrative media delta payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Deserialize { format, message } => write!(
                f,
                "failed to deserialize narrative media delta {format}: {message}"
            ),
            Self::InvalidVirtualPath { raw_path, reason } => {
                write!(f, "invalid virtual narrative path `{raw_path}`: {reason}")
            }
            Self::ReservedPath { path } => write!(
                f,
                "virtual narrative path `{path}` targets a reserved namespace"
            ),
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
            } => write!(f, "invalid subtitle key `{subtitle_key}`: {reason}"),
            Self::InvalidMountId { mount_id, reason } => {
                write!(f, "invalid mount id `{mount_id}`: {reason}")
            }
            Self::InvalidDigestHex { digest_hex } => write!(
                f,
                "invalid blake3 hex digest `{digest_hex}`: expected 64 lowercase hex chars"
            ),
            Self::InvalidAudioBinding {
                line_key,
                locale_tag,
                reason,
            } => write!(
                f,
                "invalid audio binding for `{line_key}` [{locale_tag}]: {reason}"
            ),
            Self::InvalidTimecode {
                line_key,
                locale_tag,
                mount_id,
                reason,
            } => write!(
                f,
                "invalid timecode for `{line_key}` [{locale_tag}] in mount `{mount_id}`: {reason}"
            ),
            Self::BaseManifestInvalid { reason } => {
                write!(f, "base narrative media manifest is invalid: {reason}")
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
                write!(f, "non-canonical narrative media delta ordering: {message}")
            }
            Self::StatsMismatch { reason } => {
                write!(f, "narrative media delta stats mismatch: {reason}")
            }
        }
    }
}

impl std::error::Error for NarrativeMediaDeltaError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeMediaDeltaOpKind {
    Add,
    Modify,
    Remove,
}

impl NarrativeMediaDeltaOpKind {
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
            other => Err(format!("unknown NarrativeMediaDeltaOpKind `{other}`")),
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
pub enum NarrativeMediaDeltaDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl NarrativeMediaDeltaDiagnosticSeverity {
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
pub enum NarrativeMediaDeltaDiagnosticCode {
    UnsupportedSchemaVersion,
    BaseManifestInvalid,
    BaseDefaultLocaleMismatch,
    BaseDigestMismatch,
    TargetDigestMismatch,
    SelfDigestMismatch,
    InvalidVirtualPath,
    ReservedPath,
    InvalidLocale,
    InvalidLineKey,
    InvalidSceneId,
    InvalidSubtitleKey,
    InvalidMountId,
    InvalidAudioDigest,
    InvalidAudioBinding,
    InvalidTimecode,
    NonCanonicalOrder,
    PreconditionDrift,
    StatsMismatch,
    InvalidDeltaEntry,
}

impl NarrativeMediaDeltaDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion => "UnsupportedSchemaVersion",
            Self::BaseManifestInvalid => "BaseManifestInvalid",
            Self::BaseDefaultLocaleMismatch => "BaseDefaultLocaleMismatch",
            Self::BaseDigestMismatch => "BaseDigestMismatch",
            Self::TargetDigestMismatch => "TargetDigestMismatch",
            Self::SelfDigestMismatch => "SelfDigestMismatch",
            Self::InvalidVirtualPath => "InvalidVirtualPath",
            Self::ReservedPath => "ReservedPath",
            Self::InvalidLocale => "InvalidLocale",
            Self::InvalidLineKey => "InvalidLineKey",
            Self::InvalidSceneId => "InvalidSceneId",
            Self::InvalidSubtitleKey => "InvalidSubtitleKey",
            Self::InvalidMountId => "InvalidMountId",
            Self::InvalidAudioDigest => "InvalidAudioDigest",
            Self::InvalidAudioBinding => "InvalidAudioBinding",
            Self::InvalidTimecode => "InvalidTimecode",
            Self::NonCanonicalOrder => "NonCanonicalOrder",
            Self::PreconditionDrift => "PreconditionDrift",
            Self::StatsMismatch => "StatsMismatch",
            Self::InvalidDeltaEntry => "InvalidDeltaEntry",
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::UnsupportedSchemaVersion => 1,
            Self::BaseManifestInvalid => 2,
            Self::BaseDefaultLocaleMismatch => 3,
            Self::BaseDigestMismatch => 4,
            Self::TargetDigestMismatch => 5,
            Self::SelfDigestMismatch => 6,
            Self::InvalidVirtualPath => 7,
            Self::ReservedPath => 8,
            Self::InvalidLocale => 9,
            Self::InvalidLineKey => 10,
            Self::InvalidSceneId => 11,
            Self::InvalidSubtitleKey => 12,
            Self::InvalidMountId => 13,
            Self::InvalidAudioDigest => 14,
            Self::InvalidAudioBinding => 15,
            Self::InvalidTimecode => 16,
            Self::NonCanonicalOrder => 17,
            Self::PreconditionDrift => 18,
            Self::StatsMismatch => 19,
            Self::InvalidDeltaEntry => 20,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaDeltaDiagnostic {
    pub severity: NarrativeMediaDeltaDiagnosticSeverity,
    pub code: NarrativeMediaDeltaDiagnosticCode,
    pub subject: String,
    pub detail: String,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaDeltaDiagnosticSummary {
    pub info_count: usize,
    pub warning_count: usize,
    pub error_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaDeltaDiagnosticReport {
    pub schema_version: u32,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub observed_base_digest_blake3: [u8; 32],
    pub summary: NarrativeMediaDeltaDiagnosticSummary,
    pub diagnostics: Vec<NarrativeMediaDeltaDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl NarrativeMediaDeltaDiagnosticReport {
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
        out.extend_from_slice(NARRATIVE_MEDIA_DELTA_DIAGNOSTIC_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaAudioAssetDelta {
    pub audio_path: String,
    pub op: NarrativeMediaDeltaOpKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeLineSpecDelta {
    pub line_key: String,
    pub op: NarrativeMediaDeltaOpKind,
    pub base_spec: Option<NarrativeLineSpec>,
    pub target_spec: Option<NarrativeLineSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaBindingKey {
    pub line_key: String,
    pub locale_tag: String,
    pub mount_id: String,
}

impl NarrativeMediaBindingKey {
    #[must_use]
    pub fn new(
        line_key: impl Into<String>,
        locale_tag: impl Into<String>,
        mount_id: impl Into<String>,
    ) -> Self {
        Self {
            line_key: line_key.into(),
            locale_tag: locale_tag.into(),
            mount_id: mount_id.into(),
        }
    }

    #[must_use]
    pub fn display_label(&self) -> String {
        format!("{}[{}]@{}", self.line_key, self.locale_tag, self.mount_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaBindingDelta {
    pub key: NarrativeMediaBindingKey,
    pub op: NarrativeMediaDeltaOpKind,
    pub base_entry: Option<NarrativeMediaBindingEntry>,
    pub target_entry: Option<NarrativeMediaBindingEntry>,
}

impl NarrativeMediaBindingDelta {
    #[must_use]
    pub fn patch_voiceover_payload_bytes(&self) -> u64 {
        match self.op {
            NarrativeMediaDeltaOpKind::Add | NarrativeMediaDeltaOpKind::Modify => self
                .target_entry
                .as_ref()
                .map_or(0, |entry| entry.voiceover_byte_size),
            NarrativeMediaDeltaOpKind::Remove => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaDeltaStats {
    pub audio_assets_added: usize,
    pub audio_assets_removed: usize,
    pub lines_added: usize,
    pub lines_modified: usize,
    pub lines_removed: usize,
    pub lines_unchanged: usize,
    pub bindings_added: usize,
    pub bindings_modified: usize,
    pub bindings_removed: usize,
    pub bindings_unchanged: usize,
    pub base_voiceover_total_bytes: u64,
    pub target_voiceover_total_bytes: u64,
    pub patch_voiceover_payload_bytes: u64,
    pub net_voiceover_byte_delta: i64,
    pub net_voiceover_duration_delta_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaDeltaPatch {
    pub schema_version: u32,
    pub base_default_locale: String,
    pub target_default_locale: String,
    #[serde(with = "hex32_serde")]
    pub base_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_manifest_digest_blake3: [u8; 32],
    pub audio_asset_deltas: Vec<NarrativeMediaAudioAssetDelta>,
    pub line_deltas: Vec<NarrativeLineSpecDelta>,
    pub binding_deltas: Vec<NarrativeMediaBindingDelta>,
    pub stats: NarrativeMediaDeltaStats,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

impl NarrativeMediaDeltaPatch {
    #[must_use]
    pub fn is_no_op(&self) -> bool {
        self.base_default_locale == self.target_default_locale
            && self.audio_asset_deltas.is_empty()
            && self.line_deltas.is_empty()
            && self.binding_deltas.is_empty()
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(NARRATIVE_MEDIA_DELTA_PATCH_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_str(out, &self.base_default_locale);
        encode_str(out, &self.target_default_locale);
        out.extend_from_slice(&self.base_manifest_digest_blake3);
        out.extend_from_slice(&self.target_manifest_digest_blake3);

        encode_len(out, self.audio_asset_deltas.len());
        for delta in &self.audio_asset_deltas {
            encode_str(out, &delta.audio_path);
            out.push(delta.op.discriminant());
        }

        encode_len(out, self.line_deltas.len());
        for delta in &self.line_deltas {
            encode_str(out, &delta.line_key);
            out.push(delta.op.discriminant());
            encode_opt_line_spec(out, delta.base_spec.as_ref());
            encode_opt_line_spec(out, delta.target_spec.as_ref());
        }

        encode_len(out, self.binding_deltas.len());
        for delta in &self.binding_deltas {
            encode_str(out, &delta.key.line_key);
            encode_str(out, &delta.key.locale_tag);
            encode_str(out, &delta.key.mount_id);
            out.push(delta.op.discriminant());
            encode_opt_binding_entry(out, delta.base_entry.as_ref());
            encode_opt_binding_entry(out, delta.target_entry.as_ref());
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

    pub fn validate_integrity(&self) -> Result<(), NarrativeMediaDeltaError> {
        if self.schema_version != NARRATIVE_MEDIA_DELTA_SCHEMA_VERSION {
            return Err(NarrativeMediaDeltaError::UnsupportedSchemaVersion {
                expected: NARRATIVE_MEDIA_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }

        validate_canonical_locale(&self.base_default_locale)?;
        validate_canonical_locale(&self.target_default_locale)?;

        let mut prev_audio: Option<&str> = None;
        let mut audio_added = 0_usize;
        let mut audio_removed = 0_usize;
        for delta in &self.audio_asset_deltas {
            validate_canonical_virtual_path(&delta.audio_path)?;
            if let Some(prev) = prev_audio
                && delta.audio_path.as_str() <= prev
            {
                return Err(NarrativeMediaDeltaError::NonCanonicalOrder {
                    message: format!(
                        "audio_asset_deltas path `{}` must be strictly greater than `{prev}`",
                        delta.audio_path
                    ),
                });
            }
            prev_audio = Some(delta.audio_path.as_str());
            match delta.op {
                NarrativeMediaDeltaOpKind::Add => audio_added += 1,
                NarrativeMediaDeltaOpKind::Remove => audio_removed += 1,
                NarrativeMediaDeltaOpKind::Modify => {
                    return Err(NarrativeMediaDeltaError::InvalidDeltaEntry {
                        subject: delta.audio_path.clone(),
                        reason: String::from("known audio asset delta only supports Add or Remove"),
                    });
                }
            }
        }

        let mut prev_line: Option<&str> = None;
        let mut lines_added = 0_usize;
        let mut lines_modified = 0_usize;
        let mut lines_removed = 0_usize;
        for delta in &self.line_deltas {
            validate_canonical_line_key(&delta.line_key)?;
            if let Some(prev) = prev_line
                && delta.line_key.as_str() <= prev
            {
                return Err(NarrativeMediaDeltaError::NonCanonicalOrder {
                    message: format!(
                        "line_deltas key `{}` must be strictly greater than `{prev}`",
                        delta.line_key
                    ),
                });
            }
            prev_line = Some(delta.line_key.as_str());
            validate_line_delta_structure(delta)?;
            match delta.op {
                NarrativeMediaDeltaOpKind::Add => lines_added += 1,
                NarrativeMediaDeltaOpKind::Modify => lines_modified += 1,
                NarrativeMediaDeltaOpKind::Remove => lines_removed += 1,
            }
        }

        let mut prev_binding: Option<&NarrativeMediaBindingKey> = None;
        let mut bindings_added = 0_usize;
        let mut bindings_modified = 0_usize;
        let mut bindings_removed = 0_usize;
        let mut patch_payload_bytes = 0_u64;
        for delta in &self.binding_deltas {
            validate_canonical_line_key(&delta.key.line_key)?;
            validate_canonical_locale(&delta.key.locale_tag)?;
            validate_mount_id(&delta.key.mount_id)?;
            if let Some(prev) = prev_binding
                && &delta.key <= prev
            {
                return Err(NarrativeMediaDeltaError::NonCanonicalOrder {
                    message: format!(
                        "binding_deltas key `{}` must be strictly greater than `{}`",
                        delta.key.display_label(),
                        prev.display_label()
                    ),
                });
            }
            prev_binding = Some(&delta.key);
            validate_binding_delta_structure(delta)?;
            match delta.op {
                NarrativeMediaDeltaOpKind::Add => bindings_added += 1,
                NarrativeMediaDeltaOpKind::Modify => bindings_modified += 1,
                NarrativeMediaDeltaOpKind::Remove => bindings_removed += 1,
            }
            patch_payload_bytes =
                patch_payload_bytes.saturating_add(delta.patch_voiceover_payload_bytes());
        }

        let expected_net_bytes = clamp_i128_to_i64(
            i128::from(self.stats.target_voiceover_total_bytes)
                - i128::from(self.stats.base_voiceover_total_bytes),
        );
        if self.stats.audio_assets_added != audio_added
            || self.stats.audio_assets_removed != audio_removed
            || self.stats.lines_added != lines_added
            || self.stats.lines_modified != lines_modified
            || self.stats.lines_removed != lines_removed
            || self.stats.bindings_added != bindings_added
            || self.stats.bindings_modified != bindings_modified
            || self.stats.bindings_removed != bindings_removed
            || self.stats.patch_voiceover_payload_bytes != patch_payload_bytes
            || self.stats.net_voiceover_byte_delta != expected_net_bytes
        {
            return Err(NarrativeMediaDeltaError::StatsMismatch {
                reason: format!(
                    "expected (audio=+{audio_added}/-{audio_removed}, lines=+{lines_added}/~{lines_modified}/-{lines_removed}, bindings=+{bindings_added}/~{bindings_modified}/-{bindings_removed}, payload={patch_payload_bytes}, net_bytes={expected_net_bytes}), found (audio=+{}/-{}, lines=+{}/~{}/-{}, bindings=+{}/~{}/-{}, payload={}, net_bytes={})",
                    self.stats.audio_assets_added,
                    self.stats.audio_assets_removed,
                    self.stats.lines_added,
                    self.stats.lines_modified,
                    self.stats.lines_removed,
                    self.stats.bindings_added,
                    self.stats.bindings_modified,
                    self.stats.bindings_removed,
                    self.stats.patch_voiceover_payload_bytes,
                    self.stats.net_voiceover_byte_delta,
                ),
            });
        }

        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.patch_digest_blake3 {
            return Err(NarrativeMediaDeltaError::SelfDigestMismatch {
                subject: "narrative media delta patch",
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

    pub fn from_ron_str(raw: &str) -> Result<Self, NarrativeMediaDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| NarrativeMediaDeltaError::Deserialize {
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

    pub fn from_json_str(raw: &str) -> Result<Self, NarrativeMediaDeltaError> {
        check_payload_size(raw)?;
        let value =
            parse_json_str(raw).map_err(|message| NarrativeMediaDeltaError::Deserialize {
                format: "JSON",
                message,
            })?;
        let parsed =
            decode_patch_json(&value).map_err(|message| NarrativeMediaDeltaError::Deserialize {
                format: "JSON",
                message,
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaDeltaVerificationReport {
    pub schema_version: u32,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub actual_base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub simulated_target_digest_blake3: [u8; 32],
    pub audio_asset_ops_verified: usize,
    pub line_ops_verified: usize,
    pub binding_ops_verified: usize,
    pub stats: NarrativeMediaDeltaStats,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl NarrativeMediaDeltaVerificationReport {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(NARRATIVE_MEDIA_DELTA_VERIFICATION_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        out.extend_from_slice(&self.patch_digest_blake3);
        out.extend_from_slice(&self.actual_base_digest_blake3);
        out.extend_from_slice(&self.simulated_target_digest_blake3);
        encode_len(out, self.audio_asset_ops_verified);
        encode_len(out, self.line_ops_verified);
        encode_len(out, self.binding_ops_verified);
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
pub struct NarrativeMediaDeltaRollbackPlan {
    pub schema_version: u32,
    #[serde(with = "hex32_serde")]
    pub forward_patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub pre_apply_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub post_apply_manifest_digest_blake3: [u8; 32],
    pub inverse_patch: NarrativeMediaDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest_blake3: [u8; 32],
}

impl NarrativeMediaDeltaRollbackPlan {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(NARRATIVE_MEDIA_DELTA_ROLLBACK_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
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

    pub fn validate_integrity(&self) -> Result<(), NarrativeMediaDeltaError> {
        if self.schema_version != NARRATIVE_MEDIA_DELTA_SCHEMA_VERSION {
            return Err(NarrativeMediaDeltaError::UnsupportedSchemaVersion {
                expected: NARRATIVE_MEDIA_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        self.inverse_patch.validate_integrity()?;
        if self.inverse_patch.base_manifest_digest_blake3 != self.post_apply_manifest_digest_blake3
        {
            return Err(NarrativeMediaDeltaError::BaseDigestMismatch {
                expected_hex: format_hex32(&self.post_apply_manifest_digest_blake3),
                actual_hex: self.inverse_patch.base_manifest_digest_hex(),
            });
        }
        if self.inverse_patch.target_manifest_digest_blake3 != self.pre_apply_manifest_digest_blake3
        {
            return Err(NarrativeMediaDeltaError::TargetDigestMismatch {
                expected_hex: format_hex32(&self.pre_apply_manifest_digest_blake3),
                actual_hex: self.inverse_patch.target_manifest_digest_hex(),
            });
        }
        let mut scratch = Vec::with_capacity(256);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.rollback_digest_blake3 {
            return Err(NarrativeMediaDeltaError::SelfDigestMismatch {
                subject: "narrative media delta rollback plan",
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

    pub fn from_ron_str(raw: &str) -> Result<Self, NarrativeMediaDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| NarrativeMediaDeltaError::Deserialize {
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

    pub fn from_json_str(raw: &str) -> Result<Self, NarrativeMediaDeltaError> {
        check_payload_size(raw)?;
        let value =
            parse_json_str(raw).map_err(|message| NarrativeMediaDeltaError::Deserialize {
                format: "JSON",
                message,
            })?;
        let parsed = decode_rollback_plan_json(&value).map_err(|message| {
            NarrativeMediaDeltaError::Deserialize {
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
pub struct NarrativeMediaDeltaApplyOutcome {
    pub verification: NarrativeMediaDeltaVerificationReport,
    pub rollback: NarrativeMediaDeltaRollbackPlan,
}

pub fn plan_narrative_media_delta(
    base: &NarrativeMediaBundleManifest,
    target: &NarrativeMediaBundleManifest,
) -> Result<NarrativeMediaDeltaPatch, NarrativeMediaDeltaError> {
    validate_manifest_baseline(base, "base")?;
    validate_manifest_baseline(target, "target")?;

    let mut all_audio_paths = BTreeSet::new();
    for path in &base.known_audio_assets {
        all_audio_paths.insert(path.as_str());
    }
    for path in &target.known_audio_assets {
        all_audio_paths.insert(path.as_str());
    }

    let mut audio_asset_deltas = Vec::new();
    let mut audio_assets_added = 0_usize;
    let mut audio_assets_removed = 0_usize;
    for path in all_audio_paths {
        let in_base = base.known_audio_assets.contains(path);
        let in_target = target.known_audio_assets.contains(path);
        match (in_base, in_target) {
            (false, true) => {
                audio_assets_added += 1;
                audio_asset_deltas.push(NarrativeMediaAudioAssetDelta {
                    audio_path: path.to_owned(),
                    op: NarrativeMediaDeltaOpKind::Add,
                });
            }
            (true, false) => {
                audio_assets_removed += 1;
                audio_asset_deltas.push(NarrativeMediaAudioAssetDelta {
                    audio_path: path.to_owned(),
                    op: NarrativeMediaDeltaOpKind::Remove,
                });
            }
            _ => {}
        }
    }

    let mut all_line_keys = BTreeSet::new();
    for key in base.lines.keys() {
        all_line_keys.insert(key.as_str());
    }
    for key in target.lines.keys() {
        all_line_keys.insert(key.as_str());
    }

    let mut line_deltas = Vec::new();
    let mut lines_added = 0_usize;
    let mut lines_modified = 0_usize;
    let mut lines_removed = 0_usize;
    let mut lines_unchanged = 0_usize;
    for key in all_line_keys {
        match (base.lines.get(key), target.lines.get(key)) {
            (None, Some(target_spec)) => {
                lines_added += 1;
                line_deltas.push(NarrativeLineSpecDelta {
                    line_key: key.to_owned(),
                    op: NarrativeMediaDeltaOpKind::Add,
                    base_spec: None,
                    target_spec: Some(target_spec.clone()),
                });
            }
            (Some(base_spec), Some(target_spec)) => {
                if base_spec == target_spec {
                    lines_unchanged += 1;
                } else {
                    lines_modified += 1;
                    line_deltas.push(NarrativeLineSpecDelta {
                        line_key: key.to_owned(),
                        op: NarrativeMediaDeltaOpKind::Modify,
                        base_spec: Some(base_spec.clone()),
                        target_spec: Some(target_spec.clone()),
                    });
                }
            }
            (Some(base_spec), None) => {
                lines_removed += 1;
                line_deltas.push(NarrativeLineSpecDelta {
                    line_key: key.to_owned(),
                    op: NarrativeMediaDeltaOpKind::Remove,
                    base_spec: Some(base_spec.clone()),
                    target_spec: None,
                });
            }
            (None, None) => {}
        }
    }

    let base_bindings = flatten_manifest_bindings(base)?;
    let target_bindings = flatten_manifest_bindings(target)?;

    let mut all_binding_keys = BTreeSet::new();
    for key in base_bindings.keys() {
        all_binding_keys.insert(key.clone());
    }
    for key in target_bindings.keys() {
        all_binding_keys.insert(key.clone());
    }

    let mut binding_deltas = Vec::new();
    let mut bindings_added = 0_usize;
    let mut bindings_modified = 0_usize;
    let mut bindings_removed = 0_usize;
    let mut bindings_unchanged = 0_usize;
    let mut patch_voiceover_payload_bytes = 0_u64;

    for key in all_binding_keys {
        match (base_bindings.get(&key), target_bindings.get(&key)) {
            (None, Some(target_entry)) => {
                bindings_added += 1;
                patch_voiceover_payload_bytes =
                    patch_voiceover_payload_bytes.saturating_add(target_entry.voiceover_byte_size);
                binding_deltas.push(NarrativeMediaBindingDelta {
                    key,
                    op: NarrativeMediaDeltaOpKind::Add,
                    base_entry: None,
                    target_entry: Some(target_entry.clone()),
                });
            }
            (Some(base_entry), Some(target_entry)) => {
                if base_entry == target_entry {
                    bindings_unchanged += 1;
                } else {
                    bindings_modified += 1;
                    patch_voiceover_payload_bytes = patch_voiceover_payload_bytes
                        .saturating_add(target_entry.voiceover_byte_size);
                    binding_deltas.push(NarrativeMediaBindingDelta {
                        key,
                        op: NarrativeMediaDeltaOpKind::Modify,
                        base_entry: Some(base_entry.clone()),
                        target_entry: Some(target_entry.clone()),
                    });
                }
            }
            (Some(base_entry), None) => {
                bindings_removed += 1;
                binding_deltas.push(NarrativeMediaBindingDelta {
                    key,
                    op: NarrativeMediaDeltaOpKind::Remove,
                    base_entry: Some(base_entry.clone()),
                    target_entry: None,
                });
            }
            (None, None) => {}
        }
    }

    let base_voiceover_total_bytes = sum_binding_bytes(&base_bindings);
    let target_voiceover_total_bytes = sum_binding_bytes(&target_bindings);
    let base_duration_total = sum_binding_durations(&base_bindings);
    let target_duration_total = sum_binding_durations(&target_bindings);

    let stats = NarrativeMediaDeltaStats {
        audio_assets_added,
        audio_assets_removed,
        lines_added,
        lines_modified,
        lines_removed,
        lines_unchanged,
        bindings_added,
        bindings_modified,
        bindings_removed,
        bindings_unchanged,
        base_voiceover_total_bytes,
        target_voiceover_total_bytes,
        patch_voiceover_payload_bytes,
        net_voiceover_byte_delta: clamp_i128_to_i64(
            i128::from(target_voiceover_total_bytes) - i128::from(base_voiceover_total_bytes),
        ),
        net_voiceover_duration_delta_ms: clamp_i128_to_i64(
            i128::from(target_duration_total) - i128::from(base_duration_total),
        ),
    };

    let mut patch = NarrativeMediaDeltaPatch {
        schema_version: NARRATIVE_MEDIA_DELTA_SCHEMA_VERSION,
        base_default_locale: base.default_locale.clone(),
        target_default_locale: target.default_locale.clone(),
        base_manifest_digest_blake3: base.manifest_digest_blake3,
        target_manifest_digest_blake3: target.manifest_digest_blake3,
        audio_asset_deltas,
        line_deltas,
        binding_deltas,
        stats,
        patch_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(512);
    patch.patch_digest_blake3 = patch.compute_digest_blake3_into(&mut scratch);
    Ok(patch)
}

pub fn verify_narrative_media_delta(
    current: &NarrativeMediaBundleManifest,
    patch: &NarrativeMediaDeltaPatch,
) -> Result<NarrativeMediaDeltaVerificationReport, NarrativeMediaDeltaError> {
    let (_, report) = simulate_and_verify_narrative_delta(current, patch)?;
    Ok(report)
}

pub fn apply_narrative_media_delta(
    current: &mut NarrativeMediaBundleManifest,
    patch: &NarrativeMediaDeltaPatch,
) -> Result<NarrativeMediaDeltaApplyOutcome, NarrativeMediaDeltaError> {
    let (next_manifest, outcome) = apply_narrative_media_delta_cloned(current, patch)?;
    *current = next_manifest;
    Ok(outcome)
}

pub fn apply_narrative_media_delta_cloned(
    current: &NarrativeMediaBundleManifest,
    patch: &NarrativeMediaDeltaPatch,
) -> Result<
    (
        NarrativeMediaBundleManifest,
        NarrativeMediaDeltaApplyOutcome,
    ),
    NarrativeMediaDeltaError,
> {
    let (next_manifest, verification) = simulate_and_verify_narrative_delta(current, patch)?;
    let inverse_patch = plan_narrative_media_delta(&next_manifest, current)?;
    let mut rollback = NarrativeMediaDeltaRollbackPlan {
        schema_version: NARRATIVE_MEDIA_DELTA_SCHEMA_VERSION,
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
        NarrativeMediaDeltaApplyOutcome {
            verification,
            rollback,
        },
    ))
}

pub fn diagnose_narrative_media_delta(
    current: &NarrativeMediaBundleManifest,
    patch: &NarrativeMediaDeltaPatch,
) -> NarrativeMediaDeltaDiagnosticReport {
    let mut diagnostics = Vec::new();

    if current.schema_version != NARRATIVE_MEDIA_BUNDLE_SCHEMA_VERSION {
        diagnostics.push(NarrativeMediaDeltaDiagnostic {
            severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
            code: NarrativeMediaDeltaDiagnosticCode::BaseManifestInvalid,
            subject: String::from("base.schema_version"),
            detail: format!(
                "unsupported base manifest schema version {} (expected {})",
                current.schema_version, NARRATIVE_MEDIA_BUNDLE_SCHEMA_VERSION
            ),
        });
    }
    if !current.verify_self_digest() {
        diagnostics.push(NarrativeMediaDeltaDiagnostic {
            severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
            code: NarrativeMediaDeltaDiagnosticCode::BaseManifestInvalid,
            subject: String::from("base.manifest_digest_blake3"),
            detail: String::from("base manifest self-digest verification failed"),
        });
    }

    if patch.schema_version != NARRATIVE_MEDIA_DELTA_SCHEMA_VERSION {
        diagnostics.push(NarrativeMediaDeltaDiagnostic {
            severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
            code: NarrativeMediaDeltaDiagnosticCode::UnsupportedSchemaVersion,
            subject: String::from("patch.schema_version"),
            detail: format!(
                "unsupported delta patch schema version {} (expected {})",
                patch.schema_version, NARRATIVE_MEDIA_DELTA_SCHEMA_VERSION
            ),
        });
    }

    if let Err(err) = validate_canonical_locale(&patch.base_default_locale) {
        push_error_diagnostic(&mut diagnostics, "patch.base_default_locale", &err);
    }
    if let Err(err) = validate_canonical_locale(&patch.target_default_locale) {
        push_error_diagnostic(&mut diagnostics, "patch.target_default_locale", &err);
    }

    if current.default_locale != patch.base_default_locale {
        diagnostics.push(NarrativeMediaDeltaDiagnostic {
            severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
            code: NarrativeMediaDeltaDiagnosticCode::BaseDefaultLocaleMismatch,
            subject: String::from("base.default_locale"),
            detail: format!(
                "expected base default_locale `{}`, observed `{}`",
                patch.base_default_locale, current.default_locale
            ),
        });
    }

    if current.manifest_digest_blake3 != patch.base_manifest_digest_blake3 {
        diagnostics.push(NarrativeMediaDeltaDiagnostic {
            severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
            code: NarrativeMediaDeltaDiagnosticCode::BaseDigestMismatch,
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
        diagnostics.push(NarrativeMediaDeltaDiagnostic {
            severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
            code: NarrativeMediaDeltaDiagnosticCode::SelfDigestMismatch,
            subject: String::from("patch.patch_digest_blake3"),
            detail: format!(
                "expected patch digest {}, computed {}",
                patch.patch_digest_hex(),
                format_hex32(&computed_patch_digest)
            ),
        });
    }

    let mut prev_audio: Option<&str> = None;
    for delta in &patch.audio_asset_deltas {
        if let Err(err) = validate_canonical_virtual_path(&delta.audio_path) {
            push_error_diagnostic(&mut diagnostics, &delta.audio_path, &err);
        }
        if let Some(prev) = prev_audio
            && delta.audio_path.as_str() <= prev
        {
            diagnostics.push(NarrativeMediaDeltaDiagnostic {
                severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
                code: NarrativeMediaDeltaDiagnosticCode::NonCanonicalOrder,
                subject: delta.audio_path.clone(),
                detail: format!(
                    "audio asset delta `{}` must be strictly greater than `{prev}`",
                    delta.audio_path
                ),
            });
        }
        prev_audio = Some(delta.audio_path.as_str());

        let exists = current.known_audio_assets.contains(&delta.audio_path);
        match delta.op {
            NarrativeMediaDeltaOpKind::Add if exists => {
                diagnostics.push(NarrativeMediaDeltaDiagnostic {
                    severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
                    code: NarrativeMediaDeltaDiagnosticCode::PreconditionDrift,
                    subject: delta.audio_path.clone(),
                    detail: String::from("audio asset already exists before Add operation"),
                });
            }
            NarrativeMediaDeltaOpKind::Remove if !exists => {
                diagnostics.push(NarrativeMediaDeltaDiagnostic {
                    severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
                    code: NarrativeMediaDeltaDiagnosticCode::PreconditionDrift,
                    subject: delta.audio_path.clone(),
                    detail: String::from("audio asset missing before Remove operation"),
                });
            }
            NarrativeMediaDeltaOpKind::Modify => {
                diagnostics.push(NarrativeMediaDeltaDiagnostic {
                    severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
                    code: NarrativeMediaDeltaDiagnosticCode::InvalidDeltaEntry,
                    subject: delta.audio_path.clone(),
                    detail: String::from("known audio asset delta only supports Add or Remove"),
                });
            }
            _ => {}
        }
    }

    let mut prev_line: Option<&str> = None;
    for delta in &patch.line_deltas {
        if let Err(err) = validate_canonical_line_key(&delta.line_key) {
            push_error_diagnostic(&mut diagnostics, &delta.line_key, &err);
        }
        if let Some(prev) = prev_line
            && delta.line_key.as_str() <= prev
        {
            diagnostics.push(NarrativeMediaDeltaDiagnostic {
                severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
                code: NarrativeMediaDeltaDiagnosticCode::NonCanonicalOrder,
                subject: delta.line_key.clone(),
                detail: format!(
                    "line delta `{}` must be strictly greater than `{prev}`",
                    delta.line_key
                ),
            });
        }
        prev_line = Some(delta.line_key.as_str());

        if let Err(err) = validate_line_delta_structure(delta) {
            push_error_diagnostic(&mut diagnostics, &delta.line_key, &err);
        }

        let current_spec = current.lines.get(&delta.line_key);
        match delta.op {
            NarrativeMediaDeltaOpKind::Add if current_spec.is_some() => {
                diagnostics.push(NarrativeMediaDeltaDiagnostic {
                    severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
                    code: NarrativeMediaDeltaDiagnosticCode::PreconditionDrift,
                    subject: delta.line_key.clone(),
                    detail: String::from("line spec already exists before Add operation"),
                });
            }
            NarrativeMediaDeltaOpKind::Modify => match (current_spec, &delta.base_spec) {
                (None, _) => diagnostics.push(NarrativeMediaDeltaDiagnostic {
                    severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
                    code: NarrativeMediaDeltaDiagnosticCode::PreconditionDrift,
                    subject: delta.line_key.clone(),
                    detail: String::from("line spec missing before Modify operation"),
                }),
                (Some(actual), Some(expected)) if actual != expected => {
                    diagnostics.push(NarrativeMediaDeltaDiagnostic {
                        severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
                        code: NarrativeMediaDeltaDiagnosticCode::PreconditionDrift,
                        subject: delta.line_key.clone(),
                        detail: String::from("line spec drifted from expected base before Modify"),
                    });
                }
                _ => {}
            },
            NarrativeMediaDeltaOpKind::Remove => match (current_spec, &delta.base_spec) {
                (None, _) => diagnostics.push(NarrativeMediaDeltaDiagnostic {
                    severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
                    code: NarrativeMediaDeltaDiagnosticCode::PreconditionDrift,
                    subject: delta.line_key.clone(),
                    detail: String::from("line spec missing before Remove operation"),
                }),
                (Some(actual), Some(expected)) if actual != expected => {
                    diagnostics.push(NarrativeMediaDeltaDiagnostic {
                        severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
                        code: NarrativeMediaDeltaDiagnosticCode::PreconditionDrift,
                        subject: delta.line_key.clone(),
                        detail: String::from("line spec drifted from expected base before Remove"),
                    });
                }
                _ => {}
            },
            _ => {}
        }
    }

    let current_bindings = flatten_manifest_bindings_unchecked(current);
    let mut prev_binding: Option<&NarrativeMediaBindingKey> = None;
    for delta in &patch.binding_deltas {
        let label = delta.key.display_label();
        if let Err(err) = validate_canonical_line_key(&delta.key.line_key) {
            push_error_diagnostic(&mut diagnostics, &label, &err);
        }
        if let Err(err) = validate_canonical_locale(&delta.key.locale_tag) {
            push_error_diagnostic(&mut diagnostics, &label, &err);
        }
        if let Err(err) = validate_mount_id(&delta.key.mount_id) {
            push_error_diagnostic(&mut diagnostics, &label, &err);
        }
        if let Some(prev) = prev_binding
            && &delta.key <= prev
        {
            diagnostics.push(NarrativeMediaDeltaDiagnostic {
                severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
                code: NarrativeMediaDeltaDiagnosticCode::NonCanonicalOrder,
                subject: label.clone(),
                detail: format!(
                    "binding delta `{label}` must be strictly greater than `{}`",
                    prev.display_label()
                ),
            });
        }
        prev_binding = Some(&delta.key);

        if let Err(err) = validate_binding_delta_structure(delta) {
            push_error_diagnostic(&mut diagnostics, &label, &err);
        }

        let current_entry = current_bindings.get(&delta.key);
        match delta.op {
            NarrativeMediaDeltaOpKind::Add if current_entry.is_some() => {
                diagnostics.push(NarrativeMediaDeltaDiagnostic {
                    severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
                    code: NarrativeMediaDeltaDiagnosticCode::PreconditionDrift,
                    subject: label,
                    detail: String::from("binding entry already exists before Add operation"),
                });
            }
            NarrativeMediaDeltaOpKind::Modify => match (current_entry, &delta.base_entry) {
                (None, _) => diagnostics.push(NarrativeMediaDeltaDiagnostic {
                    severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
                    code: NarrativeMediaDeltaDiagnosticCode::PreconditionDrift,
                    subject: label,
                    detail: String::from("binding entry missing before Modify operation"),
                }),
                (Some(actual), Some(expected)) if actual != expected => {
                    diagnostics.push(NarrativeMediaDeltaDiagnostic {
                        severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
                        code: NarrativeMediaDeltaDiagnosticCode::PreconditionDrift,
                        subject: label,
                        detail: String::from(
                            "binding entry drifted from expected base before Modify",
                        ),
                    });
                }
                _ => {}
            },
            NarrativeMediaDeltaOpKind::Remove => match (current_entry, &delta.base_entry) {
                (None, _) => diagnostics.push(NarrativeMediaDeltaDiagnostic {
                    severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
                    code: NarrativeMediaDeltaDiagnosticCode::PreconditionDrift,
                    subject: label,
                    detail: String::from("binding entry missing before Remove operation"),
                }),
                (Some(actual), Some(expected)) if actual != expected => {
                    diagnostics.push(NarrativeMediaDeltaDiagnostic {
                        severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
                        code: NarrativeMediaDeltaDiagnosticCode::PreconditionDrift,
                        subject: label,
                        detail: String::from(
                            "binding entry drifted from expected base before Remove",
                        ),
                    });
                }
                _ => {}
            },
            _ => {}
        }
    }

    if diagnostics.is_empty()
        && let Err(err) = simulate_and_verify_narrative_delta(current, patch)
    {
        push_error_diagnostic(&mut diagnostics, "patch.simulation", &err);
    }

    diagnostics.sort();
    diagnostics.dedup();

    let mut summary = NarrativeMediaDeltaDiagnosticSummary::default();
    for diag in &diagnostics {
        match diag.severity {
            NarrativeMediaDeltaDiagnosticSeverity::Info => summary.info_count += 1,
            NarrativeMediaDeltaDiagnosticSeverity::Warning => summary.warning_count += 1,
            NarrativeMediaDeltaDiagnosticSeverity::Error => summary.error_count += 1,
        }
    }

    let mut report = NarrativeMediaDeltaDiagnosticReport {
        schema_version: NARRATIVE_MEDIA_DELTA_SCHEMA_VERSION,
        patch_digest_blake3: patch.patch_digest_blake3,
        observed_base_digest_blake3: current.manifest_digest_blake3,
        summary,
        diagnostics,
        report_digest_blake3: [0_u8; 32],
    };
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    report
}

fn simulate_and_verify_narrative_delta(
    current: &NarrativeMediaBundleManifest,
    patch: &NarrativeMediaDeltaPatch,
) -> Result<
    (
        NarrativeMediaBundleManifest,
        NarrativeMediaDeltaVerificationReport,
    ),
    NarrativeMediaDeltaError,
> {
    validate_manifest_baseline(current, "current")?;
    patch.validate_integrity()?;

    if current.default_locale != patch.base_default_locale {
        return Err(NarrativeMediaDeltaError::BaseDefaultLocaleMismatch {
            expected: patch.base_default_locale.clone(),
            actual: current.default_locale.clone(),
        });
    }

    let mut staged_audio = current.known_audio_assets.clone();
    for delta in &patch.audio_asset_deltas {
        match delta.op {
            NarrativeMediaDeltaOpKind::Add => {
                if !staged_audio.insert(delta.audio_path.clone()) {
                    return Err(NarrativeMediaDeltaError::PreconditionDrift {
                        subject: delta.audio_path.clone(),
                        reason: String::from("audio asset already exists before Add operation"),
                    });
                }
            }
            NarrativeMediaDeltaOpKind::Remove => {
                if !staged_audio.remove(&delta.audio_path) {
                    return Err(NarrativeMediaDeltaError::PreconditionDrift {
                        subject: delta.audio_path.clone(),
                        reason: String::from("audio asset missing before Remove operation"),
                    });
                }
            }
            NarrativeMediaDeltaOpKind::Modify => {
                return Err(NarrativeMediaDeltaError::InvalidDeltaEntry {
                    subject: delta.audio_path.clone(),
                    reason: String::from("known audio asset delta only supports Add or Remove"),
                });
            }
        }
    }

    let mut staged_lines = current.lines.clone();
    for delta in &patch.line_deltas {
        match delta.op {
            NarrativeMediaDeltaOpKind::Add => {
                if staged_lines.contains_key(&delta.line_key) {
                    return Err(NarrativeMediaDeltaError::PreconditionDrift {
                        subject: delta.line_key.clone(),
                        reason: String::from("line spec already exists before Add operation"),
                    });
                }
                let target_spec = delta.target_spec.clone().ok_or_else(|| {
                    NarrativeMediaDeltaError::InvalidDeltaEntry {
                        subject: delta.line_key.clone(),
                        reason: String::from("Add line delta missing target_spec"),
                    }
                })?;
                staged_lines.insert(delta.line_key.clone(), target_spec);
            }
            NarrativeMediaDeltaOpKind::Modify => {
                let existing = staged_lines.get(&delta.line_key).ok_or_else(|| {
                    NarrativeMediaDeltaError::PreconditionDrift {
                        subject: delta.line_key.clone(),
                        reason: String::from("line spec missing before Modify operation"),
                    }
                })?;
                let expected_base = delta.base_spec.as_ref().ok_or_else(|| {
                    NarrativeMediaDeltaError::InvalidDeltaEntry {
                        subject: delta.line_key.clone(),
                        reason: String::from("Modify line delta missing base_spec"),
                    }
                })?;
                if existing != expected_base {
                    return Err(NarrativeMediaDeltaError::PreconditionDrift {
                        subject: delta.line_key.clone(),
                        reason: String::from("line spec drifted from expected base before Modify"),
                    });
                }
                let target_spec = delta.target_spec.clone().ok_or_else(|| {
                    NarrativeMediaDeltaError::InvalidDeltaEntry {
                        subject: delta.line_key.clone(),
                        reason: String::from("Modify line delta missing target_spec"),
                    }
                })?;
                staged_lines.insert(delta.line_key.clone(), target_spec);
            }
            NarrativeMediaDeltaOpKind::Remove => {
                let existing = staged_lines.get(&delta.line_key).ok_or_else(|| {
                    NarrativeMediaDeltaError::PreconditionDrift {
                        subject: delta.line_key.clone(),
                        reason: String::from("line spec missing before Remove operation"),
                    }
                })?;
                let expected_base = delta.base_spec.as_ref().ok_or_else(|| {
                    NarrativeMediaDeltaError::InvalidDeltaEntry {
                        subject: delta.line_key.clone(),
                        reason: String::from("Remove line delta missing base_spec"),
                    }
                })?;
                if existing != expected_base {
                    return Err(NarrativeMediaDeltaError::PreconditionDrift {
                        subject: delta.line_key.clone(),
                        reason: String::from("line spec drifted from expected base before Remove"),
                    });
                }
                staged_lines.remove(&delta.line_key);
            }
        }
    }

    let mut staged_bindings = flatten_manifest_bindings(current)?;
    for delta in &patch.binding_deltas {
        let subject = delta.key.display_label();
        match delta.op {
            NarrativeMediaDeltaOpKind::Add => {
                if staged_bindings.contains_key(&delta.key) {
                    return Err(NarrativeMediaDeltaError::PreconditionDrift {
                        subject,
                        reason: String::from("binding entry already exists before Add operation"),
                    });
                }
                let target_entry = delta.target_entry.clone().ok_or_else(|| {
                    NarrativeMediaDeltaError::InvalidDeltaEntry {
                        subject: delta.key.display_label(),
                        reason: String::from("Add binding delta missing target_entry"),
                    }
                })?;
                staged_bindings.insert(delta.key.clone(), target_entry);
            }
            NarrativeMediaDeltaOpKind::Modify => {
                let existing = staged_bindings.get(&delta.key).ok_or_else(|| {
                    NarrativeMediaDeltaError::PreconditionDrift {
                        subject: delta.key.display_label(),
                        reason: String::from("binding entry missing before Modify operation"),
                    }
                })?;
                let expected_base = delta.base_entry.as_ref().ok_or_else(|| {
                    NarrativeMediaDeltaError::InvalidDeltaEntry {
                        subject: delta.key.display_label(),
                        reason: String::from("Modify binding delta missing base_entry"),
                    }
                })?;
                if existing != expected_base {
                    return Err(NarrativeMediaDeltaError::PreconditionDrift {
                        subject,
                        reason: String::from(
                            "binding entry drifted from expected base before Modify",
                        ),
                    });
                }
                let target_entry = delta.target_entry.clone().ok_or_else(|| {
                    NarrativeMediaDeltaError::InvalidDeltaEntry {
                        subject: delta.key.display_label(),
                        reason: String::from("Modify binding delta missing target_entry"),
                    }
                })?;
                staged_bindings.insert(delta.key.clone(), target_entry);
            }
            NarrativeMediaDeltaOpKind::Remove => {
                let existing = staged_bindings.get(&delta.key).ok_or_else(|| {
                    NarrativeMediaDeltaError::PreconditionDrift {
                        subject: delta.key.display_label(),
                        reason: String::from("binding entry missing before Remove operation"),
                    }
                })?;
                let expected_base = delta.base_entry.as_ref().ok_or_else(|| {
                    NarrativeMediaDeltaError::InvalidDeltaEntry {
                        subject: delta.key.display_label(),
                        reason: String::from("Remove binding delta missing base_entry"),
                    }
                })?;
                if existing != expected_base {
                    return Err(NarrativeMediaDeltaError::PreconditionDrift {
                        subject,
                        reason: String::from(
                            "binding entry drifted from expected base before Remove",
                        ),
                    });
                }
                staged_bindings.remove(&delta.key);
            }
        }
    }

    if current.manifest_digest_blake3 != patch.base_manifest_digest_blake3 {
        return Err(NarrativeMediaDeltaError::BaseDigestMismatch {
            expected_hex: patch.base_manifest_digest_hex(),
            actual_hex: current.manifest_digest_hex(),
        });
    }

    let next_manifest = NarrativeMediaBundleBuilder::default()
        .with_default_locale(patch.target_default_locale.clone())
        .register_known_audio_assets(staged_audio)
        .register_lines(staged_lines.into_values())
        .add_bindings(staged_bindings.into_values())
        .build()
        .map_err(|err| NarrativeMediaDeltaError::InvalidDeltaEntry {
            subject: String::from("target_manifest"),
            reason: err.to_string(),
        })?;

    if next_manifest.manifest_digest_blake3 != patch.target_manifest_digest_blake3 {
        return Err(NarrativeMediaDeltaError::TargetDigestMismatch {
            expected_hex: patch.target_manifest_digest_hex(),
            actual_hex: next_manifest.manifest_digest_hex(),
        });
    }

    let mut report = NarrativeMediaDeltaVerificationReport {
        schema_version: NARRATIVE_MEDIA_DELTA_SCHEMA_VERSION,
        patch_digest_blake3: patch.patch_digest_blake3,
        actual_base_digest_blake3: current.manifest_digest_blake3,
        simulated_target_digest_blake3: next_manifest.manifest_digest_blake3,
        audio_asset_ops_verified: patch.audio_asset_deltas.len(),
        line_ops_verified: patch.line_deltas.len(),
        binding_ops_verified: patch.binding_deltas.len(),
        stats: patch.stats,
        report_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);

    Ok((next_manifest, report))
}

fn push_error_diagnostic(
    diagnostics: &mut Vec<NarrativeMediaDeltaDiagnostic>,
    subject: &str,
    err: &NarrativeMediaDeltaError,
) {
    let code = match err {
        NarrativeMediaDeltaError::UnsupportedSchemaVersion { .. } => {
            NarrativeMediaDeltaDiagnosticCode::UnsupportedSchemaVersion
        }
        NarrativeMediaDeltaError::BaseManifestInvalid { .. } => {
            NarrativeMediaDeltaDiagnosticCode::BaseManifestInvalid
        }
        NarrativeMediaDeltaError::BaseDefaultLocaleMismatch { .. } => {
            NarrativeMediaDeltaDiagnosticCode::BaseDefaultLocaleMismatch
        }
        NarrativeMediaDeltaError::BaseDigestMismatch { .. } => {
            NarrativeMediaDeltaDiagnosticCode::BaseDigestMismatch
        }
        NarrativeMediaDeltaError::TargetDigestMismatch { .. } => {
            NarrativeMediaDeltaDiagnosticCode::TargetDigestMismatch
        }
        NarrativeMediaDeltaError::SelfDigestMismatch { .. } => {
            NarrativeMediaDeltaDiagnosticCode::SelfDigestMismatch
        }
        NarrativeMediaDeltaError::InvalidVirtualPath { .. } => {
            NarrativeMediaDeltaDiagnosticCode::InvalidVirtualPath
        }
        NarrativeMediaDeltaError::ReservedPath { .. } => {
            NarrativeMediaDeltaDiagnosticCode::ReservedPath
        }
        NarrativeMediaDeltaError::InvalidLocale { .. } => {
            NarrativeMediaDeltaDiagnosticCode::InvalidLocale
        }
        NarrativeMediaDeltaError::InvalidLineKey { .. } => {
            NarrativeMediaDeltaDiagnosticCode::InvalidLineKey
        }
        NarrativeMediaDeltaError::InvalidSceneId { .. } => {
            NarrativeMediaDeltaDiagnosticCode::InvalidSceneId
        }
        NarrativeMediaDeltaError::InvalidSubtitleKey { .. } => {
            NarrativeMediaDeltaDiagnosticCode::InvalidSubtitleKey
        }
        NarrativeMediaDeltaError::InvalidMountId { .. } => {
            NarrativeMediaDeltaDiagnosticCode::InvalidMountId
        }
        NarrativeMediaDeltaError::InvalidDigestHex { .. } => {
            NarrativeMediaDeltaDiagnosticCode::InvalidAudioDigest
        }
        NarrativeMediaDeltaError::InvalidAudioBinding { .. } => {
            NarrativeMediaDeltaDiagnosticCode::InvalidAudioBinding
        }
        NarrativeMediaDeltaError::InvalidTimecode { .. } => {
            NarrativeMediaDeltaDiagnosticCode::InvalidTimecode
        }
        NarrativeMediaDeltaError::NonCanonicalOrder { .. } => {
            NarrativeMediaDeltaDiagnosticCode::NonCanonicalOrder
        }
        NarrativeMediaDeltaError::PreconditionDrift { .. } => {
            NarrativeMediaDeltaDiagnosticCode::PreconditionDrift
        }
        NarrativeMediaDeltaError::StatsMismatch { .. } => {
            NarrativeMediaDeltaDiagnosticCode::StatsMismatch
        }
        NarrativeMediaDeltaError::InvalidDeltaEntry { .. }
        | NarrativeMediaDeltaError::SizeLimitExceeded { .. }
        | NarrativeMediaDeltaError::Deserialize { .. } => {
            NarrativeMediaDeltaDiagnosticCode::InvalidDeltaEntry
        }
    };
    diagnostics.push(NarrativeMediaDeltaDiagnostic {
        severity: NarrativeMediaDeltaDiagnosticSeverity::Error,
        code,
        subject: subject.to_owned(),
        detail: err.to_string(),
    });
}

fn validate_manifest_baseline(
    manifest: &NarrativeMediaBundleManifest,
    label: &str,
) -> Result<(), NarrativeMediaDeltaError> {
    if manifest.schema_version != NARRATIVE_MEDIA_BUNDLE_SCHEMA_VERSION {
        return Err(NarrativeMediaDeltaError::BaseManifestInvalid {
            reason: format!(
                "{label} manifest schema version {} != expected {}",
                manifest.schema_version, NARRATIVE_MEDIA_BUNDLE_SCHEMA_VERSION
            ),
        });
    }
    if !manifest.verify_self_digest() {
        return Err(NarrativeMediaDeltaError::BaseManifestInvalid {
            reason: format!("{label} manifest self-digest mismatch"),
        });
    }
    validate_canonical_locale(&manifest.default_locale)?;
    for path in &manifest.known_audio_assets {
        validate_canonical_virtual_path(path)?;
    }
    for (line_key, spec) in &manifest.lines {
        validate_canonical_line_key(line_key)?;
        validate_line_spec_fields(spec, line_key)?;
    }
    for (line_key, locales) in &manifest.bindings {
        validate_canonical_line_key(line_key)?;
        for (locale_tag, slot) in locales {
            validate_canonical_locale(locale_tag)?;
            for entry in std::iter::once(&slot.active).chain(slot.override_chain.iter()) {
                let key = NarrativeMediaBindingKey::new(
                    line_key.clone(),
                    locale_tag.clone(),
                    entry.origin.mount_id.clone(),
                );
                validate_binding_entry_fields(entry, &key)?;
            }
        }
    }
    Ok(())
}

fn flatten_manifest_bindings(
    manifest: &NarrativeMediaBundleManifest,
) -> Result<BTreeMap<NarrativeMediaBindingKey, NarrativeMediaBindingEntry>, NarrativeMediaDeltaError>
{
    let mut map = BTreeMap::new();
    for (line_key, locales) in &manifest.bindings {
        for (locale_tag, slot) in locales {
            for entry in std::iter::once(&slot.active).chain(slot.override_chain.iter()) {
                let key = NarrativeMediaBindingKey::new(
                    line_key.clone(),
                    locale_tag.clone(),
                    entry.origin.mount_id.clone(),
                );
                if map.insert(key.clone(), entry.clone()).is_some() {
                    return Err(NarrativeMediaDeltaError::BaseManifestInvalid {
                        reason: format!("duplicate binding key `{}`", key.display_label()),
                    });
                }
            }
        }
    }
    Ok(map)
}

fn flatten_manifest_bindings_unchecked(
    manifest: &NarrativeMediaBundleManifest,
) -> BTreeMap<NarrativeMediaBindingKey, NarrativeMediaBindingEntry> {
    let mut map = BTreeMap::new();
    for (line_key, locales) in &manifest.bindings {
        for (locale_tag, slot) in locales {
            for entry in std::iter::once(&slot.active).chain(slot.override_chain.iter()) {
                let key = NarrativeMediaBindingKey::new(
                    line_key.clone(),
                    locale_tag.clone(),
                    entry.origin.mount_id.clone(),
                );
                map.insert(key, entry.clone());
            }
        }
    }
    map
}

fn sum_binding_bytes(
    bindings: &BTreeMap<NarrativeMediaBindingKey, NarrativeMediaBindingEntry>,
) -> u64 {
    bindings.values().fold(0_u64, |acc, item| {
        acc.saturating_add(item.voiceover_byte_size)
    })
}

fn sum_binding_durations(
    bindings: &BTreeMap<NarrativeMediaBindingKey, NarrativeMediaBindingEntry>,
) -> u64 {
    bindings.values().fold(0_u64, |acc, item| {
        acc.saturating_add(u64::from(item.voiceover_duration_ms))
    })
}

fn validate_canonical_virtual_path(raw: &str) -> Result<(), NarrativeMediaDeltaError> {
    let normalized = validate_narrative_virtual_path(raw).map_err(|err| {
        if is_reserved_mod_path(raw) {
            NarrativeMediaDeltaError::ReservedPath {
                path: raw.to_owned(),
            }
        } else {
            match err {
                crate::narrative_media_bundle::NarrativeMediaError::ReservedPath { path } => {
                    NarrativeMediaDeltaError::ReservedPath { path }
                }
                other => NarrativeMediaDeltaError::InvalidVirtualPath {
                    raw_path: raw.to_owned(),
                    reason: other.to_string(),
                },
            }
        }
    })?;
    if normalized != raw {
        return Err(NarrativeMediaDeltaError::InvalidVirtualPath {
            raw_path: raw.to_owned(),
            reason: format!("expected canonical path `{normalized}`"),
        });
    }
    Ok(())
}

fn validate_canonical_locale(raw: &str) -> Result<(), NarrativeMediaDeltaError> {
    let normalized =
        normalize_locale_tag(raw).map_err(|err| NarrativeMediaDeltaError::InvalidLocale {
            locale: raw.to_owned(),
            reason: err.to_string(),
        })?;
    if normalized != raw {
        return Err(NarrativeMediaDeltaError::InvalidLocale {
            locale: raw.to_owned(),
            reason: format!("expected canonical locale `{normalized}`"),
        });
    }
    Ok(())
}

fn validate_canonical_line_key(raw: &str) -> Result<(), NarrativeMediaDeltaError> {
    let normalized = validate_narrative_line_key(raw).map_err(|err| {
        NarrativeMediaDeltaError::InvalidLineKey {
            line_key: raw.to_owned(),
            reason: err.to_string(),
        }
    })?;
    if normalized != raw {
        return Err(NarrativeMediaDeltaError::InvalidLineKey {
            line_key: raw.to_owned(),
            reason: format!("expected canonical line key `{normalized}`"),
        });
    }
    Ok(())
}

fn validate_canonical_scene_id(raw: &str) -> Result<(), NarrativeMediaDeltaError> {
    let normalized = validate_narrative_scene_id(raw).map_err(|err| {
        NarrativeMediaDeltaError::InvalidSceneId {
            scene_id: raw.to_owned(),
            reason: err.to_string(),
        }
    })?;
    if normalized != raw {
        return Err(NarrativeMediaDeltaError::InvalidSceneId {
            scene_id: raw.to_owned(),
            reason: format!("expected canonical scene id `{normalized}`"),
        });
    }
    Ok(())
}

fn validate_canonical_subtitle_key(raw: &str) -> Result<(), NarrativeMediaDeltaError> {
    let trimmed = raw.trim();
    validate_i18n_key(trimmed).map_err(|err| NarrativeMediaDeltaError::InvalidSubtitleKey {
        subtitle_key: raw.to_owned(),
        reason: err.to_string(),
    })?;
    if trimmed != raw {
        return Err(NarrativeMediaDeltaError::InvalidSubtitleKey {
            subtitle_key: raw.to_owned(),
            reason: format!("expected canonical subtitle key `{trimmed}`"),
        });
    }
    Ok(())
}

fn validate_mount_id(mount_id: &str) -> Result<(), NarrativeMediaDeltaError> {
    if mount_id.is_empty() {
        return Err(NarrativeMediaDeltaError::InvalidMountId {
            mount_id: mount_id.to_owned(),
            reason: String::from("mount_id must not be empty"),
        });
    }
    if mount_id.len() > MAX_NARRATIVE_MOUNT_ID_LEN {
        return Err(NarrativeMediaDeltaError::InvalidMountId {
            mount_id: mount_id.to_owned(),
            reason: format!("mount_id exceeds max length {MAX_NARRATIVE_MOUNT_ID_LEN}"),
        });
    }
    if mount_id
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(NarrativeMediaDeltaError::InvalidMountId {
            mount_id: mount_id.to_owned(),
            reason: String::from("mount_id must not contain whitespace or control chars"),
        });
    }
    Ok(())
}

fn validate_line_spec_fields(
    spec: &NarrativeLineSpec,
    expected_line_key: &str,
) -> Result<(), NarrativeMediaDeltaError> {
    if spec.line_key != expected_line_key {
        return Err(NarrativeMediaDeltaError::InvalidDeltaEntry {
            subject: expected_line_key.to_owned(),
            reason: format!(
                "line spec line_key `{}` mismatches delta key `{expected_line_key}`",
                spec.line_key
            ),
        });
    }
    validate_canonical_scene_id(&spec.scene_id)?;
    validate_canonical_subtitle_key(&spec.default_subtitle_key)?;
    if let Some(speaker) = &spec.speaker_id
        && (speaker.trim().is_empty() || speaker.trim() != speaker)
    {
        return Err(NarrativeMediaDeltaError::InvalidDeltaEntry {
            subject: expected_line_key.to_owned(),
            reason: format!("speaker_id `{speaker}` must be non-empty and trimmed"),
        });
    }
    Ok(())
}

fn validate_line_delta_structure(
    delta: &NarrativeLineSpecDelta,
) -> Result<(), NarrativeMediaDeltaError> {
    match delta.op {
        NarrativeMediaDeltaOpKind::Add => {
            if delta.base_spec.is_some() || delta.target_spec.is_none() {
                return Err(NarrativeMediaDeltaError::InvalidDeltaEntry {
                    subject: delta.line_key.clone(),
                    reason: String::from(
                        "Add line delta must have base_spec=None and target_spec=Some",
                    ),
                });
            }
            if let Some(target) = &delta.target_spec {
                validate_line_spec_fields(target, &delta.line_key)?;
            }
        }
        NarrativeMediaDeltaOpKind::Modify => {
            let (Some(base), Some(target)) = (&delta.base_spec, &delta.target_spec) else {
                return Err(NarrativeMediaDeltaError::InvalidDeltaEntry {
                    subject: delta.line_key.clone(),
                    reason: String::from(
                        "Modify line delta must include both base_spec and target_spec",
                    ),
                });
            };
            validate_line_spec_fields(base, &delta.line_key)?;
            validate_line_spec_fields(target, &delta.line_key)?;
            if base == target {
                return Err(NarrativeMediaDeltaError::InvalidDeltaEntry {
                    subject: delta.line_key.clone(),
                    reason: String::from(
                        "Modify line delta base_spec and target_spec must not be identical",
                    ),
                });
            }
        }
        NarrativeMediaDeltaOpKind::Remove => {
            if delta.base_spec.is_none() || delta.target_spec.is_some() {
                return Err(NarrativeMediaDeltaError::InvalidDeltaEntry {
                    subject: delta.line_key.clone(),
                    reason: String::from(
                        "Remove line delta must have base_spec=Some and target_spec=None",
                    ),
                });
            }
            if let Some(base) = &delta.base_spec {
                validate_line_spec_fields(base, &delta.line_key)?;
            }
        }
    }
    Ok(())
}

fn validate_binding_entry_fields(
    entry: &NarrativeMediaBindingEntry,
    expected_key: &NarrativeMediaBindingKey,
) -> Result<(), NarrativeMediaDeltaError> {
    if entry.line_key != expected_key.line_key
        || entry.locale_tag != expected_key.locale_tag
        || entry.origin.mount_id != expected_key.mount_id
    {
        return Err(NarrativeMediaDeltaError::InvalidDeltaEntry {
            subject: expected_key.display_label(),
            reason: format!(
                "binding entry `{}[{}]@{}` mismatches delta key `{}`",
                entry.line_key,
                entry.locale_tag,
                entry.origin.mount_id,
                expected_key.display_label()
            ),
        });
    }
    validate_mount_id(&entry.origin.mount_id)?;
    match (&entry.voiceover_audio_path, &entry.voiceover_blake3_hex) {
        (Some(path), Some(digest)) => {
            validate_canonical_virtual_path(path)?;
            if !is_valid_hex_digest(digest) {
                return Err(NarrativeMediaDeltaError::InvalidDigestHex {
                    digest_hex: digest.clone(),
                });
            }
        }
        (Some(_), None) => {
            return Err(NarrativeMediaDeltaError::InvalidAudioBinding {
                line_key: entry.line_key.clone(),
                locale_tag: entry.locale_tag.clone(),
                reason: String::from(
                    "voiceover_blake3_hex is required when voiceover_audio_path is set",
                ),
            });
        }
        (None, Some(_)) => {
            return Err(NarrativeMediaDeltaError::InvalidAudioBinding {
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
        validate_canonical_subtitle_key(sub_key)?;
    }
    for cue in &entry.subtitle_cues {
        validate_canonical_subtitle_key(&cue.subtitle_key)?;
    }
    validate_binding_timecodes(entry)?;
    Ok(())
}

fn validate_binding_timecodes(
    entry: &NarrativeMediaBindingEntry,
) -> Result<(), NarrativeMediaDeltaError> {
    let duration = entry.voiceover_duration_ms;

    let mut prev_sub_end: Option<u32> = None;
    for (idx, cue) in entry.subtitle_cues.iter().enumerate() {
        if cue.start_ms >= cue.end_ms {
            return Err(NarrativeMediaDeltaError::InvalidTimecode {
                line_key: entry.line_key.clone(),
                locale_tag: entry.locale_tag.clone(),
                mount_id: entry.origin.mount_id.clone(),
                reason: format!(
                    "subtitle cue #{idx} has invalid range {}ms..{}ms",
                    cue.start_ms, cue.end_ms
                ),
            });
        }
        if let Some(prev_end) = prev_sub_end
            && cue.start_ms < prev_end
        {
            return Err(NarrativeMediaDeltaError::InvalidTimecode {
                line_key: entry.line_key.clone(),
                locale_tag: entry.locale_tag.clone(),
                mount_id: entry.origin.mount_id.clone(),
                reason: format!(
                    "subtitle cue #{idx} starts at {}ms before previous end {}ms",
                    cue.start_ms, prev_end
                ),
            });
        }
        if duration == 0 || cue.end_ms > duration {
            return Err(NarrativeMediaDeltaError::InvalidTimecode {
                line_key: entry.line_key.clone(),
                locale_tag: entry.locale_tag.clone(),
                mount_id: entry.origin.mount_id.clone(),
                reason: format!(
                    "subtitle cue #{idx} ends at {}ms exceeding voiceover duration {}ms",
                    cue.end_ms, duration
                ),
            });
        }
        prev_sub_end = Some(cue.end_ms);
    }

    let mut prev_lip_end: Option<u64> = None;
    for (idx, cue) in entry.lip_sync_cues.iter().enumerate() {
        if cue.duration_ms == 0 {
            return Err(NarrativeMediaDeltaError::InvalidTimecode {
                line_key: entry.line_key.clone(),
                locale_tag: entry.locale_tag.clone(),
                mount_id: entry.origin.mount_id.clone(),
                reason: format!("lip-sync cue #{idx} at {}ms has zero duration", cue.at_ms),
            });
        }
        if cue.weight_permille > MAX_LIP_SYNC_WEIGHT_PERMILLE {
            return Err(NarrativeMediaDeltaError::InvalidTimecode {
                line_key: entry.line_key.clone(),
                locale_tag: entry.locale_tag.clone(),
                mount_id: entry.origin.mount_id.clone(),
                reason: format!(
                    "lip-sync cue #{idx} weight {} exceeds max {MAX_LIP_SYNC_WEIGHT_PERMILLE}",
                    cue.weight_permille
                ),
            });
        }
        let at_ms = u64::from(cue.at_ms);
        if let Some(prev_end) = prev_lip_end
            && at_ms < prev_end
        {
            return Err(NarrativeMediaDeltaError::InvalidTimecode {
                line_key: entry.line_key.clone(),
                locale_tag: entry.locale_tag.clone(),
                mount_id: entry.origin.mount_id.clone(),
                reason: format!(
                    "lip-sync cue #{idx} at {at_ms}ms overlaps previous cue ending at {prev_end}ms"
                ),
            });
        }
        let end_ms = at_ms + u64::from(cue.duration_ms);
        if duration == 0 || end_ms > u64::from(duration) {
            return Err(NarrativeMediaDeltaError::InvalidTimecode {
                line_key: entry.line_key.clone(),
                locale_tag: entry.locale_tag.clone(),
                mount_id: entry.origin.mount_id.clone(),
                reason: format!(
                    "lip-sync cue #{idx} ends at {end_ms}ms exceeding voiceover duration {duration}ms"
                ),
            });
        }
        prev_lip_end = Some(end_ms);
    }

    Ok(())
}

fn validate_binding_delta_structure(
    delta: &NarrativeMediaBindingDelta,
) -> Result<(), NarrativeMediaDeltaError> {
    let subject = delta.key.display_label();
    match delta.op {
        NarrativeMediaDeltaOpKind::Add => {
            if delta.base_entry.is_some() || delta.target_entry.is_none() {
                return Err(NarrativeMediaDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Add binding delta must have base_entry=None and target_entry=Some",
                    ),
                });
            }
            if let Some(target) = &delta.target_entry {
                validate_binding_entry_fields(target, &delta.key)?;
            }
        }
        NarrativeMediaDeltaOpKind::Modify => {
            let (Some(base), Some(target)) = (&delta.base_entry, &delta.target_entry) else {
                return Err(NarrativeMediaDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify binding delta must include both base_entry and target_entry",
                    ),
                });
            };
            validate_binding_entry_fields(base, &delta.key)?;
            validate_binding_entry_fields(target, &delta.key)?;
            if base == target {
                return Err(NarrativeMediaDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify binding delta base_entry and target_entry must not be identical",
                    ),
                });
            }
        }
        NarrativeMediaDeltaOpKind::Remove => {
            if delta.base_entry.is_none() || delta.target_entry.is_some() {
                return Err(NarrativeMediaDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Remove binding delta must have base_entry=Some and target_entry=None",
                    ),
                });
            }
            if let Some(base) = &delta.base_entry {
                validate_binding_entry_fields(base, &delta.key)?;
            }
        }
    }
    Ok(())
}

fn check_payload_size(raw: &str) -> Result<(), NarrativeMediaDeltaError> {
    if raw.len() > MAX_NARRATIVE_MEDIA_DELTA_BYTES {
        return Err(NarrativeMediaDeltaError::SizeLimitExceeded {
            bytes: raw.len(),
            max_bytes: MAX_NARRATIVE_MEDIA_DELTA_BYTES,
        });
    }
    Ok(())
}

fn clamp_i128_to_i64(value: i128) -> i64 {
    value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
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

fn encode_opt_str(out: &mut Vec<u8>, text: Option<&str>) {
    match text {
        Some(value) => {
            out.push(1);
            encode_str(out, value);
        }
        None => out.push(0),
    }
}

fn encode_line_spec(out: &mut Vec<u8>, spec: &NarrativeLineSpec) {
    encode_str(out, &spec.line_key);
    encode_str(out, &spec.scene_id);
    encode_opt_str(out, spec.speaker_id.as_deref());
    encode_str(out, &spec.default_subtitle_key);
    out.push(u8::from(spec.require_voiceover));
    out.push(u8::from(spec.require_subtitle));
}

fn encode_opt_line_spec(out: &mut Vec<u8>, spec: Option<&NarrativeLineSpec>) {
    match spec {
        Some(value) => {
            out.push(1);
            encode_line_spec(out, value);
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

fn viseme_tag(viseme: LipSyncViseme) -> u8 {
    match viseme {
        LipSyncViseme::Silence => 0,
        LipSyncViseme::AA => 1,
        LipSyncViseme::EE => 2,
        LipSyncViseme::IH => 3,
        LipSyncViseme::OH => 4,
        LipSyncViseme::OU => 5,
        LipSyncViseme::FV => 6,
        LipSyncViseme::TH => 7,
        LipSyncViseme::MBP => 8,
        LipSyncViseme::LNTD => 9,
        LipSyncViseme::CHSH => 10,
        LipSyncViseme::KG => 11,
    }
}

fn parse_viseme(raw: &str) -> Result<LipSyncViseme, String> {
    match raw {
        "Silence" => Ok(LipSyncViseme::Silence),
        "AA" => Ok(LipSyncViseme::AA),
        "EE" => Ok(LipSyncViseme::EE),
        "IH" => Ok(LipSyncViseme::IH),
        "OH" => Ok(LipSyncViseme::OH),
        "OU" => Ok(LipSyncViseme::OU),
        "FV" => Ok(LipSyncViseme::FV),
        "TH" => Ok(LipSyncViseme::TH),
        "MBP" => Ok(LipSyncViseme::MBP),
        "LNTD" => Ok(LipSyncViseme::LNTD),
        "CHSH" => Ok(LipSyncViseme::CHSH),
        "KG" => Ok(LipSyncViseme::KG),
        other => Err(format!("unknown LipSyncViseme `{other}`")),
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

    encode_len(out, entry.subtitle_cues.len());
    for cue in &entry.subtitle_cues {
        encode_u32(out, cue.start_ms);
        encode_u32(out, cue.end_ms);
        encode_str(out, &cue.subtitle_key);
    }

    encode_len(out, entry.lip_sync_cues.len());
    for cue in &entry.lip_sync_cues {
        encode_u32(out, cue.at_ms);
        encode_u32(out, cue.duration_ms);
        out.push(viseme_tag(cue.viseme));
        encode_u16(out, cue.weight_permille);
    }
}

fn encode_opt_binding_entry(out: &mut Vec<u8>, entry: Option<&NarrativeMediaBindingEntry>) {
    match entry {
        Some(value) => {
            out.push(1);
            encode_binding_entry(out, value);
        }
        None => out.push(0),
    }
}

fn encode_delta_stats(out: &mut Vec<u8>, stats: &NarrativeMediaDeltaStats) {
    encode_len(out, stats.audio_assets_added);
    encode_len(out, stats.audio_assets_removed);
    encode_len(out, stats.lines_added);
    encode_len(out, stats.lines_modified);
    encode_len(out, stats.lines_removed);
    encode_len(out, stats.lines_unchanged);
    encode_len(out, stats.bindings_added);
    encode_len(out, stats.bindings_modified);
    encode_len(out, stats.bindings_removed);
    encode_len(out, stats.bindings_unchanged);
    encode_u64(out, stats.base_voiceover_total_bytes);
    encode_u64(out, stats.target_voiceover_total_bytes);
    encode_u64(out, stats.patch_voiceover_payload_bytes);
    encode_i64(out, stats.net_voiceover_byte_delta);
    encode_i64(out, stats.net_voiceover_duration_delta_ms);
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

fn write_line_spec_json(writer: &mut JsonWriter<'_>, spec: &NarrativeLineSpec) {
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

fn write_stats_json(writer: &mut JsonWriter<'_>, stats: &NarrativeMediaDeltaStats) {
    writer.begin_object();
    writer.field("audio_assets_added", true);
    writer.write_usize(stats.audio_assets_added);
    writer.field("audio_assets_removed", false);
    writer.write_usize(stats.audio_assets_removed);
    writer.field("lines_added", false);
    writer.write_usize(stats.lines_added);
    writer.field("lines_modified", false);
    writer.write_usize(stats.lines_modified);
    writer.field("lines_removed", false);
    writer.write_usize(stats.lines_removed);
    writer.field("lines_unchanged", false);
    writer.write_usize(stats.lines_unchanged);
    writer.field("bindings_added", false);
    writer.write_usize(stats.bindings_added);
    writer.field("bindings_modified", false);
    writer.write_usize(stats.bindings_modified);
    writer.field("bindings_removed", false);
    writer.write_usize(stats.bindings_removed);
    writer.field("bindings_unchanged", false);
    writer.write_usize(stats.bindings_unchanged);
    writer.field("base_voiceover_total_bytes", false);
    writer.write_u64(stats.base_voiceover_total_bytes);
    writer.field("target_voiceover_total_bytes", false);
    writer.write_u64(stats.target_voiceover_total_bytes);
    writer.field("patch_voiceover_payload_bytes", false);
    writer.write_u64(stats.patch_voiceover_payload_bytes);
    writer.field("net_voiceover_byte_delta", false);
    writer.write_i64(stats.net_voiceover_byte_delta);
    writer.field("net_voiceover_duration_delta_ms", false);
    writer.write_i64(stats.net_voiceover_duration_delta_ms);
    writer.end_object(false);
}

fn write_patch_json(writer: &mut JsonWriter<'_>, patch: &NarrativeMediaDeltaPatch) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(patch.schema_version);
    writer.field("base_default_locale", false);
    writer.write_str(&patch.base_default_locale);
    writer.field("target_default_locale", false);
    writer.write_str(&patch.target_default_locale);
    writer.field("base_manifest_digest_blake3", false);
    writer.write_hex32(&patch.base_manifest_digest_blake3);
    writer.field("target_manifest_digest_blake3", false);
    writer.write_hex32(&patch.target_manifest_digest_blake3);

    writer.field("audio_asset_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.audio_asset_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("audio_path", true);
        writer.write_str(&delta.audio_path);
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.end_object(false);
    }
    writer.end_array(patch.audio_asset_deltas.is_empty());

    writer.field("line_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.line_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("line_key", true);
        writer.write_str(&delta.line_key);
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_spec", false);
        match &delta.base_spec {
            Some(spec) => write_line_spec_json(writer, spec),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_spec", false);
        match &delta.target_spec {
            Some(spec) => write_line_spec_json(writer, spec),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.line_deltas.is_empty());

    writer.field("binding_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.binding_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("key", true);
        writer.begin_object();
        writer.field("line_key", true);
        writer.write_str(&delta.key.line_key);
        writer.field("locale_tag", false);
        writer.write_str(&delta.key.locale_tag);
        writer.field("mount_id", false);
        writer.write_str(&delta.key.mount_id);
        writer.end_object(false);
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_entry", false);
        match &delta.base_entry {
            Some(entry) => write_binding_entry_json(writer, entry),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_entry", false);
        match &delta.target_entry {
            Some(entry) => write_binding_entry_json(writer, entry),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.binding_deltas.is_empty());

    writer.field("stats", false);
    write_stats_json(writer, &patch.stats);

    writer.field("patch_digest_blake3", false);
    writer.write_hex32(&patch.patch_digest_blake3);
    writer.end_object(false);
}

fn write_verification_report_json(
    writer: &mut JsonWriter<'_>,
    report: &NarrativeMediaDeltaVerificationReport,
) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(report.schema_version);
    writer.field("patch_digest_blake3", false);
    writer.write_hex32(&report.patch_digest_blake3);
    writer.field("actual_base_digest_blake3", false);
    writer.write_hex32(&report.actual_base_digest_blake3);
    writer.field("simulated_target_digest_blake3", false);
    writer.write_hex32(&report.simulated_target_digest_blake3);
    writer.field("audio_asset_ops_verified", false);
    writer.write_usize(report.audio_asset_ops_verified);
    writer.field("line_ops_verified", false);
    writer.write_usize(report.line_ops_verified);
    writer.field("binding_ops_verified", false);
    writer.write_usize(report.binding_ops_verified);
    writer.field("stats", false);
    write_stats_json(writer, &report.stats);
    writer.field("report_digest_blake3", false);
    writer.write_hex32(&report.report_digest_blake3);
    writer.end_object(false);
}

fn write_rollback_plan_json(writer: &mut JsonWriter<'_>, plan: &NarrativeMediaDeltaRollbackPlan) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(plan.schema_version);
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
    report: &NarrativeMediaDeltaDiagnosticReport,
) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(report.schema_version);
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

fn decode_line_spec_json(value: &JsonValue) -> Result<NarrativeLineSpec, String> {
    let obj = expect_object(value, "NarrativeLineSpec")?;
    check_allowed_fields(
        obj,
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
    Ok(NarrativeLineSpec {
        line_key: expect_str(req_field(obj, "line_key", "NarrativeLineSpec")?, "line_key")?
            .to_owned(),
        scene_id: expect_str(req_field(obj, "scene_id", "NarrativeLineSpec")?, "scene_id")?
            .to_owned(),
        speaker_id: expect_opt_str(
            req_field(obj, "speaker_id", "NarrativeLineSpec")?,
            "speaker_id",
        )?,
        default_subtitle_key: expect_str(
            req_field(obj, "default_subtitle_key", "NarrativeLineSpec")?,
            "default_subtitle_key",
        )?
        .to_owned(),
        require_voiceover: expect_bool(
            req_field(obj, "require_voiceover", "NarrativeLineSpec")?,
            "require_voiceover",
        )?,
        require_subtitle: expect_bool(
            req_field(obj, "require_subtitle", "NarrativeLineSpec")?,
            "require_subtitle",
        )?,
    })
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
            viseme: parse_viseme(expect_str(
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

fn decode_stats_json(value: &JsonValue) -> Result<NarrativeMediaDeltaStats, String> {
    let obj = expect_object(value, "NarrativeMediaDeltaStats")?;
    check_allowed_fields(
        obj,
        &[
            "audio_assets_added",
            "audio_assets_removed",
            "lines_added",
            "lines_modified",
            "lines_removed",
            "lines_unchanged",
            "bindings_added",
            "bindings_modified",
            "bindings_removed",
            "bindings_unchanged",
            "base_voiceover_total_bytes",
            "target_voiceover_total_bytes",
            "patch_voiceover_payload_bytes",
            "net_voiceover_byte_delta",
            "net_voiceover_duration_delta_ms",
        ],
        "NarrativeMediaDeltaStats",
    )?;
    Ok(NarrativeMediaDeltaStats {
        audio_assets_added: expect_usize(
            req_field(obj, "audio_assets_added", "NarrativeMediaDeltaStats")?,
            "audio_assets_added",
        )?,
        audio_assets_removed: expect_usize(
            req_field(obj, "audio_assets_removed", "NarrativeMediaDeltaStats")?,
            "audio_assets_removed",
        )?,
        lines_added: expect_usize(
            req_field(obj, "lines_added", "NarrativeMediaDeltaStats")?,
            "lines_added",
        )?,
        lines_modified: expect_usize(
            req_field(obj, "lines_modified", "NarrativeMediaDeltaStats")?,
            "lines_modified",
        )?,
        lines_removed: expect_usize(
            req_field(obj, "lines_removed", "NarrativeMediaDeltaStats")?,
            "lines_removed",
        )?,
        lines_unchanged: expect_usize(
            req_field(obj, "lines_unchanged", "NarrativeMediaDeltaStats")?,
            "lines_unchanged",
        )?,
        bindings_added: expect_usize(
            req_field(obj, "bindings_added", "NarrativeMediaDeltaStats")?,
            "bindings_added",
        )?,
        bindings_modified: expect_usize(
            req_field(obj, "bindings_modified", "NarrativeMediaDeltaStats")?,
            "bindings_modified",
        )?,
        bindings_removed: expect_usize(
            req_field(obj, "bindings_removed", "NarrativeMediaDeltaStats")?,
            "bindings_removed",
        )?,
        bindings_unchanged: expect_usize(
            req_field(obj, "bindings_unchanged", "NarrativeMediaDeltaStats")?,
            "bindings_unchanged",
        )?,
        base_voiceover_total_bytes: expect_u64(
            req_field(
                obj,
                "base_voiceover_total_bytes",
                "NarrativeMediaDeltaStats",
            )?,
            "base_voiceover_total_bytes",
        )?,
        target_voiceover_total_bytes: expect_u64(
            req_field(
                obj,
                "target_voiceover_total_bytes",
                "NarrativeMediaDeltaStats",
            )?,
            "target_voiceover_total_bytes",
        )?,
        patch_voiceover_payload_bytes: expect_u64(
            req_field(
                obj,
                "patch_voiceover_payload_bytes",
                "NarrativeMediaDeltaStats",
            )?,
            "patch_voiceover_payload_bytes",
        )?,
        net_voiceover_byte_delta: expect_i64(
            req_field(obj, "net_voiceover_byte_delta", "NarrativeMediaDeltaStats")?,
            "net_voiceover_byte_delta",
        )?,
        net_voiceover_duration_delta_ms: expect_i64(
            req_field(
                obj,
                "net_voiceover_duration_delta_ms",
                "NarrativeMediaDeltaStats",
            )?,
            "net_voiceover_duration_delta_ms",
        )?,
    })
}

fn decode_patch_json(value: &JsonValue) -> Result<NarrativeMediaDeltaPatch, String> {
    let obj = expect_object(value, "NarrativeMediaDeltaPatch")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "base_default_locale",
            "target_default_locale",
            "base_manifest_digest_blake3",
            "target_manifest_digest_blake3",
            "audio_asset_deltas",
            "line_deltas",
            "binding_deltas",
            "stats",
            "patch_digest_blake3",
        ],
        "NarrativeMediaDeltaPatch",
    )?;
    let schema_version = expect_u32(
        req_field(obj, "schema_version", "NarrativeMediaDeltaPatch")?,
        "schema_version",
    )?;
    let base_default_locale = expect_str(
        req_field(obj, "base_default_locale", "NarrativeMediaDeltaPatch")?,
        "base_default_locale",
    )?
    .to_owned();
    let target_default_locale = expect_str(
        req_field(obj, "target_default_locale", "NarrativeMediaDeltaPatch")?,
        "target_default_locale",
    )?
    .to_owned();
    let base_manifest_digest_blake3 = expect_hash32(
        req_field(
            obj,
            "base_manifest_digest_blake3",
            "NarrativeMediaDeltaPatch",
        )?,
        "base_manifest_digest_blake3",
    )?;
    let target_manifest_digest_blake3 = expect_hash32(
        req_field(
            obj,
            "target_manifest_digest_blake3",
            "NarrativeMediaDeltaPatch",
        )?,
        "target_manifest_digest_blake3",
    )?;

    let raw_audio = expect_array(
        req_field(obj, "audio_asset_deltas", "NarrativeMediaDeltaPatch")?,
        "audio_asset_deltas",
    )?;
    let mut audio_asset_deltas = Vec::with_capacity(raw_audio.len());
    for item in raw_audio {
        let a_obj = expect_object(item, "NarrativeMediaAudioAssetDelta")?;
        check_allowed_fields(
            a_obj,
            &["audio_path", "op"],
            "NarrativeMediaAudioAssetDelta",
        )?;
        audio_asset_deltas.push(NarrativeMediaAudioAssetDelta {
            audio_path: expect_str(
                req_field(a_obj, "audio_path", "NarrativeMediaAudioAssetDelta")?,
                "audio_path",
            )?
            .to_owned(),
            op: NarrativeMediaDeltaOpKind::parse_str(expect_str(
                req_field(a_obj, "op", "NarrativeMediaAudioAssetDelta")?,
                "op",
            )?)?,
        });
    }

    let raw_lines = expect_array(
        req_field(obj, "line_deltas", "NarrativeMediaDeltaPatch")?,
        "line_deltas",
    )?;
    let mut line_deltas = Vec::with_capacity(raw_lines.len());
    for item in raw_lines {
        let l_obj = expect_object(item, "NarrativeLineSpecDelta")?;
        check_allowed_fields(
            l_obj,
            &["line_key", "op", "base_spec", "target_spec"],
            "NarrativeLineSpecDelta",
        )?;
        let base_spec = match req_field(l_obj, "base_spec", "NarrativeLineSpecDelta")? {
            JsonValue::Null => None,
            val => Some(decode_line_spec_json(val)?),
        };
        let target_spec = match req_field(l_obj, "target_spec", "NarrativeLineSpecDelta")? {
            JsonValue::Null => None,
            val => Some(decode_line_spec_json(val)?),
        };
        line_deltas.push(NarrativeLineSpecDelta {
            line_key: expect_str(
                req_field(l_obj, "line_key", "NarrativeLineSpecDelta")?,
                "line_key",
            )?
            .to_owned(),
            op: NarrativeMediaDeltaOpKind::parse_str(expect_str(
                req_field(l_obj, "op", "NarrativeLineSpecDelta")?,
                "op",
            )?)?,
            base_spec,
            target_spec,
        });
    }

    let raw_bindings = expect_array(
        req_field(obj, "binding_deltas", "NarrativeMediaDeltaPatch")?,
        "binding_deltas",
    )?;
    let mut binding_deltas = Vec::with_capacity(raw_bindings.len());
    for item in raw_bindings {
        let b_obj = expect_object(item, "NarrativeMediaBindingDelta")?;
        check_allowed_fields(
            b_obj,
            &["key", "op", "base_entry", "target_entry"],
            "NarrativeMediaBindingDelta",
        )?;
        let k_obj = expect_object(
            req_field(b_obj, "key", "NarrativeMediaBindingDelta")?,
            "NarrativeMediaBindingKey",
        )?;
        check_allowed_fields(
            k_obj,
            &["line_key", "locale_tag", "mount_id"],
            "NarrativeMediaBindingKey",
        )?;
        let key = NarrativeMediaBindingKey {
            line_key: expect_str(
                req_field(k_obj, "line_key", "NarrativeMediaBindingKey")?,
                "line_key",
            )?
            .to_owned(),
            locale_tag: expect_str(
                req_field(k_obj, "locale_tag", "NarrativeMediaBindingKey")?,
                "locale_tag",
            )?
            .to_owned(),
            mount_id: expect_str(
                req_field(k_obj, "mount_id", "NarrativeMediaBindingKey")?,
                "mount_id",
            )?
            .to_owned(),
        };
        let base_entry = match req_field(b_obj, "base_entry", "NarrativeMediaBindingDelta")? {
            JsonValue::Null => None,
            val => Some(decode_binding_entry_json(val)?),
        };
        let target_entry = match req_field(b_obj, "target_entry", "NarrativeMediaBindingDelta")? {
            JsonValue::Null => None,
            val => Some(decode_binding_entry_json(val)?),
        };
        binding_deltas.push(NarrativeMediaBindingDelta {
            key,
            op: NarrativeMediaDeltaOpKind::parse_str(expect_str(
                req_field(b_obj, "op", "NarrativeMediaBindingDelta")?,
                "op",
            )?)?,
            base_entry,
            target_entry,
        });
    }

    let stats = decode_stats_json(req_field(obj, "stats", "NarrativeMediaDeltaPatch")?)?;
    let patch_digest_blake3 = expect_hash32(
        req_field(obj, "patch_digest_blake3", "NarrativeMediaDeltaPatch")?,
        "patch_digest_blake3",
    )?;

    Ok(NarrativeMediaDeltaPatch {
        schema_version,
        base_default_locale,
        target_default_locale,
        base_manifest_digest_blake3,
        target_manifest_digest_blake3,
        audio_asset_deltas,
        line_deltas,
        binding_deltas,
        stats,
        patch_digest_blake3,
    })
}

fn decode_rollback_plan_json(value: &JsonValue) -> Result<NarrativeMediaDeltaRollbackPlan, String> {
    let obj = expect_object(value, "NarrativeMediaDeltaRollbackPlan")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "forward_patch_digest_blake3",
            "pre_apply_manifest_digest_blake3",
            "post_apply_manifest_digest_blake3",
            "inverse_patch",
            "rollback_digest_blake3",
        ],
        "NarrativeMediaDeltaRollbackPlan",
    )?;
    Ok(NarrativeMediaDeltaRollbackPlan {
        schema_version: expect_u32(
            req_field(obj, "schema_version", "NarrativeMediaDeltaRollbackPlan")?,
            "schema_version",
        )?,
        forward_patch_digest_blake3: expect_hash32(
            req_field(
                obj,
                "forward_patch_digest_blake3",
                "NarrativeMediaDeltaRollbackPlan",
            )?,
            "forward_patch_digest_blake3",
        )?,
        pre_apply_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "pre_apply_manifest_digest_blake3",
                "NarrativeMediaDeltaRollbackPlan",
            )?,
            "pre_apply_manifest_digest_blake3",
        )?,
        post_apply_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "post_apply_manifest_digest_blake3",
                "NarrativeMediaDeltaRollbackPlan",
            )?,
            "post_apply_manifest_digest_blake3",
        )?,
        inverse_patch: decode_patch_json(req_field(
            obj,
            "inverse_patch",
            "NarrativeMediaDeltaRollbackPlan",
        )?)?,
        rollback_digest_blake3: expect_hash32(
            req_field(
                obj,
                "rollback_digest_blake3",
                "NarrativeMediaDeltaRollbackPlan",
            )?,
            "rollback_digest_blake3",
        )?,
    })
}
