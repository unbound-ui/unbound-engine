use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::{Builder, NamedTempFile};

use crate::canonical_ron::{canonical_pretty_config, validate_ron_text_safety};
use crate::envelope::DEFAULT_MAX_NESTING_DEPTH;
use crate::error::PersistError;
use crate::i18n_ron_bundle::validate_bcp47_locale;
use crate::mod_fingerprint::DIGEST_HEX_LEN;

pub const NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_SCHEMA_VERSION: u32 = 1;
pub const NARRATIVE_MEDIA_BUNDLE_STORE_DIR_NAME: &str = "narrative_media_bundle_snapshots";
pub const NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME: &str = "active_narrative_media_bundle.ron";
pub const NARRATIVE_MEDIA_BUNDLE_HISTORY_DIR_NAME: &str = "history";
pub const NARRATIVE_MEDIA_BUNDLE_QUARANTINE_DIR_NAME: &str = "quarantine";
pub const NARRATIVE_MEDIA_BUNDLE_FILE_EXTENSION: &str = ".narrative_media.ron";
pub const NARRATIVE_MEDIA_BUNDLE_BACKUP_SUFFIX: &str = ".bak";
pub const NARRATIVE_MEDIA_BUNDLE_TEMP_SUFFIX: &str = ".tmp";
pub const NARRATIVE_MEDIA_BUNDLE_QUARANTINE_SUFFIX: &str = ".quarantine";

pub const NARRATIVE_MEDIA_BUNDLE_CATALOG_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:narrative-media-bundle-catalog:v1\0";
pub const NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:narrative-media-bundle-snapshot:v1\0";
pub const NARRATIVE_MEDIA_BUNDLE_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:narrative-media-bundle-diff:v1\0";

pub const NARRATIVE_MEDIA_BUNDLE_MAX_ENTRIES: usize = 8192;
pub const NARRATIVE_MEDIA_BUNDLE_MAX_LOCALES: usize = 128;
pub const NARRATIVE_MEDIA_BUNDLE_DEFAULT_MAX_HISTORY: usize = 16;
pub const NARRATIVE_MEDIA_BUNDLE_MAX_HISTORY_LIMIT: usize = 256;
pub const NARRATIVE_MEDIA_BUNDLE_DEFAULT_MAX_QUARANTINE: usize = 32;
pub const NARRATIVE_MEDIA_BUNDLE_MAX_QUARANTINE_LIMIT: usize = 256;
pub const NARRATIVE_MEDIA_BUNDLE_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
pub const NARRATIVE_MEDIA_BUNDLE_MAX_ID_LEN: usize = 256;
pub const NARRATIVE_MEDIA_BUNDLE_MAX_MOUNT_ID_LEN: usize = 128;
pub const NARRATIVE_MEDIA_BUNDLE_BPS_SCALE: u32 = 10_000;

const MAX_VIRTUAL_PATH_LEN: usize = 512;
const MAX_BUNDLE_VERSION_LEN: usize = 64;
const MAX_TAG_COUNT: usize = 64;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 64;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 512;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

const RESERVED_VIRTUAL_PATH_PREFIXES: &[&str] = &[
    "engine/",
    "system/",
    "internal/",
    ".git/",
    "__unbound_internal__/",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeMediaBundleStoreError {
    InvalidConfig {
        field: &'static str,
        reason: String,
    },
    UnsupportedSchemaVersion {
        expected: u32,
        actual: u32,
    },
    InvalidSequence {
        sequence: u64,
    },
    NonMonotonicSequence {
        current: u64,
        proposed: u64,
    },
    InvalidBundleVersion {
        version: String,
        reason: String,
    },
    InvalidLocale {
        field: &'static str,
        locale: String,
        reason: String,
    },
    InvalidIdentifier {
        field: &'static str,
        value: String,
        reason: String,
    },
    InvalidMountId {
        mount_id: String,
        reason: String,
    },
    InvalidVirtualPath {
        field: &'static str,
        raw_path: String,
        reason: String,
    },
    ReservedVirtualPath {
        field: &'static str,
        path: String,
    },
    InvalidDigestHex {
        field: &'static str,
        value: String,
    },
    InvalidVoiceoverBinding {
        line_key: String,
        locale_tag: String,
        reason: String,
    },
    InvalidMetadataField {
        field: &'static str,
        reason: String,
    },
    DuplicateEntry {
        line_key: String,
        locale_tag: String,
    },
    UnsortedEntries {
        previous_line_key: String,
        previous_locale_tag: String,
        next_line_key: String,
        next_locale_tag: String,
    },
    LocaleNotDeclared {
        locale_tag: String,
    },
    LimitExceeded {
        field: &'static str,
        actual: usize,
        max_allowed: usize,
    },
    IntegrityMismatch {
        context: String,
        expected: String,
        actual: String,
    },
    SnapshotNotFound {
        sequence: u64,
    },
    InvalidUtf8 {
        context: String,
        valid_up_to: usize,
        message: String,
    },
    NestingDepthExceeded {
        depth: usize,
        max_depth: usize,
    },
    RonCodec {
        context: String,
        message: String,
    },
    JsonCodec {
        context: String,
        message: String,
    },
    RolledBack {
        operation: &'static str,
        path: String,
        reason: String,
    },
    CrashSimulated {
        operation: &'static str,
        path: String,
        reason: String,
    },
    Io {
        operation: &'static str,
        path: String,
        message: String,
    },
}

impl NarrativeMediaBundleStoreError {
    fn io(operation: &'static str, path: &Path, err: &std::io::Error) -> Self {
        Self::Io {
            operation,
            path: path.display().to_string(),
            message: err.to_string(),
        }
    }

    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "NMB_INVALID_CONFIG",
            Self::UnsupportedSchemaVersion { .. } => "NMB_UNSUPPORTED_SCHEMA_VERSION",
            Self::InvalidSequence { .. } => "NMB_INVALID_SEQUENCE",
            Self::NonMonotonicSequence { .. } => "NMB_NON_MONOTONIC_SEQUENCE",
            Self::InvalidBundleVersion { .. } => "NMB_INVALID_BUNDLE_VERSION",
            Self::InvalidLocale { .. } => "NMB_INVALID_LOCALE",
            Self::InvalidIdentifier { .. } => "NMB_INVALID_IDENTIFIER",
            Self::InvalidMountId { .. } => "NMB_INVALID_MOUNT_ID",
            Self::InvalidVirtualPath { .. } => "NMB_INVALID_VIRTUAL_PATH",
            Self::ReservedVirtualPath { .. } => "NMB_RESERVED_VIRTUAL_PATH",
            Self::InvalidDigestHex { .. } => "NMB_INVALID_DIGEST_HEX",
            Self::InvalidVoiceoverBinding { .. } => "NMB_INVALID_VOICEOVER_BINDING",
            Self::InvalidMetadataField { .. } => "NMB_INVALID_METADATA",
            Self::DuplicateEntry { .. } => "NMB_DUPLICATE_ENTRY",
            Self::UnsortedEntries { .. } => "NMB_UNSORTED_ENTRIES",
            Self::LocaleNotDeclared { .. } => "NMB_LOCALE_NOT_DECLARED",
            Self::LimitExceeded { .. } => "NMB_LIMIT_EXCEEDED",
            Self::IntegrityMismatch { .. } => "NMB_INTEGRITY_MISMATCH",
            Self::SnapshotNotFound { .. } => "NMB_SNAPSHOT_NOT_FOUND",
            Self::InvalidUtf8 { .. } => "NMB_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "NMB_NESTING_DEPTH_EXCEEDED",
            Self::RonCodec { .. } => "NMB_RON_CODEC",
            Self::JsonCodec { .. } => "NMB_JSON_CODEC",
            Self::RolledBack { .. } => "NMB_ROLLED_BACK",
            Self::CrashSimulated { .. } => "NMB_CRASH_SIMULATED",
            Self::Io { .. } => "NMB_IO",
        }
    }
}

impl fmt::Display for NarrativeMediaBundleStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(
                    f,
                    "invalid narrative media bundle store config `{field}`: {reason}"
                )
            }
            Self::UnsupportedSchemaVersion { expected, actual } => {
                write!(
                    f,
                    "unsupported narrative media bundle snapshot schema version {actual} (expected {expected})"
                )
            }
            Self::InvalidSequence { sequence } => {
                write!(
                    f,
                    "invalid narrative media bundle snapshot sequence {sequence} (must be >= 1)"
                )
            }
            Self::NonMonotonicSequence { current, proposed } => {
                write!(
                    f,
                    "narrative media bundle snapshot sequence {proposed} must be strictly greater than active sequence {current}"
                )
            }
            Self::InvalidBundleVersion { version, reason } => {
                write!(f, "invalid bundle version `{version}`: {reason}")
            }
            Self::InvalidLocale {
                field,
                locale,
                reason,
            } => {
                write!(f, "invalid locale `{locale}` in `{field}`: {reason}")
            }
            Self::InvalidIdentifier {
                field,
                value,
                reason,
            } => {
                write!(f, "invalid identifier `{value}` in `{field}`: {reason}")
            }
            Self::InvalidMountId { mount_id, reason } => {
                write!(f, "invalid mount id `{mount_id}`: {reason}")
            }
            Self::InvalidVirtualPath {
                field,
                raw_path,
                reason,
            } => {
                write!(
                    f,
                    "invalid virtual path `{raw_path}` in `{field}`: {reason}"
                )
            }
            Self::ReservedVirtualPath { field, path } => {
                write!(f, "reserved virtual path `{path}` in `{field}`")
            }
            Self::InvalidDigestHex { field, value } => {
                write!(
                    f,
                    "invalid 64-char lowercase blake3 hex digest `{value}` in `{field}`"
                )
            }
            Self::InvalidVoiceoverBinding {
                line_key,
                locale_tag,
                reason,
            } => {
                write!(
                    f,
                    "invalid voiceover binding for `{line_key}` [{locale_tag}]: {reason}"
                )
            }
            Self::InvalidMetadataField { field, reason } => {
                write!(f, "invalid metadata field `{field}`: {reason}")
            }
            Self::DuplicateEntry {
                line_key,
                locale_tag,
            } => {
                write!(
                    f,
                    "duplicate narrative media entry for `{line_key}` [{locale_tag}]"
                )
            }
            Self::UnsortedEntries {
                previous_line_key,
                previous_locale_tag,
                next_line_key,
                next_locale_tag,
            } => {
                write!(
                    f,
                    "narrative media entries are not canonically sorted: (`{previous_line_key}`, `{previous_locale_tag}`) precedes (`{next_line_key}`, `{next_locale_tag}`)"
                )
            }
            Self::LocaleNotDeclared { locale_tag } => {
                write!(
                    f,
                    "locale `{locale_tag}` is not declared in supported_locales"
                )
            }
            Self::LimitExceeded {
                field,
                actual,
                max_allowed,
            } => {
                write!(
                    f,
                    "narrative media bundle field `{field}` size {actual} exceeds limit {max_allowed}"
                )
            }
            Self::IntegrityMismatch {
                context,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "narrative media bundle integrity mismatch in `{context}`: expected {expected}, actual {actual}"
                )
            }
            Self::SnapshotNotFound { sequence } => {
                write!(
                    f,
                    "narrative media bundle history snapshot seq {sequence} not found"
                )
            }
            Self::InvalidUtf8 {
                context,
                valid_up_to,
                message,
            } => {
                write!(
                    f,
                    "invalid UTF-8 in `{context}` at byte {valid_up_to}: {message}"
                )
            }
            Self::NestingDepthExceeded { depth, max_depth } => {
                write!(
                    f,
                    "narrative media bundle nesting depth {depth} exceeds limit {max_depth}"
                )
            }
            Self::RonCodec { context, message } => {
                write!(
                    f,
                    "narrative media bundle RON codec error in `{context}`: {message}"
                )
            }
            Self::JsonCodec { context, message } => {
                write!(
                    f,
                    "narrative media bundle JSON codec error in `{context}`: {message}"
                )
            }
            Self::RolledBack {
                operation,
                path,
                reason,
            } => {
                write!(f, "{operation} on `{path}` rolled back: {reason}")
            }
            Self::CrashSimulated {
                operation,
                path,
                reason,
            } => {
                write!(f, "{operation} on `{path}` simulated crash: {reason}")
            }
            Self::Io {
                operation,
                path,
                message,
            } => {
                write!(f, "{operation} failed on `{path}`: {message}")
            }
        }
    }
}

impl std::error::Error for NarrativeMediaBundleStoreError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeMediaAuditStatus {
    Passed,
    Warning,
    Failed,
    Pending,
}

impl NarrativeMediaAuditStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "Passed",
            Self::Warning => "Warning",
            Self::Failed => "Failed",
            Self::Pending => "Pending",
        }
    }

    fn from_str_strict(raw: &str, context: &str) -> Result<Self, NarrativeMediaBundleStoreError> {
        match raw {
            "Passed" => Ok(Self::Passed),
            "Warning" => Ok(Self::Warning),
            "Failed" => Ok(Self::Failed),
            "Pending" => Ok(Self::Pending),
            other => Err(NarrativeMediaBundleStoreError::JsonCodec {
                context: context.to_owned(),
                message: format!("unknown NarrativeMediaAuditStatus `{other}`"),
            }),
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Passed => 1,
            Self::Warning => 2,
            Self::Failed => 3,
            Self::Pending => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeMediaLayerTier {
    Base,
    Patch,
    Mod,
}

impl NarrativeMediaLayerTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Base => "Base",
            Self::Patch => "Patch",
            Self::Mod => "Mod",
        }
    }

    fn from_str_strict(raw: &str, context: &str) -> Result<Self, NarrativeMediaBundleStoreError> {
        match raw {
            "Base" => Ok(Self::Base),
            "Patch" => Ok(Self::Patch),
            "Mod" => Ok(Self::Mod),
            other => Err(NarrativeMediaBundleStoreError::JsonCodec {
                context: context.to_owned(),
                message: format!("unknown NarrativeMediaLayerTier `{other}`"),
            }),
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Base => 1,
            Self::Patch => 2,
            Self::Mod => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaOrigin {
    pub tier: NarrativeMediaLayerTier,
    pub mount_id: String,
    pub priority: i32,
}

impl NarrativeMediaOrigin {
    pub fn new(
        tier: NarrativeMediaLayerTier,
        mount_id: impl Into<String>,
        priority: i32,
    ) -> Result<Self, NarrativeMediaBundleStoreError> {
        let origin = Self {
            tier,
            mount_id: mount_id.into(),
            priority,
        };
        origin.validate()?;
        Ok(origin)
    }

    pub fn validate(&self) -> Result<(), NarrativeMediaBundleStoreError> {
        if self.mount_id.is_empty() || self.mount_id.len() > NARRATIVE_MEDIA_BUNDLE_MAX_MOUNT_ID_LEN
        {
            return Err(NarrativeMediaBundleStoreError::InvalidMountId {
                mount_id: self.mount_id.clone(),
                reason: format!(
                    "mount_id length must be in 1..={NARRATIVE_MEDIA_BUNDLE_MAX_MOUNT_ID_LEN}"
                ),
            });
        }
        if !self
            .mount_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'@'))
        {
            return Err(NarrativeMediaBundleStoreError::InvalidMountId {
                mount_id: self.mount_id.clone(),
                reason: String::from(
                    "mount_id must contain only ASCII alphanumeric or `_`, `-`, `.`, `:`, `@`",
                ),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaEntrySummary {
    pub line_key: String,
    pub scene_id: String,
    pub locale_tag: String,
    pub origin: NarrativeMediaOrigin,
    pub voiceover_audio_path: Option<String>,
    pub voiceover_blake3_hex: Option<String>,
    pub voiceover_byte_size: u64,
    pub voiceover_duration_ms: u32,
    pub subtitle_key: Option<String>,
    pub subtitle_cue_count: u32,
    pub lip_sync_cue_count: u32,
    pub audit_status: NarrativeMediaAuditStatus,
    pub has_same_priority_conflict: bool,
}

impl NarrativeMediaEntrySummary {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        line_key: impl Into<String>,
        scene_id: impl Into<String>,
        locale_tag: impl Into<String>,
        origin: NarrativeMediaOrigin,
        voiceover_audio_path: Option<String>,
        voiceover_blake3_hex: Option<String>,
        voiceover_byte_size: u64,
        voiceover_duration_ms: u32,
        subtitle_key: Option<String>,
        subtitle_cue_count: u32,
        lip_sync_cue_count: u32,
        audit_status: NarrativeMediaAuditStatus,
        has_same_priority_conflict: bool,
    ) -> Result<Self, NarrativeMediaBundleStoreError> {
        let line_key = validate_identifier("line_key", &line_key.into())?;
        let scene_id = validate_identifier("scene_id", &scene_id.into())?;
        let locale_tag = validate_locale("locale_tag", &locale_tag.into())?;
        origin.validate()?;

        let normalized_audio_path = match voiceover_audio_path {
            Some(raw) => Some(validate_narrative_media_virtual_path(&raw)?),
            None => None,
        };
        let normalized_subtitle_key = match subtitle_key {
            Some(raw) => Some(validate_identifier("subtitle_key", &raw)?),
            None => None,
        };

        let entry = Self {
            line_key,
            scene_id,
            locale_tag,
            origin,
            voiceover_audio_path: normalized_audio_path,
            voiceover_blake3_hex,
            voiceover_byte_size,
            voiceover_duration_ms,
            subtitle_key: normalized_subtitle_key,
            subtitle_cue_count,
            lip_sync_cue_count,
            audit_status,
            has_same_priority_conflict,
        };
        entry.validate()?;
        Ok(entry)
    }

    pub fn validate(&self) -> Result<(), NarrativeMediaBundleStoreError> {
        let normalized_line_key = validate_identifier("line_key", &self.line_key)?;
        if normalized_line_key != self.line_key {
            return Err(NarrativeMediaBundleStoreError::InvalidIdentifier {
                field: "line_key",
                value: self.line_key.clone(),
                reason: String::from("line_key must be trimmed and normalized"),
            });
        }
        let normalized_scene_id = validate_identifier("scene_id", &self.scene_id)?;
        if normalized_scene_id != self.scene_id {
            return Err(NarrativeMediaBundleStoreError::InvalidIdentifier {
                field: "scene_id",
                value: self.scene_id.clone(),
                reason: String::from("scene_id must be trimmed and normalized"),
            });
        }
        let normalized_locale = validate_locale("locale_tag", &self.locale_tag)?;
        if normalized_locale != self.locale_tag {
            return Err(NarrativeMediaBundleStoreError::InvalidLocale {
                field: "locale_tag",
                locale: self.locale_tag.clone(),
                reason: format!("locale must be normalized as `{normalized_locale}`"),
            });
        }
        self.origin.validate()?;

        match (&self.voiceover_audio_path, &self.voiceover_blake3_hex) {
            (Some(path), Some(digest)) => {
                let normalized_path = validate_narrative_media_virtual_path(path)?;
                if normalized_path != *path {
                    return Err(NarrativeMediaBundleStoreError::InvalidVirtualPath {
                        field: "voiceover_audio_path",
                        raw_path: path.clone(),
                        reason: String::from("virtual path must already be canonical"),
                    });
                }
                validate_digest_hex("voiceover_blake3_hex", digest)?;
            }
            (Some(_), None) => {
                return Err(NarrativeMediaBundleStoreError::InvalidVoiceoverBinding {
                    line_key: self.line_key.clone(),
                    locale_tag: self.locale_tag.clone(),
                    reason: String::from(
                        "voiceover_blake3_hex is required when voiceover_audio_path is set",
                    ),
                });
            }
            (None, Some(_)) => {
                return Err(NarrativeMediaBundleStoreError::InvalidVoiceoverBinding {
                    line_key: self.line_key.clone(),
                    locale_tag: self.locale_tag.clone(),
                    reason: String::from(
                        "voiceover_blake3_hex must be None when voiceover_audio_path is None",
                    ),
                });
            }
            (None, None) => {
                if self.voiceover_byte_size != 0 || self.voiceover_duration_ms != 0 {
                    return Err(NarrativeMediaBundleStoreError::InvalidVoiceoverBinding {
                        line_key: self.line_key.clone(),
                        locale_tag: self.locale_tag.clone(),
                        reason: String::from(
                            "voiceover_byte_size and voiceover_duration_ms must be 0 when voiceover_audio_path is None",
                        ),
                    });
                }
            }
        }

        if let Some(sub_key) = &self.subtitle_key {
            let normalized_sub = validate_identifier("subtitle_key", sub_key)?;
            if normalized_sub != *sub_key {
                return Err(NarrativeMediaBundleStoreError::InvalidIdentifier {
                    field: "subtitle_key",
                    value: sub_key.clone(),
                    reason: String::from("subtitle_key must be trimmed and normalized"),
                });
            }
        }
        Ok(())
    }

    #[must_use]
    pub const fn has_voiceover(&self) -> bool {
        self.voiceover_audio_path.is_some()
    }

    #[must_use]
    pub const fn has_subtitle(&self) -> bool {
        self.subtitle_key.is_some() || self.subtitle_cue_count > 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaBundleAuditSummary {
    pub status: NarrativeMediaAuditStatus,
    pub info_count: u32,
    pub warning_count: u32,
    pub error_count: u32,
    pub orphan_audio_asset_count: u32,
    pub same_priority_conflict_count: u32,
    pub timecode_error_count: u32,
}

impl Default for NarrativeMediaBundleAuditSummary {
    fn default() -> Self {
        Self {
            status: NarrativeMediaAuditStatus::Passed,
            info_count: 0,
            warning_count: 0,
            error_count: 0,
            orphan_audio_asset_count: 0,
            same_priority_conflict_count: 0,
            timecode_error_count: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaBundleSnapshot {
    pub schema_version: u32,
    pub snapshot_seq: u64,
    pub bundle_version: String,
    pub default_locale: String,
    pub supported_locales: BTreeSet<String>,
    pub entries: Vec<NarrativeMediaEntrySummary>,
    pub audit_summary: NarrativeMediaBundleAuditSummary,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
    pub catalog_blake3_hex: String,
    pub content_blake3_hex: String,
}

impl NarrativeMediaBundleSnapshot {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        snapshot_seq: u64,
        bundle_version: impl Into<String>,
        default_locale: impl Into<String>,
        supported_locales: impl IntoIterator<Item = String>,
        entries: Vec<NarrativeMediaEntrySummary>,
        audit_summary: NarrativeMediaBundleAuditSummary,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, NarrativeMediaBundleStoreError> {
        if snapshot_seq == 0 {
            return Err(NarrativeMediaBundleStoreError::InvalidSequence {
                sequence: snapshot_seq,
            });
        }
        let bundle_version = validate_bundle_version(&bundle_version.into())?;
        let default_locale = validate_locale("default_locale", &default_locale.into())?;

        let mut normalized_locales = BTreeSet::new();
        normalized_locales.insert(default_locale.clone());
        for raw_locale in supported_locales {
            let loc = validate_locale("supported_locales", &raw_locale)?;
            normalized_locales.insert(loc);
        }

        if entries.len() > NARRATIVE_MEDIA_BUNDLE_MAX_ENTRIES {
            return Err(NarrativeMediaBundleStoreError::LimitExceeded {
                field: "entries",
                actual: entries.len(),
                max_allowed: NARRATIVE_MEDIA_BUNDLE_MAX_ENTRIES,
            });
        }

        let mut normalized_entries = Vec::with_capacity(entries.len());
        for entry in entries {
            let clean_entry = NarrativeMediaEntrySummary::new(
                entry.line_key,
                entry.scene_id,
                entry.locale_tag,
                entry.origin,
                entry.voiceover_audio_path,
                entry.voiceover_blake3_hex,
                entry.voiceover_byte_size,
                entry.voiceover_duration_ms,
                entry.subtitle_key,
                entry.subtitle_cue_count,
                entry.lip_sync_cue_count,
                entry.audit_status,
                entry.has_same_priority_conflict,
            )?;
            normalized_locales.insert(clean_entry.locale_tag.clone());
            normalized_entries.push(clean_entry);
        }

        if normalized_locales.len() > NARRATIVE_MEDIA_BUNDLE_MAX_LOCALES {
            return Err(NarrativeMediaBundleStoreError::LimitExceeded {
                field: "supported_locales",
                actual: normalized_locales.len(),
                max_allowed: NARRATIVE_MEDIA_BUNDLE_MAX_LOCALES,
            });
        }

        normalized_entries.sort_by(|a, b| {
            a.line_key
                .cmp(&b.line_key)
                .then_with(|| a.locale_tag.cmp(&b.locale_tag))
        });

        for pair in normalized_entries.windows(2) {
            if pair[0].line_key == pair[1].line_key && pair[0].locale_tag == pair[1].locale_tag {
                return Err(NarrativeMediaBundleStoreError::DuplicateEntry {
                    line_key: pair[0].line_key.clone(),
                    locale_tag: pair[0].locale_tag.clone(),
                });
            }
        }

        validate_tags(&tags)?;
        validate_metadata(&metadata)?;

        let mut snapshot = Self {
            schema_version: NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_SCHEMA_VERSION,
            snapshot_seq,
            bundle_version,
            default_locale,
            supported_locales: normalized_locales,
            entries: normalized_entries,
            audit_summary,
            tags,
            metadata,
            catalog_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.catalog_blake3_hex = snapshot.compute_catalog_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        snapshot.validate()?;
        Ok(snapshot)
    }

    pub fn validate(&self) -> Result<(), NarrativeMediaBundleStoreError> {
        if self.schema_version != NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_SCHEMA_VERSION {
            return Err(NarrativeMediaBundleStoreError::UnsupportedSchemaVersion {
                expected: NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.snapshot_seq == 0 {
            return Err(NarrativeMediaBundleStoreError::InvalidSequence {
                sequence: self.snapshot_seq,
            });
        }
        let normalized_version = validate_bundle_version(&self.bundle_version)?;
        if normalized_version != self.bundle_version {
            return Err(NarrativeMediaBundleStoreError::InvalidBundleVersion {
                version: self.bundle_version.clone(),
                reason: String::from("bundle_version must be trimmed"),
            });
        }
        let normalized_default = validate_locale("default_locale", &self.default_locale)?;
        if normalized_default != self.default_locale {
            return Err(NarrativeMediaBundleStoreError::InvalidLocale {
                field: "default_locale",
                locale: self.default_locale.clone(),
                reason: format!("default_locale must be normalized as `{normalized_default}`"),
            });
        }
        if self.supported_locales.len() > NARRATIVE_MEDIA_BUNDLE_MAX_LOCALES {
            return Err(NarrativeMediaBundleStoreError::LimitExceeded {
                field: "supported_locales",
                actual: self.supported_locales.len(),
                max_allowed: NARRATIVE_MEDIA_BUNDLE_MAX_LOCALES,
            });
        }
        for loc in &self.supported_locales {
            let norm = validate_locale("supported_locales", loc)?;
            if norm != *loc {
                return Err(NarrativeMediaBundleStoreError::InvalidLocale {
                    field: "supported_locales",
                    locale: loc.clone(),
                    reason: format!("locale must be normalized as `{norm}`"),
                });
            }
        }
        if !self.supported_locales.contains(&self.default_locale) {
            return Err(NarrativeMediaBundleStoreError::LocaleNotDeclared {
                locale_tag: self.default_locale.clone(),
            });
        }
        if self.entries.len() > NARRATIVE_MEDIA_BUNDLE_MAX_ENTRIES {
            return Err(NarrativeMediaBundleStoreError::LimitExceeded {
                field: "entries",
                actual: self.entries.len(),
                max_allowed: NARRATIVE_MEDIA_BUNDLE_MAX_ENTRIES,
            });
        }

        for (idx, entry) in self.entries.iter().enumerate() {
            entry.validate()?;
            if !self.supported_locales.contains(&entry.locale_tag) {
                return Err(NarrativeMediaBundleStoreError::LocaleNotDeclared {
                    locale_tag: entry.locale_tag.clone(),
                });
            }
            if idx > 0 {
                let prev = &self.entries[idx - 1];
                match (prev.line_key.as_str(), prev.locale_tag.as_str())
                    .cmp(&(entry.line_key.as_str(), entry.locale_tag.as_str()))
                {
                    std::cmp::Ordering::Less => {}
                    std::cmp::Ordering::Equal => {
                        return Err(NarrativeMediaBundleStoreError::DuplicateEntry {
                            line_key: entry.line_key.clone(),
                            locale_tag: entry.locale_tag.clone(),
                        });
                    }
                    std::cmp::Ordering::Greater => {
                        return Err(NarrativeMediaBundleStoreError::UnsortedEntries {
                            previous_line_key: prev.line_key.clone(),
                            previous_locale_tag: prev.locale_tag.clone(),
                            next_line_key: entry.line_key.clone(),
                            next_locale_tag: entry.locale_tag.clone(),
                        });
                    }
                }
            }
        }

        validate_tags(&self.tags)?;
        validate_metadata(&self.metadata)?;

        validate_digest_hex("catalog_blake3_hex", &self.catalog_blake3_hex)?;
        let expected_catalog = self.compute_catalog_blake3_hex();
        if self.catalog_blake3_hex != expected_catalog {
            return Err(NarrativeMediaBundleStoreError::IntegrityMismatch {
                context: format!("snapshot seq {} catalog_blake3_hex", self.snapshot_seq),
                expected: expected_catalog,
                actual: self.catalog_blake3_hex.clone(),
            });
        }

        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(NarrativeMediaBundleStoreError::IntegrityMismatch {
                context: format!("snapshot seq {} content_blake3_hex", self.snapshot_seq),
                expected: expected_content,
                actual: self.content_blake3_hex.clone(),
            });
        }
        Ok(())
    }

    #[must_use]
    pub fn compute_catalog_blake3_hex(&self) -> String {
        let mut scratch = Vec::with_capacity(1024);
        scratch.extend_from_slice(NARRATIVE_MEDIA_BUNDLE_CATALOG_DIGEST_DOMAIN);
        encode_str(&mut scratch, &self.bundle_version);
        encode_str(&mut scratch, &self.default_locale);
        encode_len(&mut scratch, self.supported_locales.len());
        for loc in &self.supported_locales {
            encode_str(&mut scratch, loc);
        }
        encode_len(&mut scratch, self.entries.len());
        for entry in &self.entries {
            encode_entry_summary(&mut scratch, entry);
        }
        encode_audit_summary(&mut scratch, &self.audit_summary);
        encode_hex(blake3::hash(&scratch).as_bytes())
    }

    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let catalog_hex = self.compute_catalog_blake3_hex();
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_DIGEST_DOMAIN);
        encode_u32(&mut scratch, self.schema_version);
        encode_u64(&mut scratch, self.snapshot_seq);
        encode_str(&mut scratch, &catalog_hex);
        encode_len(&mut scratch, self.tags.len());
        for tag in &self.tags {
            encode_str(&mut scratch, tag);
        }
        encode_len(&mut scratch, self.metadata.len());
        for (key, value) in &self.metadata {
            encode_str(&mut scratch, key);
            encode_str(&mut scratch, value);
        }
        encode_hex(blake3::hash(&scratch).as_bytes())
    }

    #[must_use]
    pub fn all_line_keys(&self) -> BTreeSet<String> {
        self.entries.iter().map(|e| e.line_key.clone()).collect()
    }

    #[must_use]
    pub fn locale_metrics(&self) -> BTreeMap<String, NarrativeMediaLocaleMetrics> {
        compute_locale_metrics_map(self, &self.supported_locales)
    }

    pub fn to_canonical_ron(&self) -> Result<String, NarrativeMediaBundleStoreError> {
        to_canonical_narrative_media_bundle_snapshot_ron(self)
    }

    pub fn to_canonical_json(&self) -> Result<String, NarrativeMediaBundleStoreError> {
        to_canonical_narrative_media_bundle_snapshot_json(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaLocaleMetrics {
    pub locale_tag: String,
    pub total_lines: usize,
    pub voiceover_covered_lines: usize,
    pub subtitle_covered_lines: usize,
    pub voiceover_coverage_bps: u32,
    pub subtitle_coverage_bps: u32,
    pub total_voiceover_bytes: u64,
    pub total_voiceover_duration_ms: u64,
    pub total_subtitle_cues: u64,
    pub total_lip_sync_cues: u64,
    pub audit_failed_entries: usize,
    pub audit_warning_entries: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeMediaDiffKind {
    Added,
    Removed,
    Modified,
}

impl NarrativeMediaDiffKind {
    const fn digest_tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaEntryDiff {
    pub line_key: String,
    pub locale_tag: String,
    pub kind: NarrativeMediaDiffKind,
    pub before: Option<NarrativeMediaEntrySummary>,
    pub after: Option<NarrativeMediaEntrySummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaLocaleCoverageDiff {
    pub locale_tag: String,
    pub before_voiceover_coverage_bps: u32,
    pub after_voiceover_coverage_bps: u32,
    pub voiceover_coverage_bps_delta: i32,
    pub before_subtitle_coverage_bps: u32,
    pub after_subtitle_coverage_bps: u32,
    pub subtitle_coverage_bps_delta: i32,
    pub voiceover_bytes_delta: i64,
    pub voiceover_duration_ms_delta: i64,
    pub subtitle_cues_delta: i64,
    pub lip_sync_cues_delta: i64,
    pub audit_failed_delta: i64,
    pub audit_warning_delta: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaBundleAuditDiff {
    pub before_status: NarrativeMediaAuditStatus,
    pub after_status: NarrativeMediaAuditStatus,
    pub status_changed: bool,
    pub info_delta: i64,
    pub warning_delta: i64,
    pub error_delta: i64,
    pub orphan_audio_asset_delta: i64,
    pub same_priority_conflict_delta: i64,
    pub timecode_error_delta: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaBundleDiff {
    pub from_seq: u64,
    pub to_seq: u64,
    pub from_bundle_version: String,
    pub to_bundle_version: String,
    pub bundle_version_changed: bool,
    pub from_catalog_blake3_hex: String,
    pub to_catalog_blake3_hex: String,
    pub added_locales: BTreeSet<String>,
    pub removed_locales: BTreeSet<String>,
    pub added_count: usize,
    pub removed_count: usize,
    pub modified_count: usize,
    pub unchanged_count: usize,
    pub entry_diffs: Vec<NarrativeMediaEntryDiff>,
    pub locale_coverage_diffs: BTreeMap<String, NarrativeMediaLocaleCoverageDiff>,
    pub audit_diff: NarrativeMediaBundleAuditDiff,
    pub diff_blake3_hex: String,
}

impl NarrativeMediaBundleDiff {
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        !self.bundle_version_changed
            && self.added_locales.is_empty()
            && self.removed_locales.is_empty()
            && self.added_count == 0
            && self.removed_count == 0
            && self.modified_count == 0
            && !self.audit_diff.status_changed
            && self.audit_diff.info_delta == 0
            && self.audit_diff.warning_delta == 0
            && self.audit_diff.error_delta == 0
            && self.audit_diff.orphan_audio_asset_delta == 0
            && self.audit_diff.same_priority_conflict_delta == 0
            && self.audit_diff.timecode_error_delta == 0
    }
}

pub fn diff_narrative_media_bundle_snapshots(
    before: &NarrativeMediaBundleSnapshot,
    after: &NarrativeMediaBundleSnapshot,
) -> Result<NarrativeMediaBundleDiff, NarrativeMediaBundleStoreError> {
    before.validate()?;
    after.validate()?;

    let mut before_map: BTreeMap<(&str, &str), &NarrativeMediaEntrySummary> = BTreeMap::new();
    for entry in &before.entries {
        before_map.insert((entry.line_key.as_str(), entry.locale_tag.as_str()), entry);
    }

    let mut after_map: BTreeMap<(&str, &str), &NarrativeMediaEntrySummary> = BTreeMap::new();
    for entry in &after.entries {
        after_map.insert((entry.line_key.as_str(), entry.locale_tag.as_str()), entry);
    }

    let mut all_keys: BTreeSet<(&str, &str)> = BTreeSet::new();
    all_keys.extend(before_map.keys().copied());
    all_keys.extend(after_map.keys().copied());

    let mut added_count = 0_usize;
    let mut removed_count = 0_usize;
    let mut modified_count = 0_usize;
    let mut unchanged_count = 0_usize;
    let mut entry_diffs = Vec::new();

    for key in all_keys {
        match (before_map.get(&key), after_map.get(&key)) {
            (None, Some(after_entry)) => {
                added_count += 1;
                entry_diffs.push(NarrativeMediaEntryDiff {
                    line_key: key.0.to_owned(),
                    locale_tag: key.1.to_owned(),
                    kind: NarrativeMediaDiffKind::Added,
                    before: None,
                    after: Some((*after_entry).clone()),
                });
            }
            (Some(before_entry), None) => {
                removed_count += 1;
                entry_diffs.push(NarrativeMediaEntryDiff {
                    line_key: key.0.to_owned(),
                    locale_tag: key.1.to_owned(),
                    kind: NarrativeMediaDiffKind::Removed,
                    before: Some((*before_entry).clone()),
                    after: None,
                });
            }
            (Some(before_entry), Some(after_entry)) => {
                if before_entry == after_entry {
                    unchanged_count += 1;
                } else {
                    modified_count += 1;
                    entry_diffs.push(NarrativeMediaEntryDiff {
                        line_key: key.0.to_owned(),
                        locale_tag: key.1.to_owned(),
                        kind: NarrativeMediaDiffKind::Modified,
                        before: Some((*before_entry).clone()),
                        after: Some((*after_entry).clone()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let added_locales: BTreeSet<String> = after
        .supported_locales
        .difference(&before.supported_locales)
        .cloned()
        .collect();
    let removed_locales: BTreeSet<String> = before
        .supported_locales
        .difference(&after.supported_locales)
        .cloned()
        .collect();

    let mut union_locales = BTreeSet::new();
    union_locales.extend(before.supported_locales.iter().cloned());
    union_locales.extend(after.supported_locales.iter().cloned());

    let before_cov = compute_locale_metrics_map(before, &union_locales);
    let after_cov = compute_locale_metrics_map(after, &union_locales);
    let mut locale_coverage_diffs = BTreeMap::new();
    for locale in &union_locales {
        let Some(b) = before_cov.get(locale) else {
            continue;
        };
        let Some(a) = after_cov.get(locale) else {
            continue;
        };
        let vo_delta = i32::try_from(
            i64::from(a.voiceover_coverage_bps) - i64::from(b.voiceover_coverage_bps),
        )
        .unwrap_or(0);
        let sub_delta =
            i32::try_from(i64::from(a.subtitle_coverage_bps) - i64::from(b.subtitle_coverage_bps))
                .unwrap_or(0);
        locale_coverage_diffs.insert(
            locale.clone(),
            NarrativeMediaLocaleCoverageDiff {
                locale_tag: locale.clone(),
                before_voiceover_coverage_bps: b.voiceover_coverage_bps,
                after_voiceover_coverage_bps: a.voiceover_coverage_bps,
                voiceover_coverage_bps_delta: vo_delta,
                before_subtitle_coverage_bps: b.subtitle_coverage_bps,
                after_subtitle_coverage_bps: a.subtitle_coverage_bps,
                subtitle_coverage_bps_delta: sub_delta,
                voiceover_bytes_delta: saturating_u64_diff(
                    a.total_voiceover_bytes,
                    b.total_voiceover_bytes,
                ),
                voiceover_duration_ms_delta: saturating_u64_diff(
                    a.total_voiceover_duration_ms,
                    b.total_voiceover_duration_ms,
                ),
                subtitle_cues_delta: saturating_u64_diff(
                    a.total_subtitle_cues,
                    b.total_subtitle_cues,
                ),
                lip_sync_cues_delta: saturating_u64_diff(
                    a.total_lip_sync_cues,
                    b.total_lip_sync_cues,
                ),
                audit_failed_delta: saturating_usize_diff(
                    a.audit_failed_entries,
                    b.audit_failed_entries,
                ),
                audit_warning_delta: saturating_usize_diff(
                    a.audit_warning_entries,
                    b.audit_warning_entries,
                ),
            },
        );
    }

    let audit_diff = NarrativeMediaBundleAuditDiff {
        before_status: before.audit_summary.status,
        after_status: after.audit_summary.status,
        status_changed: before.audit_summary.status != after.audit_summary.status,
        info_delta: i64::from(after.audit_summary.info_count)
            - i64::from(before.audit_summary.info_count),
        warning_delta: i64::from(after.audit_summary.warning_count)
            - i64::from(before.audit_summary.warning_count),
        error_delta: i64::from(after.audit_summary.error_count)
            - i64::from(before.audit_summary.error_count),
        orphan_audio_asset_delta: i64::from(after.audit_summary.orphan_audio_asset_count)
            - i64::from(before.audit_summary.orphan_audio_asset_count),
        same_priority_conflict_delta: i64::from(after.audit_summary.same_priority_conflict_count)
            - i64::from(before.audit_summary.same_priority_conflict_count),
        timecode_error_delta: i64::from(after.audit_summary.timecode_error_count)
            - i64::from(before.audit_summary.timecode_error_count),
    };

    let mut diff = NarrativeMediaBundleDiff {
        from_seq: before.snapshot_seq,
        to_seq: after.snapshot_seq,
        from_bundle_version: before.bundle_version.clone(),
        to_bundle_version: after.bundle_version.clone(),
        bundle_version_changed: before.bundle_version != after.bundle_version,
        from_catalog_blake3_hex: before.catalog_blake3_hex.clone(),
        to_catalog_blake3_hex: after.catalog_blake3_hex.clone(),
        added_locales,
        removed_locales,
        added_count,
        removed_count,
        modified_count,
        unchanged_count,
        entry_diffs,
        locale_coverage_diffs,
        audit_diff,
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_diff_blake3_hex(&diff);
    Ok(diff)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaBundleStoreConfig {
    pub max_history: usize,
    pub max_quarantine_files: usize,
}

impl Default for NarrativeMediaBundleStoreConfig {
    fn default() -> Self {
        Self {
            max_history: NARRATIVE_MEDIA_BUNDLE_DEFAULT_MAX_HISTORY,
            max_quarantine_files: NARRATIVE_MEDIA_BUNDLE_DEFAULT_MAX_QUARANTINE,
        }
    }
}

impl NarrativeMediaBundleStoreConfig {
    pub fn validate(self) -> Result<(), NarrativeMediaBundleStoreError> {
        if self.max_history == 0 || self.max_history > NARRATIVE_MEDIA_BUNDLE_MAX_HISTORY_LIMIT {
            return Err(NarrativeMediaBundleStoreError::InvalidConfig {
                field: "max_history",
                reason: format!(
                    "must be in 1..={NARRATIVE_MEDIA_BUNDLE_MAX_HISTORY_LIMIT}, got {}",
                    self.max_history
                ),
            });
        }
        if self.max_quarantine_files == 0
            || self.max_quarantine_files > NARRATIVE_MEDIA_BUNDLE_MAX_QUARANTINE_LIMIT
        {
            return Err(NarrativeMediaBundleStoreError::InvalidConfig {
                field: "max_quarantine_files",
                reason: format!(
                    "must be in 1..={NARRATIVE_MEDIA_BUNDLE_MAX_QUARANTINE_LIMIT}, got {}",
                    self.max_quarantine_files
                ),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NarrativeMediaBundleFaultInjection {
    #[default]
    None,
    FailBeforeReplace,
    FailDuringReplaceRollback,
    SimulateHalfWriteCrash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaBundleSnapshotSummary {
    pub snapshot_seq: u64,
    pub bundle_version: String,
    pub default_locale: String,
    pub locale_count: usize,
    pub entry_count: usize,
    pub audit_status: NarrativeMediaAuditStatus,
    pub catalog_blake3_hex: String,
    pub content_blake3_hex: String,
}

impl NarrativeMediaBundleSnapshotSummary {
    #[must_use]
    pub fn from_snapshot(snapshot: &NarrativeMediaBundleSnapshot) -> Self {
        Self {
            snapshot_seq: snapshot.snapshot_seq,
            bundle_version: snapshot.bundle_version.clone(),
            default_locale: snapshot.default_locale.clone(),
            locale_count: snapshot.supported_locales.len(),
            entry_count: snapshot.entries.len(),
            audit_status: snapshot.audit_summary.status,
            catalog_blake3_hex: snapshot.catalog_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleSaveReport {
    pub saved_seq: u64,
    pub previous_active_seq: Option<u64>,
    pub bundle_version: String,
    pub catalog_blake3_hex: String,
    pub content_blake3_hex: String,
    pub pruned_sequences: Vec<u64>,
    pub retained_history_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleRollbackReport {
    pub previous_active_seq: Option<u64>,
    pub restored_seq: u64,
    pub bundle_version: String,
    pub catalog_blake3_hex: String,
    pub content_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleQuarantineRecord {
    pub original_path: String,
    pub quarantined_path: String,
    pub raw_blake3_hex: String,
    pub error_code: &'static str,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeMediaBundleRecoverySource {
    Empty,
    PrimaryIntact,
    BackupFile,
    LatestValidHistory,
    DegradedToEmpty,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleRecoveryReport {
    pub active_recovery_source: NarrativeMediaBundleRecoverySource,
    pub active_seq: Option<u64>,
    pub removed_temp_files: Vec<String>,
    pub cleaned_backups: Vec<String>,
    pub restored_history_sequences: Vec<u64>,
    pub quarantined_files: Vec<NarrativeMediaBundleQuarantineRecord>,
    pub pruned_quarantine_files: Vec<String>,
}

impl NarrativeMediaBundleRecoveryReport {
    #[must_use]
    pub fn had_repairs(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.restored_history_sequences.is_empty()
            || !self.quarantined_files.is_empty()
            || !self.pruned_quarantine_files.is_empty()
            || matches!(
                self.active_recovery_source,
                NarrativeMediaBundleRecoverySource::BackupFile
                    | NarrativeMediaBundleRecoverySource::LatestValidHistory
                    | NarrativeMediaBundleRecoverySource::DegradedToEmpty
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaBundleSafeLoadOutcome {
    pub snapshot: Option<NarrativeMediaBundleSnapshot>,
    pub recovery_report: Option<NarrativeMediaBundleRecoveryReport>,
}

#[derive(Debug, Clone)]
pub struct NarrativeMediaBundleStore {
    root: PathBuf,
    config: NarrativeMediaBundleStoreConfig,
}

impl NarrativeMediaBundleStore {
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            config: NarrativeMediaBundleStoreConfig::default(),
        }
    }

    pub fn with_config(
        root: impl Into<PathBuf>,
        config: NarrativeMediaBundleStoreConfig,
    ) -> Result<Self, NarrativeMediaBundleStoreError> {
        config.validate()?;
        Ok(Self {
            root: root.into(),
            config,
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub const fn config(&self) -> NarrativeMediaBundleStoreConfig {
        self.config
    }

    #[must_use]
    pub fn active_snapshot_path(&self) -> PathBuf {
        self.root.join(NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME)
    }

    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_snapshot_path())
    }

    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root.join(NARRATIVE_MEDIA_BUNDLE_HISTORY_DIR_NAME)
    }

    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root.join(NARRATIVE_MEDIA_BUNDLE_QUARANTINE_DIR_NAME)
    }

    #[must_use]
    pub fn history_snapshot_path(&self, sequence: u64) -> PathBuf {
        self.history_dir().join(format!(
            "seq_{sequence:020}{NARRATIVE_MEDIA_BUNDLE_FILE_EXTENSION}"
        ))
    }

    pub fn save_snapshot(
        &self,
        snapshot: &NarrativeMediaBundleSnapshot,
    ) -> Result<NarrativeMediaBundleSaveReport, NarrativeMediaBundleStoreError> {
        self.save_snapshot_with_fault(snapshot, NarrativeMediaBundleFaultInjection::None)
    }

    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &NarrativeMediaBundleSnapshot,
        fault: NarrativeMediaBundleFaultInjection,
    ) -> Result<NarrativeMediaBundleSaveReport, NarrativeMediaBundleStoreError> {
        snapshot.validate()?;
        self.ensure_layout()?;

        let previous_active_seq = match self.load_active()? {
            Some(current) => {
                if snapshot.snapshot_seq <= current.snapshot_seq {
                    return Err(NarrativeMediaBundleStoreError::NonMonotonicSequence {
                        current: current.snapshot_seq,
                        proposed: snapshot.snapshot_seq,
                    });
                }
                Some(current.snapshot_seq)
            }
            None => None,
        };

        let canonical_ron = snapshot.to_canonical_ron()?;
        let new_bytes = canonical_ron.as_bytes();

        let history_path = self.history_snapshot_path(snapshot.snapshot_seq);
        atomic_write_new_file(&history_path, new_bytes)?;
        read_and_validate_snapshot(&history_path, Some(snapshot.snapshot_seq))?;

        let active_path = self.active_snapshot_path();
        let expected_seq = snapshot.snapshot_seq;
        let expected_digest = snapshot.content_blake3_hex.clone();
        if let Err(err) = atomic_replace_with_backup(
            &active_path,
            new_bytes,
            "save_active_narrative_media_bundle_snapshot",
            fault,
            |bytes, path| {
                let parsed = parse_narrative_media_bundle_snapshot_ron_bytes(
                    bytes,
                    &path.display().to_string(),
                )?;
                if parsed.snapshot_seq != expected_seq
                    || parsed.content_blake3_hex != expected_digest
                {
                    return Err(NarrativeMediaBundleStoreError::IntegrityMismatch {
                        context: path.display().to_string(),
                        expected: format!("seq={expected_seq}, digest={expected_digest}"),
                        actual: format!(
                            "seq={}, digest={}",
                            parsed.snapshot_seq, parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        ) {
            if matches!(err, NarrativeMediaBundleStoreError::RolledBack { .. })
                && history_path.exists()
            {
                let _ = fs::remove_file(&history_path);
            }
            return Err(err);
        }

        let pruned_sequences = self.prune_history(Some(snapshot.snapshot_seq))?;
        let retained_history_count = list_history_sequences_in_dir(&self.history_dir())?.len();

        Ok(NarrativeMediaBundleSaveReport {
            saved_seq: snapshot.snapshot_seq,
            previous_active_seq,
            bundle_version: snapshot.bundle_version.clone(),
            catalog_blake3_hex: snapshot.catalog_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
            pruned_sequences,
            retained_history_count,
        })
    }

    pub fn load_active(
        &self,
    ) -> Result<Option<NarrativeMediaBundleSnapshot>, NarrativeMediaBundleStoreError> {
        let active_path = self.active_snapshot_path();
        if !active_path.exists() {
            return Ok(None);
        }
        let snapshot = read_and_validate_snapshot(&active_path, None)?;
        Ok(Some(snapshot))
    }

    pub fn load_active_safe(
        &self,
    ) -> Result<NarrativeMediaBundleSafeLoadOutcome, NarrativeMediaBundleStoreError> {
        match self.load_active() {
            Ok(Some(snapshot)) => Ok(NarrativeMediaBundleSafeLoadOutcome {
                snapshot: Some(snapshot),
                recovery_report: None,
            }),
            Ok(None) => {
                if self.active_backup_path().exists() {
                    let report = self.recover()?;
                    let snapshot = self.load_active()?;
                    Ok(NarrativeMediaBundleSafeLoadOutcome {
                        snapshot,
                        recovery_report: Some(report),
                    })
                } else {
                    Ok(NarrativeMediaBundleSafeLoadOutcome {
                        snapshot: None,
                        recovery_report: None,
                    })
                }
            }
            Err(_) => {
                let report = self.recover()?;
                let snapshot = self.load_active()?;
                Ok(NarrativeMediaBundleSafeLoadOutcome {
                    snapshot,
                    recovery_report: Some(report),
                })
            }
        }
    }

    pub fn load_history_sequence(
        &self,
        sequence: u64,
    ) -> Result<NarrativeMediaBundleSnapshot, NarrativeMediaBundleStoreError> {
        if sequence == 0 {
            return Err(NarrativeMediaBundleStoreError::InvalidSequence { sequence });
        }
        let path = self.history_snapshot_path(sequence);
        if !path.exists() {
            return Err(NarrativeMediaBundleStoreError::SnapshotNotFound { sequence });
        }
        read_and_validate_snapshot(&path, Some(sequence))
    }

    pub fn list_history(
        &self,
    ) -> Result<Vec<NarrativeMediaBundleSnapshotSummary>, NarrativeMediaBundleStoreError> {
        let history_dir = self.history_dir();
        if !history_dir.exists() {
            return Ok(Vec::new());
        }
        let seqs = list_history_sequences_in_dir(&history_dir)?;
        let mut summaries = Vec::with_capacity(seqs.len());
        for seq in seqs {
            let snapshot = self.load_history_sequence(seq)?;
            summaries.push(NarrativeMediaBundleSnapshotSummary::from_snapshot(
                &snapshot,
            ));
        }
        Ok(summaries)
    }

    pub fn rollback_to_sequence(
        &self,
        target_seq: u64,
    ) -> Result<NarrativeMediaBundleRollbackReport, NarrativeMediaBundleStoreError> {
        self.rollback_to_sequence_with_fault(target_seq, NarrativeMediaBundleFaultInjection::None)
    }

    pub fn rollback_to_sequence_with_fault(
        &self,
        target_seq: u64,
        fault: NarrativeMediaBundleFaultInjection,
    ) -> Result<NarrativeMediaBundleRollbackReport, NarrativeMediaBundleStoreError> {
        if target_seq == 0 {
            return Err(NarrativeMediaBundleStoreError::InvalidSequence {
                sequence: target_seq,
            });
        }
        let target_snapshot = self.load_history_sequence(target_seq)?;
        let previous_active_seq = self
            .load_active()
            .ok()
            .flatten()
            .map(|snap| snap.snapshot_seq);

        let canonical_ron = target_snapshot.to_canonical_ron()?;
        let active_path = self.active_snapshot_path();
        let expected_digest = target_snapshot.content_blake3_hex.clone();

        atomic_replace_with_backup(
            &active_path,
            canonical_ron.as_bytes(),
            "rollback_narrative_media_bundle_snapshot",
            fault,
            |bytes, path| {
                let parsed = parse_narrative_media_bundle_snapshot_ron_bytes(
                    bytes,
                    &path.display().to_string(),
                )?;
                if parsed.snapshot_seq != target_seq || parsed.content_blake3_hex != expected_digest
                {
                    return Err(NarrativeMediaBundleStoreError::IntegrityMismatch {
                        context: path.display().to_string(),
                        expected: format!("seq={target_seq}, digest={expected_digest}"),
                        actual: format!(
                            "seq={}, digest={}",
                            parsed.snapshot_seq, parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        )?;

        Ok(NarrativeMediaBundleRollbackReport {
            previous_active_seq,
            restored_seq: target_snapshot.snapshot_seq,
            bundle_version: target_snapshot.bundle_version,
            catalog_blake3_hex: target_snapshot.catalog_blake3_hex,
            content_blake3_hex: target_snapshot.content_blake3_hex,
        })
    }

    pub fn diff_sequences(
        &self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<NarrativeMediaBundleDiff, NarrativeMediaBundleStoreError> {
        let before = self.load_history_sequence(from_seq)?;
        let after = self.load_history_sequence(to_seq)?;
        diff_narrative_media_bundle_snapshots(&before, &after)
    }

    pub fn list_quarantined_files(&self) -> Result<Vec<String>, NarrativeMediaBundleStoreError> {
        let q_dir = self.quarantine_dir();
        if !q_dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        let entries = fs::read_dir(&q_dir).map_err(|err| {
            NarrativeMediaBundleStoreError::io("read_quarantine_dir", &q_dir, &err)
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                NarrativeMediaBundleStoreError::io("read_quarantine_entry", &q_dir, &err)
            })?;
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    pub fn recover(
        &self,
    ) -> Result<NarrativeMediaBundleRecoveryReport, NarrativeMediaBundleStoreError> {
        let mut report = NarrativeMediaBundleRecoveryReport {
            active_recovery_source: NarrativeMediaBundleRecoverySource::Empty,
            active_seq: None,
            removed_temp_files: Vec::new(),
            cleaned_backups: Vec::new(),
            restored_history_sequences: Vec::new(),
            quarantined_files: Vec::new(),
            pruned_quarantine_files: Vec::new(),
        };

        if !self.root.exists() {
            return Ok(report);
        }

        cleanup_temp_files_in_dir(&self.root, &mut report.removed_temp_files)?;
        let history_dir = self.history_dir();
        if history_dir.exists() {
            cleanup_temp_files_in_dir(&history_dir, &mut report.removed_temp_files)?;
        }
        report.removed_temp_files.sort();

        if history_dir.exists() {
            let candidate_seqs = collect_candidate_history_sequences(&history_dir)?;
            for seq in candidate_seqs {
                let primary_path = self.history_snapshot_path(seq);
                let bak_path = backup_path_for(&primary_path);
                let primary_exists = primary_path.exists();
                let bak_exists = bak_path.exists();

                let primary_check = if primary_exists {
                    Some(read_and_validate_snapshot(&primary_path, Some(seq)))
                } else {
                    None
                };

                match primary_check {
                    Some(Ok(_)) => {
                        if bak_exists {
                            fs::remove_file(&bak_path).map_err(|err| {
                                NarrativeMediaBundleStoreError::io(
                                    "remove_stale_history_backup",
                                    &bak_path,
                                    &err,
                                )
                            })?;
                            report.cleaned_backups.push(bak_path.display().to_string());
                        }
                    }
                    Some(Err(primary_err)) => {
                        let rec = self.quarantine_corrupted_file(&primary_path, &primary_err)?;
                        report.quarantined_files.push(rec);

                        if bak_exists {
                            match read_and_validate_snapshot(&bak_path, Some(seq)) {
                                Ok(_) => {
                                    let bak_bytes = fs::read(&bak_path).map_err(|err| {
                                        NarrativeMediaBundleStoreError::io(
                                            "read_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        NarrativeMediaBundleStoreError::io(
                                            "remove_restored_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    report.restored_history_sequences.push(seq);
                                }
                                Err(bak_err) => {
                                    let bak_rec =
                                        self.quarantine_corrupted_file(&bak_path, &bak_err)?;
                                    report.quarantined_files.push(bak_rec);
                                }
                            }
                        }
                    }
                    None => {
                        if bak_exists {
                            match read_and_validate_snapshot(&bak_path, Some(seq)) {
                                Ok(_) => {
                                    let bak_bytes = fs::read(&bak_path).map_err(|err| {
                                        NarrativeMediaBundleStoreError::io(
                                            "read_orphan_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        NarrativeMediaBundleStoreError::io(
                                            "remove_restored_orphan_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    report.restored_history_sequences.push(seq);
                                }
                                Err(bak_err) => {
                                    let bak_rec =
                                        self.quarantine_corrupted_file(&bak_path, &bak_err)?;
                                    report.quarantined_files.push(bak_rec);
                                }
                            }
                        }
                    }
                }
            }
        }

        let active_path = self.active_snapshot_path();
        let active_bak = self.active_backup_path();
        let active_exists = active_path.exists();
        let active_bak_exists = active_bak.exists();

        let active_check = if active_exists {
            Some(read_and_validate_snapshot(&active_path, None))
        } else {
            None
        };

        match active_check {
            Some(Ok(valid_active)) => {
                if active_bak_exists {
                    fs::remove_file(&active_bak).map_err(|err| {
                        NarrativeMediaBundleStoreError::io(
                            "remove_stale_active_backup",
                            &active_bak,
                            &err,
                        )
                    })?;
                    report
                        .cleaned_backups
                        .push(active_bak.display().to_string());
                }
                report.active_recovery_source = NarrativeMediaBundleRecoverySource::PrimaryIntact;
                report.active_seq = Some(valid_active.snapshot_seq);
            }
            Some(Err(active_err)) => {
                let rec = self.quarantine_corrupted_file(&active_path, &active_err)?;
                report.quarantined_files.push(rec);
                self.restore_active_fallback(&active_path, &active_bak, &mut report)?;
            }
            None => {
                if active_bak_exists {
                    self.restore_active_fallback(&active_path, &active_bak, &mut report)?;
                } else {
                    report.active_recovery_source = NarrativeMediaBundleRecoverySource::Empty;
                    report.active_seq = None;
                }
            }
        }

        report.cleaned_backups.sort();
        report.restored_history_sequences.sort();
        report.pruned_quarantine_files = self.prune_quarantine()?;
        Ok(report)
    }

    fn restore_active_fallback(
        &self,
        active_path: &Path,
        active_bak: &Path,
        report: &mut NarrativeMediaBundleRecoveryReport,
    ) -> Result<(), NarrativeMediaBundleStoreError> {
        if active_bak.exists() {
            match read_and_validate_snapshot(active_bak, None) {
                Ok(valid_bak) => {
                    let bak_bytes = fs::read(active_bak).map_err(|err| {
                        NarrativeMediaBundleStoreError::io("read_active_backup", active_bak, &err)
                    })?;
                    atomic_write_new_file(active_path, &bak_bytes)?;
                    fs::remove_file(active_bak).map_err(|err| {
                        NarrativeMediaBundleStoreError::io(
                            "remove_restored_active_backup",
                            active_bak,
                            &err,
                        )
                    })?;
                    report.active_recovery_source = NarrativeMediaBundleRecoverySource::BackupFile;
                    report.active_seq = Some(valid_bak.snapshot_seq);
                    return Ok(());
                }
                Err(bak_err) => {
                    let rec = self.quarantine_corrupted_file(active_bak, &bak_err)?;
                    report.quarantined_files.push(rec);
                }
            }
        }

        let history_dir = self.history_dir();
        if history_dir.exists() {
            let seqs = list_history_sequences_in_dir(&history_dir)?;
            for &seq in seqs.iter().rev() {
                let hist_path = self.history_snapshot_path(seq);
                if let Ok(valid_hist) = read_and_validate_snapshot(&hist_path, Some(seq)) {
                    let hist_bytes = fs::read(&hist_path).map_err(|err| {
                        NarrativeMediaBundleStoreError::io(
                            "read_fallback_history",
                            &hist_path,
                            &err,
                        )
                    })?;
                    atomic_write_new_file(active_path, &hist_bytes)?;
                    report.active_recovery_source =
                        NarrativeMediaBundleRecoverySource::LatestValidHistory;
                    report.active_seq = Some(valid_hist.snapshot_seq);
                    return Ok(());
                }
            }
        }

        report.active_recovery_source = NarrativeMediaBundleRecoverySource::DegradedToEmpty;
        report.active_seq = None;
        Ok(())
    }

    fn quarantine_corrupted_file(
        &self,
        bad_path: &Path,
        err: &NarrativeMediaBundleStoreError,
    ) -> Result<NarrativeMediaBundleQuarantineRecord, NarrativeMediaBundleStoreError> {
        let q_dir = self.quarantine_dir();
        fs::create_dir_all(&q_dir).map_err(|io_err| {
            NarrativeMediaBundleStoreError::io("create_quarantine_dir", &q_dir, &io_err)
        })?;

        let raw_bytes = fs::read(bad_path).map_err(|io_err| {
            NarrativeMediaBundleStoreError::io("read_corrupted_file", bad_path, &io_err)
        })?;
        let raw_digest = blake3::hash(&raw_bytes);
        let raw_blake3_hex = encode_hex(raw_digest.as_bytes());
        let short_hash = &raw_blake3_hex[..16];

        let base_name = bad_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let target_name =
            format!("{base_name}.corrupt.{short_hash}{NARRATIVE_MEDIA_BUNDLE_QUARANTINE_SUFFIX}");
        let quarantined_path = q_dir.join(target_name);

        atomic_write_new_file(&quarantined_path, &raw_bytes)?;
        fs::remove_file(bad_path).map_err(|io_err| {
            NarrativeMediaBundleStoreError::io("remove_quarantined_source", bad_path, &io_err)
        })?;

        Ok(NarrativeMediaBundleQuarantineRecord {
            original_path: bad_path.display().to_string(),
            quarantined_path: quarantined_path.display().to_string(),
            raw_blake3_hex,
            error_code: err.error_code(),
            reason: err.to_string(),
        })
    }

    fn ensure_layout(&self) -> Result<(), NarrativeMediaBundleStoreError> {
        fs::create_dir_all(&self.root).map_err(|err| {
            NarrativeMediaBundleStoreError::io("create_store_root", &self.root, &err)
        })?;
        let history_dir = self.history_dir();
        fs::create_dir_all(&history_dir).map_err(|err| {
            NarrativeMediaBundleStoreError::io("create_history_dir", &history_dir, &err)
        })?;
        Ok(())
    }

    fn prune_history(
        &self,
        protected_seq: Option<u64>,
    ) -> Result<Vec<u64>, NarrativeMediaBundleStoreError> {
        let history_dir = self.history_dir();
        if !history_dir.exists() {
            return Ok(Vec::new());
        }
        let seqs = list_history_sequences_in_dir(&history_dir)?;
        if seqs.len() <= self.config.max_history {
            return Ok(Vec::new());
        }
        let excess = seqs.len() - self.config.max_history;
        let mut pruned = Vec::with_capacity(excess);
        for seq in seqs {
            if pruned.len() >= excess {
                break;
            }
            if protected_seq == Some(seq) {
                continue;
            }
            let path = self.history_snapshot_path(seq);
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    NarrativeMediaBundleStoreError::io("prune_old_history_snapshot", &path, &err)
                })?;
            }
            let bak = backup_path_for(&path);
            if bak.exists() {
                let _ = fs::remove_file(&bak);
            }
            pruned.push(seq);
        }
        Ok(pruned)
    }

    fn prune_quarantine(&self) -> Result<Vec<String>, NarrativeMediaBundleStoreError> {
        let names = self.list_quarantined_files()?;
        if names.len() <= self.config.max_quarantine_files {
            return Ok(Vec::new());
        }
        let excess = names.len() - self.config.max_quarantine_files;
        let q_dir = self.quarantine_dir();
        let mut pruned = Vec::with_capacity(excess);
        for name in names.into_iter().take(excess) {
            let path = q_dir.join(&name);
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    NarrativeMediaBundleStoreError::io("prune_old_quarantine_file", &path, &err)
                })?;
            }
            pruned.push(name);
        }
        Ok(pruned)
    }
}

pub fn to_canonical_narrative_media_bundle_snapshot_ron(
    snapshot: &NarrativeMediaBundleSnapshot,
) -> Result<String, NarrativeMediaBundleStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_narrative_media_bundle_snapshot_ron_into(snapshot, &mut out)?;
    Ok(out)
}

pub fn to_canonical_narrative_media_bundle_snapshot_ron_into(
    snapshot: &NarrativeMediaBundleSnapshot,
    out: &mut String,
) -> Result<(), NarrativeMediaBundleStoreError> {
    snapshot.validate()?;
    out.clear();
    let raw = ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
        NarrativeMediaBundleStoreError::RonCodec {
            context: format!("serialize snapshot seq {}", snapshot.snapshot_seq),
            message: err.to_string(),
        }
    })?;
    for chunk in raw.split('\r') {
        out.push_str(chunk);
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

pub fn parse_narrative_media_bundle_snapshot_ron_str(
    input: &str,
) -> Result<NarrativeMediaBundleSnapshot, NarrativeMediaBundleStoreError> {
    if input.len() > NARRATIVE_MEDIA_BUNDLE_MAX_PAYLOAD_BYTES {
        return Err(NarrativeMediaBundleStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: input.len(),
            max_allowed: NARRATIVE_MEDIA_BUNDLE_MAX_PAYLOAD_BYTES,
        });
    }
    validate_ron_safety(input, "narrative_media_bundle_snapshot")?;
    let snapshot: NarrativeMediaBundleSnapshot =
        ron::from_str(input).map_err(|err| NarrativeMediaBundleStoreError::RonCodec {
            context: String::from("narrative_media_bundle_snapshot"),
            message: err.to_string(),
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

pub fn parse_narrative_media_bundle_snapshot_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<NarrativeMediaBundleSnapshot, NarrativeMediaBundleStoreError> {
    if bytes.len() > NARRATIVE_MEDIA_BUNDLE_MAX_PAYLOAD_BYTES {
        return Err(NarrativeMediaBundleStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: bytes.len(),
            max_allowed: NARRATIVE_MEDIA_BUNDLE_MAX_PAYLOAD_BYTES,
        });
    }
    let text =
        std::str::from_utf8(bytes).map_err(|err| NarrativeMediaBundleStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        })?;
    parse_narrative_media_bundle_snapshot_ron_str(text)
}

pub fn to_canonical_narrative_media_bundle_snapshot_json(
    snapshot: &NarrativeMediaBundleSnapshot,
) -> Result<String, NarrativeMediaBundleStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_narrative_media_bundle_snapshot_json_into(snapshot, &mut out)?;
    Ok(out)
}

pub fn to_canonical_narrative_media_bundle_snapshot_json_into(
    snapshot: &NarrativeMediaBundleSnapshot,
    out: &mut String,
) -> Result<(), NarrativeMediaBundleStoreError> {
    snapshot.validate()?;
    out.clear();
    out.push_str("{\n");
    write_indent(out, 2);
    let _ = writeln!(out, "\"schema_version\": {},", snapshot.schema_version);
    write_indent(out, 2);
    let _ = writeln!(out, "\"snapshot_seq\": {},", snapshot.snapshot_seq);
    write_indent(out, 2);
    out.push_str("\"bundle_version\": ");
    write_json_string(out, &snapshot.bundle_version);
    out.push_str(",\n");
    write_indent(out, 2);
    out.push_str("\"default_locale\": ");
    write_json_string(out, &snapshot.default_locale);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"supported_locales\": ");
    write_string_set_json(out, &snapshot.supported_locales, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"entries\": ");
    write_entries_json(out, &snapshot.entries, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"audit_summary\": ");
    write_audit_summary_json(out, &snapshot.audit_summary, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"tags\": ");
    write_string_set_json(out, &snapshot.tags, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"metadata\": ");
    write_string_map_json(out, &snapshot.metadata, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"catalog_blake3_hex\": ");
    write_json_string(out, &snapshot.catalog_blake3_hex);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"content_blake3_hex\": ");
    write_json_string(out, &snapshot.content_blake3_hex);
    out.push('\n');
    out.push_str("}\n");
    Ok(())
}

pub fn parse_narrative_media_bundle_snapshot_json_str(
    input: &str,
) -> Result<NarrativeMediaBundleSnapshot, NarrativeMediaBundleStoreError> {
    if input.len() > NARRATIVE_MEDIA_BUNDLE_MAX_PAYLOAD_BYTES {
        return Err(NarrativeMediaBundleStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: input.len(),
            max_allowed: NARRATIVE_MEDIA_BUNDLE_MAX_PAYLOAD_BYTES,
        });
    }
    let context = "narrative_media_bundle_snapshot";
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let root = parser.parse_root()?;
    let snapshot = decode_snapshot_json(&root, context)?;
    snapshot.validate()?;
    Ok(snapshot)
}

pub fn parse_narrative_media_bundle_snapshot_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<NarrativeMediaBundleSnapshot, NarrativeMediaBundleStoreError> {
    if bytes.len() > NARRATIVE_MEDIA_BUNDLE_MAX_PAYLOAD_BYTES {
        return Err(NarrativeMediaBundleStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: bytes.len(),
            max_allowed: NARRATIVE_MEDIA_BUNDLE_MAX_PAYLOAD_BYTES,
        });
    }
    let text =
        std::str::from_utf8(bytes).map_err(|err| NarrativeMediaBundleStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        })?;
    parse_narrative_media_bundle_snapshot_json_str(text)
}

pub fn validate_narrative_media_virtual_path(
    raw_path: &str,
) -> Result<String, NarrativeMediaBundleStoreError> {
    normalize_and_validate_virtual_path("voiceover_audio_path", raw_path)
}

fn normalize_and_validate_virtual_path(
    field: &'static str,
    raw_path: &str,
) -> Result<String, NarrativeMediaBundleStoreError> {
    if raw_path.is_empty() {
        return Err(NarrativeMediaBundleStoreError::InvalidVirtualPath {
            field,
            raw_path: raw_path.to_owned(),
            reason: String::from("virtual path must not be empty"),
        });
    }
    if raw_path.len() > MAX_VIRTUAL_PATH_LEN {
        return Err(NarrativeMediaBundleStoreError::InvalidVirtualPath {
            field,
            raw_path: raw_path.to_owned(),
            reason: format!("virtual path exceeds max length {MAX_VIRTUAL_PATH_LEN}"),
        });
    }
    if raw_path.contains('\\') {
        return Err(NarrativeMediaBundleStoreError::InvalidVirtualPath {
            field,
            raw_path: raw_path.to_owned(),
            reason: String::from("backslashes are forbidden in virtual paths"),
        });
    }
    if raw_path.starts_with('/') || raw_path.ends_with('/') {
        return Err(NarrativeMediaBundleStoreError::InvalidVirtualPath {
            field,
            raw_path: raw_path.to_owned(),
            reason: String::from("leading or trailing `/` is forbidden"),
        });
    }
    if raw_path.chars().any(|ch| ch.is_control() || ch == '\0') {
        return Err(NarrativeMediaBundleStoreError::InvalidVirtualPath {
            field,
            raw_path: raw_path.to_owned(),
            reason: String::from("control characters are forbidden"),
        });
    }
    if raw_path.contains(':') {
        return Err(NarrativeMediaBundleStoreError::InvalidVirtualPath {
            field,
            raw_path: raw_path.to_owned(),
            reason: String::from("drive letters or `:` are forbidden"),
        });
    }

    let mut segments = Vec::new();
    for segment in raw_path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(NarrativeMediaBundleStoreError::InvalidVirtualPath {
                field,
                raw_path: raw_path.to_owned(),
                reason: format!("forbidden path segment `{segment}`"),
            });
        }
        segments.push(segment);
    }

    let normalized = segments.join("/");
    for prefix in RESERVED_VIRTUAL_PATH_PREFIXES {
        if normalized.starts_with(prefix) {
            return Err(NarrativeMediaBundleStoreError::ReservedVirtualPath {
                field,
                path: normalized,
            });
        }
    }
    Ok(normalized)
}

fn validate_bundle_version(raw: &str) -> Result<String, NarrativeMediaBundleStoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_BUNDLE_VERSION_LEN {
        return Err(NarrativeMediaBundleStoreError::InvalidBundleVersion {
            version: raw.to_owned(),
            reason: format!("bundle_version length must be in 1..={MAX_BUNDLE_VERSION_LEN}"),
        });
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_'))
    {
        return Err(NarrativeMediaBundleStoreError::InvalidBundleVersion {
            version: raw.to_owned(),
            reason: String::from(
                "bundle_version must contain only ASCII alphanumeric or `.`, `-`, `+`, `_`",
            ),
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_identifier(
    field: &'static str,
    raw: &str,
) -> Result<String, NarrativeMediaBundleStoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > NARRATIVE_MEDIA_BUNDLE_MAX_ID_LEN {
        return Err(NarrativeMediaBundleStoreError::InvalidIdentifier {
            field,
            value: raw.to_owned(),
            reason: format!("{field} length must be in 1..={NARRATIVE_MEDIA_BUNDLE_MAX_ID_LEN}"),
        });
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'))
    {
        return Err(NarrativeMediaBundleStoreError::InvalidIdentifier {
            field,
            value: raw.to_owned(),
            reason: format!(
                "{field} must contain only ASCII alphanumeric or `_`, `-`, `.`, `:`, `/`"
            ),
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_locale(
    field: &'static str,
    raw: &str,
) -> Result<String, NarrativeMediaBundleStoreError> {
    validate_bcp47_locale(raw, field).map_err(|err| NarrativeMediaBundleStoreError::InvalidLocale {
        field,
        locale: raw.to_owned(),
        reason: err.to_string(),
    })
}

fn validate_digest_hex(
    field: &'static str,
    value: &str,
) -> Result<(), NarrativeMediaBundleStoreError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(NarrativeMediaBundleStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), NarrativeMediaBundleStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(NarrativeMediaBundleStoreError::LimitExceeded {
            field: "tags",
            actual: tags.len(),
            max_allowed: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN {
            return Err(NarrativeMediaBundleStoreError::InvalidMetadataField {
                field: "tags",
                reason: format!("tag length must be in 1..={MAX_TAG_LEN}"),
            });
        }
        if tag.chars().any(char::is_control) {
            return Err(NarrativeMediaBundleStoreError::InvalidMetadataField {
                field: "tags",
                reason: String::from("tag must not contain control characters"),
            });
        }
    }
    Ok(())
}

fn validate_metadata(
    metadata: &BTreeMap<String, String>,
) -> Result<(), NarrativeMediaBundleStoreError> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(NarrativeMediaBundleStoreError::LimitExceeded {
            field: "metadata",
            actual: metadata.len(),
            max_allowed: MAX_METADATA_COUNT,
        });
    }
    for (key, value) in metadata {
        if key.is_empty() || key.len() > MAX_METADATA_KEY_LEN {
            return Err(NarrativeMediaBundleStoreError::InvalidMetadataField {
                field: "metadata.key",
                reason: format!("key length must be in 1..={MAX_METADATA_KEY_LEN}"),
            });
        }
        if value.len() > MAX_METADATA_VALUE_LEN {
            return Err(NarrativeMediaBundleStoreError::InvalidMetadataField {
                field: "metadata.value",
                reason: format!("value length must be <= {MAX_METADATA_VALUE_LEN}"),
            });
        }
        if key.chars().any(char::is_control) || value.chars().any(char::is_control) {
            return Err(NarrativeMediaBundleStoreError::InvalidMetadataField {
                field: "metadata",
                reason: String::from("metadata key/value must not contain control characters"),
            });
        }
    }
    Ok(())
}

fn compute_locale_metrics_map(
    snapshot: &NarrativeMediaBundleSnapshot,
    locales: &BTreeSet<String>,
) -> BTreeMap<String, NarrativeMediaLocaleMetrics> {
    let all_lines = snapshot.all_line_keys();
    let total_lines = all_lines.len();

    let mut vo_lines: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut sub_lines: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut total_vo_bytes: BTreeMap<&str, u64> = BTreeMap::new();
    let mut total_vo_duration: BTreeMap<&str, u64> = BTreeMap::new();
    let mut total_sub_cues: BTreeMap<&str, u64> = BTreeMap::new();
    let mut total_lip_cues: BTreeMap<&str, u64> = BTreeMap::new();
    let mut failed_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut warning_counts: BTreeMap<&str, usize> = BTreeMap::new();

    for entry in &snapshot.entries {
        let loc = entry.locale_tag.as_str();
        if entry.has_voiceover() {
            vo_lines
                .entry(loc)
                .or_default()
                .insert(entry.line_key.as_str());
            let bytes = total_vo_bytes.entry(loc).or_insert(0);
            *bytes = bytes.saturating_add(entry.voiceover_byte_size);
            let dur = total_vo_duration.entry(loc).or_insert(0);
            *dur = dur.saturating_add(u64::from(entry.voiceover_duration_ms));
        }
        if entry.has_subtitle() {
            sub_lines
                .entry(loc)
                .or_default()
                .insert(entry.line_key.as_str());
        }
        let sub_cues = total_sub_cues.entry(loc).or_insert(0);
        *sub_cues = sub_cues.saturating_add(u64::from(entry.subtitle_cue_count));
        let lip_cues = total_lip_cues.entry(loc).or_insert(0);
        *lip_cues = lip_cues.saturating_add(u64::from(entry.lip_sync_cue_count));

        match entry.audit_status {
            NarrativeMediaAuditStatus::Failed => {
                *failed_counts.entry(loc).or_insert(0) += 1;
            }
            NarrativeMediaAuditStatus::Warning => {
                *warning_counts.entry(loc).or_insert(0) += 1;
            }
            NarrativeMediaAuditStatus::Passed | NarrativeMediaAuditStatus::Pending => {}
        }
    }

    let mut out = BTreeMap::new();
    for locale in locales {
        let loc = locale.as_str();
        let voiceover_covered_lines = vo_lines.get(loc).map_or(0, BTreeSet::len);
        let subtitle_covered_lines = sub_lines.get(loc).map_or(0, BTreeSet::len);
        let voiceover_coverage_bps = compute_bps(voiceover_covered_lines, total_lines);
        let subtitle_coverage_bps = compute_bps(subtitle_covered_lines, total_lines);
        out.insert(
            locale.clone(),
            NarrativeMediaLocaleMetrics {
                locale_tag: locale.clone(),
                total_lines,
                voiceover_covered_lines,
                subtitle_covered_lines,
                voiceover_coverage_bps,
                subtitle_coverage_bps,
                total_voiceover_bytes: total_vo_bytes.get(loc).copied().unwrap_or(0),
                total_voiceover_duration_ms: total_vo_duration.get(loc).copied().unwrap_or(0),
                total_subtitle_cues: total_sub_cues.get(loc).copied().unwrap_or(0),
                total_lip_sync_cues: total_lip_cues.get(loc).copied().unwrap_or(0),
                audit_failed_entries: failed_counts.get(loc).copied().unwrap_or(0),
                audit_warning_entries: warning_counts.get(loc).copied().unwrap_or(0),
            },
        );
    }
    out
}

fn compute_bps(covered: usize, total: usize) -> u32 {
    if total == 0 {
        return NARRATIVE_MEDIA_BUNDLE_BPS_SCALE;
    }
    let scaled = (covered as u128).saturating_mul(u128::from(NARRATIVE_MEDIA_BUNDLE_BPS_SCALE))
        / (total as u128);
    u32::try_from(scaled).unwrap_or(NARRATIVE_MEDIA_BUNDLE_BPS_SCALE)
}

fn saturating_usize_diff(after: usize, before: usize) -> i64 {
    let diff = (after as i128) - (before as i128);
    i64::try_from(diff).unwrap_or(if diff.is_negative() {
        i64::MIN
    } else {
        i64::MAX
    })
}

fn saturating_u64_diff(after: u64, before: u64) -> i64 {
    let diff = i128::from(after) - i128::from(before);
    i64::try_from(diff).unwrap_or(if diff.is_negative() {
        i64::MIN
    } else {
        i64::MAX
    })
}

fn compute_diff_blake3_hex(diff: &NarrativeMediaBundleDiff) -> String {
    let mut scratch = Vec::with_capacity(512);
    scratch.extend_from_slice(NARRATIVE_MEDIA_BUNDLE_DIFF_DIGEST_DOMAIN);
    encode_u64(&mut scratch, diff.from_seq);
    encode_u64(&mut scratch, diff.to_seq);
    encode_str(&mut scratch, &diff.from_bundle_version);
    encode_str(&mut scratch, &diff.to_bundle_version);
    scratch.push(u8::from(diff.bundle_version_changed));
    encode_str(&mut scratch, &diff.from_catalog_blake3_hex);
    encode_str(&mut scratch, &diff.to_catalog_blake3_hex);

    encode_len(&mut scratch, diff.added_locales.len());
    for loc in &diff.added_locales {
        encode_str(&mut scratch, loc);
    }
    encode_len(&mut scratch, diff.removed_locales.len());
    for loc in &diff.removed_locales {
        encode_str(&mut scratch, loc);
    }

    encode_len(&mut scratch, diff.added_count);
    encode_len(&mut scratch, diff.removed_count);
    encode_len(&mut scratch, diff.modified_count);
    encode_len(&mut scratch, diff.unchanged_count);

    encode_len(&mut scratch, diff.entry_diffs.len());
    for item in &diff.entry_diffs {
        encode_str(&mut scratch, &item.line_key);
        encode_str(&mut scratch, &item.locale_tag);
        scratch.push(item.kind.digest_tag());
        match &item.before {
            Some(entry) => {
                scratch.push(1);
                encode_entry_summary(&mut scratch, entry);
            }
            None => scratch.push(0),
        }
        match &item.after {
            Some(entry) => {
                scratch.push(1);
                encode_entry_summary(&mut scratch, entry);
            }
            None => scratch.push(0),
        }
    }

    encode_len(&mut scratch, diff.locale_coverage_diffs.len());
    for (loc, cov) in &diff.locale_coverage_diffs {
        encode_str(&mut scratch, loc);
        encode_u32(&mut scratch, cov.before_voiceover_coverage_bps);
        encode_u32(&mut scratch, cov.after_voiceover_coverage_bps);
        encode_i32(&mut scratch, cov.voiceover_coverage_bps_delta);
        encode_u32(&mut scratch, cov.before_subtitle_coverage_bps);
        encode_u32(&mut scratch, cov.after_subtitle_coverage_bps);
        encode_i32(&mut scratch, cov.subtitle_coverage_bps_delta);
        encode_i64(&mut scratch, cov.voiceover_bytes_delta);
        encode_i64(&mut scratch, cov.voiceover_duration_ms_delta);
        encode_i64(&mut scratch, cov.subtitle_cues_delta);
        encode_i64(&mut scratch, cov.lip_sync_cues_delta);
        encode_i64(&mut scratch, cov.audit_failed_delta);
        encode_i64(&mut scratch, cov.audit_warning_delta);
    }

    scratch.push(diff.audit_diff.before_status.digest_tag());
    scratch.push(diff.audit_diff.after_status.digest_tag());
    scratch.push(u8::from(diff.audit_diff.status_changed));
    encode_i64(&mut scratch, diff.audit_diff.info_delta);
    encode_i64(&mut scratch, diff.audit_diff.warning_delta);
    encode_i64(&mut scratch, diff.audit_diff.error_delta);
    encode_i64(&mut scratch, diff.audit_diff.orphan_audio_asset_delta);
    encode_i64(&mut scratch, diff.audit_diff.same_priority_conflict_delta);
    encode_i64(&mut scratch, diff.audit_diff.timecode_error_delta);

    encode_hex(blake3::hash(&scratch).as_bytes())
}

fn encode_entry_summary(out: &mut Vec<u8>, entry: &NarrativeMediaEntrySummary) {
    encode_str(out, &entry.line_key);
    encode_str(out, &entry.scene_id);
    encode_str(out, &entry.locale_tag);
    out.push(entry.origin.tier.digest_tag());
    encode_str(out, &entry.origin.mount_id);
    encode_i32(out, entry.origin.priority);
    encode_opt_str(out, entry.voiceover_audio_path.as_deref());
    encode_opt_str(out, entry.voiceover_blake3_hex.as_deref());
    encode_u64(out, entry.voiceover_byte_size);
    encode_u32(out, entry.voiceover_duration_ms);
    encode_opt_str(out, entry.subtitle_key.as_deref());
    encode_u32(out, entry.subtitle_cue_count);
    encode_u32(out, entry.lip_sync_cue_count);
    out.push(entry.audit_status.digest_tag());
    out.push(u8::from(entry.has_same_priority_conflict));
}

fn encode_audit_summary(out: &mut Vec<u8>, summary: &NarrativeMediaBundleAuditSummary) {
    out.push(summary.status.digest_tag());
    encode_u32(out, summary.info_count);
    encode_u32(out, summary.warning_count);
    encode_u32(out, summary.error_count);
    encode_u32(out, summary.orphan_audio_asset_count);
    encode_u32(out, summary.same_priority_conflict_count);
    encode_u32(out, summary.timecode_error_count);
}

fn encode_len(out: &mut Vec<u8>, len: usize) {
    encode_u64(out, u64::try_from(len).unwrap_or(u64::MAX));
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

fn encode_str(out: &mut Vec<u8>, value: &str) {
    encode_len(out, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn encode_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(s) => {
            out.push(1);
            encode_str(out, s);
        }
        None => out.push(0),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn backup_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(NARRATIVE_MEDIA_BUNDLE_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn read_and_validate_snapshot(
    path: &Path,
    expected_seq: Option<u64>,
) -> Result<NarrativeMediaBundleSnapshot, NarrativeMediaBundleStoreError> {
    let bytes = fs::read(path)
        .map_err(|err| NarrativeMediaBundleStoreError::io("read_snapshot_file", path, &err))?;
    let snapshot =
        parse_narrative_media_bundle_snapshot_ron_bytes(&bytes, &path.display().to_string())?;
    if let Some(seq) = expected_seq
        && snapshot.snapshot_seq != seq
    {
        return Err(NarrativeMediaBundleStoreError::IntegrityMismatch {
            context: path.display().to_string(),
            expected: format!("snapshot_seq={seq}"),
            actual: format!("snapshot_seq={}", snapshot.snapshot_seq),
        });
    }
    Ok(snapshot)
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), NarrativeMediaBundleStoreError> {
    let entries = fs::read_dir(dir)
        .map_err(|err| NarrativeMediaBundleStoreError::io("scan_temp_files", dir, &err))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| NarrativeMediaBundleStoreError::io("read_dir_entry", dir, &err))?;
        let path = entry.path();
        if let Some(name) = entry.file_name().to_str()
            && name.ends_with(NARRATIVE_MEDIA_BUNDLE_TEMP_SUFFIX)
            && path.is_file()
        {
            fs::remove_file(&path).map_err(|err| {
                NarrativeMediaBundleStoreError::io("remove_stale_temp_file", &path, &err)
            })?;
            removed.push(path.display().to_string());
        }
    }
    Ok(())
}

fn list_history_sequences_in_dir(dir: &Path) -> Result<Vec<u64>, NarrativeMediaBundleStoreError> {
    let mut seqs = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| NarrativeMediaBundleStoreError::io("read_history_dir", dir, &err))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| NarrativeMediaBundleStoreError::io("read_history_entry", dir, &err))?;
        if let Some(name) = entry.file_name().to_str()
            && let Some(stem) = name
                .strip_prefix("seq_")
                .and_then(|s| s.strip_suffix(NARRATIVE_MEDIA_BUNDLE_FILE_EXTENSION))
            && let Ok(seq) = stem.parse::<u64>()
            && seq >= 1
        {
            seqs.push(seq);
        }
    }
    seqs.sort_unstable();
    seqs.dedup();
    Ok(seqs)
}

fn collect_candidate_history_sequences(
    dir: &Path,
) -> Result<BTreeSet<u64>, NarrativeMediaBundleStoreError> {
    let mut seqs = BTreeSet::new();
    let bak_ext =
        format!("{NARRATIVE_MEDIA_BUNDLE_FILE_EXTENSION}{NARRATIVE_MEDIA_BUNDLE_BACKUP_SUFFIX}");
    let entries = fs::read_dir(dir)
        .map_err(|err| NarrativeMediaBundleStoreError::io("scan_history_dir", dir, &err))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| NarrativeMediaBundleStoreError::io("scan_history_entry", dir, &err))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Some(stem) = name
            .strip_prefix("seq_")
            .and_then(|s| s.strip_suffix(&bak_ext))
            && let Ok(seq) = stem.parse::<u64>()
            && seq >= 1
        {
            seqs.insert(seq);
        } else if let Some(stem) = name
            .strip_prefix("seq_")
            .and_then(|s| s.strip_suffix(NARRATIVE_MEDIA_BUNDLE_FILE_EXTENSION))
            && let Ok(seq) = stem.parse::<u64>()
            && seq >= 1
        {
            seqs.insert(seq);
        }
    }
    Ok(seqs)
}

fn create_temp_file_with_bytes(
    parent: &Path,
    bytes: &[u8],
) -> Result<NamedTempFile, NarrativeMediaBundleStoreError> {
    let mut temp = Builder::new()
        .prefix(".narrative-media-")
        .suffix(NARRATIVE_MEDIA_BUNDLE_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| NarrativeMediaBundleStoreError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes)
        .map_err(|err| NarrativeMediaBundleStoreError::io("write_temp_file", temp.path(), &err))?;
    temp.as_file()
        .sync_all()
        .map_err(|err| NarrativeMediaBundleStoreError::io("sync_temp_file", temp.path(), &err))?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), NarrativeMediaBundleStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(file) => {
                file.sync_all().map_err(|err| {
                    NarrativeMediaBundleStoreError::io("sync_target_file", target, &err)
                })?;
                return Ok(());
            }
            Err(err) => {
                if attempt + 1 < ATOMIC_PERSIST_MAX_ATTEMPTS
                    && matches!(
                        err.error.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
                    )
                {
                    temp = err.file;
                    continue;
                }
                return Err(NarrativeMediaBundleStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(NarrativeMediaBundleStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn atomic_write_new_file(
    target: &Path,
    bytes: &[u8],
) -> Result<(), NarrativeMediaBundleStoreError> {
    let parent = target
        .parent()
        .ok_or_else(|| NarrativeMediaBundleStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| NarrativeMediaBundleStoreError::io("create_parent_dir", parent, &err))?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    fault: NarrativeMediaBundleFaultInjection,
    verify_readback: F,
) -> Result<(), NarrativeMediaBundleStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), NarrativeMediaBundleStoreError>,
{
    let parent = target
        .parent()
        .ok_or_else(|| NarrativeMediaBundleStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| NarrativeMediaBundleStoreError::io("create_parent_dir", parent, &err))?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == NarrativeMediaBundleFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(NarrativeMediaBundleStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure before atomic replace"),
        });
    }

    let bak_path = backup_path_for(target);
    let previous_bytes = match fs::read(target) {
        Ok(bytes) => {
            atomic_write_new_file(&bak_path, &bytes)?;
            Some(bytes)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(NarrativeMediaBundleStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == NarrativeMediaBundleFaultInjection::SimulateHalfWriteCrash {
        let (_file, _kept_tmp_path) = temp.keep().map_err(|err| {
            NarrativeMediaBundleStoreError::io("keep_simulated_tmp", parent, &err.error)
        })?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len]).map_err(|err| {
            NarrativeMediaBundleStoreError::io("write_simulated_half_write", target, &err)
        })?;
        return Err(NarrativeMediaBundleStoreError::CrashSimulated {
            operation,
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == NarrativeMediaBundleFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(NarrativeMediaBundleStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure during replace; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(NarrativeMediaBundleStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    let readback_result = fs::read(target)
        .map_err(|err| NarrativeMediaBundleStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback_result {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(NarrativeMediaBundleStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path).map_err(|err| {
            NarrativeMediaBundleStoreError::io("remove_committed_backup", &bak_path, &err)
        })?;
    }
    Ok(())
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), NarrativeMediaBundleStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
    } else if target.exists() {
        fs::remove_file(target).map_err(|err| {
            NarrativeMediaBundleStoreError::io("remove_partial_new_target", target, &err)
        })?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            NarrativeMediaBundleStoreError::io("remove_rolled_back_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

fn validate_ron_safety(input: &str, context: &str) -> Result<(), NarrativeMediaBundleStoreError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            NarrativeMediaBundleStoreError::NestingDepthExceeded { depth, max_depth }
        }
        other => NarrativeMediaBundleStoreError::RonCodec {
            context: context.to_owned(),
            message: other.to_string(),
        },
    })
}

fn write_indent(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn write_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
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

fn write_opt_json_string(out: &mut String, value: Option<&str>) {
    match value {
        Some(s) => write_json_string(out, s),
        None => out.push_str("null"),
    }
}

fn write_string_set_json(out: &mut String, set: &BTreeSet<String>, indent: usize) {
    if set.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = set.len();
    for (idx, item) in set.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, item);
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_string_map_json(out: &mut String, map: &BTreeMap<String, String>, indent: usize) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let len = map.len();
    for (idx, (k, v)) in map.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, k);
        out.push_str(": ");
        write_json_string(out, v);
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_audit_summary_json(
    out: &mut String,
    summary: &NarrativeMediaBundleAuditSummary,
    indent: usize,
) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"status\": ");
    write_json_string(out, summary.status.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"info_count\": {},", summary.info_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"warning_count\": {},", summary.warning_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"error_count\": {},", summary.error_count);
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"orphan_audio_asset_count\": {},",
        summary.orphan_audio_asset_count
    );
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"same_priority_conflict_count\": {},",
        summary.same_priority_conflict_count
    );
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"timecode_error_count\": {}",
        summary.timecode_error_count
    );
    write_indent(out, indent);
    out.push('}');
}

fn write_entries_json(out: &mut String, entries: &[NarrativeMediaEntrySummary], indent: usize) {
    if entries.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = entries.len();
    for (idx, entry) in entries.iter().enumerate() {
        write_indent(out, indent + 2);
        out.push_str("{\n");
        let inner = indent + 4;
        write_indent(out, inner);
        out.push_str("\"line_key\": ");
        write_json_string(out, &entry.line_key);
        out.push_str(",\n");

        write_indent(out, inner);
        out.push_str("\"scene_id\": ");
        write_json_string(out, &entry.scene_id);
        out.push_str(",\n");

        write_indent(out, inner);
        out.push_str("\"locale_tag\": ");
        write_json_string(out, &entry.locale_tag);
        out.push_str(",\n");

        write_indent(out, inner);
        out.push_str("\"origin\": {\n");
        write_indent(out, inner + 2);
        out.push_str("\"tier\": ");
        write_json_string(out, entry.origin.tier.as_str());
        out.push_str(",\n");
        write_indent(out, inner + 2);
        out.push_str("\"mount_id\": ");
        write_json_string(out, &entry.origin.mount_id);
        out.push_str(",\n");
        write_indent(out, inner + 2);
        let _ = writeln!(out, "\"priority\": {}", entry.origin.priority);
        write_indent(out, inner);
        out.push_str("},\n");

        write_indent(out, inner);
        out.push_str("\"voiceover_audio_path\": ");
        write_opt_json_string(out, entry.voiceover_audio_path.as_deref());
        out.push_str(",\n");

        write_indent(out, inner);
        out.push_str("\"voiceover_blake3_hex\": ");
        write_opt_json_string(out, entry.voiceover_blake3_hex.as_deref());
        out.push_str(",\n");

        write_indent(out, inner);
        let _ = writeln!(
            out,
            "\"voiceover_byte_size\": {},",
            entry.voiceover_byte_size
        );

        write_indent(out, inner);
        let _ = writeln!(
            out,
            "\"voiceover_duration_ms\": {},",
            entry.voiceover_duration_ms
        );

        write_indent(out, inner);
        out.push_str("\"subtitle_key\": ");
        write_opt_json_string(out, entry.subtitle_key.as_deref());
        out.push_str(",\n");

        write_indent(out, inner);
        let _ = writeln!(out, "\"subtitle_cue_count\": {},", entry.subtitle_cue_count);

        write_indent(out, inner);
        let _ = writeln!(out, "\"lip_sync_cue_count\": {},", entry.lip_sync_cue_count);

        write_indent(out, inner);
        out.push_str("\"audit_status\": ");
        write_json_string(out, entry.audit_status.as_str());
        out.push_str(",\n");

        write_indent(out, inner);
        let _ = writeln!(
            out,
            "\"has_same_priority_conflict\": {}",
            entry.has_same_priority_conflict
        );

        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

#[derive(Debug)]
enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    String(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    context: &'a str,
    max_depth: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(input: &'a str, context: &'a str, max_depth: usize) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            context,
            max_depth,
        }
    }

    fn parse_root(&mut self) -> Result<JsonValue, NarrativeMediaBundleStoreError> {
        self.skip_ws();
        let val = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing characters after JSON root"));
        }
        Ok(val)
    }

    fn err(&self, message: impl Into<String>) -> NarrativeMediaBundleStoreError {
        NarrativeMediaBundleStoreError::JsonCodec {
            context: self.context.to_owned(),
            message: format!("at byte {}: {}", self.pos, message.into()),
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, NarrativeMediaBundleStoreError> {
        if depth > self.max_depth {
            return Err(NarrativeMediaBundleStoreError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(self.err("unexpected end of JSON input"));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_integer(),
            other => Err(self.err(format!("unexpected token byte 0x{other:02x}"))),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        val: JsonValue,
    ) -> Result<JsonValue, NarrativeMediaBundleStoreError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(val)
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, NarrativeMediaBundleStoreError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected string key in JSON object"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected `:` after JSON object key"));
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(self.err(format!("duplicate JSON object key `{key}`")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("expected `,` or `}` in JSON object")),
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, NarrativeMediaBundleStoreError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let value = self.parse_value(depth)?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("expected `,` or `]` in JSON array")),
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, NarrativeMediaBundleStoreError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected `\"` to start JSON string"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err(self.err("unterminated escape sequence in JSON string"));
                };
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
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(self.err("missing low surrogate in JSON string"));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(self.err("invalid low surrogate in JSON string"));
                            }
                            let combined = 0x10000
                                + ((u32::from(code) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            let Some(ch) = char::from_u32(combined) else {
                                return Err(self.err("invalid Unicode scalar from surrogate pair"));
                            };
                            out.push(ch);
                        } else {
                            let Some(ch) = char::from_u32(u32::from(code)) else {
                                return Err(self.err("invalid Unicode scalar in JSON escape"));
                            };
                            out.push(ch);
                        }
                    }
                    _ => return Err(self.err("invalid escape sequence in JSON string")),
                }
            } else if b < 0x20 {
                return Err(self.err("unescaped control character in JSON string"));
            } else {
                let rest = &self.bytes[self.pos..];
                let text = std::str::from_utf8(rest)
                    .map_err(|_| self.err("invalid UTF-8 inside JSON string"))?;
                let Some(ch) = text.chars().next() else {
                    return Err(self.err("unexpected end of UTF-8 string"));
                };
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, NarrativeMediaBundleStoreError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(self.err("truncated \\uXXXX escape in JSON string"));
        };
        self.pos += 4;
        let hex_str =
            std::str::from_utf8(slice).map_err(|_| self.err("invalid hex in \\uXXXX escape"))?;
        u16::from_str_radix(hex_str, 16)
            .map_err(|_| self.err("invalid hex digit in \\uXXXX escape"))
    }

    fn parse_integer(&mut self) -> Result<JsonValue, NarrativeMediaBundleStoreError> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        let digits_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digits_start {
            return Err(self.err("expected digits in JSON number"));
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(self.err("floating-point numbers are forbidden in deterministic JSON"));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid number bytes"))?;
        if negative {
            let val = raw
                .parse::<i64>()
                .map_err(|_| self.err(format!("invalid signed integer `{raw}`")))?;
            Ok(JsonValue::Int(val))
        } else {
            let val = raw
                .parse::<u64>()
                .map_err(|_| self.err(format!("invalid unsigned integer `{raw}`")))?;
            Ok(JsonValue::Uint(val))
        }
    }
}

fn json_err(context: &str, message: impl Into<String>) -> NarrativeMediaBundleStoreError {
    NarrativeMediaBundleStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, NarrativeMediaBundleStoreError> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(json_err(context, "expected JSON object")),
    }
}

fn ensure_known_fields(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), NarrativeMediaBundleStoreError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(context, format!("unknown field `{key}`")));
        }
    }
    Ok(())
}

fn require_field<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<&'a JsonValue, NarrativeMediaBundleStoreError> {
    map.get(key)
        .ok_or_else(|| json_err(context, format!("missing required field `{key}`")))
}

fn expect_str<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a str, NarrativeMediaBundleStoreError> {
    match value {
        JsonValue::String(s) => Ok(s.as_str()),
        _ => Err(json_err(context, "expected JSON string")),
    }
}

fn expect_opt_string(
    value: &JsonValue,
    context: &str,
) -> Result<Option<String>, NarrativeMediaBundleStoreError> {
    match value {
        JsonValue::Null => Ok(None),
        JsonValue::String(s) => Ok(Some(s.clone())),
        _ => Err(json_err(context, "expected JSON string or null")),
    }
}

fn expect_bool(value: &JsonValue, context: &str) -> Result<bool, NarrativeMediaBundleStoreError> {
    match value {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(json_err(context, "expected JSON boolean")),
    }
}

fn expect_u64(value: &JsonValue, context: &str) -> Result<u64, NarrativeMediaBundleStoreError> {
    match value {
        JsonValue::Uint(v) => Ok(*v),
        JsonValue::Int(v) if *v >= 0 => {
            u64::try_from(*v).map_err(|_| json_err(context, "u64 range"))
        }
        _ => Err(json_err(context, "expected non-negative JSON integer")),
    }
}

fn expect_u32(value: &JsonValue, context: &str) -> Result<u32, NarrativeMediaBundleStoreError> {
    let raw = expect_u64(value, context)?;
    u32::try_from(raw).map_err(|_| json_err(context, format!("integer {raw} out of u32 range")))
}

fn expect_i32(value: &JsonValue, context: &str) -> Result<i32, NarrativeMediaBundleStoreError> {
    match value {
        JsonValue::Int(v) => i32::try_from(*v)
            .map_err(|_| json_err(context, format!("integer {v} out of i32 range"))),
        JsonValue::Uint(v) => i32::try_from(*v)
            .map_err(|_| json_err(context, format!("integer {v} out of i32 range"))),
        _ => Err(json_err(context, "expected JSON integer")),
    }
}

fn decode_string_set(
    value: &JsonValue,
    context: &str,
) -> Result<BTreeSet<String>, NarrativeMediaBundleStoreError> {
    let JsonValue::Array(items) = value else {
        return Err(json_err(context, "expected JSON array of strings"));
    };
    let mut set = BTreeSet::new();
    for item in items {
        let s = expect_str(item, context)?;
        if !set.insert(s.to_owned()) {
            return Err(json_err(context, format!("duplicate string element `{s}`")));
        }
    }
    Ok(set)
}

fn decode_string_map(
    value: &JsonValue,
    context: &str,
) -> Result<BTreeMap<String, String>, NarrativeMediaBundleStoreError> {
    let obj = expect_object(value, context)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let s = expect_str(v, context)?;
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}

fn decode_origin_json(
    value: &JsonValue,
    context: &str,
) -> Result<NarrativeMediaOrigin, NarrativeMediaBundleStoreError> {
    let obj = expect_object(value, context)?;
    ensure_known_fields(obj, &["tier", "mount_id", "priority"], context)?;
    let tier = NarrativeMediaLayerTier::from_str_strict(
        expect_str(require_field(obj, "tier", context)?, context)?,
        context,
    )?;
    let mount_id = expect_str(require_field(obj, "mount_id", context)?, context)?.to_owned();
    let priority = expect_i32(require_field(obj, "priority", context)?, context)?;
    Ok(NarrativeMediaOrigin {
        tier,
        mount_id,
        priority,
    })
}

fn decode_entry_json(
    value: &JsonValue,
    context: &str,
) -> Result<NarrativeMediaEntrySummary, NarrativeMediaBundleStoreError> {
    let obj = expect_object(value, context)?;
    ensure_known_fields(
        obj,
        &[
            "line_key",
            "scene_id",
            "locale_tag",
            "origin",
            "voiceover_audio_path",
            "voiceover_blake3_hex",
            "voiceover_byte_size",
            "voiceover_duration_ms",
            "subtitle_key",
            "subtitle_cue_count",
            "lip_sync_cue_count",
            "audit_status",
            "has_same_priority_conflict",
        ],
        context,
    )?;
    Ok(NarrativeMediaEntrySummary {
        line_key: expect_str(require_field(obj, "line_key", context)?, context)?.to_owned(),
        scene_id: expect_str(require_field(obj, "scene_id", context)?, context)?.to_owned(),
        locale_tag: expect_str(require_field(obj, "locale_tag", context)?, context)?.to_owned(),
        origin: decode_origin_json(require_field(obj, "origin", context)?, "origin")?,
        voiceover_audio_path: expect_opt_string(
            require_field(obj, "voiceover_audio_path", context)?,
            "voiceover_audio_path",
        )?,
        voiceover_blake3_hex: expect_opt_string(
            require_field(obj, "voiceover_blake3_hex", context)?,
            "voiceover_blake3_hex",
        )?,
        voiceover_byte_size: expect_u64(
            require_field(obj, "voiceover_byte_size", context)?,
            "voiceover_byte_size",
        )?,
        voiceover_duration_ms: expect_u32(
            require_field(obj, "voiceover_duration_ms", context)?,
            "voiceover_duration_ms",
        )?,
        subtitle_key: expect_opt_string(
            require_field(obj, "subtitle_key", context)?,
            "subtitle_key",
        )?,
        subtitle_cue_count: expect_u32(
            require_field(obj, "subtitle_cue_count", context)?,
            "subtitle_cue_count",
        )?,
        lip_sync_cue_count: expect_u32(
            require_field(obj, "lip_sync_cue_count", context)?,
            "lip_sync_cue_count",
        )?,
        audit_status: NarrativeMediaAuditStatus::from_str_strict(
            expect_str(require_field(obj, "audit_status", context)?, "audit_status")?,
            "audit_status",
        )?,
        has_same_priority_conflict: expect_bool(
            require_field(obj, "has_same_priority_conflict", context)?,
            "has_same_priority_conflict",
        )?,
    })
}

fn decode_audit_summary_json(
    value: &JsonValue,
    context: &str,
) -> Result<NarrativeMediaBundleAuditSummary, NarrativeMediaBundleStoreError> {
    let obj = expect_object(value, context)?;
    ensure_known_fields(
        obj,
        &[
            "status",
            "info_count",
            "warning_count",
            "error_count",
            "orphan_audio_asset_count",
            "same_priority_conflict_count",
            "timecode_error_count",
        ],
        context,
    )?;
    Ok(NarrativeMediaBundleAuditSummary {
        status: NarrativeMediaAuditStatus::from_str_strict(
            expect_str(require_field(obj, "status", context)?, "status")?,
            "status",
        )?,
        info_count: expect_u32(require_field(obj, "info_count", context)?, "info_count")?,
        warning_count: expect_u32(
            require_field(obj, "warning_count", context)?,
            "warning_count",
        )?,
        error_count: expect_u32(require_field(obj, "error_count", context)?, "error_count")?,
        orphan_audio_asset_count: expect_u32(
            require_field(obj, "orphan_audio_asset_count", context)?,
            "orphan_audio_asset_count",
        )?,
        same_priority_conflict_count: expect_u32(
            require_field(obj, "same_priority_conflict_count", context)?,
            "same_priority_conflict_count",
        )?,
        timecode_error_count: expect_u32(
            require_field(obj, "timecode_error_count", context)?,
            "timecode_error_count",
        )?,
    })
}

fn decode_snapshot_json(
    value: &JsonValue,
    context: &str,
) -> Result<NarrativeMediaBundleSnapshot, NarrativeMediaBundleStoreError> {
    let obj = expect_object(value, context)?;
    ensure_known_fields(
        obj,
        &[
            "schema_version",
            "snapshot_seq",
            "bundle_version",
            "default_locale",
            "supported_locales",
            "entries",
            "audit_summary",
            "tags",
            "metadata",
            "catalog_blake3_hex",
            "content_blake3_hex",
        ],
        context,
    )?;

    let JsonValue::Array(raw_entries) = require_field(obj, "entries", context)? else {
        return Err(json_err(context, "expected JSON array for `entries`"));
    };
    let mut entries = Vec::with_capacity(raw_entries.len());
    for item in raw_entries {
        entries.push(decode_entry_json(item, "entries[]")?);
    }

    Ok(NarrativeMediaBundleSnapshot {
        schema_version: expect_u32(
            require_field(obj, "schema_version", context)?,
            "schema_version",
        )?,
        snapshot_seq: expect_u64(require_field(obj, "snapshot_seq", context)?, "snapshot_seq")?,
        bundle_version: expect_str(
            require_field(obj, "bundle_version", context)?,
            "bundle_version",
        )?
        .to_owned(),
        default_locale: expect_str(
            require_field(obj, "default_locale", context)?,
            "default_locale",
        )?
        .to_owned(),
        supported_locales: decode_string_set(
            require_field(obj, "supported_locales", context)?,
            "supported_locales",
        )?,
        entries,
        audit_summary: decode_audit_summary_json(
            require_field(obj, "audit_summary", context)?,
            "audit_summary",
        )?,
        tags: decode_string_set(require_field(obj, "tags", context)?, "tags")?,
        metadata: decode_string_map(require_field(obj, "metadata", context)?, "metadata")?,
        catalog_blake3_hex: expect_str(
            require_field(obj, "catalog_blake3_hex", context)?,
            "catalog_blake3_hex",
        )?
        .to_owned(),
        content_blake3_hex: expect_str(
            require_field(obj, "content_blake3_hex", context)?,
            "content_blake3_hex",
        )?
        .to_owned(),
    })
}
